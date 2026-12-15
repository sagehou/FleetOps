// Package export implements the durable evidence-export job, temporary storage, queue quota and
// automatic cleanup workflow owned by Issue #47.
//
// The package consumes the frozen #44 snapshot and the #45 redaction run. It never invents a second
// evidence model: a job names one snapshot, one redaction run and one delivery format, and the
// published Export lifecycle is the only state machine. Packaging is an injected port because
// #46 owns the normative ZIP format; this package owns the queue, the private temporary directory,
// the TTL and the retryable cleanup that surrounds it. The current production wiring still uses the
// issue-local strict container; docs/EVIDENCE-JOBS.md records that #46 is merged but not yet wired.
package export

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Defaults for the export-job limits. They are deliberately conservative: one export can occupy a
// temporary directory for a day, so the caps bound both the queue and the disk.
const (
	DefaultRetention                  = 24 * time.Hour
	DefaultDownloadGrace              = 5 * time.Minute
	DefaultWorkerInterval             = 2 * time.Second
	DefaultSweepInterval              = 30 * time.Second
	DefaultJobLease                   = 10 * time.Minute
	DefaultOrphanGrace                = time.Hour
	DefaultCleanupLease               = 30 * time.Second
	DefaultCleanupBaseDelay           = 30 * time.Second
	DefaultCleanupMaxDelay            = time.Hour
	DefaultCleanupMaxAttempts         = 10
	DefaultCleanupBatch               = 50
	DefaultMaxPackageBytes      int64 = 512 << 20
	DefaultMaxDocumentBytes     int64 = 50 << 20
	DefaultMaxDocuments               = 5000
	DefaultMaxAttachments             = 200
	DefaultUserConcurrent             = 2
	DefaultInstanceConcurrent         = 4
	DefaultUserQueue                  = 20
	DefaultInstanceQueue              = 100
	DefaultDailyPerUser               = 50
	DefaultUserStorageBytes     int64 = 2 << 30
	DefaultInstanceStorageBytes int64 = 20 << 30
	DefaultMinFreeBytes         int64 = 512 << 20
)

// Limits bounds admission, execution and storage.
type Limits struct {
	// MaxPackageBytes bounds one generated artifact. It is checked from the staged input estimate
	// and again from the actual package.
	MaxPackageBytes int64
	// MaxDocumentBytes bounds one text document.
	MaxDocumentBytes int64
	// MaxDocuments and MaxAttachments bound the file counts a single request may stage.
	MaxDocuments   int
	MaxAttachments int
	// UserConcurrent and InstanceConcurrent bound how many jobs execute at once. A claim that
	// would exceed either limit waits in the queue; it is never silently dropped.
	UserConcurrent     int
	InstanceConcurrent int
	// UserQueue and InstanceQueue bound the waiting queue. Admission at capacity is refused.
	UserQueue     int
	InstanceQueue int
	// DailyPerUser bounds how many exports one creator may request in one UTC day.
	DailyPerUser int
	// UserStorageBytes and InstanceStorageBytes bound reserved plus occupied artifact storage.
	UserStorageBytes     int64
	InstanceStorageBytes int64
	// MinFreeBytes is the headroom that must remain on the artifact filesystem.
	MinFreeBytes int64
}

// Normalize fills the documented defaults.
func (l Limits) Normalize() Limits {
	if l.MaxPackageBytes == 0 {
		l.MaxPackageBytes = DefaultMaxPackageBytes
	}
	if l.MaxDocumentBytes == 0 {
		l.MaxDocumentBytes = DefaultMaxDocumentBytes
	}
	if l.MaxDocuments == 0 {
		l.MaxDocuments = DefaultMaxDocuments
	}
	if l.MaxAttachments == 0 {
		l.MaxAttachments = DefaultMaxAttachments
	}
	if l.UserConcurrent == 0 {
		l.UserConcurrent = DefaultUserConcurrent
	}
	if l.InstanceConcurrent == 0 {
		l.InstanceConcurrent = DefaultInstanceConcurrent
	}
	if l.UserQueue == 0 {
		l.UserQueue = DefaultUserQueue
	}
	if l.InstanceQueue == 0 {
		l.InstanceQueue = DefaultInstanceQueue
	}
	if l.DailyPerUser == 0 {
		l.DailyPerUser = DefaultDailyPerUser
	}
	if l.UserStorageBytes == 0 {
		l.UserStorageBytes = DefaultUserStorageBytes
	}
	if l.InstanceStorageBytes == 0 {
		l.InstanceStorageBytes = DefaultInstanceStorageBytes
	}
	if l.MinFreeBytes == 0 {
		l.MinFreeBytes = DefaultMinFreeBytes
	}
	return l
}

// Validate rejects limits that cannot be enforced safely.
func (l Limits) Validate() error {
	if l.MaxPackageBytes < 1 || l.MaxPackageBytes > 4<<30 {
		return errors.New("export package limit is outside [1, 4 GiB]")
	}
	if l.MaxDocumentBytes < 1 || l.MaxDocumentBytes > l.MaxPackageBytes {
		return errors.New("export document limit must be positive and no larger than the package limit")
	}
	if l.MaxDocuments < 0 || l.MaxDocuments > 100000 {
		return errors.New("export document count is outside [0, 100000]")
	}
	if l.MaxAttachments < 0 || l.MaxAttachments > 10000 {
		return errors.New("export attachment count is outside [0, 10000]")
	}
	if l.UserConcurrent < 1 || l.InstanceConcurrent < l.UserConcurrent {
		return errors.New("export concurrency must be positive and instance-wide at least per-user")
	}
	if l.UserQueue < 0 || l.InstanceQueue < l.UserQueue {
		return errors.New("export queue must be non-negative and instance-wide at least per-user")
	}
	if l.DailyPerUser < 1 {
		return errors.New("export daily limit must be positive")
	}
	if l.UserStorageBytes < l.MaxPackageBytes ||
		l.InstanceStorageBytes < l.UserStorageBytes {
		return errors.New("export storage quotas must be at least one package and instance-wide at least per-user")
	}
	if l.MinFreeBytes < 0 {
		return errors.New("export free-space headroom must not be negative")
	}
	return nil
}

// SnapshotAccess is the narrow #44 read surface the export worker uses. The concrete
// evidence.Service satisfies it.
type SnapshotAccess interface {
	Get(ctx context.Context, actor app.Actor, id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error)
	Verify(ctx context.Context, actor app.Actor, id domain.EvidenceSnapshotID) (domain.EvidenceSnapshot, error)
}

// RedactionPreparer is the #45 export-preparation port.
type RedactionPreparer interface {
	PrepareRedaction(ctx context.Context, actor app.Actor,
		request app.EvidenceRedactionRequest) (app.EvidenceRedactionResult, error)
}

// Packager builds the artifact bytes. #46 owns the normative ZIP implementation; #47 supplies the
// job context and verifies the returned digest before anything reaches storage. The production
// wiring currently uses BundlePackager; the #46 builder and AES-256 Web delivery remain unwired.
// #48 owns only the MCP preauthorization and bounded resource delivery.
type Packager interface {
	Build(ctx context.Context, request PackageRequest) (Package, error)
}

// PackageRequest is everything one packager needs. It carries derived content, never originals.
type PackageRequest struct {
	Export      domain.Export
	Snapshot    domain.EvidenceSnapshot
	Run         domain.EvidenceRedactionRun
	Documents   []domain.EvidenceDocument
	Attachments []PackageAttachment
	GeneratedAt domain.Timestamp
}

// PackageAttachment is one validated attachment eligible for the package.
type PackageAttachment struct {
	ID           string
	Path         string
	DeclaredType string
	DetectedType string
	Status       string
	SizeBytes    int64
	Content      []byte
}

// Package is one built artifact and its manifest.
type Package struct {
	Content   []byte
	SHA256    string
	SizeBytes int64
	Manifest  domain.EvidenceManifest
}

// AuditTxRecorder appends one audit event inside the caller's write transaction.
type AuditTxRecorder interface {
	RecordTx(ctx context.Context, repos persistence.Repositories,
		event domain.AuditEvent) (domain.AuditEvent, error)
}

// AdminNotifier is the optional sustained-cleanup-failure notification port.
type AdminNotifier interface {
	NotifyCleanupFailure(ctx context.Context, exportID domain.ExportID, attempts int, code string) error
}

// LegalHoldGuard is the #49 seam. A held export is never auto-cleaned.
type LegalHoldGuard interface {
	Held(ctx context.Context, export domain.Export) (bool, error)
}

// ActiveHoldGuard is the production #49 guard. It reads the hold that the hold service wrote in
// the same row the cleanup pass just loaded, so a cleanup decision and the hold transition cannot
// disagree about which version of the export they saw.
type ActiveHoldGuard struct{}

// NewActiveHoldGuard returns the production guard.
func NewActiveHoldGuard() ActiveHoldGuard { return ActiveHoldGuard{} }

// Held reports whether the export carries an active Legal Hold.
func (ActiveHoldGuard) Held(_ context.Context, export domain.Export) (bool, error) {
	return export.Hold.Active, nil
}

// LegalHoldNotifier is the #15 notification seam for the 90-day review reminder.
//
// The notification pipeline is the only component allowed to talk to Gotify, so the export service
// renders nothing and stores no credential. A failed reminder is returned to the sweep and retried
// on the next pass; the reminder itself never changes the hold.
type LegalHoldNotifier interface {
	NotifyLegalHoldReview(ctx context.Context, export domain.Export) error
}

// Config wires the service.
type Config struct {
	Store     persistence.Store
	AuditTx   AuditTxRecorder
	Denials   app.DenialRecorder
	Snapshots SnapshotAccess
	Redaction RedactionPreparer
	Packager  Packager
	// StorageDir is the private temporary directory. It is created with mode 0700 when missing.
	StorageDir string
	Clock      domain.Clock
	NewID      func() (string, error)
	Logger     *slog.Logger
	Limits     Limits
	// Retention is the artifact lifetime from creation. Zero uses DefaultRetention.
	Retention time.Duration
	// DownloadGrace bounds how long an already-open transfer may finish after expiry. New
	// downloads are blocked at expiry.
	DownloadGrace time.Duration
	// WorkerInterval and SweepInterval drive the background loops. Zero disables that loop.
	WorkerInterval time.Duration
	SweepInterval  time.Duration
	// JobLease is how long one worker owns a claimed job before the sweeper treats it as
	// interrupted. The worker renews it at every checkpoint.
	JobLease time.Duration
	// OrphanGrace is how old an unreferenced file must be before the orphan scan removes it.
	OrphanGrace time.Duration
	// CleanupLease, CleanupBaseDelay, CleanupMaxDelay, CleanupMaxAttempts and CleanupBatch
	// configure the durable cleanup queue.
	CleanupLease       time.Duration
	CleanupBaseDelay   time.Duration
	CleanupMaxDelay    time.Duration
	CleanupMaxAttempts int
	CleanupBatch       int
	Notifier           AdminNotifier
	LegalHold          LegalHoldGuard
	// HoldNotifier delivers the 90-day review reminder through the #15 pipeline. Nil disables
	// reminders; the hold itself and the cleanup guard still work.
	HoldNotifier LegalHoldNotifier
	// ReviewInterval is the Legal Hold review cadence. Zero uses DefaultLegalHoldReviewInterval.
	ReviewInterval time.Duration
}

// Service owns the export queue, its private storage and the cleanup scheduler.
type Service struct {
	store     persistence.Store
	auditTx   AuditTxRecorder
	denials   app.DenialRecorder
	snapshots SnapshotAccess
	redaction RedactionPreparer
	packager  Packager
	storage   *artifactStorage
	clock     domain.Clock
	newID     func() (string, error)
	logger    *slog.Logger
	limits    Limits

	retention     time.Duration
	downloadGrace time.Duration
	orphanGrace   time.Duration
	jobLease      time.Duration

	cleanupLease       time.Duration
	cleanupBaseDelay   time.Duration
	cleanupMaxDelay    time.Duration
	cleanupMaxAttempts int
	cleanupBatch       int

	notifier       AdminNotifier
	legalHold      LegalHoldGuard
	holdNotify     LegalHoldNotifier
	reviewInterval time.Duration

	workerInterval time.Duration
	sweepInterval  time.Duration

	startMu sync.Mutex
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	started bool
	stopped bool
}

var (
	_ app.ExportJobService         = (*Service)(nil)
	_ app.ExportMaintenanceService = (*Service)(nil)
	_ app.LegalHoldService         = (*Service)(nil)
	_ app.EvidenceService          = (*Service)(nil)
)

// New validates the configuration and prepares the private storage directory.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("export: store is required")
	}
	if config.AuditTx == nil {
		return nil, errors.New("export: a transactional audit writer is required")
	}
	if config.Snapshots == nil {
		return nil, errors.New("export: a snapshot reader is required")
	}
	if config.Redaction == nil {
		return nil, errors.New("export: a redaction preparer is required")
	}
	if config.Packager == nil {
		return nil, errors.New("export: a package builder is required")
	}
	if config.StorageDir == "" {
		return nil, errors.New("export: a private storage directory is required")
	}
	if config.WorkerInterval < 0 || config.SweepInterval < 0 {
		return nil, errors.New("export: intervals must not be negative")
	}
	retention := config.Retention
	if retention == 0 {
		retention = DefaultRetention
	}
	if retention < time.Minute || retention > 7*24*time.Hour {
		return nil, errors.New("export: retention is outside [1m, 7d]")
	}
	grace := config.DownloadGrace
	if grace < 0 || grace > time.Hour {
		return nil, errors.New("export: download grace is outside [0, 1h]")
	}
	orphanGrace := config.OrphanGrace
	if orphanGrace == 0 {
		orphanGrace = DefaultOrphanGrace
	}
	jobLease := config.JobLease
	if jobLease == 0 {
		jobLease = DefaultJobLease
	}
	if jobLease < time.Minute || jobLease > time.Hour {
		return nil, errors.New("export: job lease is outside [1m, 1h]")
	}
	if orphanGrace < time.Minute || orphanGrace > 7*24*time.Hour {
		return nil, errors.New("export: orphan grace is outside [1m, 7d]")
	}
	cleanupLease := config.CleanupLease
	if cleanupLease == 0 {
		cleanupLease = DefaultCleanupLease
	}
	cleanupBase := config.CleanupBaseDelay
	if cleanupBase == 0 {
		cleanupBase = DefaultCleanupBaseDelay
	}
	cleanupMax := config.CleanupMaxDelay
	if cleanupMax == 0 {
		cleanupMax = DefaultCleanupMaxDelay
	}
	cleanupAttempts := config.CleanupMaxAttempts
	if cleanupAttempts == 0 {
		cleanupAttempts = DefaultCleanupMaxAttempts
	}
	cleanupBatch := config.CleanupBatch
	if cleanupBatch == 0 {
		cleanupBatch = DefaultCleanupBatch
	}
	if cleanupLease < time.Second || cleanupLease > 10*time.Minute {
		return nil, errors.New("export: cleanup lease is outside [1s, 10m]")
	}
	if cleanupBase < time.Second || cleanupMax < cleanupBase || cleanupMax > 24*time.Hour {
		return nil, errors.New("export: cleanup backoff bounds are invalid")
	}
	if cleanupAttempts < 1 || cleanupAttempts > 100 {
		return nil, errors.New("export: cleanup attempts are outside [1, 100]")
	}
	if cleanupBatch < 1 || cleanupBatch > 500 {
		return nil, errors.New("export: cleanup batch is outside [1, 500]")
	}
	reviewInterval := config.ReviewInterval
	if reviewInterval == 0 {
		reviewInterval = domain.DefaultLegalHoldReviewInterval
	}
	if reviewInterval < 24*time.Hour || reviewInterval > 3650*24*time.Hour {
		return nil, errors.New("export: Legal Hold review interval is outside [24h, 3650d]")
	}
	limits := config.Limits.Normalize()
	if err := limits.Validate(); err != nil {
		return nil, fmt.Errorf("export: %w", err)
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	newID := config.NewID
	if newID == nil {
		newID = idgen.UUID
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	storage, err := newArtifactStorage(config.StorageDir, limits.MaxPackageBytes)
	if err != nil {
		return nil, err
	}
	return &Service{
		store:              config.Store,
		auditTx:            config.AuditTx,
		denials:            config.Denials,
		snapshots:          config.Snapshots,
		redaction:          config.Redaction,
		packager:           config.Packager,
		storage:            storage,
		clock:              clock,
		newID:              newID,
		logger:             logger,
		limits:             limits,
		retention:          retention,
		downloadGrace:      grace,
		orphanGrace:        orphanGrace,
		jobLease:           jobLease,
		cleanupLease:       cleanupLease,
		cleanupBaseDelay:   cleanupBase,
		cleanupMaxDelay:    cleanupMax,
		cleanupMaxAttempts: cleanupAttempts,
		cleanupBatch:       cleanupBatch,
		notifier:           config.Notifier,
		legalHold:          config.LegalHold,
		holdNotify:         config.HoldNotifier,
		reviewInterval:     reviewInterval,
		workerInterval:     config.WorkerInterval,
		sweepInterval:      config.SweepInterval,
	}, nil
}

// now reports the service clock in UTC.
func (s *Service) now() domain.Timestamp { return s.clock.Now().UTC() }

// Start launches the worker and cleanup loops. At least one interval must be positive.
func (s *Service) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("export: context is required")
	}
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.stopped {
		return errors.New("export: service is stopped")
	}
	if s.started {
		return errors.New("export: service is already started")
	}
	if s.workerInterval <= 0 && s.sweepInterval <= 0 {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.started = true
	if s.workerInterval > 0 {
		s.wg.Add(1)
		go s.workerLoop(runCtx, s.workerInterval)
	}
	if s.sweepInterval > 0 {
		s.wg.Add(1)
		go s.sweepLoop(runCtx, s.sweepInterval)
	}
	return nil
}

// Stop cancels the loops and waits for them. It is safe to call twice.
func (s *Service) Stop() {
	s.startMu.Lock()
	cancel := s.cancel
	s.stopped = true
	s.startMu.Unlock()
	if cancel != nil {
		cancel()
	}
	s.wg.Wait()
}

// workerLoop drains one queued job per tick.
func (s *Service) workerLoop(ctx context.Context, interval time.Duration) {
	defer s.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	s.processOne(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.processOne(ctx)
		}
	}
}

// sweepLoop runs the lease/expiry/cleanup pass on its own cadence.
func (s *Service) sweepLoop(ctx context.Context, interval time.Duration) {
	defer s.wg.Done()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	_, _ = s.SweepExports(ctx, s.now())
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.SweepExports(ctx, s.now()); err != nil && ctx.Err() == nil {
				s.logger.Warn("export sweep failed", slog.String("error", err.Error()))
			}
		}
	}
}
