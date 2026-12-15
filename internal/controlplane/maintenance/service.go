package maintenance

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Defaults for the scheduler and backup policy.
const (
	// DefaultBackupRetain is how many scheduled restore points are kept.
	DefaultBackupRetain = 7
	// MaxBackupRetain is the hard ceiling accepted from configuration.
	MaxBackupRetain = 100
	// DefaultAuditMaxEvents bounds one audit-retention call. Complete checkpointed segments are
	// the smallest removable unit, so this is a soft bound applied at segment boundaries.
	DefaultAuditMaxEvents = 5000
)

// AuditRetention is the narrow audit-chain retention entry point.
//
// The audit service owns the complete-checkpointed-segment rule. This package only decides when
// the sweep runs and records its duration; it never deletes an audit row itself.
type AuditRetention interface {
	SweepRetentionBackground(ctx context.Context, now domain.Timestamp, maxEvents int64) (domain.AuditRetentionResult, error)
}

// Config configures the maintenance service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Audit is optional. When set, the audit-chain sweep runs as part of the retention run.
	Audit AuditRetention
	// Restic is optional. When set, every successful local snapshot is also copied off-host and
	// restored into an isolated workspace before the attempt is recorded as successful.
	Restic ResticEngine
	// BackupDirectory is where scheduled snapshots are written. It is required when
	// BackupInterval is positive.
	BackupDirectory string
	// RestoreWorkspace is the isolated directory used to verify a snapshot. It is required when
	// restore verification is enabled.
	RestoreWorkspace string
	// StatePath is the atomic JSON status document. It is required.
	StatePath string
	// Policy is the category retention configuration.
	Policy RetentionPolicy
	// RetentionInterval is the cadence of a retention tick. Zero disables scheduled retention.
	RetentionInterval time.Duration
	// BackupInterval is the cadence of a backup. Zero disables scheduled backups.
	BackupInterval time.Duration
	// BackupRetain is how many scheduled snapshots are kept. Zero uses DefaultBackupRetain.
	BackupRetain int
	// SkipRestoreVerification turns off the isolated restore check. The zero value verifies,
	// because an unverified backup is an assumption; a caller that disables it names the risk.
	SkipRestoreVerification bool
	// AuditMaxEvents bounds one audit-retention call. Zero uses DefaultAuditMaxEvents.
	AuditMaxEvents int64
	// Exports is the Issue #47 export-job cleanup surface. It is optional so an adapter built
	// before that Issue keeps working; when set, every retention run also expires jobs and
	// drains the durable cleanup queue.
	Exports app.ExportMaintenanceService
	// Clock supplies run instants. A nil clock uses the system clock in UTC.
	Clock domain.Clock
	// NewID generates run identifiers. It is injectable for deterministic tests.
	NewID func() (string, error)
	// Logger receives operational lines. A nil logger discards them.
	Logger *slog.Logger
}

// Service runs retention and backup on independent schedules.
type Service struct {
	store       persistence.Store
	audit       AuditRetention
	restic      ResticEngine
	backupDir   string
	restoreDir  string
	statePath   string
	policy      RetentionPolicy
	retInterval time.Duration
	bakInterval time.Duration
	backupKeep  int
	skipRestore bool
	auditMax    int64
	exports     app.ExportMaintenanceService
	clock       domain.Clock
	newID       func() (string, error)
	logger      *slog.Logger

	stateMu sync.Mutex
	retMu   sync.Mutex
	bakMu   sync.Mutex

	startMu sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	started bool
	stopped bool
}

// RetentionOutcome is what one sweep did, for a test or an operator-facing caller.
type RetentionOutcome struct {
	Run        RunReport
	Categories []CategoryReport
	Audit      AuditRetentionReport
	Exports    ExportCleanupReport
	Checkpoint CheckpointReport
}

// New validates the configuration and returns a stopped service.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("maintenance: store is required")
	}
	if strings.TrimSpace(config.StatePath) == "" {
		return nil, errors.New("maintenance: state path is required")
	}
	if config.RetentionInterval < 0 {
		return nil, errors.New("maintenance: retention interval must not be negative")
	}
	if config.BackupInterval < 0 {
		return nil, errors.New("maintenance: backup interval must not be negative")
	}
	if config.BackupInterval > 0 && strings.TrimSpace(config.BackupDirectory) == "" {
		return nil, errors.New("maintenance: a scheduled backup needs a backup directory")
	}
	if !config.SkipRestoreVerification && config.BackupInterval > 0 &&
		strings.TrimSpace(config.RestoreWorkspace) == "" {
		return nil, errors.New("maintenance: restore verification needs a restore workspace")
	}
	keep := config.BackupRetain
	if keep == 0 {
		keep = DefaultBackupRetain
	}
	if keep < 1 || keep > MaxBackupRetain {
		return nil, fmt.Errorf("maintenance: backup retain %d is outside [1, %d]", keep, MaxBackupRetain)
	}
	auditMax := config.AuditMaxEvents
	if auditMax == 0 {
		auditMax = DefaultAuditMaxEvents
	}
	if auditMax < 0 {
		return nil, errors.New("maintenance: audit event bound must not be negative")
	}
	policy := config.Policy.Normalize()
	if err := policy.Validate(); err != nil {
		return nil, fmt.Errorf("maintenance: retention policy: %w", err)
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
		logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	for _, deferred := range policy.DeferredCategories() {
		logger.Warn("retention category configured but deferred to its owning Issue",
			slog.String("category", string(deferred.Category)),
			slog.Duration("window", deferred.Window),
			slog.String("owner", deferred.Owner))
	}
	statePath, err := filepath.Abs(config.StatePath)
	if err != nil {
		return nil, fmt.Errorf("maintenance: resolve state path: %w", err)
	}
	backupDir := config.BackupDirectory
	if backupDir != "" {
		backupDir, err = filepath.Abs(backupDir)
		if err != nil {
			return nil, fmt.Errorf("maintenance: resolve backup directory: %w", err)
		}
	}
	restoreDir := config.RestoreWorkspace
	if restoreDir != "" {
		restoreDir, err = filepath.Abs(restoreDir)
		if err != nil {
			return nil, fmt.Errorf("maintenance: resolve restore workspace: %w", err)
		}
	}
	return &Service{
		store:       config.Store,
		audit:       config.Audit,
		restic:      config.Restic,
		backupDir:   backupDir,
		restoreDir:  restoreDir,
		statePath:   statePath,
		policy:      policy,
		retInterval: config.RetentionInterval,
		bakInterval: config.BackupInterval,
		backupKeep:  keep,
		skipRestore: config.SkipRestoreVerification,
		auditMax:    auditMax,
		exports:     config.Exports,
		clock:       clock,
		newID:       newID,
		logger:      logger,
	}, nil
}

// Policy reports the normalized retention policy.
func (s *Service) Policy() RetentionPolicy {
	if s == nil {
		return RetentionPolicy{}
	}
	return s.policy
}

// Start launches the scheduled loop. It rejects a second start.
func (s *Service) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("maintenance: context is required")
	}
	s.startMu.Lock()
	defer s.startMu.Unlock()
	if s.stopped {
		return errors.New("maintenance: service is stopped")
	}
	if s.started {
		return errors.New("maintenance: service is already started")
	}
	if s.retInterval <= 0 && s.bakInterval <= 0 {
		return nil
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.done = make(chan struct{})
	s.started = true
	go s.run(runCtx)
	return nil
}

// Stop cancels the scheduled loop and waits for it to exit. It is safe to call twice.
func (s *Service) Stop() {
	s.startMu.Lock()
	cancel, done := s.cancel, s.done
	s.stopped = true
	s.startMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// run performs one pass immediately, then on each configured cadence.
func (s *Service) run(ctx context.Context) {
	defer close(s.done)

	if s.retInterval > 0 {
		s.retentionTick(ctx)
	}
	if s.bakInterval > 0 {
		s.backupTick(ctx)
	}

	var (
		retTicker    *time.Ticker
		backupTicker *time.Ticker
		retC         <-chan time.Time
		backupC      <-chan time.Time
	)
	if s.retInterval > 0 {
		retTicker = time.NewTicker(s.retInterval)
		defer retTicker.Stop()
		retC = retTicker.C
	}
	if s.bakInterval > 0 {
		backupTicker = time.NewTicker(s.bakInterval)
		defer backupTicker.Stop()
		backupC = backupTicker.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-retC:
			s.retentionTick(ctx)
		case <-backupC:
			s.backupTick(ctx)
		}
	}
}

// retentionTick runs one sweep and logs the outcome.
func (s *Service) retentionTick(ctx context.Context) {
	outcome, err := s.SweepRetention(ctx, s.now())
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		message := "maintenance retention run failed"
		if outcome.Run.Status == RunSucceeded {
			message = "maintenance retention run completed but its result was not recorded"
		}
		s.logger.Warn(message,
			slog.String("error", err.Error()),
			slog.String("status", outcome.Run.Status),
			slog.String("error_code", outcome.Run.ErrorCode))
		return
	}
	s.logger.Info("maintenance retention run completed",
		slog.String("status", outcome.Run.Status),
		slog.Int64("deleted_rows", outcome.Run.DeletedRows),
		slog.Int64("audit_events", outcome.Audit.DeletedEvents),
		slog.Int64("duration_ms", outcome.Run.DurationMS))
}

// backupTick runs one backup and logs the outcome.
func (s *Service) backupTick(ctx context.Context) {
	run, err := s.RunBackup(ctx)
	if ctx.Err() != nil {
		return
	}
	if err != nil {
		if run.Status == RunSucceeded {
			// The snapshot and its restore proof succeeded; only the status write failed.
			s.logger.Warn("maintenance backup succeeded but its result was not recorded",
				slog.String("error", err.Error()),
				slog.String("path", run.Path),
				slog.String("sha256", run.SHA256))
			return
		}
		s.logger.Warn("maintenance backup failed",
			slog.String("error", err.Error()),
			slog.String("error_code", run.ErrorCode))
		return
	}
	s.logger.Info("maintenance backup completed",
		slog.String("path", run.Path),
		slog.String("sha256", run.SHA256),
		slog.Int64("size_bytes", run.SizeBytes),
		slog.Bool("restore_verified", run.RestoreVerified),
		slog.Int64("duration_ms", run.DurationMS))
}

// SweepRetention applies every configured category in bounded batches.
//
// A failed category stops the run. The next tick starts again from the first category; a clean
// category deletes nothing and costs one bounded query. Rows already deleted are not restored,
// which is correct: retention is a deletion policy, not a transaction over the whole history.
func (s *Service) SweepRetention(ctx context.Context, now domain.Timestamp) (RetentionOutcome, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if now.IsZero() {
		now = s.now()
	}
	if now.IsZero() {
		return RetentionOutcome{}, errors.New("maintenance: retention instant is required")
	}
	now = now.UTC()
	categories := s.policy.Categories()
	deferred := deferredState(s.policy.DeferredCategories())
	outcome := RetentionOutcome{Categories: make([]CategoryReport, 0, len(categories))}
	if len(categories) == 0 && s.audit == nil && s.exports == nil {
		if len(deferred) > 0 {
			if err := s.recordDeferred(deferred); err != nil {
				return outcome, err
			}
		}
		return outcome, nil
	}

	s.retMu.Lock()
	defer s.retMu.Unlock()

	runID, err := s.newID()
	if err != nil {
		return outcome, fmt.Errorf("maintenance: generate run id: %w", err)
	}
	started := s.now().UTC()
	if started.IsZero() {
		return outcome, errors.New("maintenance: retention clock is required")
	}
	outcome.Run = RunReport{
		ID:        runID,
		Kind:      KindRetention,
		Status:    RunRunning,
		StartedAt: formatInstant(started),
	}
	if err := s.mutateState(func(state *State) {
		if state.Retention.LastRun.Status == RunRunning {
			interrupted := state.Retention.LastRun
			interrupted.Status = RunInterrupted
			interrupted.FinishedAt = formatInstant(now)
			interrupted.ErrorCode = "interrupted"
			interrupted.Detail = "previous run did not finish; the cutoff makes the next run resumable"
			state.Retention.PreviousRun = &interrupted
		}
		state.Retention.LastRun = outcome.Run
		state.Retention.Deferred = deferred
	}); err != nil {
		return outcome, err
	}

	var runErrs []error
	for _, window := range categories {
		report := CategoryReport{
			Category: string(window.Category),
			Status:   RunRunning,
			Cutoff:   formatInstant(now.Add(-window.Window)),
		}
		categoryStarted := s.now()
		cutoff := now.Add(-window.Window)
		for batch := 0; batch < s.policy.MaxBatchesPerRun; batch++ {
			if err := ctx.Err(); err != nil {
				report.Status = RunInterrupted
				report.ErrorCode = errorCode(err)
				runErrs = append(runErrs, fmt.Errorf("%s: %w", window.Category, err))
				break
			}
			deleted, err := s.store.Maintenance().DeleteRetentionBatch(ctx, window.Category, cutoff, now, s.policy.BatchSize)
			if err != nil {
				report.Status = RunFailed
				report.ErrorCode = errorCode(err)
				runErrs = append(runErrs, fmt.Errorf("%s: %w", window.Category, err))
				break
			}
			report.Batches++
			report.DeletedRows += deleted
			outcome.Run.DeletedRows += deleted
			if deleted < int64(s.policy.BatchSize) {
				break
			}
			if batch == s.policy.MaxBatchesPerRun-1 {
				report.Backlog = true
			}
		}
		if report.Status == RunRunning {
			report.Status = RunSucceeded
		}
		report.DurationMS = s.now().Sub(categoryStarted).Milliseconds()
		outcome.Categories = append(outcome.Categories, report)

		if err := s.mutateState(func(state *State) {
			state.Retention.Categories[report.Category] = report
			state.Retention.LastRun = outcome.Run
		}); err != nil {
			runErrs = append(runErrs, err)
		}
		if report.Status != RunSucceeded {
			break
		}
	}

	if s.audit != nil && len(runErrs) == 0 {
		auditStarted := s.now()
		result, auditErr := s.audit.SweepRetentionBackground(ctx, now, s.auditMax)
		outcome.Audit = AuditRetentionReport{
			DeletedEvents:   result.DeletedEvents,
			Segments:        len(result.Segments),
			ThroughSequence: result.DeletedThroughSequence,
			DurationMS:      s.now().Sub(auditStarted).Milliseconds(),
		}
		if auditErr != nil {
			outcome.Audit.ErrorCode = errorCode(auditErr)
			runErrs = append(runErrs, fmt.Errorf("audit: %w", auditErr))
		}
	}

	if s.exports != nil {
		exportStarted := s.now()
		exportReport, exportErr := s.exports.SweepExports(ctx, now)
		outcome.Exports = ExportCleanupReport{
			Status:           RunSucceeded,
			Expired:          exportReport.Expired,
			Interrupted:      exportReport.Interrupted,
			ArtifactsDeleted: exportReport.ArtifactsDeleted,
			StagingDeleted:   exportReport.StagingDeleted,
			CleanupRetried:   exportReport.CleanupRetried,
			CleanupFailed:    exportReport.CleanupFailed,
			OrphansDeleted:   exportReport.OrphansDeleted,
			DurationMS:       s.now().Sub(exportStarted).Milliseconds(),
		}
		if exportErr != nil {
			outcome.Exports.Status = RunFailed
			outcome.Exports.ErrorCode = errorCode(exportErr)
			runErrs = append(runErrs, fmt.Errorf("exports: %w", exportErr))
		}
	}

	checkpointStarted := s.now()
	checkpoint, checkpointErr := s.store.Checkpoint(ctx, persistence.CheckpointPassive)
	outcome.Checkpoint = CheckpointReport{
		Mode:               string(persistence.CheckpointPassive),
		BusyFrames:         checkpoint.Busy,
		LogFrames:          checkpoint.LogFrames,
		CheckpointedFrames: checkpoint.CheckpointedFrame,
		DurationMS:         s.now().Sub(checkpointStarted).Milliseconds(),
	}
	if checkpointErr != nil {
		outcome.Checkpoint.ErrorCode = errorCode(checkpointErr)
		runErrs = append(runErrs, fmt.Errorf("wal checkpoint: %w", checkpointErr))
	}

	finished := s.now()
	outcome.Run.FinishedAt = formatInstant(finished)
	outcome.Run.DurationMS = finished.Sub(started).Milliseconds()
	switch {
	case errors.Is(ctx.Err(), context.Canceled):
		outcome.Run.Status = RunInterrupted
		outcome.Run.ErrorCode = "canceled"
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		outcome.Run.Status = RunInterrupted
		outcome.Run.ErrorCode = "timeout"
	case len(runErrs) > 0:
		outcome.Run.Status = RunFailed
		outcome.Run.ErrorCode = errorCode(errors.Join(runErrs...))
		outcome.Run.Detail = joinErrors(runErrs)
	default:
		outcome.Run.Status = RunSucceeded
	}
	if err := s.mutateState(func(state *State) {
		state.Retention.LastRun = outcome.Run
		state.Retention.Audit = outcome.Audit
		state.Retention.Checkpoint = outcome.Checkpoint
		state.Retention.Exports = exportReportPtr(outcome.Exports)
	}); err != nil {
		runErrs = append(runErrs, err)
	}
	if len(runErrs) > 0 {
		return outcome, errors.Join(runErrs...)
	}
	return outcome, nil
}

// recordDeferred persists the configured evidence-lifecycle windows even when no cleanup
// category or audit policy is enabled. The status then says "deferred", not "clean".
func (s *Service) recordDeferred(deferred map[string]DeferredRetention) error {
	return s.mutateState(func(state *State) {
		state.Retention.Deferred = deferred
	})
}

// deferredState converts the policy view into the persisted status view.
func deferredState(categories []DeferredCategory) map[string]DeferredRetention {
	if len(categories) == 0 {
		return nil
	}
	deferred := make(map[string]DeferredRetention, len(categories))
	for _, category := range categories {
		deferred[string(category.Category)] = DeferredRetention{
			Window: category.Window.String(),
			Owner:  category.Owner,
			Status: "deferred",
			Reason: category.Reason,
		}
	}
	return deferred
}

// mutateState serializes read-modify-write on the status document.
//
// A malformed or newer document is moved aside rather than overwritten silently. A newer file is
// what a downgraded binary sees; clobbering it would destroy the only record of a restore point.
func (s *Service) mutateState(fn func(*State)) error {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	state, err := LoadState(s.statePath)
	if err != nil {
		aside := s.statePath + ".unreadable-" + s.now().UTC().Format("20060102T150405.000000000Z")
		if renameErr := os.Rename(s.statePath, aside); renameErr != nil && !errors.Is(renameErr, os.ErrNotExist) {
			s.logger.Warn("maintenance state could not be moved aside",
				slog.String("error", renameErr.Error()))
		}
		s.logger.Warn("maintenance state was unreadable; starting a fresh status document",
			slog.String("error", err.Error()),
			slog.String("moved_to", aside))
		state = State{Version: stateFileVersion}
	}
	if state.Retention.Categories == nil {
		state.Retention.Categories = make(map[string]CategoryReport)
	}
	fn(&state)
	if err := SaveState(s.statePath, state); err != nil {
		return err
	}
	return nil
}

// now reads the service clock in UTC.
func (s *Service) now() time.Time {
	return s.clock.Now().UTC()
}

// errorCode classifies a maintenance failure into a stable machine value.
func errorCode(err error) string {
	if err == nil {
		return ""
	}
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, persistence.ErrDiskFull):
		return "disk_full"
	case errors.Is(err, persistence.ErrBusy):
		return "busy"
	case errors.Is(err, persistence.ErrCorrupt):
		return "corrupt"
	case errors.Is(err, persistence.ErrClosed):
		return "closed"
	case errors.Is(err, persistence.ErrBackupFailed):
		return "backup_failed"
	case errors.Is(err, persistence.ErrRestoreWorkspaceNotOwned):
		return "workspace_not_owned"
	case errors.Is(err, persistence.ErrRestoreVerificationFailed):
		return "restore_verification_failed"
	default:
		return "unknown"
	}
}

// joinErrors renders a bounded, non-secret failure summary for the status document.
func joinErrors(errs []error) string {
	parts := make([]string, 0, len(errs))
	for index, err := range errs {
		if index == 5 {
			parts = append(parts, "…")
			break
		}
		parts = append(parts, err.Error())
	}
	return strings.Join(parts, "; ")
}
