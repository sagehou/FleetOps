// Package disasterrecovery implements application-consistent backup batches, shadow restore
// drills and the checkpointed disaster-recovery workflow for Issue #51.
//
// A batch is not a database backup with a sidecar. The two required members are the verified SQLite
// online snapshot produced by Issues #28 and #50 and the application-state document built from the
// Control Plane's node, identity, credential, drift and Resource Graph projections. Both carry the
// same batch id and a SHA-256; a batch is available only when both members are present and verify.
// A half-written batch is recorded as unavailable instead of being reported as a success.
//
// A drill restores a batch into a shadow target under a private drill root, verifies the restored
// database and the application-state document, and removes the shadow tree. It never writes to the
// live database, the backup directory or an operator-owned directory. A workflow runs the documented
// steps with write freezing, a shadow restore and verification, and records each checkpoint so a
// failure stops the run and leaves the completed steps as evidence.
package disasterrecovery

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Defaults for disaster-recovery retention.
const (
	// DefaultDRRetain is how many application-consistent batches are kept.
	DefaultDRRetain = 7
	// MaxDRRetain is the hard ceiling accepted from configuration.
	MaxDRRetain = 100
)

// OffHost copies a batch away from the recovery host. A deployment may wire the Issue #50 Restic
// adapter; a build without one records the local-only fact rather than pretending the batch is
// off-host.
type OffHost interface {
	CopyBatch(ctx context.Context, batch domain.DRBatch) (OffHostResult, error)
}

// OffHostResult is the bounded evidence of an off-host copy. It carries no credential.
type OffHostResult struct {
	Backend    string
	Repository string
	SnapshotID string
	SHA256     string
	Reused     bool
	Verified   bool
}

// Config configures the disaster-recovery service.
type Config struct {
	// Store is required.
	Store persistence.Store
	// Repository is optional; when nil it comes from Store.DisasterRecovery().
	Repository persistence.DisasterRecoveryRepository
	// Directory is the batch root. It is required and must not overlap a production path or the
	// drill root.
	Directory string
	// DrillRoot is the private parent for shadow restore targets. It is required.
	DrillRoot string
	// ProductionPaths are absolute paths that must never be used as, or cleared by, a drill target.
	// The live database, the backup directory and the restore workspaces belong here.
	ProductionPaths []string
	// Retain is how many batches are kept. Zero uses DefaultDRRetain.
	Retain int
	// State produces the application-state half of a batch. Zero uses NewStoreStateSource.
	State StateSource
	// OffHost is optional. When nil the workflow backup step records a local-only batch.
	OffHost OffHost
	// Quiescer is the application stop/resume hook. A nil value makes the workflow's first step
	// fail with quiesce_unavailable rather than pretending writes are stopped.
	Quiescer Quiescer
	// Clock supplies instants. A nil clock uses the system clock in UTC.
	Clock domain.Clock
	// NewID generates batch, drill and workflow identifiers. It is injectable for deterministic tests.
	NewID func() (string, error)
	// Logger receives operational lines. A nil logger discards them.
	Logger *slog.Logger
}

// Service owns batch creation, drilling, retention and the recovery workflow.
type Service struct {
	store          persistence.Store
	repo           persistence.DisasterRecoveryRepository
	directory      string
	drillRoot      string
	protectedPaths []string
	retain         int
	state          StateSource
	offHost        OffHost
	quiescer       Quiescer
	clock          domain.Clock
	newID          func() (string, error)
	logger         *slog.Logger

	batchMu sync.Mutex
	drillMu sync.Mutex
}

// New validates the configuration, creates the private directories and returns a service.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, newErrorf(domain.DRCodeInvalidConfiguration, "a store is required")
	}
	repo := config.Repository
	if repo == nil {
		repo = config.Store.DisasterRecovery()
	}
	if repo == nil {
		return nil, newErrorf(domain.DRCodeInvalidConfiguration, "a disaster-recovery repository is required")
	}
	directory, err := prepareDirectory(config.Directory, "disaster-recovery batch directory", true)
	if err != nil {
		return nil, err
	}
	drillRoot, err := prepareDirectory(config.DrillRoot, "disaster-recovery drill root", true)
	if err != nil {
		return nil, err
	}
	if err := checkNoOverlap(directory, drillRoot, "disaster-recovery batch directory", "drill root"); err != nil {
		return nil, err
	}
	var protectedPaths []string
	for _, production := range config.ProductionPaths {
		if strings.TrimSpace(production) == "" {
			continue
		}
		production, err = cleanAbsolute(production)
		if err != nil {
			return nil, newErrorf(domain.DRCodeInvalidConfiguration, "production path %q: %v", production, err)
		}
		protectedPaths = append(protectedPaths, production)
		for _, candidate := range []struct {
			path  string
			label string
		}{{directory, "batch directory"}, {drillRoot, "drill root"}} {
			if pathsOverlap(candidate.path, production) {
				return nil, newErrorf(domain.DRCodeInvalidConfiguration,
					"the %s %s overlaps the protected production path %s", candidate.label, candidate.path, production)
			}
		}
	}
	retain := config.Retain
	if retain == 0 {
		retain = DefaultDRRetain
	}
	if retain < 1 || retain > MaxDRRetain {
		return nil, newErrorf(domain.DRCodeInvalidConfiguration, "retain %d is outside [1, %d]", retain, MaxDRRetain)
	}
	state := config.State
	if state == nil {
		source, sourceErr := NewStoreStateSource(config.Store)
		if sourceErr != nil {
			return nil, sourceErr
		}
		state = source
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
	return &Service{
		store:          config.Store,
		repo:           repo,
		directory:      directory,
		drillRoot:      drillRoot,
		protectedPaths: protectedPaths,
		retain:         retain,
		state:          state,
		offHost:        config.OffHost,
		quiescer:       config.Quiescer,
		clock:          clock,
		newID:          newID,
		logger:         logger,
	}, nil
}

// now reads the configured clock in UTC.
func (s *Service) now() time.Time {
	return s.clock.Now().UTC()
}

// Directory is the batch root.
func (s *Service) Directory() string { return s.directory }

// DrillRoot is the private parent for shadow restore targets.
func (s *Service) DrillRoot() string { return s.drillRoot }

// Retain is the configured batch retention.
func (s *Service) Retain() int { return s.retain }

// Status is the operator-readable disaster-recovery view.
type Status struct {
	Directory      string                `json:"directory"`
	DrillRoot      string                `json:"drill_root"`
	Retain         int                   `json:"retain"`
	Batches        []domain.DRBatch      `json:"batches"`
	LatestDrill    *domain.DRDrill       `json:"latest_drill,omitempty"`
	LatestWorkflow *domain.DRWorkflowRun `json:"latest_workflow,omitempty"`
}

// Status reads every retained batch, the latest drill and the latest workflow.
func (s *Service) Status(ctx context.Context) (Status, error) {
	batches, err := s.ListBatches(ctx, persistence.MaxPageLimit)
	if err != nil {
		return Status{}, err
	}
	status := Status{
		Directory: s.directory,
		DrillRoot: s.drillRoot,
		Retain:    s.retain,
		Batches:   batches,
	}
	if latest, err := s.repo.LatestDrill(ctx, ""); err == nil {
		status.LatestDrill = &latest
	}
	if latest, err := s.repo.LatestWorkflowRun(ctx); err == nil {
		status.LatestWorkflow = &latest
	}
	return status, nil
}

// CreateBatch produces a complete pair, records it and returns it. On any failure the batch is
// recorded as unavailable and a classified error is returned; it is never reported as available
// with only one member.
func (s *Service) CreateBatch(ctx context.Context, reason string) (domain.DRBatch, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	id, err := s.newID()
	if err != nil {
		return domain.DRBatch{}, newErrorf(domain.DRCodeInternal, "generate batch id: %v", err)
	}
	now := s.now()
	batchDir := filepath.Join(s.directory, "batch-"+id)
	if err := os.Mkdir(batchDir, 0o700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return domain.DRBatch{}, newErrorf(domain.DRCodeBatchConflict,
				"batch directory %s already exists", batchDir)
		}
		return domain.DRBatch{}, newErrorf(domain.DRCodeInternal, "create batch directory %s: %v", batchDir, err)
	}
	batch := domain.DRBatch{
		ID:        id,
		CreatedAt: now,
		Status:    domain.DRBatchCreating,
	}
	if err := s.repo.CreateBatch(ctx, batch); err != nil {
		_ = os.Remove(batchDir)
		return domain.DRBatch{}, newErrorf(domain.DRCodeInternal, "record batch: %v", err)
	}
	batch, err = s.takeDatabaseMember(ctx, batch, batchDir, reason)
	if err != nil {
		return s.failBatch(ctx, batch, batchDir, CodeOfOrFallback(err, domain.DRCodeSnapshotUnavailable), err)
	}
	batch, err = s.takeApplicationState(ctx, batch, batchDir, now)
	if err != nil {
		return s.failBatch(ctx, batch, batchDir, CodeOfOrFallback(err, domain.DRCodeStateSnapshotUnavailable), err)
	}
	return s.completeBatch(ctx, batch, batchDir, reason)
}

func (s *Service) takeDatabaseMember(ctx context.Context, batch domain.DRBatch, batchDir, reason string) (domain.DRBatch, error) {
	path := DatabasePath(batchDir, batch.ID)
	backup, err := s.store.Backup(ctx, persistence.BackupRequest{
		Destination: path,
		Reason:      boundedDetail("disaster recovery batch " + batch.ID + ": " + reason),
	})
	if err != nil {
		return batch, newErrorf(domain.DRCodeSnapshotUnavailable, "database snapshot: %v", err)
	}
	if !backup.Verified || backup.SHA256 == "" || backup.SizeBytes <= 0 || backup.Path != path {
		return batch, newErrorf(domain.DRCodeSnapshotUnavailable,
			"database snapshot %s was not produced and verified", path)
	}
	if err := ensureFileRegular(path, backup.SHA256, backup.SizeBytes, domain.DRCodeSnapshotUnavailable); err != nil {
		return batch, err
	}
	member := domain.DRBatchMember{
		Name:          domain.DRMemberDatabase,
		Path:          path,
		SHA256:        backup.SHA256,
		SizeBytes:     backup.SizeBytes,
		SchemaVersion: backup.SchemaVersion,
	}
	if err := s.repo.AddBatchMember(ctx, batch.ID, member); err != nil {
		return batch, newErrorf(domain.DRCodeInternal, "record database member: %v", err)
	}
	batch.Members = append(batch.Members, member)
	batch.SchemaVersion = backup.SchemaVersion
	return batch, nil
}

func (s *Service) takeApplicationState(ctx context.Context, batch domain.DRBatch, batchDir string, now time.Time) (domain.DRBatch, error) {
	statePath := StatePath(batchDir)
	document, err := s.state.Snapshot(ctx, batch.ID, now)
	if err != nil {
		return batch, newErrorf(domain.DRCodeStateSnapshotUnavailable, "application-state snapshot: %v", err)
	}
	document.BatchID = batch.ID
	document.CreatedAt = now.UTC().Format(time.RFC3339Nano)
	document.SchemaVersion = batch.SchemaVersion
	document.Version = StateDocumentVersion
	if err := document.Seal(); err != nil {
		return batch, newErrorf(domain.DRCodeVerificationFailed, "seal application-state snapshot: %v", err)
	}
	encoded, digest, err := document.Encode()
	if err != nil {
		return batch, newErrorf(domain.DRCodeVerificationFailed, "encode application-state snapshot: %v", err)
	}
	if err := writeAtomic(statePath, encoded, 0o600); err != nil {
		return batch, newErrorf(domain.DRCodeStateSnapshotUnavailable, "write application-state snapshot: %v", err)
	}
	read, readDigest, err := ReadStateDocument(statePath)
	if err != nil {
		return batch, err
	}
	if readDigest != digest {
		return batch, newErrorf(domain.DRCodeVerificationFailed,
			"application-state file digest %s does not match %s", readDigest, digest)
	}
	if err := ensureFileRegular(statePath, digest, int64(len(encoded)), domain.DRCodeStateSnapshotUnavailable); err != nil {
		return batch, err
	}
	member := domain.DRBatchMember{
		Name:          domain.DRMemberApplicationState,
		Path:          statePath,
		SHA256:        digest,
		SizeBytes:     int64(len(encoded)),
		SchemaVersion: batch.SchemaVersion,
		NodeShards:    read.NodeShards,
	}
	if err := s.repo.AddBatchMember(ctx, batch.ID, member); err != nil {
		return batch, newErrorf(domain.DRCodeInternal, "record application-state member: %v", err)
	}
	batch.Members = append(batch.Members, member)
	batch.NodeShards = read.NodeShards
	return batch, nil
}

func (s *Service) completeBatch(ctx context.Context, batch domain.DRBatch, batchDir, _ string) (domain.DRBatch, error) {
	var total int64
	for _, member := range batch.Members {
		total += member.SizeBytes
	}
	batch.TotalSizeBytes = total
	batch.Status = domain.DRBatchAvailable
	batch.Detail = ""
	finished := s.now()
	batch.FinishedAt = &finished
	if err := s.repo.FinishBatch(ctx, batch.ID, batch.Status, batch.ErrorCode, batch.Detail,
		finished, batch.SchemaVersion, batch.NodeShards, batch.TotalSizeBytes); err != nil {
		return batch, newErrorf(domain.DRCodeInternal, "record available batch: %v", err)
	}
	if err := s.writeManifest(batchDir, batch); err != nil {
		batch.Detail = boundedDetail("manifest: " + err.Error())
		if retryErr := s.repo.FinishBatch(ctx, batch.ID, batch.Status, batch.ErrorCode, batch.Detail,
			finished, batch.SchemaVersion, batch.NodeShards, batch.TotalSizeBytes); retryErr != nil {
			return batch, newErrorf(domain.DRCodeInternal, "record available batch after manifest warning: %v", retryErr)
		}
	}
	return batch, nil
}

func (s *Service) failBatch(ctx context.Context, batch domain.DRBatch, batchDir, code string, cause error) (domain.DRBatch, error) {
	batch.Status = domain.DRBatchUnavailable
	batch.ErrorCode = code
	batch.Detail = boundedDetail(DetailOf(cause))
	finished := s.now()
	batch.FinishedAt = &finished
	if err := s.repo.FinishBatch(ctx, batch.ID, batch.Status, batch.ErrorCode, batch.Detail,
		finished, batch.SchemaVersion, batch.NodeShards, batch.TotalSizeBytes); err != nil {
		_ = s.writeManifest(batchDir, batch)
		return batch, errors.Join(cause, newErrorf(domain.DRCodeInternal, "record failed batch: %v", err))
	}
	_ = s.writeManifest(batchDir, batch)
	return batch, newError(code, batch.Detail, cause)
}

func (s *Service) writeManifest(batchDir string, batch domain.DRBatch) error {
	encoded, err := encodePrettyJSON(batch)
	if err != nil {
		return err
	}
	return writeAtomic(ManifestPath(batchDir), append(encoded, '\n'), 0o600)
}

// Batch loads one batch, attaches its latest drill and re-checks the members it claims. A batch
// that says available but cannot be read as a pair is marked unavailable; the downgrade is
// persisted, so a later list cannot present it as a restore point.
func (s *Service) Batch(ctx context.Context, batchID string) (domain.DRBatch, error) {
	if strings.TrimSpace(batchID) == "" {
		return domain.DRBatch{}, newErrorf(domain.DRCodeBatchNotFound, "a batch id is required")
	}
	batch, err := s.repo.GetBatch(ctx, batchID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.DRBatch{}, newErrorf(domain.DRCodeBatchNotFound, "batch %s", batchID)
		}
		return domain.DRBatch{}, newErrorf(domain.DRCodeInternal, "read batch %s: %v", batchID, err)
	}
	if latest, drillErr := s.repo.LatestDrill(ctx, batch.ID); drillErr == nil {
		batch.LastDrill = &latest
	}
	if batch.Status != domain.DRBatchAvailable {
		return batch, nil
	}
	assessed, assessErr := s.assess(ctx, batch)
	if assessErr != nil {
		code := CodeOf(assessErr)
		assessed.Status = domain.DRBatchUnavailable
		assessed.ErrorCode = code
		assessed.Detail = boundedDetail(DetailOf(assessErr))
		finished := s.now()
		assessed.FinishedAt = &finished
		if finishErr := s.repo.MarkBatchUnavailable(ctx, assessed.ID, assessed.ErrorCode,
			assessed.Detail, finished); finishErr != nil {
			return assessed, errors.Join(assessErr, newErrorf(domain.DRCodeInternal, "record unavailable batch: %v", finishErr))
		}
	}
	return assessed, nil
}

// ListBatches returns one newest-first cursor page with each batch's latest drill.
func (s *Service) ListBatches(ctx context.Context, limit int) ([]domain.DRBatch, error) {
	if limit <= 0 {
		limit = persistence.MaxPageLimit
	}
	page := persistence.Page{Limit: limit}
	batches := make([]domain.DRBatch, 0, limit)
	for {
		result, err := s.repo.ListBatches(ctx, page)
		if err != nil {
			return nil, newErrorf(domain.DRCodeInternal, "list batches: %v", err)
		}
		for index := range result.Items {
			batch, err := s.Batch(ctx, result.Items[index].ID)
			if err != nil {
				return nil, err
			}
			batches = append(batches, batch)
		}
		if !result.HasMore || result.NextCursor == "" {
			return batches, nil
		}
		page = persistence.Page{Cursor: result.NextCursor, Limit: limit}
	}
}

// assess re-reads both members and the application-state document without changing them.
func (s *Service) assess(_ context.Context, batch domain.DRBatch) (domain.DRBatch, error) {
	database, ok := batch.Member(domain.DRMemberDatabase)
	if !ok {
		return batch, newErrorf(domain.DRCodeBatchUnavailable, "batch %s is missing the database member", batch.ID)
	}
	if err := ensureFileRegular(database.Path, database.SHA256, database.SizeBytes, domain.DRCodeSnapshotUnavailable); err != nil {
		return batch, err
	}
	state, ok := batch.Member(domain.DRMemberApplicationState)
	if !ok {
		return batch, newErrorf(domain.DRCodeBatchUnavailable, "batch %s is missing the application-state member", batch.ID)
	}
	document, digest, err := ReadStateDocument(state.Path)
	if err != nil {
		return batch, err
	}
	if err := ensureFileRegular(state.Path, digest, state.SizeBytes, domain.DRCodeStateSnapshotUnavailable); err != nil {
		return batch, err
	}
	if document.BatchID != batch.ID {
		return batch, newErrorf(domain.DRCodeVerificationFailed,
			"application-state document belongs to batch %s, not %s", document.BatchID, batch.ID)
	}
	if document.SchemaVersion != batch.SchemaVersion {
		return batch, newErrorf(domain.DRCodeVerificationFailed,
			"application-state ledger %d does not match the batch ledger %d",
			document.SchemaVersion, batch.SchemaVersion)
	}
	if document.NodeShards != batch.NodeShards {
		return batch, newErrorf(domain.DRCodeVerificationFailed,
			"application-state has %d shards, the batch recorded %d", document.NodeShards, batch.NodeShards)
	}
	return batch, nil
}

// Drill runs a complete restore drill: it creates a fresh shadow target, restores the database,
// verifies the state document and removes the shadow tree.
func (s *Service) Drill(ctx context.Context, batchID string) (domain.DRDrill, error) {
	s.drillMu.Lock()
	defer s.drillMu.Unlock()
	target, err := s.createShadowTarget()
	if err != nil {
		return domain.DRDrill{}, err
	}
	drill, err := s.restoreShadow(ctx, batchID, target)
	if err != nil {
		return domain.DRDrill{}, err
	}
	return s.verifyShadow(ctx, drill)
}

// RestoreShadow creates a fresh shadow target and restores the batch database into it. The returned
// drill is still running; VerifyShadow completes and cleans it up.
func (s *Service) RestoreShadow(ctx context.Context, batchID string) (domain.DRDrill, error) {
	s.drillMu.Lock()
	defer s.drillMu.Unlock()
	target, err := s.createShadowTarget()
	if err != nil {
		return domain.DRDrill{}, err
	}
	return s.restoreShadow(ctx, batchID, target)
}

// RestoreShadowAt performs the shadow restore into a caller-chosen target. The target must be an
// empty, non-symlink directory under the configured drill root and must not touch a production
// path.
func (s *Service) RestoreShadowAt(ctx context.Context, batchID, target string) (domain.DRDrill, error) {
	s.drillMu.Lock()
	defer s.drillMu.Unlock()
	if err := s.ensureDrillTarget(target, true); err != nil {
		return domain.DRDrill{}, err
	}
	return s.restoreShadow(ctx, batchID, target)
}

func (s *Service) createShadowTarget() (string, error) {
	target, err := os.MkdirTemp(s.drillRoot, "drill-")
	if err != nil {
		return "", newErrorf(domain.DRCodeRestoreTargetUnavailable,
			"create shadow target under %s: %v", s.drillRoot, err)
	}
	if err := os.Chmod(target, 0o700); err != nil {
		_ = os.RemoveAll(target)
		return "", newErrorf(domain.DRCodeRestoreTargetUnavailable,
			"protect shadow target %s: %v", target, err)
	}
	if err := s.ensureDrillTarget(target, true); err != nil {
		_ = os.RemoveAll(target)
		return "", err
	}
	return target, nil
}

func (s *Service) restoreShadow(ctx context.Context, batchID, target string) (domain.DRDrill, error) {
	batch, err := s.Batch(ctx, batchID)
	if err != nil {
		return domain.DRDrill{}, err
	}
	if batch.Status != domain.DRBatchAvailable {
		code := batch.ErrorCode
		if code == "" {
			code = domain.DRCodeBatchUnavailable
		}
		return domain.DRDrill{}, newErrorf(code,
			"batch %s is %s: %s", batch.ID, batch.Status, batch.Detail)
	}
	database, _ := batch.Member(domain.DRMemberDatabase)
	state, _ := batch.Member(domain.DRMemberApplicationState)
	drillID, err := s.newID()
	if err != nil {
		return domain.DRDrill{}, newErrorf(domain.DRCodeInternal, "generate drill id: %v", err)
	}
	drill := domain.DRDrill{
		ID:          drillID,
		BatchID:     batch.ID,
		Status:      domain.DRDrillRunning,
		StartedAt:   s.now(),
		ShadowRoot:  target,
		StateSHA256: state.SHA256,
		NodeShards:  batch.NodeShards,
	}
	if err := s.repo.CreateDrill(ctx, drill); err != nil {
		_ = os.RemoveAll(target)
		return domain.DRDrill{}, newErrorf(domain.DRCodeInternal, "record drill: %v", err)
	}
	restored, err := s.store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath:      database.Path,
		Workspace:       filepath.Join(target, "database"),
		ApplyMigrations: false,
	})
	if err != nil {
		return s.failDrill(ctx, drill, CodeOfOrFallback(err, domain.DRCodeVerificationFailed), err)
	}
	_, latest, versionErr := s.store.SchemaVersion(ctx)
	if versionErr != nil {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed,
			fmt.Errorf("read live schema version: %w", versionErr))
	}
	if restored.SchemaVersion != batch.SchemaVersion {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"restored ledger %d does not match the batch ledger %d", restored.SchemaVersion, batch.SchemaVersion))
	}
	if restored.SchemaVersion > latest {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"restored ledger %d is newer than this build's %d", restored.SchemaVersion, latest))
	}
	if restored.Tables < 1 || restored.Indexes < 1 || restored.ForeignKeys < 1 {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"restored database is incomplete: tables=%d indexes=%d foreign_keys=%d",
			restored.Tables, restored.Indexes, restored.ForeignKeys))
	}
	for _, table := range []string{"users", "nodes", "audit_events", "audit_chain_state"} {
		if _, ok := restored.Rows[table]; !ok {
			return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed,
				fmt.Errorf("restored database is missing table %s", table))
		}
	}
	if restored.Rows["audit_chain_state"] != 1 {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"restored audit chain state has %d rows, want 1", restored.Rows["audit_chain_state"]))
	}
	drill.SchemaVersion = restored.SchemaVersion
	drill.Tables = restored.Tables
	drill.Indexes = restored.Indexes
	drill.ForeignKeys = restored.ForeignKeys
	drill.DatabaseVerified = true
	// The drill record stays running until VerifyShadow has checked the application-state half and
	// cleaned the target. That separation is what makes the workflow's restore and verify steps
	// independently auditable.
	return drill, nil
}

// VerifyShadow checks the application-state document for a running drill, removes the shadow tree
// and records the result.
func (s *Service) VerifyShadow(ctx context.Context, drill domain.DRDrill) (domain.DRDrill, error) {
	s.drillMu.Lock()
	defer s.drillMu.Unlock()
	return s.verifyShadow(ctx, drill)
}

func (s *Service) verifyShadow(ctx context.Context, drill domain.DRDrill) (domain.DRDrill, error) {
	if drill.Status != domain.DRDrillRunning {
		return drill, newErrorf(domain.DRCodeInternal, "drill %s is %s and cannot be verified",
			drill.ID, drill.Status)
	}
	if err := s.ensureDrillTarget(drill.ShadowRoot, false); err != nil {
		return s.failDrill(ctx, drill, domain.DRCodeRestoreTargetUnavailable, err)
	}
	batch, err := s.Batch(ctx, drill.BatchID)
	if err != nil {
		return s.failDrill(ctx, drill, CodeOfOrFallback(err, domain.DRCodeBatchUnavailable), err)
	}
	state, ok := batch.Member(domain.DRMemberApplicationState)
	if !ok {
		return s.failDrill(ctx, drill, domain.DRCodeBatchUnavailable,
			fmt.Errorf("batch %s has no application-state member", batch.ID))
	}
	document, digest, err := ReadStateDocument(state.Path)
	if err != nil {
		return s.failDrill(ctx, drill, CodeOf(err), err)
	}
	if err := ensureFileRegular(state.Path, digest, state.SizeBytes, domain.DRCodeStateSnapshotUnavailable); err != nil {
		return s.failDrill(ctx, drill, CodeOf(err), err)
	}
	if document.BatchID != drill.BatchID {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"application-state document belongs to batch %s, not %s", document.BatchID, drill.BatchID))
	}
	if document.SchemaVersion != batch.SchemaVersion {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"application-state ledger %d does not match the batch ledger %d",
			document.SchemaVersion, batch.SchemaVersion))
	}
	if document.NodeShards != batch.NodeShards {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"application-state has %d shards, the batch recorded %d", document.NodeShards, batch.NodeShards))
	}
	if drill.StateSHA256 != digest {
		return s.failDrill(ctx, drill, domain.DRCodeVerificationFailed, fmt.Errorf(
			"drill state checksum %s does not match %s", drill.StateSHA256, digest))
	}
	if err := os.RemoveAll(drill.ShadowRoot); err != nil {
		return s.failDrill(ctx, drill, domain.DRCodeCleanupFailed,
			fmt.Errorf("remove shadow target %s: %w", drill.ShadowRoot, err))
	}
	drill.StateVerified = true
	drill.CleanupRemoved = true
	drill.Status = domain.DRDrillSucceeded
	drill.FinishedAt = nowPtr(s.now())
	drill.DurationMS = drill.FinishedAt.Sub(drill.StartedAt).Milliseconds()
	if err := s.repo.FinishDrill(ctx, drill); err != nil {
		return drill, newErrorf(domain.DRCodeInternal, "record successful drill: %v", err)
	}
	return drill, nil
}

func (s *Service) failDrill(ctx context.Context, drill domain.DRDrill, code string, cause error) (domain.DRDrill, error) {
	if drill.ShadowRoot != "" {
		if removeErr := os.RemoveAll(drill.ShadowRoot); removeErr != nil {
			drill.Detail = boundedDetail(removeErr.Error())
		}
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		drill.Status = domain.DRDrillInterrupted
		if code == "" || code == domain.DRCodeInternal {
			code = CodeOf(ctx.Err())
		}
	} else {
		drill.Status = domain.DRDrillFailed
	}
	drill.ErrorCode = code
	drill.Detail = boundedDetail(DetailOf(cause))
	drill.FinishedAt = nowPtr(s.now())
	drill.DurationMS = drill.FinishedAt.Sub(drill.StartedAt).Milliseconds()
	if err := s.repo.FinishDrill(ctx, drill); err != nil {
		return drill, errors.Join(cause, newErrorf(domain.DRCodeInternal, "record failed drill: %v", err))
	}
	return drill, newError(code, drill.Detail, cause)
}

// LatestDrill returns the newest drill for one batch, or ErrNotFound.
func (s *Service) LatestDrill(ctx context.Context, batchID string) (domain.DRDrill, error) {
	drill, err := s.repo.LatestDrill(ctx, batchID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.DRDrill{}, newErrorf(domain.DRCodeBatchNotFound, "no drill for batch %s", batchID)
		}
		return domain.DRDrill{}, newErrorf(domain.DRCodeInternal, "read latest drill: %v", err)
	}
	return drill, nil
}

// PruneResult reports one retention pass.
type PruneResult struct {
	Retained int      `json:"retained"`
	Pruned   []string `json:"pruned,omitempty"`
	Errors   []string `json:"errors,omitempty"`
}

// Prune keeps the newest retain batches and removes older ones, their files and their rows. A
// batch with a running drill is skipped so a retention pass cannot delete a target that is being
// verified. Failures are reported and do not remove a row whose files still exist.
func (s *Service) Prune(ctx context.Context, retain int) (PruneResult, error) {
	if retain <= 0 {
		retain = s.retain
	}
	if retain < 1 || retain > MaxDRRetain {
		return PruneResult{}, newErrorf(domain.DRCodeInvalidConfiguration,
			"retain %d is outside [1, %d]", retain, MaxDRRetain)
	}
	var (
		result      PruneResult
		page        = persistence.Page{Limit: persistence.MaxPageLimit}
		pruneErrors []error
	)
	for {
		batches, err := s.repo.ListBatches(ctx, page)
		if err != nil {
			return result, newErrorf(domain.DRCodeInternal, "list batches for prune: %v", err)
		}
		for index := range batches.Items {
			batch := batches.Items[index]
			if index < retain {
				continue
			}
			if latest, drillErr := s.repo.LatestDrill(ctx, batch.ID); drillErr == nil &&
				latest.Status == domain.DRDrillRunning {
				continue
			}
			if err := s.safeRemoveBatchDir(batch.ID); err != nil {
				result.Errors = append(result.Errors, boundedDetail(err.Error()))
				pruneErrors = append(pruneErrors, err)
				continue
			}
			if err := s.repo.DeleteBatch(ctx, batch.ID); err != nil {
				result.Errors = append(result.Errors, boundedDetail(err.Error()))
				pruneErrors = append(pruneErrors, err)
				continue
			}
			result.Pruned = append(result.Pruned, batch.ID)
		}
		if !batches.HasMore || batches.NextCursor == "" {
			break
		}
		page = persistence.Page{Cursor: batches.NextCursor, Limit: persistence.MaxPageLimit}
	}
	if len(pruneErrors) > 0 {
		result.Retained = retain
		return result, errors.Join(pruneErrors...)
	}
	result.Retained = retain
	return result, nil
}

func (s *Service) safeRemoveBatchDir(batchID string) error {
	batchDir := filepath.Join(s.directory, "batch-"+batchID)
	if !pathIsWithin(s.directory, batchDir) {
		return newErrorf(domain.DRCodePruneFailed, "batch directory %s is outside the batch root", batchDir)
	}
	if err := os.RemoveAll(batchDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return newErrorf(domain.DRCodePruneFailed, "remove batch directory %s: %v", batchDir, err)
	}
	return nil
}

// ensureDrillTarget validates that target is an empty, non-symlink directory inside the configured
// drill root and outside every protected production path.
func (s *Service) ensureDrillTarget(target string, requireEmpty bool) error {
	absolute, err := cleanAbsolute(target)
	if err != nil {
		return newErrorf(domain.DRCodeRestoreTargetUnavailable, "shadow target: %v", err)
	}
	if absolute == string(filepath.Separator) {
		return newErrorf(domain.DRCodeRestoreTargetUnavailable, "shadow target must not be a filesystem root")
	}
	if err := s.ensureTargetUnderDrillRoot(absolute); err != nil {
		return err
	}
	for _, production := range s.productionPaths() {
		if pathsOverlap(absolute, production) {
			return newErrorf(domain.DRCodeRestoreTargetUnavailable,
				"shadow target %s overlaps the protected production path %s", absolute, production)
		}
	}
	info, err := os.Lstat(absolute)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return newErrorf(domain.DRCodeRestoreTargetUnavailable, "shadow target %s is a symlink", absolute)
		}
		if !info.IsDir() {
			return newErrorf(domain.DRCodeRestoreTargetUnavailable, "shadow target %s is not a directory", absolute)
		}
		if requireEmpty {
			entries, readErr := os.ReadDir(absolute)
			if readErr != nil {
				return newErrorf(domain.DRCodeRestoreTargetUnavailable, "read shadow target %s: %v", absolute, readErr)
			}
			if len(entries) > 0 {
				return newErrorf(domain.DRCodeRestoreTargetUnavailable,
					"shadow target %s already contains entries; a drill never overwrites", absolute)
			}
		}
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(absolute, 0o700); err != nil {
			return newErrorf(domain.DRCodeRestoreTargetUnavailable, "create shadow target %s: %v", absolute, err)
		}
	default:
		return newErrorf(domain.DRCodeRestoreTargetUnavailable, "stat shadow target %s: %v", absolute, err)
	}
	return nil
}

func (s *Service) ensureTargetUnderDrillRoot(target string) error {
	if !pathIsWithin(s.drillRoot, target) {
		return newErrorf(domain.DRCodeRestoreTargetUnavailable,
			"shadow target %s is not under the drill root %s", target, s.drillRoot)
	}
	if target == s.drillRoot {
		return newErrorf(domain.DRCodeRestoreTargetUnavailable, "shadow target must not be the drill root")
	}
	return nil
}

func (s *Service) productionPaths() []string {
	if s.protectedPaths == nil {
		return nil
	}
	return append([]string(nil), s.protectedPaths...)
}

func nowPtr(value time.Time) *time.Time {
	clone := value
	return &clone
}

// ---------------------------------------------------------------------------
// Path helpers
// ---------------------------------------------------------------------------

func prepareDirectory(raw, label string, create bool) (string, error) {
	absolute, err := cleanAbsolute(raw)
	if err != nil {
		return "", newErrorf(domain.DRCodeInvalidConfiguration, "%s: %v", label, err)
	}
	if absolute == string(filepath.Separator) {
		return "", newErrorf(domain.DRCodeInvalidConfiguration, "%s must not be a filesystem root", label)
	}
	info, err := os.Lstat(absolute)
	switch {
	case err == nil:
		if info.Mode()&os.ModeSymlink != 0 {
			return "", newErrorf(domain.DRCodeInvalidConfiguration, "%s must not be a symlink", label)
		}
		if !info.IsDir() {
			return "", newErrorf(domain.DRCodeInvalidConfiguration, "%s is not a directory", label)
		}
	case errors.Is(err, os.ErrNotExist):
		if !create {
			return "", newErrorf(domain.DRCodeInvalidConfiguration, "%s %s does not exist", label, absolute)
		}
		if err := os.MkdirAll(absolute, 0o700); err != nil {
			return "", newErrorf(domain.DRCodeInvalidConfiguration, "create %s %s: %v", label, absolute, err)
		}
	default:
		return "", newErrorf(domain.DRCodeInvalidConfiguration, "stat %s %s: %v", label, absolute, err)
	}
	return absolute, nil
}

func cleanAbsolute(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "", fmt.Errorf("path is required")
	}
	if strings.ContainsAny(value, "\x00\r\n") {
		return "", fmt.Errorf("path contains control characters")
	}
	absolute, err := filepath.Abs(value)
	if err != nil {
		return "", fmt.Errorf("resolve path: %w", err)
	}
	return filepath.Clean(absolute), nil
}

func checkNoOverlap(left, right, leftLabel, rightLabel string) error {
	if pathsOverlap(left, right) {
		return newErrorf(domain.DRCodeInvalidConfiguration,
			"the %s %s overlaps the %s %s", leftLabel, left, rightLabel, right)
	}
	return nil
}

func pathsOverlap(left, right string) bool {
	if left == right {
		return true
	}
	return pathIsWithin(left, right) || pathIsWithin(right, left)
}

func pathIsWithin(parent, child string) bool {
	if parent == child {
		return false
	}
	relative, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}

// ManifestPath names the self-contained batch manifest inside a batch directory.
func ManifestPath(batchDir string) string {
	return filepath.Join(batchDir, "batch.json")
}
