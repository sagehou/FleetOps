package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/storage/sqlitebackup"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// Time layout.
//
// Every instant is stored with a fixed nine-digit fractional second and a literal Z. Fixed width is
// what makes lexical order chronological order, which the indexes and the cursor pagination rely
// on; a variable-length format would sort "…:00Z" after "…:00.5Z" and silently break range queries.
const timeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// Config configures a Control Plane store.
type Config struct {
	// Path is the database file. It must be on a local persistent disk.
	Path string
	// BackupDirectory is where Migrate writes its pre-migration snapshot and where an operator
	// points Backup. It is required: a migration without a restore point is not allowed.
	BackupDirectory string
	// RestoreWorkspace is the directory VerifyRestore restores into. It must be a dedicated,
	// otherwise empty directory; the store refuses to clear anything it did not create.
	RestoreWorkspace string
	// Pragma settings. The zero value means the documented defaults.
	Settings sqliteconn.Settings
	// ReadConnections is the reader pool size.
	ReadConnections int
	// BusyAttempts bounds write-transaction replays.
	BusyAttempts int
	// AllowNetworkFilesystem permits a database on a network or cluster filesystem. It is false by
	// default, and that polarity is deliberate: the project baseline forbids a live WAL database on
	// shared NFS, so the unsafe option has to be named explicitly rather than forgotten.
	//
	// A caller that sets this is not "enabling a check" - it is disabling one. The only legitimate
	// use is a test that needs an artificial mount table, and such a test should prefer MountInfoPath.
	AllowNetworkFilesystem bool
	// MountInfoPath overrides the mount table used by the filesystem check, for tests.
	MountInfoPath string
	// Clock supplies timestamps. The zero value means the system clock in UTC.
	Clock domain.Clock
	// Logger receives operational lines. It never receives SQL text or row values.
	Logger func(format string, args ...any)
}

// Store is the SQLite implementation of persistence.Store.
type Store struct {
	db         *sqliteconn.Database
	migrations *migrate.Set
	config     Config
	clock      domain.Clock

	closeOnce sync.Once
	closed    error
}

var _ persistence.Store = (*Store)(nil)

// New opens the database and returns a store that has not migrated yet.
//
// Opening and migrating are separate calls on purpose: a caller can inspect SchemaVersion, take a
// backup and only then migrate, and the order is visible in the caller's code rather than hidden in
// a constructor.
func New(ctx context.Context, config Config) (*Store, error) {
	if strings.TrimSpace(config.BackupDirectory) == "" {
		return nil, errors.New("backup directory is required: a migration without a restore point is not permitted")
	}
	set, err := Migrations()
	if err != nil {
		return nil, err
	}
	db, err := sqliteconn.Open(ctx, sqliteconn.Config{
		Path:            config.Path,
		Settings:        config.Settings,
		ReadConnections: config.ReadConnections,
		BusyAttempts:    config.BusyAttempts,
		// Forwarded so the unsafe state has to be named at both layers. The zero value of either
		// config refuses a network filesystem; an earlier revision documented this guard as "on by
		// default" while nothing applied it, so a database on NFS opened silently.
		AllowNetworkFilesystem: config.AllowNetworkFilesystem,
		MountInfoPath:          config.MountInfoPath,
	})
	if err != nil {
		// sqliteconn.Open can fail while reading a pragma from an unreadable page before it
		// classifies the driver error. Classify and map here so an operator-facing integrity
		// command sees the stable corrupt/closed/busy vocabulary instead of a raw driver code.
		return nil, mapError(sqliteconn.Classify(err))
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &Store{db: db, migrations: set, config: config, clock: clock}, nil
}

// Path is the database file path.
func (s *Store) Path() string {
	if s == nil || s.db == nil {
		return ""
	}
	return s.db.Path()
}

// Database exposes the underlying handle. It is used by tests and by the backup scheduler; the
// application services never call it.
func (s *Store) Database() *sqliteconn.Database {
	if s == nil {
		return nil
	}
	return s.db
}

// Migrations exposes the embedded migration set.
func (s *Store) Migrations() *migrate.Set {
	if s == nil {
		return nil
	}
	return s.migrations
}

// Repositories returns repositories bound to no transaction.
func (s *Store) Repositories() persistence.Repositories {
	return &repos{store: s}
}

// Users returns the account directory repository.
func (s *Store) Users() persistence.UserRepository { return &userRepo{r: &repos{store: s}} }

// Auth returns the authentication repository.
func (s *Store) Auth() persistence.AuthRepository { return &authRepo{r: &repos{store: s}} }

// RBAC returns the custom-role and Agent-grant repository.
func (s *Store) RBAC() persistence.RBACRepository { return &rbacRepo{r: &repos{store: s}} }

// Credentials returns the MCP Agent credential repository.
func (s *Store) Credentials() persistence.CredentialRepository {
	return &credentialRepo{r: &repos{store: s}}
}

// MCPClientConfigs returns the MCP client configuration record repository (#39).
func (s *Store) MCPClientConfigs() persistence.MCPClientConfigRepository {
	return &mcpClientConfigRepo{r: &repos{store: s}}
}

// Audit returns the append-only audit chain repository.
func (s *Store) Audit() persistence.AuditRepository { return &auditRepo{r: &repos{store: s}} }

// Tasks returns the durable task state machine, its leases, attempts and cancellation ledger.
func (s *Store) Tasks() persistence.TaskRepository { return &taskRepo{r: &repos{store: s}} }

// Plans returns the Dry Run plan and approval repository.
func (s *Store) Plans() persistence.PlanRepository { return &planRepo{r: &repos{store: s}} }

// Packages returns the package-update projection repository.
func (s *Store) Packages() persistence.PackageRepository {
	return &packageRepo{r: &repos{store: s}}
}

// Watchtower returns the current Watchtower observation projection repository (#23).
func (s *Store) Watchtower() persistence.WatchtowerRepository {
	return &watchtowerRepo{r: &repos{store: s}}
}

// ComposeConfig returns the safe Compose snapshot and restore-plan repository (#55).
func (s *Store) ComposeConfig() persistence.ComposeConfigRepository {
	return &composeRepo{r: &repos{store: s}}
}

// Profiles returns the profile preference repository.
func (s *Store) Profiles() persistence.ProfileRepository { return &profileRepo{r: &repos{store: s}} }

// NodeGroups returns the node group repository.
func (s *Store) NodeGroups() persistence.NodeGroupRepository {
	return &nodeGroupRepo{r: &repos{store: s}}
}

// Nodes returns the node repository.
func (s *Store) Nodes() persistence.NodeRepository { return &nodeRepo{r: &repos{store: s}} }

// Agents returns the Agent identity repository.
func (s *Store) Agents() persistence.AgentRepository { return &agentRepo{r: &repos{store: s}} }

// Enrollments returns the enrollment repository.
func (s *Store) Enrollments() persistence.EnrollmentRepository {
	return &enrollmentRepo{r: &repos{store: s}}
}

// Policies returns the collection policy repository.
func (s *Store) Policies() persistence.PolicyRepository {
	return &policyRepo{r: &repos{store: s}}
}

// Telemetry returns the liveness and ingestion repository.
func (s *Store) Telemetry() persistence.TelemetryRepository {
	return &telemetryRepo{r: &repos{store: s}}
}

// ResourceGraph returns the typed relationship and tombstone repository.
func (s *Store) ResourceGraph() persistence.ResourceGraphRepository {
	return &resourceGraphRepo{r: &repos{store: s}}
}

// Discovery returns the discovery decision store owned by Issue #17.
func (s *Store) Discovery() persistence.DiscoveryRepository {
	return &discoveryRepo{r: &repos{store: s}}
}

// Drift returns the configuration-drift projection repository (#22).
func (s *Store) Drift() persistence.DriftRepository {
	return &driftRepo{r: &repos{store: s}}
}

// Logs returns the registered-file allowlist owned by Issue #19.
func (s *Store) Logs() persistence.LogRepository {
	return &logsRepo{r: &repos{store: s}}
}

// Notifications returns the notification queue and its attempt ledger.
func (s *Store) Notifications() persistence.NotificationRepository {
	return &notificationRepo{r: &repos{store: s}}
}

// Healthchecks returns the Healthchecks.io binding and check-in queue repository (#27).
func (s *Store) Healthchecks() persistence.HealthcheckRepository {
	return &healthcheckRepo{r: &repos{store: s}}
}

// Evidence returns the frozen evidence snapshot surface owned by Issue #44.
func (s *Store) Evidence() persistence.EvidenceRepository { return &evidenceRepo{r: &repos{store: s}} }

// EvidenceRedaction returns the two-stage redaction and quarantine repository (#45).
func (s *Store) EvidenceRedaction() persistence.EvidenceRedactionRepository {
	return &redactionRepo{r: &repos{store: s}}
}

// Exports returns the durable export-job repository (#47).
func (s *Store) Exports() persistence.ExportRepository {
	return &exportRepo{r: &repos{store: s}}
}

// ExportAuthorizations returns the MCP export preauthorization repository (#48).
func (s *Store) ExportAuthorizations() persistence.ExportAuthorizationRepository {
	return &exportAuthorizationRepo{r: &repos{store: s}}
}

// Maintenance returns the bounded retention surface owned by Issue #28.
func (s *Store) Maintenance() persistence.MaintenanceRepository {
	return &maintenanceRepo{r: &repos{store: s}}
}

// DisasterRecovery returns the batch, drill and workflow metadata surface owned by Issue #51.
func (s *Store) DisasterRecovery() persistence.DisasterRecoveryRepository {
	return &disasterRecoveryRepo{r: &repos{store: s}}
}

// SystemdAdmin returns the operator management and drop-in revision surface (Issue #54).
func (s *Store) SystemdAdmin() persistence.SystemdAdminRepository {
	return &systemdAdminRepo{r: &repos{store: s}}
}

// Skills returns the Issue #38 Skill repository bound to this store.
func (s *Store) Skills() persistence.SkillRepository {
	return &skillRepo{r: &repos{store: s}}
}

// WriteTx runs fn inside one write transaction.
func (s *Store) WriteTx(ctx context.Context, fn func(ctx context.Context, repos persistence.Repositories) error) error {
	if s == nil || s.db == nil {
		return persistence.ErrClosed
	}
	if fn == nil {
		return errors.New("write transaction function is required")
	}
	return mapError(s.db.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return fn(ctx, &repos{store: s, tx: tx})
	}))
}

// ReadTx runs fn inside one read transaction, giving a consistent multi-query snapshot.
func (s *Store) ReadTx(ctx context.Context, fn func(ctx context.Context, repos persistence.Repositories) error) error {
	if s == nil || s.db == nil {
		return persistence.ErrClosed
	}
	if fn == nil {
		return errors.New("read transaction function is required")
	}
	tx, err := s.db.Reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return mapError(err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if err := fn(ctx, &repos{store: s, tx: tx}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return mapError(err)
	}
	committed = true
	return nil
}

// Migrate applies pending migrations, taking a verified backup of a non-empty database first.
func (s *Store) Migrate(ctx context.Context) (persistence.MigrationResult, error) {
	if s == nil || s.db == nil {
		return persistence.MigrationResult{}, persistence.ErrClosed
	}
	plan, err := migrate.Inspect(ctx, s.db.Writer(), s.migrations)
	if err != nil {
		return persistence.MigrationResult{}, mapError(err)
	}
	result := persistence.MigrationResult{
		From:   plan.CurrentVersion,
		Latest: plan.LatestVersion,
	}
	// A diverged, dirty or newer-than-this-build ledger is refused before any backup is taken:
	// writing a snapshot for a database this binary must not touch would suggest a recoverable
	// state that does not exist.
	switch {
	case plan.Dirty != nil:
		return result, fmt.Errorf("%w: version %d started and never finished", persistence.ErrMigrationFailed, plan.Dirty.Version)
	case len(plan.UnknownApplied) > 0:
		return result, fmt.Errorf("%w: applied version %d is not in this build", persistence.ErrSchemaTooNew, plan.UnknownApplied[0].Version)
	case len(plan.Diverged) > 0:
		return result, fmt.Errorf("%w: version %d changed after it was applied", persistence.ErrMigrationDiverged, plan.Diverged[0].Version)
	}
	if plan.UpToDate() {
		result.To = plan.CurrentVersion
		result.NoOp = true
		return result, nil
	}

	backupPath := ""
	if plan.CurrentVersion > 0 {
		// A database that already holds a schema is snapshotted first. A brand-new empty file has
		// nothing worth preserving, and refusing to migrate it would block first-run setup.
		// The name carries nanoseconds: a preempted migration can be retried within the same
		// second, and a second-resolution name would make that retry fail on the existing backup
		// instead of completing the upgrade.
		backupName := fmt.Sprintf("pre-migration-v%d-%s.sqlite", plan.CurrentVersion,
			s.clock.Now().UTC().Format("20060102T150405.000000000Z"))
		snapshot, backupErr := s.Backup(ctx, persistence.BackupRequest{
			Destination: filepath.Join(s.config.BackupDirectory, backupName),
			Reason:      fmt.Sprintf("pre-migration snapshot from v%d", plan.CurrentVersion),
		})
		if backupErr != nil {
			return result, fmt.Errorf("%w: refusing to migrate without a verified backup: %w", persistence.ErrMigrationFailed, backupErr)
		}
		backupPath = snapshot.Path
	}

	applied, err := s.migrations.Apply(ctx, s.db.Writer(), migrate.Options{
		Logger: s.logf,
	})
	// Applied, not Pending: under concurrency another process may have recorded a version while this
	// one waited for the write lock, and reporting it as ours would overstate what this call did.
	// Record the committed prefix even when the run ends in ErrBusy: those versions are durable,
	// and a caller that retries must not lose them from its accounting.
	for _, migration := range applied.Applied {
		result.Applied = append(result.Applied, migration.Version)
	}
	if err != nil {
		return result, fmt.Errorf("%w: %w", persistence.ErrMigrationFailed, mapError(err))
	}
	result.BackupPath = backupPath
	// Nothing applied by this call means nothing was applied, even though the plan had pending work
	// when it was computed. Reporting a migration that this process did not perform would be a lie
	// that a caller could mistake for "my upgrade ran".
	result.NoOp = len(result.Applied) == 0
	result.To = s.migrations.Latest()
	return result, nil
}

// SchemaVersion reports the applied and embedded schema versions.
func (s *Store) SchemaVersion(ctx context.Context) (int64, int64, error) {
	if s == nil || s.db == nil {
		return 0, 0, persistence.ErrClosed
	}
	plan, err := migrate.Inspect(ctx, s.db.Writer(), s.migrations)
	if err != nil {
		return 0, 0, mapError(err)
	}
	return plan.CurrentVersion, plan.LatestVersion, nil
}

// Backup writes one consistent, verified snapshot.
func (s *Store) Backup(ctx context.Context, request persistence.BackupRequest) (persistence.BackupResult, error) {
	if s == nil || s.db == nil {
		return persistence.BackupResult{}, persistence.ErrClosed
	}
	result, err := sqlitebackup.Create(ctx, s.db, request.Destination, sqlitebackup.Options{
		Reason:           request.Reason,
		SkipVerification: request.SkipVerification,
	})
	if err != nil {
		return persistence.BackupResult{}, fmt.Errorf("%w: %w", persistence.ErrBackupFailed, mapError(err))
	}
	return persistence.BackupResult{
		Path:          result.Path,
		Reason:        request.Reason,
		SHA256:        result.SHA256,
		SizeBytes:     result.SizeBytes,
		SchemaVersion: result.SchemaVersion,
		SQLiteVersion: result.SQLiteVersion,
		Tables:        result.Tables,
		DurationMS:    result.Duration.Milliseconds(),
		// Verified reports what actually happened. Hard-coding true here would let a caller that
		// skipped verification believe it holds a checked restore point.
		Verified: !request.SkipVerification,
	}, nil
}

// VerifyRestore restores a snapshot into the configured workspace and checks it.
func (s *Store) VerifyRestore(ctx context.Context, request persistence.RestoreRequest) (persistence.RestoreResult, error) {
	if s == nil || s.db == nil {
		return persistence.RestoreResult{}, persistence.ErrClosed
	}
	workspace := request.Workspace
	if strings.TrimSpace(workspace) == "" {
		workspace = s.config.RestoreWorkspace
	}
	if strings.TrimSpace(workspace) == "" {
		return persistence.RestoreResult{}, errors.New("a restore workspace is required")
	}
	verification, err := sqlitebackup.Verify(ctx, request.BackupPath, workspace, request.ApplyMigrations, s.migrations)
	if err != nil {
		if errors.Is(err, sqlitebackup.ErrWorkspaceNotOwned) {
			return persistence.RestoreResult{}, fmt.Errorf("%w: %w: %w",
				persistence.ErrRestoreVerificationFailed,
				persistence.ErrRestoreWorkspaceNotOwned,
				mapError(err))
		}
		return persistence.RestoreResult{}, fmt.Errorf("%w: %w", persistence.ErrRestoreVerificationFailed, mapError(err))
	}
	digest, err := sqlitebackup.Digest(request.BackupPath)
	if err != nil {
		return persistence.RestoreResult{}, fmt.Errorf("%w: %w", persistence.ErrRestoreVerificationFailed, mapError(err))
	}
	info, statErr := os.Stat(request.BackupPath)
	var size int64
	if statErr == nil {
		size = info.Size()
	}
	return persistence.RestoreResult{
		BackupPath:    request.BackupPath,
		WorkspacePath: verification.WorkspacePath,
		SHA256:        digest,
		SizeBytes:     size,
		SchemaVersion: verification.SchemaVersion,
		Tables:        verification.Tables,
		Indexes:       verification.Indexes,
		ForeignKeys:   verification.ForeignKeys,
		Rows:          verification.Rows,
		Migrated:      verification.Migrated,
		DurationMS:    verification.Duration.Milliseconds(),
	}, nil
}

// Checkpoint runs a WAL checkpoint.
func (s *Store) Checkpoint(ctx context.Context, mode persistence.CheckpointMode) (persistence.CheckpointResult, error) {
	if s == nil || s.db == nil {
		return persistence.CheckpointResult{}, persistence.ErrClosed
	}
	result, err := s.db.Checkpoint(ctx, sqliteconn.CheckpointMode(mode))
	if err != nil {
		return persistence.CheckpointResult{}, mapError(err)
	}
	return persistence.CheckpointResult{
		Mode:              mode,
		Busy:              result.Busy,
		LogFrames:         result.LogFrames,
		CheckpointedFrame: result.CheckpointedFrame,
	}, nil
}

// Size reports the database footprint and SQLite page counters.
func (s *Store) Size(ctx context.Context) (persistence.DatabaseSize, error) {
	if s == nil || s.db == nil {
		return persistence.DatabaseSize{}, persistence.ErrClosed
	}
	var size persistence.DatabaseSize
	info, err := os.Stat(s.db.Path())
	if err != nil {
		return persistence.DatabaseSize{}, fmt.Errorf("stat database: %w", err)
	}
	size.SizeBytes = info.Size()
	for _, sidecar := range []struct {
		suffix      string
		destination *int64
	}{
		{"-wal", &size.WALSizeBytes},
		{"-shm", &size.SHMSizeBytes},
	} {
		if info, err := os.Stat(s.db.Path() + sidecar.suffix); err == nil {
			*sidecar.destination = info.Size()
		} else if !errors.Is(err, os.ErrNotExist) {
			return persistence.DatabaseSize{}, fmt.Errorf("stat database %s: %w", sidecar.suffix, err)
		}
	}
	row := s.db.Reader().QueryRowContext(ctx, "PRAGMA page_count")
	if err := row.Scan(&size.PageCount); err != nil {
		return persistence.DatabaseSize{}, mapError(fmt.Errorf("read page_count: %w", err))
	}
	if err := s.db.Reader().QueryRowContext(ctx, "PRAGMA page_size").Scan(&size.PageSize); err != nil {
		return persistence.DatabaseSize{}, mapError(fmt.Errorf("read page_size: %w", err))
	}
	if err := s.db.Reader().QueryRowContext(ctx, "PRAGMA freelist_count").Scan(&size.FreePages); err != nil {
		return persistence.DatabaseSize{}, mapError(fmt.Errorf("read freelist_count: %w", err))
	}
	return size, nil
}

// IntegrityCheck runs SQLite's integrity and foreign-key checks.
func (s *Store) IntegrityCheck(ctx context.Context) (persistence.IntegrityResult, error) {
	if s == nil || s.db == nil {
		return persistence.IntegrityResult{}, persistence.ErrClosed
	}
	started := time.Now()
	if err := s.db.IntegrityCheck(ctx); err != nil {
		return persistence.IntegrityResult{DurationMS: time.Since(started).Milliseconds()}, mapError(err)
	}
	if err := s.db.CheckForeignKeys(ctx); err != nil {
		return persistence.IntegrityResult{DurationMS: time.Since(started).Milliseconds()}, mapError(err)
	}
	return persistence.IntegrityResult{OK: true, DurationMS: time.Since(started).Milliseconds()}, nil
}

// Vacuum rewrites the database to reclaim free pages.
func (s *Store) Vacuum(ctx context.Context) (persistence.VacuumResult, error) {
	if s == nil || s.db == nil {
		return persistence.VacuumResult{}, persistence.ErrClosed
	}
	before, err := s.Size(ctx)
	if err != nil {
		return persistence.VacuumResult{}, err
	}
	started := time.Now()
	if err := s.db.Vacuum(ctx); err != nil {
		return persistence.VacuumResult{BeforeBytes: before.SizeBytes}, mapError(err)
	}
	after, err := s.Size(ctx)
	if err != nil {
		return persistence.VacuumResult{BeforeBytes: before.SizeBytes}, err
	}
	return persistence.VacuumResult{
		BeforeBytes: before.SizeBytes,
		AfterBytes:  after.SizeBytes,
		DurationMS:  time.Since(started).Milliseconds(),
	}, nil
}

// Health reports storage health without exposing paths or SQL.
func (s *Store) Health(ctx context.Context) (persistence.Health, error) {
	if s == nil || s.db == nil {
		return persistence.Health{}, persistence.ErrClosed
	}
	health := persistence.Health{State: contract.HealthStateOk}
	applied, latest, err := s.SchemaVersion(ctx)
	if err != nil {
		health.State = contract.HealthStateUnavailable
		health.LastErrorCode = "schema_unavailable"
		// The state is returned alongside the error: a readiness probe wants the classification even
		// when the check itself failed, and swallowing the error would make a broken database look
		// like a healthy one that simply reports "unavailable".
		return health, err
	}
	health.SchemaVersion = applied
	health.LatestVersion = latest
	if applied != latest {
		health.State = contract.HealthStateDegraded
		health.LastErrorCode = "schema_not_current"
	}
	snapshot, err := s.db.VerifyPragmas(ctx)
	if err != nil {
		health.State = contract.HealthStateUnavailable
		health.LastErrorCode = "pragma_mismatch"
		return health, err
	}
	health.JournalMode = snapshot.JournalMode
	stats := s.db.Stats()
	health.BusyRetries = stats.BusyRetries
	health.BusyFailures = stats.BusyFailures
	if info, statErr := os.Stat(s.db.Path() + "-wal"); statErr == nil {
		health.WALSizeBytes = info.Size()
	}
	return health, nil
}

// Close checkpoints the WAL and closes the pools.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.db == nil {
			s.closed = persistence.ErrClosed
			return
		}
		// A TRUNCATE checkpoint at shutdown leaves a zero-length WAL and removes the -shm file on
		// close, which is what makes a clean stop distinguishable from a crash.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := s.db.Checkpoint(ctx, sqliteconn.CheckpointTruncate); err != nil && !errors.Is(err, sqliteconn.ErrClosed) {
			s.logf("checkpoint at shutdown did not complete", "error", err)
		}
		s.closed = s.db.Close()
	})
	return s.closed
}

// logf emits an operational line when a logger is configured.
func (s *Store) logf(format string, args ...any) {
	if s == nil || s.config.Logger == nil {
		return
	}
	s.config.Logger(format, args...)
}

// repos is the repository set, optionally bound to a transaction.
//
// Reads use the reader pool unless a transaction is active; writes use the single writer pool
// unless a transaction is active. That is what makes Store.WriteTx atomic across aggregates
// without each repository opening a nested transaction.
type repos struct {
	store *Store
	// tx is the transaction this view is bound to. It is the shared statement surface rather
	// than *sql.Tx so an internal projection can build a transaction-bound repository view from
	// the dbTX handle it receives without an unsafe type assertion.
	tx dbTX
}

var _ persistence.Repositories = (*repos)(nil)

func (r *repos) Users() persistence.UserRepository             { return &userRepo{r: r} }
func (r *repos) Auth() persistence.AuthRepository              { return &authRepo{r: r} }
func (r *repos) RBAC() persistence.RBACRepository              { return &rbacRepo{r: r} }
func (r *repos) Credentials() persistence.CredentialRepository { return &credentialRepo{r: r} }
func (r *repos) MCPClientConfigs() persistence.MCPClientConfigRepository {
	return &mcpClientConfigRepo{r: r}
}
func (r *repos) Audit() persistence.AuditRepository            { return &auditRepo{r: r} }
func (r *repos) Profiles() persistence.ProfileRepository       { return &profileRepo{r: r} }
func (r *repos) NodeGroups() persistence.NodeGroupRepository   { return &nodeGroupRepo{r: r} }
func (r *repos) Nodes() persistence.NodeRepository             { return &nodeRepo{r: r} }
func (r *repos) Agents() persistence.AgentRepository           { return &agentRepo{r: r} }
func (r *repos) Enrollments() persistence.EnrollmentRepository { return &enrollmentRepo{r: r} }
func (r *repos) Telemetry() persistence.TelemetryRepository    { return &telemetryRepo{r: r} }
func (r *repos) Discovery() persistence.DiscoveryRepository    { return &discoveryRepo{r: r} }
func (r *repos) Drift() persistence.DriftRepository            { return &driftRepo{r: r} }
func (r *repos) Logs() persistence.LogRepository               { return &logsRepo{r: r} }
func (r *repos) Policies() persistence.PolicyRepository        { return &policyRepo{r: r} }
func (r *repos) Notifications() persistence.NotificationRepository {
	return &notificationRepo{r: r}
}
func (r *repos) Healthchecks() persistence.HealthcheckRepository {
	return &healthcheckRepo{r: r}
}
func (r *repos) Tasks() persistence.TaskRepository { return &taskRepo{r: r} }
func (r *repos) ResourceGraph() persistence.ResourceGraphRepository {
	return &resourceGraphRepo{r: r}
}
func (r *repos) Evidence() persistence.EvidenceRepository {
	return &evidenceRepo{r: r}
}
func (r *repos) EvidenceRedaction() persistence.EvidenceRedactionRepository {
	return &redactionRepo{r: r}
}
func (r *repos) Exports() persistence.ExportRepository {
	return &exportRepo{r: r}
}
func (r *repos) ExportAuthorizations() persistence.ExportAuthorizationRepository {
	return &exportAuthorizationRepo{r: r}
}
func (r *repos) Maintenance() persistence.MaintenanceRepository {
	return &maintenanceRepo{r: r}
}
func (r *repos) DisasterRecovery() persistence.DisasterRecoveryRepository {
	return &disasterRecoveryRepo{r: r}
}
func (r *repos) SystemdAdmin() persistence.SystemdAdminRepository {
	return &systemdAdminRepo{r: r}
}
func (r *repos) Skills() persistence.SkillRepository     { return &skillRepo{r: r} }
func (r *repos) Plans() persistence.PlanRepository       { return &planRepo{r: r} }
func (r *repos) Packages() persistence.PackageRepository { return &packageRepo{r: r} }
func (r *repos) Watchtower() persistence.WatchtowerRepository {
	return &watchtowerRepo{r: r}
}
func (r *repos) ComposeConfig() persistence.ComposeConfigRepository {
	return &composeRepo{r: r}
}

// dbTX is the statement surface shared by *sql.DB and *sql.Tx.
type dbTX interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// read returns the handle for a read.
func (r *repos) read() dbTX {
	if r.tx != nil {
		return r.tx
	}
	return r.store.db.Reader()
}

// write runs fn with a write handle, joining the active transaction when there is one.
//
// A repository called outside Store.WriteTx opens its own single-statement transaction. That keeps
// "every write is transactional" true for a caller that forgets to wrap, while a caller that does
// wrap gets one atomic unit.
func (r *repos) write(ctx context.Context, fn func(ctx context.Context, tx dbTX) error) error {
	if r.tx != nil {
		return fn(ctx, r.tx)
	}
	return mapError(r.store.db.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return fn(ctx, tx)
	}))
}

// mapError translates storage and migration errors into the persistence vocabulary.
//
// The mapping is the only place that knows both vocabularies, so an adapter never has to inspect a
// SQLite result code and the persistence contract never leaks a driver detail.
func mapError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, persistence.ErrNotFound),
		errors.Is(err, persistence.ErrConflict),
		errors.Is(err, persistence.ErrInvalidRecord),
		errors.Is(err, persistence.ErrBusy),
		errors.Is(err, persistence.ErrDiskFull),
		errors.Is(err, persistence.ErrCorrupt),
		errors.Is(err, persistence.ErrClosed):
		return err
	}
	switch {
	case errors.Is(err, sqliteconn.ErrClosed):
		return persistence.ErrClosed
	case sqliteconn.IsBusy(err):
		// The migration runner and Inspect return driver errors directly, bypassing the
		// sentinel wrapping, so classify a raw SQLITE_BUSY here as well.
		return fmt.Errorf("%w: %w", persistence.ErrBusy, err)
	case errors.Is(err, sqliteconn.ErrBusy):
		return fmt.Errorf("%w: %w", persistence.ErrBusy, err)
	case errors.Is(err, sqliteconn.ErrDiskFull):
		return fmt.Errorf("%w: %w", persistence.ErrDiskFull, err)
	case errors.Is(err, sqliteconn.ErrCorrupt), errors.Is(err, sqliteconn.ErrIntegrity):
		return fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	case errors.Is(err, sqliteconn.ErrConstraint):
		return fmt.Errorf("%w: %w", persistence.ErrConflict, err)
	case errors.Is(err, sqliteconn.ErrReadOnly), errors.Is(err, sqliteconn.ErrIO):
		return fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	case errors.Is(err, migrate.ErrSchemaTooNew):
		return fmt.Errorf("%w: %w", persistence.ErrSchemaTooNew, err)
	case errors.Is(err, migrate.ErrChecksumMismatch):
		return fmt.Errorf("%w: %w", persistence.ErrMigrationDiverged, err)
	case errors.Is(err, migrate.ErrDuplicateVersion),
		errors.Is(err, migrate.ErrInvalidMigration),
		errors.Is(err, migrate.ErrDirtyMigration):
		return fmt.Errorf("%w: %w", persistence.ErrMigrationFailed, err)
	case errors.Is(err, sql.ErrNoRows):
		return persistence.ErrNotFound
	}
	return err
}

// ---------------------------------------------------------------------------
// Time helpers
// ---------------------------------------------------------------------------

// formatTime renders an instant in the fixed-width UTC form the schema requires.
func formatTime(value time.Time) string {
	return value.UTC().Format(timeLayout)
}

// formatTimePtr renders an optional instant, or nil for the zero value.
func formatTimePtr(value *time.Time) any {
	if value == nil || value.IsZero() {
		return nil
	}
	return formatTime(*value)
}

// parseTime reads the fixed-width form back.
func parseTime(raw string) (time.Time, error) {
	parsed, err := time.Parse(timeLayout, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse stored instant %q: %w", raw, err)
	}
	return parsed.UTC(), nil
}

// parseTimePtr reads an optional instant.
func parseTimePtr(raw sql.NullString) (*time.Time, error) {
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	parsed, err := parseTime(raw.String)
	if err != nil {
		return nil, err
	}
	return &parsed, nil
}

// ---------------------------------------------------------------------------
// Pagination helpers
// ---------------------------------------------------------------------------

// encodeCursor makes an opaque cursor from the ordering key of the last returned row.
//
// The cursor is base64 of the key so a client cannot read a timestamp or an identifier out of it
// and start constructing its own. It is not a security boundary - a client that decodes it still
// only gets its own filtered page - but it prevents a client from treating the value as data.
func encodeCursor(key string) string {
	if key == "" {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString([]byte(key))
}

// decodeCursor reverses encodeCursor.
func decodeCursor(cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return "", fmt.Errorf("%w: cursor is not valid base64", persistence.ErrEmptyPage)
	}
	return string(decoded), nil
}

// orderDirection renders the comparison and sort direction for a page.
//
// Keyset pagination must reverse both halves together: a descending page needs
// `ORDER BY ... DESC` *and* a `<` cursor predicate. Reversing only the ORDER BY would return the
// first page again, endlessly, which is the failure mode this helper exists to prevent.
func orderDirection(descending bool) (comparison string, order string) {
	if descending {
		return "<", "DESC"
	}
	return ">", "ASC"
}

// clampLimit applies the shared page bounds.
func clampLimit(limit int) int {
	switch {
	case limit <= 0:
		return persistence.DefaultPageLimit
	case limit > persistence.MaxPageLimit:
		return persistence.MaxPageLimit
	default:
		return limit
	}
}

// ---------------------------------------------------------------------------
// Small scanning helpers
// ---------------------------------------------------------------------------

// nullableString converts an empty string to NULL so a partial unique index does not treat two
// empty values as a conflict.
func nullableString(value string) any {
	if value == "" {
		return nil
	}
	return value
}

// jsonObjectOrEmpty normalises a stored JSON column, which the schema guarantees is valid.
func jsonObjectOrEmpty(raw string, fallback string) string {
	if strings.TrimSpace(raw) == "" {
		return fallback
	}
	return raw
}

// ensureKnown is a small assertion helper for enum columns read back from storage.
//
// The schema already constrains these values, so a mismatch means the file was edited outside
// FleetOps or the schema drifted. Either way it is an integrity problem, not a default.
func ensureKnown(known bool, kind, value string) error {
	if !known {
		return fmt.Errorf("%w: stored %s value %q is not declared in the contract", persistence.ErrCorrupt, kind, value)
	}
	return nil
}
