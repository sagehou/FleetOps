// Package persistence defines how FleetOps stores and retrieves Control Plane state.
//
// # Position in the layering
//
//	REST / MCP / CLI / Web adapters
//	        |
//	        v
//	internal/app  (application services: authorization and business rules)
//	        |
//	        v
//	internal/persistence  (this package: storage contract, no SQL)
//	        |
//	        v
//	internal/persistence/sqlitestore  (SQLite implementation)
//
// The contract is deliberately free of SQL, of *sql.DB and of driver types. That is what lets a
// test substitute an in-memory fake, and what keeps the SQLite-specific pragma and connection
// policy in exactly one implementation package (internal/storage/sqliteconn).
//
// # Aggregates and transactions
//
// Storage is exposed per aggregate because that is how the application services are shaped, and
// because "one repository per aggregate" keeps foreign keys meaningful. Cross-aggregate
// consistency is expressed with Store.WriteTx, which hands the callback a Repositories view bound
// to the same transaction. A caller that needs to persist a task and its audit record together
// must use WriteTx; the repositories themselves do not open nested transactions.
//
// # Record types
//
// Repository methods speak in domain types (domain.Node, domain.AuditEvent, ...) rather than
// hand-rolled row structs, so a schema change cannot quietly change a business rule. Where the
// domain value and the row differ (a private lifecycle field, for example) the repository maps
// both ways and rejects an undeclared stored value instead of coercing it.
package persistence

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/audit"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Storage errors. Every method documents which of these it can return; adapters map them onto
// the stable API error codes (`not_found`, `conflict`, ...) without importing a SQL error.
var (
	// ErrNotFound reports that the addressed row does not exist.
	ErrNotFound = errors.New("record not found")
	// ErrAmbiguousIdentity reports more than one account matching a login identity. Email is not
	// guaranteed unique in legacy data, so login refuses to guess instead of taking the first row.
	ErrAmbiguousIdentity = errors.New("login identity is ambiguous")
	// ErrConflict reports a uniqueness or foreign-key rule violation, or an append-only
	// invariant violation.
	ErrConflict = errors.New("record conflicts with existing state")
	// ErrInvalidRecord reports a value the persistence layer refuses to store: an undeclared
	// enum value, a missing identifier, a failed domain validation.
	ErrInvalidRecord = errors.New("record is not storable")
	// ErrBusy reports that the database stayed locked for the whole bounded retry budget.
	ErrBusy = errors.New("database is busy")
	// ErrDiskFull reports that storage could not grow.
	ErrDiskFull = errors.New("database is out of disk space")
	// ErrCorrupt reports an unreadable or internally inconsistent database file.
	ErrCorrupt = errors.New("database is corrupt")
	// ErrClosed reports use of a store after Close.
	ErrClosed = errors.New("store is closed")
	// ErrSchemaTooNew reports a database written by a newer FleetOps build. It is a hard stop:
	// an older binary must never migrate or open a newer schema.
	ErrSchemaTooNew = errors.New("database schema is newer than this build")
	// ErrMigrationFailed reports a migration that did not apply.
	ErrMigrationFailed = errors.New("migration failed")
	// ErrMigrationDiverged reports an edited or missing migration that was already applied.
	ErrMigrationDiverged = errors.New("applied migration history diverged from the repository")
	// ErrBackupFailed reports a backup that could not be produced or verified.
	ErrBackupFailed = errors.New("backup failed")
	// ErrRestoreVerificationFailed reports a backup that did not restore to a consistent database.
	ErrRestoreVerificationFailed = errors.New("restore verification failed")
	// ErrRestoreWorkspaceNotOwned reports a restore workspace containing entries this tool did not
	// create. The verification refuses to clear it; the snapshot itself is not necessarily bad.
	ErrRestoreWorkspaceNotOwned = errors.New("restore workspace is not owned by this tool")
	// ErrEmptyPage reports a list request whose cursor cannot be read.
	ErrEmptyPage = errors.New("pagination cursor is invalid")
)

// Repositories is the aggregate-scoped view of storage.
//
// The same interface is returned from Store and from a Store.WriteTx callback. In the second
// case every method runs inside one transaction, so a caller cannot accidentally leave half of an
// update committed.
type Repositories interface {
	Users() UserRepository
	Profiles() ProfileRepository
	NodeGroups() NodeGroupRepository
	Nodes() NodeRepository
	Agents() AgentRepository
	Enrollments() EnrollmentRepository
	Telemetry() TelemetryRepository
	// Discovery is the additive surface owned by Issue #17. It stores the human decision
	// about a discovered Compose project separately from the observed resources, so a newer
	// observation can never overwrite an operator's choice.
	Discovery() DiscoveryRepository
	// Drift is the current configuration-drift projection owned by Issue #22. History stays in
	// the events table; this repository answers "what is different right now" under the caller's
	// scope.
	Drift() DriftRepository
	// Logs is the additive surface owned by Issue #19. It stores only the registered file
	// sources; log content is never persisted.
	Logs() LogRepository
	Policies() PolicyRepository
	Notifications() NotificationRepository
	// Healthchecks is the additive surface owned by Issue #27. It stores node/task-type bindings
	// and the durable check-in queue. It deliberately has no credential column: the API key is
	// read from a Secret file by the adapter.
	Healthchecks() HealthcheckRepository
	// Auth is the additive authentication surface owned by Issue #8. It is separate from
	// Users(): that repository is a plain account directory and deliberately has no credential
	// column, while this one holds credentials, factors, sessions and OIDC bindings.
	Auth() AuthRepository
	// RBAC is the additive authorization surface owned by Issue #31. It adds custom roles,
	// account role bindings and the explicit Agent permission/scope snapshots without changing
	// the Issue #8 role and scope tables.
	RBAC() RBACRepository
	// Credentials stores MCP Agent credentials, static tokens and OAuth client records. It
	// never stores a plaintext value: every secret row is a SHA-256 digest.
	Credentials() CredentialRepository
	// MCPClientConfigs stores the operator-side MCP client configuration records owned by
	// Issue #39. It stores metadata only: the generated entry is rendered on read and the
	// credential stays in the operator's keystore.
	MCPClientConfigs() MCPClientConfigRepository
	// Audit is the append-only audit chain and its signed checkpoints. Every module
	// records through this repository or the AuditService; there is no second writer.
	Audit() AuditRepository
	// Tasks is the additive surface owned by Issue #20: the durable task state machine, its
	// leases and attempts and the cancellation ledger. The `tasks` table has
	// existed since 0001; this repository is what makes it the queue's source of truth instead
	// of an in-memory list.
	Tasks() TaskRepository
	// ResourceGraph is the additive surface owned by Issue #40: typed directed edges with
	// provenance, same-priority conflict candidates and resource tombstones. Inventory
	// ingestion writes edges through this repository in the snapshot transaction; graph reads
	// and administrator adjudication use it directly.
	ResourceGraph() ResourceGraphRepository
	// Plans is the additive surface owned by Issue #25: immutable Dry Run plans, their approval
	// rows and the approval lifecycle. It shares the tasks aggregate because a plan exists to be
	// approved and bound to exactly one execution task.
	Plans() PlanRepository
	// Packages is the additive surface owned by Issue #24: the current package-update
	// projection the Control Plane builds from the accepted event stream.
	Packages() PackageRepository
	// Watchtower is the additive surface owned by Issue #23: the current Watchtower
	// availability and instance projection plus the append-only update correlation rows. It
	// owns no resource kind, so it never participates in resource tombstoning.
	Watchtower() WatchtowerRepository
	// Evidence is the frozen-snapshot surface owned by Issue #44. It is create-and-read only:
	// a frozen snapshot has no update or delete path, and the schema refuses one directly.
	Evidence() EvidenceRepository
	// EvidenceRedaction is the additive surface owned by Issue #45: two-stage redaction runs,
	// attachment decisions and quarantine. It is create-and-read only as well; a false-positive
	// release is an appended row, never an edit.
	EvidenceRedaction() EvidenceRedactionRepository
	// Exports is the durable export-job surface owned by Issue #47: the queue, the lease and
	// attempt ledger, the package metadata that survives cleanup, and the cleanup queue. It is
	// additive; the frozen `exports` table is extended by migration 0034 rather than duplicated.
	Exports() ExportRepository
	// ExportAuthorizations is the additive surface owned by Issue #48: the durable MCP export
	// preauthorizations. It stores no package and no export job; #47 owns those.
	ExportAuthorizations() ExportAuthorizationRepository
	// Maintenance is the bounded retention surface owned by Issue #28. It is separate from
	// every aggregate repository because retention is the only path allowed to bulk-delete
	// another module's history, and a single reviewable interface is easier to audit than a
	// delete method on each feature repository.
	Maintenance() MaintenanceRepository
	// DisasterRecovery is the additive surface owned by Issue #51: application-consistent batch
	// members, shadow restore drills and checkpointed recovery workflow runs. It stores metadata
	// only; the snapshot and state files remain outside the live database.
	DisasterRecovery() DisasterRecoveryRepository
	// ComposeConfig is the additive surface owned by Issue #55: safe Compose snapshots and
	// immutable dry-run restore plans. It has no file-body column.
	ComposeConfig() ComposeConfigRepository
	// SystemdAdmin is the additive surface owned by Issue #54: the operator's unit management
	// decision and the exact content of an approved drop-in revision. It is separate from the
	// resource inventory because a decision must survive every later observation.
	SystemdAdmin() SystemdAdminRepository
	// Skills is the additive instance-level Skill surface owned by Issue #38. It stores
	// declarative declarations, immutable revisions and per-target installation locks.
	Skills() SkillRepository
}

// AuditEventFilter is a declared audit list filter.
type AuditEventFilter struct {
	Action  *string
	Outcome *domain.AuditOutcome
	TaskID  *domain.TaskID
	From    *domain.Timestamp
	To      *domain.Timestamp
}

// AuditEventPage is one page of audit events.
type AuditEventPage struct {
	Items      []domain.AuditEvent
	NextCursor string
	HasMore    bool
}

// AuditHead is the committed chain head plus the legacy cutover.
//
// HeadSequence is zero only for a database that has never chained an event. Legacy
// records at or below LegacyThroughSequence are preserved but were written before the
// canonical v2 encoding.
type AuditHead struct {
	NextSequence          int64
	HeadSequence          int64
	HeadHash              string
	LegacyThroughSequence int64
	LegacyHeadHash        string
	// FirstRecordedAt is the collection time of the oldest retained event. It anchors the
	// interval trigger before the first checkpoint exists; zero means no retained event.
	FirstRecordedAt domain.Timestamp
}

// AuditRepository stores the append-only audit chain, signed checkpoints, anchor
// receipts and explainable retention segments.
type AuditRepository interface {
	// AppendAuditEvent assigns the next sequence and chain hash inside the caller's
	// write transaction. The caller must run it in Store.WriteTx with the state change it
	// describes, so an audit record cannot exist without its business change.
	AppendAuditEvent(ctx context.Context, event domain.AuditEvent) (domain.AuditEvent, error)
	// GetAuditEvent returns one retained event by sequence.
	GetAuditEvent(ctx context.Context, sequence int64) (domain.AuditEvent, error)
	// ListAuditEvents returns a cursor page. The cursor is the last sequence.
	ListAuditEvents(ctx context.Context, filter AuditEventFilter, page Page) (AuditEventPage, error)
	// AuditRecords returns raw retained records in ascending sequence order. Raw strings
	// are returned so a verifier can recompute the hash over exactly the stored bytes.
	AuditRecords(ctx context.Context, fromSequence int64, limit int) ([]audit.Record, error)
	// AuditHead returns the committed head and the legacy cutover.
	AuditHead(ctx context.Context) (AuditHead, error)

	// LatestCheckpoint returns the newest signed checkpoint, including anchor receipts.
	LatestCheckpoint(ctx context.Context) (domain.AuditCheckpoint, error)
	// GetCheckpoint returns one checkpoint by id.
	GetCheckpoint(ctx context.Context, id string) (domain.AuditCheckpoint, error)
	// ListCheckpoints returns signed checkpoints ordered by sequence ascending.
	ListCheckpoints(ctx context.Context, afterSequence int64, limit int) ([]domain.AuditCheckpoint, error)
	// InsertCheckpoint persists one signed checkpoint. Checkpoints are immutable.
	InsertCheckpoint(ctx context.Context, checkpoint domain.AuditCheckpoint) error

	// SaveAnchor inserts or updates the receipt for one checkpoint and anchor name.
	SaveAnchor(ctx context.Context, receipt domain.AuditAnchorReceipt) error
	// ListAnchors returns every anchor receipt for a checkpoint.
	ListAnchors(ctx context.Context, checkpointID string) ([]domain.AuditAnchorReceipt, error)

	// InsertRetentionSegment records an explainable removed prefix. It must be written
	// before DeleteAuditRange in the same transaction; the delete trigger requires it.
	InsertRetentionSegment(ctx context.Context, segment domain.AuditRetentionSegment) error
	// ListRetentionSegments returns segments ordered by last deleted sequence.
	ListRetentionSegments(ctx context.Context) ([]domain.AuditRetentionSegment, error)
	// DeleteAuditRange removes a complete checkpointed segment. The schema accepts the
	// delete only while a matching retention segment exists.
	DeleteAuditRange(ctx context.Context, firstSequence, lastSequence int64) (int64, error)
}

// Repositories this package deliberately does not declare yet.
//
// Issue #4 owns the base schema and the persistence *interfaces*, not every aggregate's storage.
// AGENTS.md and docs/PARALLEL-WORK.md assign those explicitly, and declaring a repository before its
// owner has decided the access pattern would either pre-empt that design or leave a stub that
// returns "not implemented" for a table that is already in the schema.
//
// The tables for most of them exist in migration 0001, so the owning Issue adds only a repository
// against a schema that is already reviewed and tested:
//
//	Table group                      Owning Issue
//	metric_batches, metric_samples,
//	event_batches, events,
//	inventory_snapshots, resources   #10 (ingestion), #40/#41 (resource graph)
//	notification_*                   #15 (notification delivery, migration 0005)
//	collection_policies,
//	collection_policy_revisions      #11
//	exports, export_manifests        #46-#49 (evidence snapshots landed with #44)
//
// Task storage is no longer in this deferred list: Issue #20 added TaskRepository and migration
// 0014. Audit storage is no longer in it either: Issue #33 added AuditRepository and migration
// 0009. Plan and approval storage is also implemented: Issue #25 added PlanRepository, and the
// schema still enforces plan content immutability and append-only audit records.

// Store is the complete persistence surface of the Control Plane.
//
// The application services hold one Store for the process lifetime and never see a database
// handle. Maintenance operations (Migrate, Backup, VerifyRestore, Checkpoint) live here because
// they are properties of the storage engine, not of any aggregate.
type Store interface {
	Repositories

	// Repositories returns an aggregate view that is not bound to a transaction. Callers that
	// need several reads to authorize one request use it for stable service-level checks; a
	// caller that changes state still uses WriteTx.
	Repositories() Repositories

	// Migrate applies every pending migration in order, taking a backup first when the database
	// already holds a schema. It is safe to call on every start: an up-to-date database is a
	// no-op that still verifies applied checksums.
	Migrate(ctx context.Context) (MigrationResult, error)

	// SchemaVersion reports the applied schema version and the highest version this build knows.
	SchemaVersion(ctx context.Context) (applied int64, latest int64, err error)

	// Backup writes one consistent snapshot to destination and verifies it. The destination must
	// not exist; its parent directory is created with mode 0700.
	Backup(ctx context.Context, request BackupRequest) (BackupResult, error)

	// VerifyRestore restores a snapshot into an isolated directory, checks integrity, foreign
	// keys, schema version and row counts, and reports the result. The live database is never
	// touched, so this is safe to run on a scheduled basis.
	VerifyRestore(ctx context.Context, request RestoreRequest) (RestoreResult, error)

	// Checkpoint runs a WAL checkpoint. TRUNCATE is used at shutdown and before an offline copy.
	Checkpoint(ctx context.Context, mode CheckpointMode) (CheckpointResult, error)

	// Size reports the database, WAL and shared-memory footprint plus SQLite's page counters.
	Size(ctx context.Context) (DatabaseSize, error)

	// IntegrityCheck runs SQLite's integrity_check and foreign_key_check and reports the
	// duration. It is read-only and safe to run on a live database.
	IntegrityCheck(ctx context.Context) (IntegrityResult, error)

	// Vacuum rewrites the database to reclaim free pages. It takes the writer for the whole
	// operation, needs free disk space for a second copy and is operator-triggered rather than
	// scheduled. Callers must not run it concurrently with a backup of the same file.
	Vacuum(ctx context.Context) (VacuumResult, error)

	// Health reports storage health without exposing file paths or SQL detail.
	Health(ctx context.Context) (Health, error)

	// WriteTx runs fn inside one write transaction. fn may be replayed when another process held
	// the write lock, so it must be a pure function of its inputs.
	WriteTx(ctx context.Context, fn func(ctx context.Context, repos Repositories) error) error

	// ReadTx runs fn inside one read transaction, giving a consistent multi-query snapshot.
	ReadTx(ctx context.Context, fn func(ctx context.Context, repos Repositories) error) error

	// Close checkpoints the WAL and closes the pools. It is idempotent.
	Close() error
}

// CheckpointMode mirrors the four documented SQLite checkpoint modes.
type CheckpointMode string

// Checkpoint modes. The names are the SQLite keywords; nothing here is localized.
const (
	CheckpointPassive  CheckpointMode = "PASSIVE"
	CheckpointFull     CheckpointMode = "FULL"
	CheckpointRestart  CheckpointMode = "RESTART"
	CheckpointTruncate CheckpointMode = "TRUNCATE"
)

// CheckpointResult describes one WAL checkpoint.
type CheckpointResult struct {
	Mode              CheckpointMode
	Busy              int
	LogFrames         int
	CheckpointedFrame int
}

// MigrationResult describes one Migrate call.
type MigrationResult struct {
	// Applied lists the versions this call applied, in order. Empty means up to date.
	Applied []int64
	// From and To are the schema versions before and after.
	From int64
	To   int64
	// Latest is the newest version this build embeds.
	Latest int64
	// BackupPath is the pre-migration snapshot taken before a non-empty database was upgraded.
	BackupPath string
	// NoOp reports that nothing had to be applied.
	NoOp bool
}

// BackupRequest selects what to snapshot.
type BackupRequest struct {
	// Destination is the file to write. It must not exist.
	Destination string
	// Reason is recorded in the result so a later restore can explain why the snapshot exists.
	Reason string
	// SkipVerification is only for a caller that verifies the snapshot separately. The zero value
	// verifies, which is what every production path uses.
	SkipVerification bool
}

// BackupResult describes one verified snapshot.
type BackupResult struct {
	Path          string
	Reason        string
	SHA256        string
	SizeBytes     int64
	SchemaVersion int64
	SQLiteVersion string
	Tables        int
	DurationMS    int64
	Verified      bool
}

// RestoreRequest selects a snapshot to verify.
type RestoreRequest struct {
	// BackupPath is the snapshot to restore.
	BackupPath string
	// Workspace is an empty or non-existent directory the snapshot is restored into. It is
	// removed before use, so a caller must pass a directory it owns.
	Workspace string
	// ApplyMigrations runs pending migrations against the restored copy before checking, proving
	// the snapshot is forward compatible.
	ApplyMigrations bool
}

// RestoreResult reports a verified restore.
type RestoreResult struct {
	BackupPath    string
	WorkspacePath string
	SHA256        string
	SizeBytes     int64
	SchemaVersion int64
	Tables        int
	Indexes       int
	ForeignKeys   int
	Rows          map[string]int64
	Migrated      bool
	DurationMS    int64
}

// Health is the storage health the readiness probe reports.
type Health struct {
	// State is ok when the schema is current and the file passes a cheap check.
	State domain.HealthState
	// SchemaVersion and LatestVersion describe migration state.
	SchemaVersion int64
	LatestVersion int64
	// JournalMode is the effective journal mode, reported so an operator can see that WAL is on.
	JournalMode string
	// WALSizeBytes is the current write-ahead log size.
	WALSizeBytes int64
	// BusyRetries and BusyFailures make lock contention observable.
	BusyRetries  uint64
	BusyFailures uint64
	// LastErrorCode is a stable code, never a formatted message.
	LastErrorCode string
}

// UserRepository stores the minimal account directory the rest of the schema references.
//
// Issue #8 owns authentication: passwords, MFA factors, sessions and OIDC bindings live in its own
// tables and are deliberately absent here. What #4 needs from this repository is a row a foreign
// key can point at, so an Agent's owning user, an audit actor and a policy author all resolve.
//
// Every method here is a plain directory operation. None of them authenticates, authorizes or
// issues a session, and there is no credential column to write even by accident.
type UserRepository interface {
	// CreateUser inserts an account row. A duplicate id or username fails with ErrConflict.
	CreateUser(ctx context.Context, account UserAccount) error
	// GetUser returns one account row.
	GetUser(ctx context.Context, id domain.UserID) (UserAccount, error)
	// GetUserByUsername resolves a login name case-insensitively.
	GetUserByUsername(ctx context.Context, username string) (UserAccount, error)
	// GetUserByEmail resolves an email case-insensitively. More than one match returns
	// ErrAmbiguousIdentity; login must not pick one.
	GetUserByEmail(ctx context.Context, email string) (UserAccount, error)
	// ListUsers returns every account, ordered by username.
	ListUsers(ctx context.Context) ([]UserAccount, error)
	// UpdateUserStatus changes only the lifecycle state of an account.
	UpdateUserStatus(ctx context.Context, id domain.UserID, status UserStatus) error
}

// UserStatus is the account lifecycle state stored in the users table.
//
// It is a plain string alias rather than a contract enum because the API contract does not expose
// account lifecycle yet; Issue #8 will publish it and this type becomes the generated alias. The
// values are a closed set and the column has a CHECK constraint, so a typo fails at the boundary.
type UserStatus string

// Declared account states.
const (
	UserStatusActive   UserStatus = "active"
	UserStatusDisabled UserStatus = "disabled"
	UserStatusDeleted  UserStatus = "deleted"
)

// UserAccount is the account directory row.
//
// DisplayName is untrusted operator input and is never used for authorization. Email is optional
// and is not an identity: Issue #8 binds OIDC by issuer plus subject, never by email.
type UserAccount struct {
	ID          domain.UserID
	Username    string
	DisplayName string
	Email       string
	Status      UserStatus
	CreatedAt   domain.Timestamp
	UpdatedAt   domain.Timestamp
}

// ProfileRepository stores account-scoped rendering preferences.
//
// Identity columns (username, email, roles, MFA state) belong to Issue #8 and are deliberately
// absent: a preference update must never be able to rewrite credential state, and this interface
// makes that structural.
type ProfileRepository interface {
	// GetPreferences returns the stored preferences for a user. A missing row returns the
	// documented defaults rather than ErrNotFound, because a user who never opened the settings
	// page has not chosen anything and `auto` is the honest answer.
	GetPreferences(ctx context.Context, userID domain.UserID) (domain.ProfilePreferences, error)
	// SavePreferences validates and stores both preferences.
	//
	// An unsupported locale is rejected with ErrInvalidRecord and the stored row is unchanged: a
	// silent replacement would hide a missing catalog entry.
	SavePreferences(ctx context.Context, userID domain.UserID, preferences domain.ProfilePreferences) (domain.ProfilePreferences, error)
	// UpdatePreferences applies a partial patch, leaving omitted fields untouched.
	UpdatePreferences(ctx context.Context, userID domain.UserID, patch domain.PreferencePatch, now domain.Timestamp) (domain.ProfilePreferences, error)
	// ListProfiles returns stored preference rows for export and support tooling.
	ListProfiles(ctx context.Context) ([]StoredProfilePreferences, error)
	// DeletePreferences removes a row. Account deletion owns the call; it is asynchronous there.
	DeletePreferences(ctx context.Context, userID domain.UserID) error
}

// StoredProfilePreferences is one persisted preference row with its owner.
type StoredProfilePreferences struct {
	UserID      domain.UserID
	Preferences domain.ProfilePreferences
}

// NodeGroupRepository stores node grouping.
type NodeGroupRepository interface {
	GetNodeGroup(ctx context.Context, id domain.NodeGroupID) (domain.NodeGroup, error)
	ListNodeGroups(ctx context.Context, filter NodeGroupFilter, page Page) (NodeGroupPage, error)
	CreateNodeGroup(ctx context.Context, group domain.NodeGroup) error
	UpdateNodeGroup(ctx context.Context, group domain.NodeGroup) error
	// CountMembers reports how many nodes reference the group.
	CountMembers(ctx context.Context, id domain.NodeGroupID) (int, error)
	// ListDescendantGroupIDs returns the group and every descendant, root first. It is the
	// expansion a parent-group resource grant needs before nested group authorization can be
	// evaluated without widening the caller's scope.
	ListDescendantGroupIDs(ctx context.Context, id domain.NodeGroupID) ([]domain.NodeGroupID, error)
}

// NodeGroupFilter is a declared filter, not a query language.
type NodeGroupFilter struct {
	// Scoped applies the caller's expanded group grants before pagination.
	// A nonempty allowlist also implies Scoped. Only instance scope overrides it.
	Scoped          bool
	Unrestricted    bool
	AllowedGroupIDs []domain.NodeGroupID
	Statuses        []domain.NodeGroupStatus
	Query           string
}

// NodeGroupPage is one page of groups.
type NodeGroupPage struct {
	Items      []domain.NodeGroup
	NextCursor string
	HasMore    bool
}

// NodeRepository stores nodes and their reported state.
type NodeRepository interface {
	GetNode(ctx context.Context, id domain.NodeID) (domain.Node, error)
	ListNodes(ctx context.Context, filter NodeFilter, page Page) (NodePage, error)
	// CreateNode inserts a node in its constructed lifecycle state.
	CreateNode(ctx context.Context, node domain.Node) error
	// UpdateNode persists mutable metadata only. The lifecycle is written by UpdateNodeStatus so
	// a metadata update can never move a node through the state machine.
	UpdateNode(ctx context.Context, node domain.Node) error
	// UpdateNodeStatus persists a lifecycle transition produced by the domain state machine.
	UpdateNodeStatus(ctx context.Context, node domain.Node) error
	// CountNodesByStatus reports the number of nodes in each state.
	CountNodesByStatus(ctx context.Context) (map[domain.NodeStatus]int, error)
	// FindNodeCreateIdempotency returns the original node id and request hash for a
	// create replay. A missing row returns ErrNotFound.
	FindNodeCreateIdempotency(ctx context.Context, userID domain.UserID, key string) (NodeCreateIdempotency, error)
	// RecordNodeCreateIdempotency stores the create key in the same transaction as the node.
	RecordNodeCreateIdempotency(ctx context.Context, record NodeCreateIdempotency) error
}

// NodeCreateIdempotency is one recorded node-create request.
type NodeCreateIdempotency struct {
	UserID      domain.UserID
	Key         string
	RequestHash string
	NodeID      domain.NodeID
	CreatedAt   domain.Timestamp
}

// NodeFilter is the declared node list filter.
type NodeFilter struct {
	Statuses    []domain.NodeStatus
	NodeGroupID *domain.NodeGroupID
	Query       string
	// Unrestricted is true only for an instance-scoped caller. The remaining scope fields are
	// the effective authorization set and are applied in SQL before the page is cut, so a list
	// cannot leak a page boundary from rows the caller may not see.
	Scoped          bool
	Unrestricted    bool
	AllowedNodeIDs  []domain.NodeID
	AllowedGroupIDs []domain.NodeGroupID
}

// NodePage is one page of nodes.
type NodePage struct {
	Items      []domain.Node
	NextCursor string
	HasMore    bool
}

// AgentRepository stores Agent identities and their granted capabilities.
type AgentRepository interface {
	GetAgentIdentity(ctx context.Context, id domain.AgentIdentityID) (domain.AgentIdentity, error)
	ListAgentIdentities(ctx context.Context, filter AgentFilter, page Page) (AgentIdentityPage, error)
	// CreateAgentIdentity inserts an identity and its capability grants in one transaction.
	// owningUserID is an explicit parameter rather than part of the identity: it is the
	// authorization ceiling binding, not a property of the device, and a create without it must
	// fail to compile rather than reach the database with an empty value.
	CreateAgentIdentity(ctx context.Context, identity domain.AgentIdentity, owningUserID domain.UserID) error
	UpdateAgentIdentity(ctx context.Context, identity domain.AgentIdentity) error
	// SetAgentCapabilities replaces the identity's capability grants atomically. The caller has
	// already authorized the change and applied the owning user's ceiling; this method owns only
	// the durable replacement, so there is no window where the identity has no capability row.
	SetAgentCapabilities(ctx context.Context, id domain.AgentIdentityID, capabilities []domain.AgentCapability, grantedBy domain.UserID, now domain.Timestamp) error
	// CountAgentIdentitiesByStatus reports identity counts per lifecycle state.
	CountAgentIdentitiesByStatus(ctx context.Context) (map[domain.AgentIdentityStatus]int, error)
	// HasActiveAgentForNode reports whether a node already has an identity that is not
	// revoked. Re-enrollment creates a new identity only after the previous one is revoked.
	HasActiveAgentForNode(ctx context.Context, nodeID domain.NodeID) (bool, error)
	// RevokeAgentKeys marks every key of an identity that is not already revoked as revoked.
	// It is called in the same transaction as the identity revocation so a superseded key in
	// its rotation overlap window cannot keep verifying signatures after revocation.
	RevokeAgentKeys(ctx context.Context, id domain.AgentIdentityID, now domain.Timestamp) error
	// RevokeAgentsForOwner immediately revokes every non-revoked identity owned by the account
	// and every still-active key. It is the system action for account deactivation: re-enabling
	// the account later does not restore these identities, so an administrator must reauthorize.
	RevokeAgentsForOwner(ctx context.Context, ownerID domain.UserID, reason string, now domain.Timestamp) (int, error)
	// ListAgentIdentityKeys returns the immutable public key history of one identity. The
	// verifier uses it to accept a superseded key only inside its overlap window.
	ListAgentIdentityKeys(ctx context.Context, id domain.AgentIdentityID) ([]domain.AgentIdentityKey, error)
	// RotateAgentIdentityKey atomically supersedes the expected active key, inserts the new
	// active key and advances the identity row. It fails with ErrConflict when another writer
	// already rotated the identity instead of silently keeping two active keys.
	RotateAgentIdentityKey(ctx context.Context, id domain.AgentIdentityID, expectedFingerprint string,
		newKey domain.AgentIdentityKey, overlapUntil domain.Timestamp) error
	// ConsumeAuthorizationNonce records one signed-authorization nonce for an Agent. It
	// returns false when the nonce was already recorded and not yet expired, which is the
	// durable replay check shared by every Control Plane request handler.
	ConsumeAuthorizationNonce(ctx context.Context, id domain.AgentIdentityID, nonce string,
		now, expiresAt domain.Timestamp) (bool, error)
	// GetAgentKeyRotation returns the accepted rotation for an Idempotency-Key, or
	// ErrNotFound when the key has not been used.
	GetAgentKeyRotation(ctx context.Context, id domain.AgentIdentityID, idempotencyKey string) (domain.AgentKeyRotation, error)
	// CreateAgentKeyRotation records the accepted rotation in the same transaction as the key
	// change. A duplicate (agent, idempotency key) is a conflict.
	CreateAgentKeyRotation(ctx context.Context, rotation domain.AgentKeyRotation) error
}

// AgentFilter is the declared Agent list filter.
type AgentFilter struct {
	Statuses []domain.AgentIdentityStatus
	NodeID   *domain.NodeID
	// Scoped marks the authorization set as authoritative. An unscoped filter is the storage
	// layer's internal "no caller scope" query; the application service always sets Scoped.
	Scoped          bool
	Unrestricted    bool
	AllowedNodeIDs  []domain.NodeID
	AllowedGroupIDs []domain.NodeGroupID
}

// AgentIdentityPage is one page of Agent identities.
type AgentIdentityPage struct {
	Items      []domain.AgentIdentity
	NextCursor string
	HasMore    bool
}

// EnrollmentRepository stores one-time bootstrap records. Only token hashes are stored.
type EnrollmentRepository interface {
	GetEnrollment(ctx context.Context, id domain.EnrollmentID) (domain.Enrollment, error)
	CreateEnrollment(ctx context.Context, enrollment domain.Enrollment, tokenHash string) error
	// ConsumeEnrollment atomically moves an issued enrollment to consumed and returns it. A
	// replay, an expired token or a revoked token fails with ErrConflict instead of succeeding
	// twice, which is what makes the bootstrap single-use under concurrent delivery.
	ConsumeEnrollment(ctx context.Context, id domain.EnrollmentID, agentID domain.AgentIdentityID, now domain.Timestamp) (domain.Enrollment, error)
	// FindEnrollmentByTokenHash resolves the hash presented by an Agent.
	FindEnrollmentByTokenHash(ctx context.Context, tokenHash string) (domain.Enrollment, error)
	// RevokeIssuedForNode revokes every still-issued enrollment for a node. Issuing a new
	// token calls it in the same transaction, so at most one token is usable per node.
	RevokeIssuedForNode(ctx context.Context, nodeID domain.NodeID) (int, error)
	// RevokeIssuedByCreator revokes every still-issued enrollment created by the account.
	// Account deactivation calls it so a token issued before the revocation cannot enroll a
	// new Agent under a disabled account.
	RevokeIssuedByCreator(ctx context.Context, userID domain.UserID) (int, error)
	// RevokeEnrollment atomically revokes one issued enrollment. A consumed, expired or
	// already-revoked record fails with ErrConflict.
	RevokeEnrollment(ctx context.Context, id domain.EnrollmentID) (domain.Enrollment, error)
	// ExpireEnrollment records that an issued record passed its expiry without being used.
	ExpireEnrollment(ctx context.Context, id domain.EnrollmentID, now domain.Timestamp) (domain.Enrollment, error)
	// FindEnrollmentByIdempotencyKey returns the record created with a caller's key.
	FindEnrollmentByIdempotencyKey(ctx context.Context, userID domain.UserID, key string) (domain.Enrollment, error)
}

// Page is the storage-level pagination input.
//
// The cursor is opaque to callers and implementation-defined; a caller passes back what it
// received. Limit is clamped by the implementation rather than trusted.
type Page struct {
	Cursor string
	Limit  int
	// Descending reverses the implementation's default order.
	Descending bool
}

// Pagination bounds shared by every list operation.
const (
	// DefaultPageLimit is used when a caller asks for no specific size.
	DefaultPageLimit = 50
	// MaxPageLimit caps a single page, matching the API contract.
	MaxPageLimit = 200
)
