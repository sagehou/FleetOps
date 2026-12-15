package persistence

import (
	"context"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ExportRepository stores durable evidence-export jobs (Issue #47).
//
// One row is one export: immutable identity and snapshot binding, the package metadata a reader
// keeps after cleanup, and the job lease that makes the queue crash-safe. The repository has no
// delete method. Cleanup removes bytes and marks the row; it never removes the evidence metadata.
//
// Transitions are compare-and-set on (status, attempt, lease owner), so a worker whose lease was
// replaced cannot write a stale result over a newer claim. Claims insert an attempt row in the
// same transaction as the lease, exactly like the Task Engine's attempt ledger.
type ExportRepository interface {
	// CreateExport inserts one admitted export and its scope index in one transaction.
	// A duplicate (creator, idempotency key) fails with ErrConflict.
	CreateExport(ctx context.Context, export domain.Export) error

	// GetExport returns one export by immutable id.
	GetExport(ctx context.Context, id domain.ExportID) (domain.Export, error)

	// GetExportByIdempotency returns the export bound to one creator key.
	GetExportByIdempotency(ctx context.Context, creatorKind domain.PrincipalKind,
		creatorID string, key string) (domain.Export, error)

	// ListExports returns one scope-filtered cursor page, newest first. The scope predicate is
	// applied before the page is cut, and PartiallyVisible counts rows the caller only partly
	// covers so the service can refuse instead of returning a silently short page.
	ListExports(ctx context.Context, filter ExportFilter, page Page) (ExportPage, error)

	// CountExportQuota reports the counters one admission decision needs.
	CountExportQuota(ctx context.Context, query ExportQuotaQuery) (ExportQuotaSnapshot, error)

	// ClaimNextExport leases one queued export. It returns found=false when no candidate is
	// eligible under the instance/user concurrency limits or the queue is empty. The claim stays
	// in status queued; an expired lease on a queued row simply returns it to the claimable set.
	ClaimNextExport(ctx context.Context, claim ExportClaim) (domain.Export, bool, error)

	// UpdateExport writes one transition only while the stored status, attempt and lease owner
	// still match. A mismatch is ErrConflict.
	UpdateExport(ctx context.Context, export domain.Export, expectedStatus domain.ExportStatus,
		expectedAttempt int, expectedLeaseOwner string, now domain.Timestamp) error

	// ListExpiredLeases returns jobs whose worker lease lapsed.
	ListExpiredLeases(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Export, error)

	// ListDueExpiredExports returns ready packages past their lifetime and released holds whose
	// lifetime elapsed while the package stayed `held`.
	ListDueExpiredExports(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Export, error)

	// UpdateExportHold writes the hold guard and its review clock with a compare-and-set on the
	// status, the previous hold flag and the previous review instant. A package whose artifact
	// was already removed, or whose logical deletion landed first, is refused with ErrConflict.
	// It writes no other job field, so a hold cannot overwrite a concurrent claim or cancellation.
	UpdateExportHold(ctx context.Context, export domain.Export, expectedStatus domain.ExportStatus,
		expectedHoldActive bool, expectedNextReview *domain.Timestamp, requireArtifact bool,
		now domain.Timestamp) error

	// ListDueHoldReviews returns active holds whose review instant is due and whose current
	// cycle has not been reminded yet.
	ListDueHoldReviews(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Export, error)

	// MarkExportHoldReminded records one sent reminder with a compare-and-set on the review
	// instant, so two overlapping sweeps cannot both record the same reminder.
	MarkExportHoldReminded(ctx context.Context, id domain.ExportID,
		expectedNextReview domain.Timestamp, now domain.Timestamp) error

	// FinishExportAttempt records the outcome of one attempt row.
	FinishExportAttempt(ctx context.Context, id domain.ExportID, attempt int,
		outcome string, errorCode string, now domain.Timestamp) error

	// CreateExportManifest stores the immutable manifest of a sealed package.
	CreateExportManifest(ctx context.Context, manifest domain.EvidenceManifest) error

	// GetExportManifest returns the manifest after the artifact was cleaned up.
	GetExportManifest(ctx context.Context, id domain.ExportID) (domain.EvidenceManifest, error)

	// RecordExportDownload appends one authorized download record and advances the counters on
	// the export row in the same transaction.
	RecordExportDownload(ctx context.Context, record ExportDownloadRecord) error

	// EnqueueExportCleanup inserts a durable cleanup job. A repeated request for the same
	// (export, kind) is idempotent.
	EnqueueExportCleanup(ctx context.Context, job ExportCleanupJob) error

	// ClaimExportCleanup leases due cleanup jobs for one worker.
	ClaimExportCleanup(ctx context.Context, workerID string, now domain.Timestamp,
		lease time.Duration, limit int) ([]ExportCleanupJob, error)

	// CompleteExportCleanup marks one cleanup job done.
	CompleteExportCleanup(ctx context.Context, id string, now domain.Timestamp) error

	// FailExportCleanup records a retryable failure or the terminal outcome. A real deletion
	// failure consumes one bounded attempt.
	FailExportCleanup(ctx context.Context, id string, code string, next domain.Timestamp,
		terminal bool, now domain.Timestamp) error

	// DeferExportCleanup returns a claimed job to the queue without consuming an attempt. It is
	// used when the artifact must not be removed yet (an active Legal Hold, or a package whose
	// lifetime has not elapsed); a long hold must not exhaust the deletion retry budget.
	DeferExportCleanup(ctx context.Context, id string, code string, next domain.Timestamp,
		now domain.Timestamp) error

	// ListExportCleanup returns one cursor page of cleanup jobs.
	ListExportCleanup(ctx context.Context, filter ExportCleanupFilter, page Page) (ExportCleanupPage, error)

	// ListLiveArtifactKeys returns every storage key whose bytes are still protected. The orphan
	// scan deletes only files outside this set.
	ListLiveArtifactKeys(ctx context.Context) ([]string, error)
}

// ExportFilter narrows an export list.
//
// Scoped, Unrestricted and the Allowed fields have the same fail-closed meaning as every other
// repository filter: a scoped filter with no grant matches nothing rather than everything.
type ExportFilter struct {
	Statuses  []domain.ExportStatus
	TaskID    *domain.TaskID
	LegalHold *bool
	From      *domain.Timestamp
	To        *domain.Timestamp

	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// ExportPage is one cursor page of exports.
type ExportPage struct {
	Items            []domain.Export
	NextCursor       string
	HasMore          bool
	PartiallyVisible int
}

// ExportQuotaQuery identifies the creator and day whose counters are needed.
type ExportQuotaQuery struct {
	CreatorKind domain.PrincipalKind
	CreatorID   string
	DayStart    domain.Timestamp
	Now         domain.Timestamp
}

// ExportQuotaSnapshot is one creator's counters plus the instance-wide totals.
type ExportQuotaSnapshot struct {
	UserActive        int
	InstanceActive    int
	UserQueued        int
	InstanceQueued    int
	UserCreatedToday  int
	UserReservedBytes int64
	InstanceReserved  int64
}

// ExportClaim is one worker claim request.
type ExportClaim struct {
	WorkerID          string
	Now               domain.Timestamp
	LeaseExpiresAt    domain.Timestamp
	MaxInstanceActive int
	MaxUserActive     int
}

// ExportDownloadRecord is one authorized delivery attempt.
//
// The range is recorded as the bounds the caller asked for, not as the bytes served; no package
// content is ever stored here.
type ExportDownloadRecord struct {
	ID                string
	ExportID          domain.ExportID
	RequestedBy       domain.Principal
	RequestingAgentID *domain.AgentIdentityID
	RequestedAt       domain.Timestamp
	RangeStart        *int64
	RangeEnd          *int64
	Status            string
	ErrorCode         string
	SHA256            string
}

// Export cleanup job kinds.
const (
	ExportCleanupArtifact = "artifact"
	ExportCleanupStaging  = "staging"
)

// Export cleanup job states.
const (
	ExportCleanupPending = "pending"
	ExportCleanupRunning = "running"
	ExportCleanupDone    = "done"
	ExportCleanupFailed  = "failed"
)

// ExportCleanupJob is one durable cleanup entry.
type ExportCleanupJob struct {
	ID             string
	ExportID       domain.ExportID
	Kind           string
	State          string
	Attempts       int
	NextAttemptAt  domain.Timestamp
	LeaseOwner     string
	LeaseExpiresAt *domain.Timestamp
	LastErrorCode  string
	CreatedAt      domain.Timestamp
	UpdatedAt      domain.Timestamp
	CompletedAt    *domain.Timestamp
}

// ExportCleanupFilter narrows a cleanup list.
type ExportCleanupFilter struct {
	State    *string
	ExportID *domain.ExportID
}

// ExportCleanupPage is one cursor page of cleanup jobs.
type ExportCleanupPage struct {
	Items      []ExportCleanupJob
	NextCursor string
	HasMore    bool
}

// ValidExportCleanupKind reports whether the kind is declared.
func ValidExportCleanupKind(kind string) bool {
	return kind == ExportCleanupArtifact || kind == ExportCleanupStaging
}
