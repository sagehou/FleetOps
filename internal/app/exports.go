package app

import (
	"context"
	"io"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Durable evidence-export jobs (Issue #47).
//
// The frozen contract publishes export metadata reads but no create/download route yet. Following
// the #18/#22/#44 precedent, the complete business half lives here and in the Control Plane
// service; an adapter will publish it when #3 freezes the route. MCP delivery (#48) consumes this
// interface rather than reimplementing a second queue or a second storage layout.
//
// This build is asynchronous only: every accepted export is a durable Control Plane job, with no
// synchronous small-package path and no Task Engine task. The export queue reuses the Task Engine's
// claim/lease/attempt and idempotency semantics because the export itself is Control Plane-local,
// not plan-bound Agent work. See docs/EVIDENCE-JOBS.md.

// ExportJobService is the export job, temporary-storage, quota and cleanup surface.
type ExportJobService interface {
	// Enqueue persists an export job before acknowledging it. A duplicate idempotency key for the
	// same request returns the original job; a reused key with different content is a conflict.
	Enqueue(ctx context.Context, actor Actor, request ExportRequest) (ExportJobResult, error)
	// GetExport returns one export after authorizing the snapshot it packages.
	GetExport(ctx context.Context, actor Actor, id domain.ExportID) (domain.Export, error)
	// ListExports returns one scope-filtered page. A partly covered page is refused, never
	// silently narrowed.
	ListExports(ctx context.Context, actor Actor, filter ExportFilter,
		page PageRequest) (ListResult[domain.Export], error)
	// ReadManifest returns the immutable manifest, which survives ZIP cleanup.
	ReadManifest(ctx context.Context, actor Actor, id domain.ExportID) (domain.EvidenceManifest, error)
	// CancelExport stops a queued job immediately or a running job at its next safe checkpoint.
	CancelExport(ctx context.Context, actor Actor, id domain.ExportID, reason string) (domain.Export, error)
	// DeleteExport revokes access immediately and schedules the physical cleanup. The metadata and
	// manifest remain.
	DeleteExport(ctx context.Context, actor Actor, id domain.ExportID, reason string) (domain.Export, error)
	// OpenDownload re-checks authorization and returns one verified artifact stream. A Range
	// request is answered with the same ETag/If-Range semantics HTTP requires.
	OpenDownload(ctx context.Context, actor Actor, id domain.ExportID,
		request ExportDownloadRequest) (ExportDownload, error)
	// VerifyArtifact re-reads the stored package and compares its SHA-256.
	VerifyArtifact(ctx context.Context, actor Actor, id domain.ExportID) (domain.Export, error)
}

// ExportRequest is one accepted export request.
type ExportRequest struct {
	// SnapshotID is the frozen #44 evidence snapshot the package documents. It is required.
	SnapshotID domain.EvidenceSnapshotID
	// Format selects the delivery format. #46 owns the AES-256 writer; this build runs the strict
	// format through its issue-local container and refuses AES because Web passphrase delivery is
	// not wired. #48 is the MCP resource path and never carries an AES passphrase.
	Format domain.ExportFormat
	// Profile is the redaction profile both #45 passes must use.
	Profile domain.RedactionProfile
	// AllowUnscanned is the explicit confirmation that admits a confirmed passphrase-protected
	// archive into the strict ZIP unchanged and marked Unscanned (Q294). An ordinary unscanned
	// binary remains excluded.
	AllowUnscanned bool
	// IdempotencyKey is required. A duplicate key with the same canonical request returns the
	// original Export ID instead of creating a second job.
	IdempotencyKey string
	// Documents are the evidence documents the package carries. The caller supplies the
	// collection-pass output; the service re-runs both passes before packaging.
	Documents []domain.EvidenceDocument
	// Attachments are attachment candidates. They are not trusted: #45 re-validates every path,
	// type and size and re-derives the inclusion decision.
	Attachments []EvidenceAttachmentInput
}

// ExportJobResult is the outcome of one enqueue.
type ExportJobResult struct {
	Export   domain.Export
	Replayed bool
}

// ExportDownloadRequest is the conditional request metadata for one download.
type ExportDownloadRequest struct {
	// Range is a single `bytes=` range. Multi-range requests are refused.
	Range string
	// IfRange is the ETag or HTTP date that must still match for the range to apply.
	IfRange string
}

// ExportDownload is one authorized, verified artifact stream.
type ExportDownload struct {
	Reader        io.ReadCloser
	ContentLength int64
	ContentRange  string
	ETag          string
	LastModified  domain.Timestamp
	SHA256        string
	Format        domain.ExportFormat
	FileName      string
	Partial       bool
}

// ExportSweepReport is what one cleanup sweep did. It is a count report, never content.
type ExportSweepReport struct {
	Expired          int
	Interrupted      int
	ArtifactsDeleted int
	StagingDeleted   int
	CleanupRetried   int
	CleanupFailed    int
	OrphansDeleted   int
	// Legal Hold review counts (Issue #49). A reminder is reported separately from a cleanup
	// retry so an operator can tell a held package from a broken one.
	HoldReviewsDue      int
	HoldRemindersSent   int
	HoldRemindersFailed int
}

// ExportMaintenanceService is the narrow scheduler entry point.
//
// Issue #28 owns when the sweep runs and how its result is reported; the export service owns what
// is expired, retried and deleted. A cleanup failure is reported, never allowed to abort the
// other maintenance categories.
type ExportMaintenanceService interface {
	SweepExports(ctx context.Context, now domain.Timestamp) (ExportSweepReport, error)
}
