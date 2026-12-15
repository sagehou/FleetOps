package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// MCP evidence export (Issue #48).
//
// The application service is the one authorization boundary for an MCP export. An adapter may
// hide a tool, but it never decides whether a preauthorization is active, whether the requested
// task is inside its frozen scope, or whether a package may be downloaded. Those rules live here
// and are re-evaluated on every start, read, cancellation and download.
//
// The service intentionally exposes no method that accepts a package body or a format other than
// the strict-redacted ordinary ZIP. The AES-256 format belongs to the human-confirmed Web flow
// (#46): its one-time password can be shown once, while an MCP tool result is retained and
// replayed by a model.

// ExportFailureReason is a stable machine reason for a refused or failed export operation.
//
// It is deliberately separate from contract.ErrorCode: the contract's code says which HTTP class
// applies, while this value says which rule refused the call. Both are returned to the client, so
// a model can distinguish "no grant" from "the grant is narrower than the task" without parsing
// prose.
type ExportFailureReason string

// Declared export failure reasons.
const (
	// ExportReasonPreauthorizationRequired means no active grant exists for the caller.
	ExportReasonPreauthorizationRequired ExportFailureReason = "preauthorization_required"
	// ExportReasonPreauthorizationExpired means the grant reached its expiry.
	ExportReasonPreauthorizationExpired ExportFailureReason = "preauthorization_expired"
	// ExportReasonPreauthorizationRevoked means an authorized human withdrew the grant.
	ExportReasonPreauthorizationRevoked ExportFailureReason = "preauthorization_revoked"
	// ExportReasonScopeNotCovered means the task, package or actor scope is outside the grant.
	ExportReasonScopeNotCovered ExportFailureReason = "scope_not_covered"
	// ExportReasonFormatNotSupported means the caller asked for a format MCP never delivers.
	ExportReasonFormatNotSupported ExportFailureReason = "format_not_supported"
	// ExportReasonCategoryNotAllowed means a requested category is outside the grant whitelist.
	ExportReasonCategoryNotAllowed ExportFailureReason = "category_not_allowed"
	// ExportReasonRedactionIncomplete means the two-stage redaction did not complete.
	ExportReasonRedactionIncomplete ExportFailureReason = "redaction_incomplete"
	// ExportReasonScannerUnavailable means the scanner was unreachable and the export was refused.
	ExportReasonScannerUnavailable ExportFailureReason = "scanner_unavailable"
	// ExportReasonNoDeliverableEntries means the package had no evidence to deliver.
	ExportReasonNoDeliverableEntries ExportFailureReason = "no_deliverable_entries"
	// ExportReasonQuotaExceeded means a configured size or storage bound was exceeded.
	ExportReasonQuotaExceeded ExportFailureReason = "quota_exceeded"
	// ExportReasonExportNotFound means the export id does not exist for this caller.
	ExportReasonExportNotFound ExportFailureReason = "export_not_found"
	// ExportReasonExportNotReady means the package is still being prepared.
	ExportReasonExportNotReady ExportFailureReason = "export_not_ready"
	// ExportReasonExportExpired means the prepared package passed its retention window.
	ExportReasonExportExpired ExportFailureReason = "export_expired"
	// ExportReasonExportNotCancellable means the export already reached a terminal state.
	ExportReasonExportNotCancellable ExportFailureReason = "export_not_cancellable"
	// ExportReasonCancelled means the build stopped at a cancellation checkpoint.
	ExportReasonCancelled ExportFailureReason = "export_cancelled"
	// ExportReasonTaskNotFound means the evidence task does not exist.
	ExportReasonTaskNotFound ExportFailureReason = "task_not_found"
	// ExportReasonTaskNotVisible means the task is outside the caller's current scope.
	ExportReasonTaskNotVisible ExportFailureReason = "task_not_visible"
	// ExportReasonIntegrity means the packaged bytes no longer match their digest.
	ExportReasonIntegrity ExportFailureReason = "package_integrity"
	// ExportReasonPasswordNotDelivered means an AES password was somehow requested.
	ExportReasonPasswordNotDelivered ExportFailureReason = "password_not_delivered"
	// ExportReasonInternal means the export failed for an unclassified reason.
	ExportReasonInternal ExportFailureReason = "internal_error"
)

// ExportFailure is a stable export refusal with an optional cause.
//
// The cause is for the server log and tests; adapters report the reason and a fixed detail, never
// the cause text, because a storage or scanner error can describe internal state.
type ExportFailure struct {
	Reason ExportFailureReason
	Err    error
}

// Error implements error.
func (e *ExportFailure) Error() string {
	if e == nil {
		return string(ExportReasonInternal)
	}
	if e.Err == nil {
		return string(e.Reason)
	}
	return fmt.Sprintf("%s: %v", e.Reason, e.Err)
}

// Unwrap exposes the cause.
func (e *ExportFailure) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Code maps the stable reason onto the contract error class an adapter uses.
func (e *ExportFailure) Code() contract.ErrorCode {
	if e == nil {
		return contract.ErrorCodeInternalError
	}
	switch e.Reason {
	case ExportReasonPreauthorizationRequired, ExportReasonPreauthorizationExpired,
		ExportReasonPreauthorizationRevoked, ExportReasonScopeNotCovered,
		ExportReasonTaskNotVisible:
		return contract.ErrorCodePermissionDenied
	case ExportReasonFormatNotSupported, ExportReasonCategoryNotAllowed,
		ExportReasonRedactionIncomplete, ExportReasonNoDeliverableEntries,
		ExportReasonPasswordNotDelivered:
		return contract.ErrorCodeValidationFailed
	case ExportReasonScannerUnavailable:
		return contract.ErrorCodeDependencyUnavailable
	case ExportReasonQuotaExceeded:
		return contract.ErrorCodeRateLimited
	case ExportReasonExportNotFound, ExportReasonTaskNotFound, ExportReasonExportExpired:
		return contract.ErrorCodeNotFound
	case ExportReasonExportNotReady:
		return contract.ErrorCodeConflict
	case ExportReasonExportNotCancellable:
		return contract.ErrorCodeTaskNotCancellable
	case ExportReasonCancelled:
		return contract.ErrorCodeConflict
	case ExportReasonIntegrity:
		return contract.ErrorCodeInternalError
	default:
		return contract.ErrorCodeInternalError
	}
}

// NewExportFailure builds a stable export failure.
func NewExportFailure(reason ExportFailureReason, cause error) error {
	return &ExportFailure{Reason: reason, Err: cause}
}

// ExportFailureReasonOf extracts the stable reason from an error chain.
func ExportFailureReasonOf(err error) (ExportFailureReason, bool) {
	var failure *ExportFailure
	if errors.As(err, &failure) {
		return failure.Reason, true
	}
	return "", false
}

// ExportPreauthorizationInput is one Owner/Admin grant request.
//
// ExpiresAt and ValidityDays are alternatives: the tool accepts the named 30/90/180/365-day
// presets or a custom duration, and the service resolves the instant against its own clock so a
// client cannot backdate a grant.
type ExportPreauthorizationInput struct {
	AgentID      domain.AgentIdentityID
	Scope        []domain.ResourceScope
	Categories   []domain.EvidenceKind
	ExpiresAt    domain.Timestamp
	ValidityDays int
	// AllowUnscanned is the Owner/Admin Q294 policy confirmation. It permits a
	// passphrase-protected archive to travel unchanged and marked Unscanned; ordinary unscanned
	// binary attachments remain excluded from the ordinary ZIP.
	AllowUnscanned bool
	Note           string
}

// ExportPreauthorizationFilter narrows a grant list.
type ExportPreauthorizationFilter struct {
	AgentID domain.AgentIdentityID
	Status  *domain.ExportPreauthorizationStatus
}

// ExportStartInput is one MCP export request.
type ExportStartInput struct {
	TaskID         domain.TaskID
	Categories     []domain.EvidenceKind
	Format         domain.ExportFormat
	IdempotencyKey string
	// Attachments are optional inline attachment bytes supplied by the MCP caller. Each is
	// re-validated and scanned by #45 before it may enter the package; an ordinary unscanned
	// binary is excluded, while a confirmed passphrase-protected archive follows Q294.
	Attachments []EvidenceAttachmentInput
}

// ExportJob is the adapter-facing view of one asynchronous export.
//
// It carries metadata and digests, never package bytes. The bytes are fetched through the
// download resource so a tool result cannot accidentally inline a multi-megabyte ZIP into a
// model context.
type ExportJob struct {
	ID               domain.ExportID
	GrantID          string
	EvidenceTaskID   domain.TaskID
	Status           domain.ExportStatus
	Format           domain.ExportFormat
	Scope            []domain.ResourceScope
	Categories       []domain.EvidenceKind
	ProgressPercent  float64
	Stage            string
	FailureReason    ExportFailureReason
	SHA256           string
	SizeBytes        int64
	ArchiveName      string
	Sidecar          []byte
	CreatedAt        domain.Timestamp
	UpdatedAt        domain.Timestamp
	ExpiresAt        domain.Timestamp
	CreatedBy        domain.Principal
	CreatedByAgentID *domain.AgentIdentityID
	DownloadCount    int
	RedactionProfile domain.RedactionProfile
	SnapshotID       domain.EvidenceSnapshotID
	RedactionRunID   string
	Delivery         string
}

// ExportArtifact is one verified package opened for delivery.
//
// SHA256 is the complete-file digest. Sidecar is the exact `.sha256` text; there is deliberately
// no per-file hash, because #46 defines package integrity as one digest over the whole archive.
type ExportArtifact struct {
	ExportID         domain.ExportID
	SHA256           string
	SizeBytes        int64
	ArchiveName      string
	Sidecar          []byte
	Data             []byte
	Delivery         string
	RedactionProfile domain.RedactionProfile
}

// ExportDeliveryMethod names how a package reaches the client.
type ExportDeliveryMethod string

// Declared delivery methods.
const (
	// ExportDeliveryResource means the ZIP is small enough to return through MCP resources/read.
	ExportDeliveryResource ExportDeliveryMethod = "mcp_resource"
)

// ExportPreauthorizationExpiryNotifier is the #15 notification seam for the preauthorization
// expiry reminder. It reuses the reviewed notification catalogs, locale resolution and sender.
type ExportPreauthorizationExpiryNotifier interface {
	NotifyExportPreauthorizationExpiry(ctx context.Context,
		grant domain.ExportPreauthorization) error
}

// ExportPreauthorizationReminderReport is what one preauthorization reminder sweep did. It is a
// count report, never content.
type ExportPreauthorizationReminderReport struct {
	Due      int
	Reminded int
	Failed   int
}

// EvidenceExportService is the MCP evidence-export surface.
//
// Every method authorizes server-side from the current actor and the current grant. A nil service
// hides every export tool; there is no default-allow implementation.
type EvidenceExportService interface {
	// CreatePreauthorization issues one Owner/Admin grant to an Agent.
	CreatePreauthorization(ctx context.Context, actor Actor,
		input ExportPreauthorizationInput) (domain.ExportPreauthorization, error)
	// ListPreauthorizations lists grants the caller may administer.
	ListPreauthorizations(ctx context.Context, actor Actor,
		filter ExportPreauthorizationFilter, page PageRequest) (ListResult[domain.ExportPreauthorization], error)
	// RevokePreauthorization withdraws a grant immediately. New starts and downloads are refused;
	// a package already prepared keeps its own retention window.
	RevokePreauthorization(ctx context.Context, actor Actor, id string,
		reason string) (domain.ExportPreauthorization, error)
	// StartExport admits one asynchronous export. It never packages in the caller's request.
	StartExport(ctx context.Context, actor Actor,
		input ExportStartInput) (IdempotentResult[ExportJob], error)
	// GetExport returns current progress or the terminal result.
	GetExport(ctx context.Context, actor Actor, id domain.ExportID) (ExportJob, error)
	// CancelExport requests a cooperative stop at the next safe checkpoint.
	CancelExport(ctx context.Context, actor Actor, id domain.ExportID,
		reason string) (ExportJob, error)
	// OpenExport re-authorizes and returns a verified package for delivery.
	OpenExport(ctx context.Context, actor Actor, id domain.ExportID) (ExportArtifact, error)
	// SweepPreauthorizationReminders sends due Owner/Admin expiry reminders through the
	// notification port. A reminder never extends or revokes the grant.
	SweepPreauthorizationReminders(ctx context.Context, now domain.Timestamp) (ExportPreauthorizationReminderReport, error)
}
