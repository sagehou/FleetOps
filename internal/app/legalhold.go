package app

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Export ID Legal Hold, bulk hold and the 90-day review (Issue #49).
//
// A hold is metadata on an existing export, never a second export identity: the same Export ID is
// locked, reviewed and released, so the manifest and the audit chain keep pointing at one package.
// The service that owns the export queue also owns the hold, because the cleanup guard, the
// review sweep and the cleanup queue must agree on one state.

// Legal hold batch outcomes. They are stable machine values, not localized text.
const (
	LegalHoldOutcomeApplied     = "applied"
	LegalHoldOutcomeAlreadyHeld = "already_held"
	LegalHoldOutcomeReleased    = "released"
	LegalHoldOutcomeNotHeld     = "not_held"
	LegalHoldOutcomeRefused     = "refused"
)

// LegalHoldService is the hold, bulk-hold and review surface.
type LegalHoldService interface {
	// ApplyLegalHold locks one completed package. Owner/Admin only, with a reason. A repeat is
	// idempotent and writes no second record.
	ApplyLegalHold(ctx context.Context, actor Actor, id domain.ExportID, reason string) (domain.Export, error)
	// ReleaseLegalHold clears a hold after fresh MFA and a reason. The artifact follows the
	// ordinary TTL and cleanup path; the hold never deletes or reveals anything itself.
	ReleaseLegalHold(ctx context.Context, actor Actor, id domain.ExportID, reason string) (domain.Export, error)
	// ReviewLegalHold records a 90-day review decision. Continuing keeps the hold; releasing
	// applies the same MFA-gated release rule.
	ReviewLegalHold(ctx context.Context, actor Actor, id domain.ExportID,
		decision domain.LegalHoldReviewDecision, reason string) (domain.Export, error)
	// ApplyLegalHoldBatch locks several Export IDs with one reason. Each package keeps its own
	// hold state and is authorized independently; a refused item does not roll back the others.
	ApplyLegalHoldBatch(ctx context.Context, actor Actor,
		request LegalHoldBatchRequest) (LegalHoldBatchResult, error)
	// ReleaseLegalHoldBatch releases several Export IDs with one reason and one MFA check.
	ReleaseLegalHoldBatch(ctx context.Context, actor Actor,
		request LegalHoldBatchRequest) (LegalHoldBatchResult, error)
	// SweepLegalHoldReviews sends due 90-day reminders through the notification port. A reminder
	// never changes the hold: only an explicit review decision does.
	SweepLegalHoldReviews(ctx context.Context, now domain.Timestamp) (LegalHoldReviewReport, error)
}

// LegalHoldBatchRequest names the exports and the single reason for a bulk operation.
type LegalHoldBatchRequest struct {
	ExportIDs []domain.ExportID
	Reason    string
}

// LegalHoldBatchItem is the independent outcome for one Export ID.
type LegalHoldBatchItem struct {
	ExportID domain.ExportID
	Outcome  string
	Status   domain.ExportStatus
	Hold     domain.LegalHold
	// Error is the per-item refusal. It is nil for an applied, replayed or released item.
	Error *AuthError
}

// LegalHoldBatchResult reports one bulk operation without hiding partial failure.
type LegalHoldBatchResult struct {
	Items    []LegalHoldBatchItem
	Applied  int
	Replayed int
	Released int
	Refused  int
}

// LegalHoldReviewReport is what one reminder sweep did. It is a count report, never content.
type LegalHoldReviewReport struct {
	Due      int
	Reminded int
	Failed   int
}
