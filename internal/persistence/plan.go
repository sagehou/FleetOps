package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// PlanRepository stores Dry Run plans and approvals (Issue #25).
//
// The plan and approval rows share the task aggregate: a plan exists to be approved and bound to
// exactly one execution task, so the repository lives beside TaskRepository and the task engine's
// single binding rule stays the only binding rule.
//
// Content immutability is enforced by the base schema triggers, not by this interface. The only
// mutable fields are the lifecycle status and the approval/execution bindings, which are written
// with compare-and-set expectations so a concurrent decision cannot overwrite another one.
type PlanRepository interface {
	// CreatePlan inserts one immutable plan, its impact provenance and its idempotency key. A
	// duplicate id or key fails with ErrConflict instead of producing a second plan.
	CreatePlan(ctx context.Context, plan domain.Plan, idempotencyKey string) error
	// GetPlan returns one plan with its impact snapshot and binding.
	GetPlan(ctx context.Context, id domain.PlanID) (StoredPlan, error)
	// FindPlanByIdempotencyKey returns the plan created with a caller's key, or ErrNotFound.
	FindPlanByIdempotencyKey(ctx context.Context, kind domain.PrincipalKind, principalID, key string) (StoredPlan, error)
	// SetPlanStatus applies a lifecycle status only while the row still holds expected.
	SetPlanStatus(ctx context.Context, id domain.PlanID, expected, next domain.PlanStatus) error
	// BindPlanApproval sets plans.approval_id once.
	BindPlanApproval(ctx context.Context, id domain.PlanID, approvalID domain.ApprovalID) error
	// DuePlans returns proposed or approved plans whose window closed, bounded by limit.
	DuePlans(ctx context.Context, now domain.Timestamp, limit int) ([]StoredPlan, error)

	// CreateApproval inserts one pending approval bound to a plan fingerprint.
	CreateApproval(ctx context.Context, approval domain.Approval) error
	// GetApproval returns one approval by id.
	GetApproval(ctx context.Context, id domain.ApprovalID) (StoredApproval, error)
	// GetApprovalForPlan returns the newest approval of a plan, or ErrNotFound.
	GetApprovalForPlan(ctx context.Context, planID domain.PlanID) (StoredApproval, error)
	// SetApprovalStatus applies a lifecycle decision only while the row still holds expected.
	SetApprovalStatus(ctx context.Context, approval domain.Approval, expected domain.ApprovalStatus, updatedAt domain.Timestamp) error
	// DueApprovals returns pending approvals whose window closed, bounded by limit.
	DueApprovals(ctx context.Context, now domain.Timestamp, limit int) ([]StoredApproval, error)
}

// StoredApproval is the stored projection of an approval.
//
// The domain type keeps its lifecycle field private, so a read returns this projection and the
// service hydrates it through domain.HydrateApproval.
type StoredApproval struct {
	ID                domain.ApprovalID
	PlanID            domain.PlanID
	PlanFingerprint   string
	Risk              domain.RiskLevel
	Status            domain.ApprovalStatus
	RequestedBy       domain.Principal
	RequestedAt       domain.Timestamp
	ExpiresAt         domain.Timestamp
	DecidedBy         *domain.Principal
	DecidedAt         *domain.Timestamp
	DecisionReason    string
	StepUp            *domain.StepUpEvidence
	SelfApproved      bool
	EmergencyOverride *domain.EmergencyOverride
	CreatedAt         domain.Timestamp
	UpdatedAt         domain.Timestamp
}
