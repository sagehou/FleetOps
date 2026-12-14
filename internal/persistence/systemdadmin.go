package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// SystemdAdminRepository is the additive persistence surface owned by Issue #54.
//
// It stores two things and nothing else:
//
//   - the operator's management decision for one observed systemd unit. A unit that was merely
//     discovered is not manageable; `managed` is an explicit human decision and `ignored` removes
//     it from management without deleting the observation.
//   - the exact content of one approved drop-in revision, keyed by a stable revision id and bound
//     to the plan that approved it. The repository never executes anything and never writes the
//     content into the audit chain.
type SystemdAdminRepository interface {
	// UnitManagement returns the stored decision, or the `discovered` default when no row exists.
	// The resource id is the stable unit identity on a node, not the bare unit name.
	UnitManagement(ctx context.Context, nodeID domain.NodeID, resourceID domain.ResourceID) (SystemdUnitManagement, error)

	// SetUnitManagement stores one decision. It is idempotent for the same state and records the
	// operator and instant of the latest change.
	SetUnitManagement(ctx context.Context, record SystemdUnitManagement) (SystemdUnitManagement, error)

	// CreateDropinRevision stores one immutable revision body. It refuses a duplicate id and
	// never updates content for an existing id.
	CreateDropinRevision(ctx context.Context, revision SystemdDropinRevision) (SystemdDropinRevision, error)

	// BindDropinRevisionToPlan attaches a revision to exactly one plan. A second binding for the
	// same plan is a conflict, not an overwrite.
	BindDropinRevisionToPlan(ctx context.Context, revisionID string, planID domain.PlanID, updatedAt domain.Timestamp) error

	// DropinRevision returns one revision by id.
	DropinRevision(ctx context.Context, revisionID string) (SystemdDropinRevision, error)

	// DropinRevisionForPlan returns the revision bound to a plan, so task creation can seed the
	// task checkpoint with the exact approved content.
	DropinRevisionForPlan(ctx context.Context, planID domain.PlanID) (SystemdDropinRevision, error)

	// SetDropinRevisionResult records the terminal or intermediate execution result. It never
	// changes the content.
	SetDropinRevisionResult(ctx context.Context, revisionID string, taskID domain.TaskID, status string, updatedAt domain.Timestamp) error

	// ListDropinRevisions returns the revisions for one unit, newest first.
	ListDropinRevisions(ctx context.Context, nodeID domain.NodeID, resourceID domain.ResourceID) ([]SystemdDropinRevision, error)
}

// SystemdUnitManagement is one operator decision about a unit.
type SystemdUnitManagement struct {
	NodeID     domain.NodeID
	ResourceID domain.ResourceID
	UnitName   string
	// State is one of discovered, managed or ignored. An empty stored value is never accepted.
	State     domain.DiscoveryState
	UpdatedBy domain.Principal
	UpdatedAt domain.Timestamp
}

// SystemdDropinRevision is one immutable drop-in content body plus its binding.
type SystemdDropinRevision struct {
	// ID is the stable revision id (a UUID), not the content digest.
	ID         string
	PlanID     *domain.PlanID
	TaskID     *domain.TaskID
	NodeID     domain.NodeID
	ResourceID domain.ResourceID
	UnitName   string
	// DropinName is a validated file name, never a path.
	DropinName string
	// Content is the exact approved body. It leaves this store only through task creation and is
	// never copied into an audit record.
	Content       string
	ContentDigest string
	// BeforeDigest is the expected current digest, or "absent".
	BeforeDigest string
	// BeforeContent is the last FleetOps-managed body, used only to render a diff.
	BeforeContent *string
	// Status is planned, applied, rolled_back or failed.
	Status    string
	CreatedBy domain.Principal
	CreatedAt domain.Timestamp
	UpdatedAt domain.Timestamp
}
