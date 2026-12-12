package persistence

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/domain"
)

// Collection policy storage errors.
//
// They are separate from the generic ErrConflict because an adapter has to tell an operator
// which rule was broken: reusing a scope is a documented API conflict, while a stale revision
// means another writer changed the policy between the read and the write.
var (
	// ErrPolicyScopeTaken reports that the scope already has a collection policy. A scope has
	// at most one current policy; editing it creates a new revision instead.
	ErrPolicyScopeTaken = errors.New("collection policy scope is already in use")
	// ErrPolicyRevisionStale reports a compare-and-set failure: the policy head moved after
	// the caller read it. The caller must re-read and decide again; the stored revision is
	// never overwritten.
	ErrPolicyRevisionStale = errors.New("collection policy revision is stale")
	// ErrIdempotencyConflict reports the same Idempotency-Key used with a different request
	// body. Replaying the same body returns the original policy instead.
	ErrIdempotencyConflict = errors.New("idempotency key was reused with a different request")
)

// PolicyRepository stores collection policy heads, their immutable revisions and the
// monotonic configuration revision Agents compare against.
//
// Every write method is one transaction: a policy row, its revision and the configuration
// revision bump commit together, so an Agent can never observe a head revision whose content
// was not stored. Revisions are append-only; there is no update or delete method.
type PolicyRepository interface {
	// GetCollectionPolicy returns the current revision of one policy.
	GetCollectionPolicy(ctx context.Context, id string) (domain.CollectionPolicy, error)
	// GetPolicyForScope returns the current policy for one scope. A global scope passes a nil
	// scopeID; every narrower scope requires one.
	GetPolicyForScope(ctx context.Context, scope domain.CollectionPolicyScope, scopeID *string) (domain.CollectionPolicy, error)
	// ListCollectionPolicies returns one page of current policies.
	ListCollectionPolicies(ctx context.Context, filter PolicyFilter, page Page) (PolicyPage, error)
	// CreateCollectionPolicy inserts a policy at revision 1 and bumps the configuration
	// revision in the same transaction.
	CreateCollectionPolicy(ctx context.Context, request PolicyCreateRequest) (PolicyCreateResult, error)
	// ReviseCollectionPolicy appends a revision and advances the head with compare-and-set.
	ReviseCollectionPolicy(ctx context.Context, request PolicyReviseRequest) (domain.CollectionPolicy, error)
	// ListPolicyRevisions returns every stored revision of one policy, oldest first.
	ListPolicyRevisions(ctx context.Context, policyID string) ([]PolicyRevisionRecord, error)
	// ConfigRevision reports the monotonic token an Agent compares its accepted revision
	// against. Zero means no policy has ever been created.
	ConfigRevision(ctx context.Context) (int64, error)
}

// PolicyFilter narrows a policy list by scope.
type PolicyFilter struct {
	Scope   *domain.CollectionPolicyScope
	ScopeID *string
}

// PolicyPage is one page of current policies.
type PolicyPage struct {
	Items      []domain.CollectionPolicy
	NextCursor string
	HasMore    bool
}

// PolicyCreateRequest is one policy creation.
//
// ChangeSummary is a stable machine-readable key, never localized prose. Idempotency is
// optional for direct service callers; the REST adapter always supplies it.
type PolicyCreateRequest struct {
	Policy        domain.CollectionPolicy
	ChangeSummary string
	Idempotency   *PolicyIdempotency
}

// PolicyCreateResult reports the created policy and whether an idempotent replay returned it.
type PolicyCreateResult struct {
	Policy   domain.CollectionPolicy
	Replayed bool
}

// PolicyIdempotency is the stored replay guard for a create request.
type PolicyIdempotency struct {
	UserID      domain.UserID
	Key         string
	RequestHash string
}

// PolicyReviseRequest is one append-only revision.
//
// ExpectedRevision is the head the caller read. A mismatch is a conflict, not an overwrite.
type PolicyReviseRequest struct {
	Policy           domain.CollectionPolicy
	ExpectedRevision int64
	ChangeSummary    string
}

// PolicyRevisionRecord is one immutable policy revision with its audit summary.
type PolicyRevisionRecord struct {
	Policy        domain.CollectionPolicy
	ChangeSummary string
}
