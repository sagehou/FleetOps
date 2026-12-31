package tasks

import (
	"context"
	"slices"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// A frozen graph can include intermediate path nodes and blocked edges that
// are absent from the explicit targets. Never trim a fingerprinted snapshot.
type impactScope struct {
	owners     []persistence.ResourceOwner
	graph      bool
	unresolved bool
}

func frozenScope(ctx context.Context, repos persistence.Repositories, impact domain.ImpactSnapshot) (impactScope, error) {
	var ids []domain.ResourceID
	var scope impactScope
	seen := make(map[domain.ResourceID]bool)
	add := func(id domain.ResourceID) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	scope.graph = len(impact.IndirectlyAffected) != 0 || len(impact.BlockedRelationships) != 0
	for _, group := range [][]domain.ImpactedResource{impact.DirectlyChanged, impact.IndirectlyAffected} {
		for _, item := range group {
			add(item.ResourceID)
			for _, id := range item.Path {
				add(id)
				if id != item.ResourceID {
					scope.graph = true
				}
			}
		}
	}
	for _, edge := range impact.BlockedRelationships {
		add(edge.FromResourceID)
		add(edge.ToResourceID)
	}
	// Stay below the 999-variable SQLite compatibility limit. Resolve once per snapshot,
	// including for an instance-scoped caller, before comparing candidates.
	for batch := range slices.Chunk(ids, 900) {
		owners, err := repos.ResourceGraph().ResourceOwners(ctx, batch)
		if err != nil {
			return impactScope{}, err
		}
		if len(owners) != len(batch) {
			return impactScope{unresolved: true}, nil
		}
		scope.owners = append(scope.owners, owners...)
	}
	return scope, nil
}

// Direct writes are checked separately by exact operation. Reading a plan
// exposes its snapshot, whereas the executor receives only a binding digest.
func (scope impactScope) allows(ctx context.Context, repos persistence.Repositories, actor app.Actor, targets []domain.ResourceScope) bool {
	if scope.unresolved {
		return false
	}
	if scope.graph && (!actor.Can(domain.PermissionGraphRead) || !actor.Can(domain.PermissionResourcesRead)) {
		return false
	}
	if !actor.HasInstanceScope() {
		for _, owner := range scope.owners {
			if owner.NodeID == nil || !domain.ScopeCoversNode(actor.Scopes, *owner.NodeID, owner.NodeGroupID) {
				return false
			}
		}
	}
	return coversTargets(ctx, repos, actor, targets)
}

func canViewPlan(ctx context.Context, repos persistence.Repositories, actor app.Actor, targets []domain.ResourceScope, impact domain.ImpactSnapshot) (bool, error) {
	scope, err := frozenScope(ctx, repos, impact)
	if err != nil {
		return false, mapPlanStoreError(err)
	}
	return (len(scope.owners) == 0 || actor.Can(domain.PermissionResourcesRead)) &&
		scope.allows(ctx, repos, actor, targets), nil
}

func taskImpactScope(ctx context.Context, repos persistence.Repositories, task domain.Task) (impactScope, error) {
	if task.PlanID == nil {
		return impactScope{}, nil
	}
	plan, err := repos.Plans().GetPlan(ctx, *task.PlanID)
	if err != nil {
		return impactScope{}, err
	}
	if plan.Fingerprint != task.PlanFingerprint {
		return impactScope{}, persistence.ErrConflict
	}
	return frozenScope(ctx, repos, plan.Impact)
}
