package sqlitestore_test

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestClaimCandidatesPrioritizeMatchingTargets(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedTaskGraph(t, store)
	now := taskTestNow.Add(time.Hour)
	future := now.Add(time.Hour)
	node := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: taskTestNodeID}
	group := domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: taskTestNodeGroup}
	instance := domain.InstanceScope()
	seed := func(index, minute int, expiry time.Time, targets ...domain.ResourceScope) string {
		t.Helper()
		task := newTaskFixture(t, fmt.Sprintf("16300000-0000-4000-8000-%012d", index))
		task.PlanID = nil
		task.Targets = targets
		task.CreatedAt = taskTestNow.Add(time.Duration(minute) * time.Minute)
		task.UpdatedAt = task.CreatedAt
		task.ExpiresAt = &expiry
		if err := store.Tasks().CreateTask(ctx, task); err != nil {
			t.Fatalf("create task %s: %v", task.ID, err)
		}
		return task.ID
	}

	seed(1, 0, now, node)
	seed(2, 0, now.Add(-time.Minute), instance)
	leased := seed(3, 0, future, node)
	if _, err := store.Tasks().GrantClaim(ctx, persistence.TaskClaimRequest{
		AgentID: taskTestAgentID, Now: now, LeaseExpiresAt: now.Add(time.Minute),
	}, leased); err != nil {
		t.Fatalf("grant claim: %v", err)
	}

	// Equal IDs across scope types do not make resources node targets.
	other := []string{
		seed(4, 1, future, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: taskTestNodeID}),
		seed(5, 1, future, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: taskTestNodeGroup}),
		seed(6, 1, future, domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: taskTestOtherID}),
	}
	for index := range 40 {
		other = append(other, seed(100+index, 2, future, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: taskTestOtherID}))
	}

	// Insert in reverse order, including the tie. All three matching scopes share one tier.
	high := seed(12, 7, future, group)
	low := seed(11, 7, future, node)
	mixed := seed(10, 6, future, node, group, instance)
	direct := seed(9, 5, future, node)
	groupOnly := seed(8, 4, future, group)
	global := seed(7, 3, future, instance)
	matching := []string{global, groupOnly, direct, mixed, low, high}
	all := slices.Concat(matching, other)
	withoutGroup := slices.Concat([]string{global, direct, mixed, low}, other, []string{groupOnly, high})

	check := func(groupID *string, limit int, want []string) {
		t.Helper()
		claim := domain.ClaimContext{NodeID: taskTestNodeID, NodeGroupID: groupID, Now: now}
		got, err := store.Tasks().ClaimCandidates(ctx, claim, limit)
		if err != nil {
			t.Fatalf("claim candidates: %v", err)
		}
		ids := make([]string, len(got))
		for i, task := range got {
			ids[i] = task.ID
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("limit %d: candidates %v, want %v", limit, ids, want)
		}
	}
	groupID := taskTestNodeGroup
	check(&groupID, 2, matching[:2])
	check(&groupID, len(matching), matching)
	check(&groupID, 32, all[:32])
	check(&groupID, 100, all)
	check(nil, 100, withoutGroup)
}
