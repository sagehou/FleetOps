package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestClaimCandidatesPreferSupportedTargets covers Issue #165: among approved, unleased and
// unexpired tasks, target+capability matches come first, then target-only matches, then the rest.
// Each tier is ordered by created_at/id and deduplicated, limit cuts after tiering, and unsupported
// target matches stay visible to domain validation for refusal diagnostics.
func TestClaimCandidatesPreferSupportedTargets(t *testing.T) {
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
	otherNode := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: taskTestOtherID}
	otherGroup := domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: taskTestOtherID}
	resourceNode := domain.ResourceScope{Type: contract.ScopeTypeResource, ID: taskTestNodeID}

	seed := func(index, minute int, taskType string, targets ...domain.ResourceScope) string {
		t.Helper()
		task := newTaskFixture(t, fmt.Sprintf("16500000-0000-4000-8000-%012d", index))
		task.PlanID = nil
		task.Type = taskType
		task.Steps[0].Operation = taskType
		task.Targets = targets
		task.CreatedAt = taskTestNow.Add(time.Duration(minute) * time.Minute)
		task.UpdatedAt = task.CreatedAt
		task.ExpiresAt = &future
		if err := store.Tasks().CreateTask(ctx, task); err != nil {
			t.Fatalf("create task %s: %v", task.ID, err)
		}
		return task.ID
	}

	// Older target-matching tasks with a capability the Agent lacks; inserted reverse-ID so the
	// expected ascending ID order is not an accident of table scan order.
	backlog := make([]string, 0, 33)
	for index := 132; index >= 100; index-- {
		backlog = append(backlog, seed(index, 0, "backup.snapshot", node))
	}
	slices.Reverse(backlog)

	// Docker and Compose share a capability. The mixed task still gets one slot.
	groupWork := seed(5, 5, "systemd.start", group)
	nodeWork := seed(1, 5, "systemd.restart", node)
	compose := seed(3, 4, "compose.recreate", instance)
	docker := seed(2, 4, "docker.restart", group)
	mixed := seed(4, 3, "docker.restart", node, group, instance)
	supported := []string{mixed, docker, compose, nodeWork, groupWork}
	unsupported := slices.Concat(backlog, []string{
		seed(6, 1, "config.snapshot", node, group, instance),
		seed(7, 1, "unknown.operation", node),
		seed(8, 2, "Docker.restart", group),
		seed(9, 2, "SYSTEMD.start", instance),
	})
	// An older task with a supported type but the wrong target must remain last-tier.
	other := []string{
		seed(10, 0, "systemd.restart", otherNode),
		seed(11, 0, "backup.snapshot", otherNode),
		seed(12, 1, "compose.recreate", resourceNode),
		seed(13, 2, "Docker.restart", otherGroup),
	}
	all := slices.Concat(supported, unsupported, other)

	groupID := taskTestNodeGroup
	capable := domain.ClaimContext{
		AgentID:      taskTestAgentID,
		NodeID:       taskTestNodeID,
		NodeGroupID:  &groupID,
		Capabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindDockerLifecycle, contract.AgentCapabilityKindSystemdLifecycle},
		Scopes:       []domain.ResourceScope{node},
		Now:          now,
	}
	check := func(name string, claim domain.ClaimContext, limit int, want []string) []domain.Task {
		t.Helper()
		got, err := store.Tasks().ClaimCandidates(ctx, claim, limit)
		if err != nil {
			t.Fatalf("%s: claim candidates: %v", name, err)
		}
		ids := make([]string, len(got))
		for index, task := range got {
			ids[index] = task.ID
		}
		if !slices.Equal(ids, want) {
			t.Fatalf("%s limit %d: candidates %v, want %v", name, limit, ids, want)
		}
		return got
	}

	candidates := check("capable", capable, 100, all)
	check("capable", capable, 1, supported[:1])
	check("capable", capable, 32, all[:32])
	refill := len(supported) + len(unsupported) + 2
	check("capable", capable, refill, all[:refill])

	noCapabilities := capable
	noCapabilities.Capabilities = nil
	noCapAll := slices.Concat(unsupported, supported, other)
	check("no capabilities", noCapabilities, 32, noCapAll[:32])
	check("no capabilities", noCapabilities, 100, noCapAll)

	for index := range candidates {
		task := &candidates[index]
		err := task.Claimable(capable)
		if index < len(supported) {
			if err != nil {
				t.Fatalf("supported candidate %s: %v", task.ID, err)
			}
			continue
		}
		want := domain.ClaimRejectedCapability
		if index >= len(supported)+len(unsupported) {
			want = domain.ClaimRejectedNodeMismatch
		}
		var refusal *domain.ClaimError
		if !errors.As(err, &refusal) || refusal.Reason != want {
			t.Fatalf("candidate %s refusal = %v, want %q", task.ID, err, want)
		}
	}
}
