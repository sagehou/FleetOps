package tasks_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestIndirectScopeRevokesLease(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	seedFrozenImpactResources(t, h)
	plan := createFrozenImpactPlan(t, h, "lease", domain.ImpactSnapshot{
		DirectlyChanged: frozenImpactDirect(),
		IndirectlyAffected: []domain.ImpactedResource{{
			ResourceID: frozenImpactHiddenIndirect,
			Kind:       contract.ResourceKindSystemdUnit,
			Confidence: contract.ImpactConfidenceActive,
			Path:       []domain.ResourceID{testSystemdResource, frozenImpactHiddenIndirect},
		}},
	})
	approveTestPlan(t, h, plan)
	task := h.submit(t, plan.ID)
	local := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	all := append([]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}, local...)
	setScopes := func(repos persistence.Repositories, scopes []domain.ResourceScope) error {
		return repos.RBAC().SetAgentScopeGrants(ctx, testAgentID, scopes, testUserID, testNow)
	}
	setAgentHostWritePermissions(t, h, domain.PermissionSystemdUnitWrite, domain.PermissionResourcesRead, domain.PermissionGraphRead)
	if err := setScopes(h.store, local); err != nil {
		t.Fatal(err)
	}
	claim := func() (app.TaskClaim, error) {
		return h.engine.ClaimTask(ctx, resolvedAgentActor(t, h), systemdClaim())
	}
	if denied, err := claim(); !isPermissionDenied(err) || denied.Task != nil {
		t.Fatalf("partial scope claim: %v", err)
	}
	requireTaskAttempts(t, h, task.ID, 0)
	if err := setScopes(h.store, all); err != nil {
		t.Fatal(err)
	}
	setAgentHostWritePermissions(t, h, domain.PermissionSystemdUnitWrite, domain.PermissionResourcesRead)
	if denied, err := claim(); !isPermissionDenied(err) || denied.Task != nil {
		t.Fatalf("missing graph permission: %v", err)
	}
	setAgentHostWritePermissions(t, h, domain.PermissionSystemdUnitWrite, domain.PermissionResourcesRead, domain.PermissionGraphRead)
	granted, err := claim()
	if err != nil || granted.Task == nil || granted.Task.ID != task.ID {
		t.Fatalf("complete scope claim: %v", err)
	}
	before := storedTask(t, h, task.ID)
	if err := setScopes(h.store, local); err != nil {
		t.Fatal(err)
	}
	if denied, err := claim(); !isPermissionDenied(err) || denied.Task != nil {
		t.Fatalf("partial scope replay: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(ctx, resolvedAgentActor(t, h), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: granted.Attempt, Progress: 10,
	}); !isPermissionDenied(err) {
		t.Fatalf("partial scope renewal: %v", err)
	}
	requireStoredTaskUnchanged(t, h, before)
	requireTaskAttempts(t, h, task.ID, 1)

	// Repeat through the transaction hook to prove it sees the same dependency.
	if err := setScopes(h.store, all); err != nil {
		t.Fatal(err)
	}
	var notify func()
	err = h.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		var changeErr error
		notify, changeErr = h.engine.ChangeGrantsTx(ctx, repos, func() error {
			return setScopes(repos, local)
		})
		return changeErr
	})
	if err != nil || notify == nil {
		t.Fatalf("revoke indirect access: %v", err)
	}
	notify()
	after := storedTask(t, h, task.ID)
	if got := after.Status(); got != contract.TaskStatusCancelled {
		t.Fatalf("task after indirect scope loss: %s", got)
	}
}
