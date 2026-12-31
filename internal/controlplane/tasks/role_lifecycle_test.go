package tasks_test

import (
	"fmt"
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestSharedRoleTaskRevocation covers a shared custom role across two users
// and their independent Agents through real role update, unbind and archive
// operations. The second role retains the surviving user's Agent snapshot and
// tasks; removing the last write revokes more than one task page with per-ID
// audit, reauthorization does not resurrect cancelled tasks, and the state
// survives a restart.
func TestSharedRoleTaskRevocation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := newHarness(t)
	service, manager := grantManager(t, h)
	clearTestUserCustomRoles(t, h)

	prepareAlternateOwner(t, h)
	seedAlternateAgent(t, h, "partial_scope")

	shared, err := service.CreateRole(ctx, manager, app.RoleCreateInput{Name: "shared-host-writer", Permissions: []domain.Permission{domain.PermissionSystemdUnitWrite}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.CreateRole(ctx, manager, app.RoleCreateInput{Name: "second-host-writer", Permissions: []domain.Permission{domain.PermissionSystemdUnitWrite}})
	if err != nil {
		t.Fatal(err)
	}
	for _, user := range []domain.UserID{testUserID, alternateOwnerID} {
		if _, err := service.AssignCustomRole(ctx, manager, user, shared.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := service.AssignCustomRole(ctx, manager, alternateOwnerID, second.ID, true); err != nil {
		t.Fatal(err)
	}

	grants := []domain.Permission{domain.PermissionResourcesRead, domain.PermissionSystemdUnitWrite}
	if err := h.store.RBAC().SetAgentPermissionGrants(ctx, testAgentID, grants, testUserID, testNow); err != nil {
		t.Fatal(err)
	}
	if err := h.store.RBAC().SetAgentPermissionGrants(ctx, alternateAgentID, grants, alternateOwnerID, testNow); err != nil {
		t.Fatal(err)
	}
	assertGrants := func(agentID domain.AgentIdentityID, want ...domain.Permission) {
		t.Helper()
		stored, err := h.store.RBAC().ListAgentPermissionGrants(ctx, agentID)
		if err != nil || !slices.Equal(stored, want) {
			t.Fatalf("Agent %s permission snapshot = %v, want %v: %v", agentID, stored, want, err)
		}
		marked, err := h.store.RBAC().AgentPermissionSnapshotExists(ctx, agentID)
		if err != nil || !marked {
			t.Fatalf("Agent %s snapshot marker = %t, %v", agentID, marked, err)
		}
	}
	assertGrants(testAgentID, grants...)
	assertGrants(alternateAgentID, grants...)

	creator := domain.Principal{Kind: contract.PrincipalKindUser, ID: manager.User.ID}
	firstID := "289a0000-0000-4000-8000-000000000001"
	specs := []mixedTaskSpec{{id: firstID, creator: creator, targets: []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}}}
	want := map[string]domain.TaskStatus{firstID: contract.TaskStatusApproved}
	for i := range persistence.MaxPageLimit + 1 {
		id := fmt.Sprintf("289f0000-0000-4000-8000-%012d", i)
		specs = append(specs, mixedTaskSpec{id: id, creator: creator, targets: []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: alternateThirdNodeID}}})
		want[id] = contract.TaskStatusApproved
	}
	seedMixedTasks(t, h, specs)

	events := h.events.Subscribe(ctx)
	if _, err := service.UpdateRole(ctx, manager, shared.ID, app.RoleCreateInput{Permissions: []domain.Permission{domain.PermissionResourcesRead}}); err != nil {
		t.Fatal(err)
	}
	want[firstID] = contract.TaskStatusCancelled
	assertGrants(testAgentID, domain.PermissionResourcesRead)
	assertGrants(alternateAgentID, grants...)
	checkRevocationBatch(t, h, want, true)
	select {
	case event := <-events:
		if event.TaskID != firstID || event.Status != contract.TaskStatusCancelled {
			t.Fatalf("unexpected revocation event %+v", event)
		}
	default:
		t.Fatal("missing revocation event for the first user's task")
	}
	select {
	case event := <-events:
		t.Fatalf("retained task %s published a revocation event", event.TaskID)
	default:
	}

	if _, err := service.AssignCustomRole(ctx, manager, alternateOwnerID, second.ID, false); err != nil {
		t.Fatal(err)
	}
	for id := range want {
		want[id] = contract.TaskStatusCancelled
	}
	assertGrants(alternateAgentID, domain.PermissionResourcesRead)
	checkRevocationBatch(t, h, want, true)

	// Restoring the role does not restore the withdrawn Agent snapshot, and an
	// explicit Agent grant still does not resurrect cancelled tasks.
	if _, err := service.AssignCustomRole(ctx, manager, alternateOwnerID, second.ID, true); err != nil {
		t.Fatal(err)
	}
	assertGrants(alternateAgentID, domain.PermissionResourcesRead)
	checkRevocationBatch(t, h, want, true)
	if _, err := newAgentService(t, h).SetGrants(ctx, manager.Actor(domain.TransportWeb), alternateAgentID, app.AgentGrantInput{Permissions: grants}); err != nil {
		t.Fatal(err)
	}
	assertGrants(alternateAgentID, grants...)
	checkRevocationBatch(t, h, want, true)

	if err := service.ArchiveRole(ctx, manager, second.ID); err != nil {
		t.Fatal(err)
	}
	assertGrants(alternateAgentID, domain.PermissionResourcesRead)
	checkRevocationBatch(t, h, want, true)

	h = reopenClaimReplayHarness(t, h)
	checkRevocationBatch(t, h, want, true)
	assertGrants(testAgentID, domain.PermissionResourcesRead)
	assertGrants(alternateAgentID, domain.PermissionResourcesRead)
	for _, id := range []domain.UserID{testUserID, alternateOwnerID} {
		actor, err := authsvc.CurrentUserGrants(ctx, h.store, id)
		if err != nil || actor.Can(domain.PermissionSystemdUnitWrite) {
			t.Fatalf("user %s retained host write after restart: %v, %v", id, actor.Can(domain.PermissionSystemdUnitWrite), err)
		}
	}
}
