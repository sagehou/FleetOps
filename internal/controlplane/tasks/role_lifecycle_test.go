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
	agentService := newAgentService(t, h)
	for _, grant := range []struct {
		id          domain.AgentIdentityID
		permissions []domain.Permission
	}{
		{id: testAgentID, permissions: grants},
		{id: alternateAgentID, permissions: grants},
		// Keep the unrelated second Agent on the first owner read-only so each
		// role change prunes exactly one host write snapshot.
		{id: testOtherAgent, permissions: []domain.Permission{domain.PermissionResourcesRead}},
	} {
		if _, err := agentService.SetGrants(ctx, manager.Actor(domain.TransportWeb), grant.id, app.AgentGrantInput{Permissions: grant.permissions}); err != nil {
			t.Fatal(err)
		}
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

	updateBefore, _, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil {
		t.Fatal(err)
	}
	events := h.events.Subscribe(ctx)
	if _, err := service.UpdateRole(ctx, manager, shared.ID, app.RoleCreateInput{Permissions: []domain.Permission{domain.PermissionResourcesRead}}); err != nil {
		t.Fatal(err)
	}
	updateAfter, _, err := h.store.RBAC().AgentGrantVersion(ctx, testAgentID)
	if err != nil {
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

	unbindBefore, _, err := h.store.RBAC().AgentGrantVersion(ctx, alternateAgentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AssignCustomRole(ctx, manager, alternateOwnerID, second.ID, false); err != nil {
		t.Fatal(err)
	}
	unbindAfter, _, err := h.store.RBAC().AgentGrantVersion(ctx, alternateAgentID)
	if err != nil {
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
	if _, err := agentService.SetGrants(ctx, manager.Actor(domain.TransportWeb), alternateAgentID, app.AgentGrantInput{Permissions: grants}); err != nil {
		t.Fatal(err)
	}
	assertGrants(alternateAgentID, grants...)
	checkRevocationBatch(t, h, want, true)

	// A historical role name can carry a credential shape even though the
	// management path validates new names. The real audit service must redact
	// it before the archive event is persisted.
	const secretRoleName = "Bearer role-audit-secret-289"
	mutated, err := h.store.Database().Writer().ExecContext(ctx,
		`UPDATE rbac_custom_roles SET name = ? WHERE id = ?`, secretRoleName, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if affected, err := mutated.RowsAffected(); err != nil || affected != 1 {
		t.Fatalf("seed historical role name: affected=%d err=%v", affected, err)
	}
	archiveBefore, _, err := h.store.RBAC().AgentGrantVersion(ctx, alternateAgentID)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.ArchiveRole(ctx, manager, second.ID); err != nil {
		t.Fatal(err)
	}
	archiveAfter, _, err := h.store.RBAC().AgentGrantVersion(ctx, alternateAgentID)
	if err != nil {
		t.Fatal(err)
	}
	assertGrants(alternateAgentID, domain.PermissionResourcesRead)
	checkRevocationBatch(t, h, want, true)

	h = reopenClaimReplayHarness(t, h)
	reader := h.store.Database().Reader()
	seen := make(map[string]bool)
	checkLink := func(action, roleID, ownerID, agentID string, before, after int64, wantTasks int) {
		t.Helper()
		var change string
		var matches int
		err := reader.QueryRowContext(ctx, `
			SELECT count(*), coalesce(min(json_extract(g.detail, '$.grant_change_id')), '')
			FROM audit_events r JOIN audit_events g
			  ON json_extract(g.detail, '$.grant_change_id') = json_extract(r.detail, '$.grant_change_id')
			WHERE r.action = ? AND json_extract(r.detail, '$.role_id') = ?
			  AND r.actor_id = ? AND g.actor_id = ? AND length(json_extract(r.detail, '$.reason_code')) > 0
			  AND json_extract(r.detail, '$.removed_host_write_grants') = 1
			  AND g.action = ? AND json_extract(g.detail, '$.reason_code') = 'role_write_pruned'
			  AND json_extract(g.detail, '$.owner_id') = ? AND json_extract(g.detail, '$.agent_id') = ?
			  AND json_extract(g.detail, '$.version_before') = ? AND json_extract(g.detail, '$.version_after') = ?`,
			action, roleID, manager.User.ID, manager.User.ID, domain.AuditActionAgentGrantsChanged,
			ownerID, agentID, before, after).Scan(&matches, &change)
		if err != nil || matches != 1 || change == "" || seen[change] || after <= before {
			t.Fatalf("%s: linked grant audits = %d, revisions %d -> %d: %v", action, matches, before, after, err)
		}
		seen[change] = true
		var total, distinct int
		err = reader.QueryRowContext(ctx, `
			SELECT count(*), count(DISTINCT task_id) FROM audit_events
			WHERE action = ? AND json_extract(detail, '$.grant_change_id') = ?
			  AND json_extract(detail, '$.trigger') = 'permission_revoked'`,
			domain.AuditActionTaskTransitioned, change).Scan(&total, &distinct)
		if err != nil || total != wantTasks || distinct != wantTasks {
			t.Fatalf("%s: linked revocations = %d (distinct %d), want %d: %v", action, total, distinct, wantTasks, err)
		}
	}
	checkLink(domain.AuditActionRoleUpdated, shared.ID, testUserID, testAgentID, updateBefore, updateAfter, 1)
	checkLink(domain.AuditActionRoleAssigned, second.ID, alternateOwnerID, alternateAgentID, unbindBefore, unbindAfter, persistence.MaxPageLimit+1)
	checkLink(domain.AuditActionRoleArchived, second.ID, alternateOwnerID, alternateAgentID, archiveBefore, archiveAfter, 0)
	var redacted int
	err = reader.QueryRowContext(ctx, `SELECT count(*) FROM audit_events WHERE action = ?
		AND redacted_field_count > 0 AND instr(redacted_fields, 'detail.role_name') > 0
		AND instr(redaction_rules, ?) > 0`, domain.AuditActionRoleArchived, contract.RedactionRuleBearerToken).Scan(&redacted)
	if err != nil || redacted != 1 {
		t.Fatalf("archive redaction proof count = %d: %v", redacted, err)
	}
	var pruned, leaked int
	err = h.store.Database().Reader().QueryRowContext(ctx, `
		SELECT count(*) FROM audit_events
		 WHERE action = ? AND json_extract(detail, '$.reason_code') = 'role_write_pruned'`,
		domain.AuditActionAgentGrantsChanged).Scan(&pruned)
	if err != nil || pruned != 3 {
		t.Fatalf("role_write_pruned audit events = %d, want 3: %v", pruned, err)
	}
	err = h.store.Database().Reader().QueryRowContext(ctx,
		`SELECT count(*) FROM audit_events WHERE instr(detail, ?) > 0`, secretRoleName).Scan(&leaked)
	if err != nil || leaked != 0 {
		t.Fatalf("secret role name persisted in %d audit events: %v", leaked, err)
	}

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
