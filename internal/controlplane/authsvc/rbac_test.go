package authsvc_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestCustomRolePersistenceAndEffectivePermissions proves a custom role unions with the preset
// role, is visible to the account loader, and writes the role-creation audit action.
func TestCustomRolePersistenceAndEffectivePermissions(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)

	created, _ := createUser(t, service, clock, ownerCtx, "auditor", domain.RoleViewer)
	role, err := service.CreateRole(ctx, ownerCtx, app.RoleCreateInput{
		Name:        "audit-reader",
		Description: "Read the audit log without administering accounts",
		Permissions: []domain.Permission{domain.PermissionAuditRead},
	})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	updated, err := service.AssignCustomRole(ctx, ownerCtx, created.User.ID, role.ID, true)
	if err != nil {
		t.Fatalf("AssignCustomRole: %v", err)
	}
	if !domain.HasPermission(updated.Permissions, domain.PermissionAuditRead) {
		t.Errorf("custom role permission missing from effective set: %v", updated.Permissions)
	}
	if !domain.HasPermission(updated.Permissions, domain.PermissionNodesRead) {
		t.Error("preset Viewer permission must remain in the union")
	}
	if len(updated.CustomRoles) != 1 || updated.CustomRoles[0] != role.ID {
		t.Errorf("custom role ids = %v, want %s", updated.CustomRoles, role.ID)
	}
	var count int
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM audit_events WHERE action = ?", domain.AuditActionRoleCreated).Scan(&count); err != nil {
		t.Fatalf("count role-created audit events: %v", err)
	}
	if count != 1 {
		t.Errorf("role-created audit events = %d, want 1", count)
	}
}

// TestPermissionReductionAppliesImmediately proves a custom-role reduction is visible on the
// next authentication read, without a restart or a cached permission set.
func TestPermissionReductionAppliesImmediately(t *testing.T) {
	service, _, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)

	_, viewerSession := createUser(t, service, clock, ownerCtx, "scoped-admin", domain.RoleViewer)
	role, err := service.CreateRole(ctx, ownerCtx, app.RoleCreateInput{
		Name:        "user-manager",
		Permissions: []domain.Permission{domain.PermissionUsersManage},
	})
	if err != nil {
		t.Fatalf("CreateRole: %v", err)
	}
	if _, err := service.AssignCustomRole(ctx, ownerCtx, viewerSession.User.ID, role.ID, true); err != nil {
		t.Fatalf("AssignCustomRole: %v", err)
	}
	before, err := service.Authenticate(ctx, viewerSession.SessionToken, testOrigin)
	if err != nil {
		t.Fatalf("Authenticate before reduction: %v", err)
	}
	if err := app.RequirePermission(before, domain.PermissionUsersManage); err != nil {
		t.Fatalf("custom role did not grant users.manage: %v", err)
	}
	if _, err := service.UpdateRole(ctx, ownerCtx, role.ID, app.RoleCreateInput{
		Name:        role.Name,
		Permissions: []domain.Permission{domain.PermissionNodesRead},
	}); err != nil {
		t.Fatalf("UpdateRole: %v", err)
	}
	after, err := service.Authenticate(ctx, viewerSession.SessionToken, testOrigin)
	if err != nil {
		t.Fatalf("Authenticate after reduction: %v", err)
	}
	if err := app.RequirePermission(after, domain.PermissionUsersManage); err == nil {
		t.Error("permission reduction did not apply to the next authenticated read")
	}
}

// TestUserDisableRevokesAgentsAndScopes proves account deactivation is a revocation: sessions,
// Agent identities and resource scopes cannot survive it.
func TestUserDisableRevokesAgentsAndScopes(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	ownerCtx := contextFor(owner)

	now := time.Date(2026, 6, 7, 8, 9, 10, 0, time.UTC)
	node, err := domain.NewNode("66666666-6666-4666-8666-666666666666", "scoped-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	created, err := service.CreateUser(ctx, ownerCtx, app.UserCreateInput{
		Username:    "scoped-user",
		DisplayName: "Scoped User",
		Role:        domain.RoleViewer,
		Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}},
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	agent, err := domain.NewAgentIdentity("77777777-7777-4777-8777-777777777777", node.ID, "fingerprint", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build Agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *agent, created.User.ID); err != nil {
		t.Fatalf("create Agent identity: %v", err)
	}
	disabled := domain.UserStatusDisabled
	if _, err := service.UpdateUser(ctx, ownerCtx, created.User.ID, app.UserPatchInput{Status: &disabled}); err != nil {
		t.Fatalf("disable account: %v", err)
	}
	reloaded, err := store.Agents().GetAgentIdentity(ctx, agent.ID)
	if err != nil {
		t.Fatalf("reload Agent identity: %v", err)
	}
	if reloaded.Status() != contract.AgentIdentityStatusRevoked {
		t.Errorf("Agent status = %s, want revoked", reloaded.Status())
	}
	authorization, err := store.Auth().GetAuthorization(ctx, created.User.ID)
	if err != nil {
		t.Fatalf("read authorization after disable: %v", err)
	}
	if len(authorization.Scopes) != 0 {
		t.Errorf("resource scopes after disable = %v, want empty", authorization.Scopes)
	}
}

// TestDenialAuditIsRecorded proves a refusal appends a denied event with only the stable reason.
func TestDenialAuditIsRecorded(t *testing.T) {
	service, store, clock := newService(t)
	ctx := context.Background()
	_, ownerSecret := setupOwner(t, service, clock)
	owner := loginWithTOTP(t, service, clock, ownerSecret)
	actor := contextFor(owner).Actor(domain.TransportREST)
	if err := service.RecordDenial(ctx, actor, []domain.ResourceScope{domain.InstanceScope()}, "scope_not_granted"); err != nil {
		t.Fatalf("RecordDenial: %v", err)
	}
	var (
		outcome string
		reason  string
	)
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT outcome, json_extract(detail, '$.reason') FROM audit_events
		 WHERE action = ? ORDER BY sequence DESC LIMIT 1`, domain.AuditActionAuthorizationDenied).Scan(&outcome, &reason); err != nil {
		t.Fatalf("read denial audit event: %v", err)
	}
	if outcome != string(domain.AuditOutcomeDenied) {
		t.Errorf("audit outcome = %q, want denied", outcome)
	}
	if reason != "scope_not_granted" {
		t.Errorf("audit reason = %q, want scope_not_granted", reason)
	}
}
