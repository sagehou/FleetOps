package sqlitestore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestRBACCustomRolePersistence covers custom role creation, assignment, archive and the
// fail-closed read after an archive.
func TestRBACCustomRolePersistence(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Date(2026, 4, 5, 6, 7, 8, 0, time.UTC)
	userID := domain.UserID("11111111-1111-4111-8111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "rbac-owner", DisplayName: "RBAC Owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	role := domain.CustomRole{
		ID:          "22222222-2222-4222-8222-222222222222",
		Name:        "audit-reader",
		Description: "Read the audit log without administering accounts",
		Permissions: []domain.Permission{domain.PermissionAuditRead},
		CreatedAt:   now,
		UpdatedAt:   now,
		CreatedBy:   userID,
	}
	if err := store.RBAC().CreateCustomRole(ctx, role); err != nil {
		t.Fatalf("create custom role: %v", err)
	}
	loaded, err := store.RBAC().GetCustomRole(ctx, role.ID)
	if err != nil {
		t.Fatalf("get custom role: %v", err)
	}
	if loaded.Name != role.Name || len(loaded.Permissions) != 1 || loaded.Permissions[0] != domain.PermissionAuditRead {
		t.Fatalf("stored role = %+v, want the declared name and permission", loaded)
	}
	if err := store.RBAC().SetUserCustomRoles(ctx, userID, []domain.CustomRoleID{role.ID}, userID, now); err != nil {
		t.Fatalf("assign custom role: %v", err)
	}
	assigned, err := store.RBAC().ListUserCustomRoles(ctx, userID)
	if err != nil {
		t.Fatalf("list user custom roles: %v", err)
	}
	if len(assigned) != 1 || assigned[0].ID != role.ID {
		t.Fatalf("assigned roles = %+v, want the one role", assigned)
	}
	if err := store.RBAC().ArchiveCustomRole(ctx, role.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("archive role: %v", err)
	}
	afterArchive, err := store.RBAC().ListUserCustomRoles(ctx, userID)
	if err != nil {
		t.Fatalf("list after archive: %v", err)
	}
	if len(afterArchive) != 0 {
		t.Errorf("archived role still contributes permissions: %+v", afterArchive)
	}
	if _, err := store.RBAC().GetCustomRole(ctx, role.ID); err != nil {
		t.Errorf("archived role must remain readable for audit: %v", err)
	}
	updated := role
	updated.Permissions = []domain.Permission{domain.PermissionNodesRead}
	if err := store.RBAC().UpdateCustomRole(ctx, updated); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("updating an archived role error = %v, want ErrNotFound/conflict", err)
	}
}

// TestRBACAgentGrantsAndOwnerRevocation covers the Agent snapshot and the system action that
// revokes every identity when its owning account is deactivated.
func TestRBACAgentGrantsAndOwnerRevocation(t *testing.T) {
	store := openStore(t)
	ctx := context.Background()
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	userID := domain.UserID("33333333-3333-4333-8333-333333333333")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "agent-owner", DisplayName: "Agent Owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	node, err := domain.NewNode("44444444-4444-4444-8444-444444444444", "node-one", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	agent, err := domain.NewAgentIdentity("55555555-5555-4555-8555-555555555555", node.ID, "fingerprint", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build Agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *agent, userID); err != nil {
		t.Fatalf("create Agent identity: %v", err)
	}
	permissions := []domain.Permission{domain.PermissionNodesRead, domain.PermissionTelemetryRead}
	if err := store.RBAC().SetAgentPermissionGrants(ctx, agent.ID, permissions, userID, now); err != nil {
		t.Fatalf("set Agent permissions: %v", err)
	}
	storedPermissions, err := store.RBAC().ListAgentPermissionGrants(ctx, agent.ID)
	if err != nil {
		t.Fatalf("list Agent permissions: %v", err)
	}
	if len(storedPermissions) != len(permissions) {
		t.Fatalf("stored Agent permissions = %v, want %v", storedPermissions, permissions)
	}
	hasSnapshot, err := store.RBAC().AgentPermissionSnapshotExists(ctx, agent.ID)
	if err != nil {
		t.Fatalf("read Agent snapshot state: %v", err)
	}
	if !hasSnapshot {
		t.Error("an explicit permission snapshot must record its state")
	}
	scopes := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}}
	if err := store.RBAC().SetAgentScopeGrants(ctx, agent.ID, scopes, userID, now); err != nil {
		t.Fatalf("set Agent scopes: %v", err)
	}
	storedScopes, err := store.RBAC().ListAgentScopeGrants(ctx, agent.ID)
	if err != nil {
		t.Fatalf("list Agent scopes: %v", err)
	}
	if len(storedScopes) != 1 || storedScopes[0].ID != node.ID {
		t.Fatalf("stored Agent scopes = %v, want the node scope", storedScopes)
	}
	agentVersion, explicit, err := store.RBAC().AgentGrantVersion(ctx, agent.ID)
	if err != nil || !explicit {
		t.Fatalf("expected explicit Agent scope: %v", err)
	}
	userVersion, err := store.RBAC().UserScopeVersion(ctx, userID)
	if err != nil {
		t.Fatal(err)
	}
	rollback := errors.New("abort grant changes")
	err = store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := repos.Auth().SetScopes(ctx, userID, nil); err != nil {
			return err
		}
		if err := repos.RBAC().SetAgentScopeGrants(ctx, agent.ID, nil, userID, now); err != nil {
			return err
		}
		if v, err := repos.RBAC().UserScopeVersion(ctx, userID); err != nil || v <= userVersion {
			t.Fatalf("user version did not advance: %v", err)
		}
		if v, marked, err := repos.RBAC().AgentGrantVersion(ctx, agent.ID); err != nil || !marked || v <= agentVersion {
			t.Fatalf("clearing scope did not advance version: %v", err)
		}
		return rollback
	})
	if !errors.Is(err, rollback) {
		t.Fatal(err)
	}
	if v, err := store.RBAC().UserScopeVersion(ctx, userID); err != nil || v != userVersion {
		t.Fatalf("user version survived rollback: %v", err)
	}
	if v, _, err := store.RBAC().AgentGrantVersion(ctx, agent.ID); err != nil || v != agentVersion {
		t.Fatalf("Agent version survived rollback: %v", err)
	}
	write := []domain.Permission{domain.PermissionSystemdUnitWrite}
	if err := store.RBAC().SetAgentPermissionGrants(ctx, agent.ID, write, userID, now); err != nil {
		t.Fatal(err)
	}
	beforePrune, _, err := store.RBAC().AgentGrantVersion(ctx, agent.ID)
	if err != nil || beforePrune <= agentVersion {
		t.Fatalf("permission replacement did not change revision: %v", err)
	}
	if n, err := store.RBAC().RemoveAgentHostWrites(ctx, userID, nil, write); err != nil || n != 1 {
		t.Fatalf("expected one pruned write: %v", err)
	}
	if v, _, err := store.RBAC().AgentGrantVersion(ctx, agent.ID); err != nil || v <= beforePrune {
		t.Fatalf("role revocation did not invalidate revision: %v", err)
	}
	revoked, err := store.Agents().RevokeAgentsForOwner(ctx, userID, "owner_disabled", now.Add(time.Minute))
	if err != nil {
		t.Fatalf("revoke Agent identities: %v", err)
	}
	if revoked != 1 {
		t.Errorf("revoked identities = %d, want 1", revoked)
	}
	reloaded, err := store.Agents().GetAgentIdentity(ctx, agent.ID)
	if err != nil {
		t.Fatalf("reload Agent identity: %v", err)
	}
	if reloaded.Status() != contract.AgentIdentityStatusRevoked {
		t.Errorf("Agent status = %s, want revoked", reloaded.Status())
	}
}
