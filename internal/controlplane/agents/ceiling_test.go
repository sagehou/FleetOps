package agents_test

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestAgentSnapshotDoesNotBroadenOnOwnerIncrease proves the Agent's own permission snapshot is
// fixed: giving the owning account more permissions must not silently widen an existing Agent.
func TestAgentSnapshotDoesNotBroadenOnOwnerIncrease(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Date(2026, 8, 9, 10, 11, 12, 0, time.UTC)
	userID := domain.UserID("11111111-1111-4111-8111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "ceiling-owner", DisplayName: "Ceiling Owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	if err := store.Auth().SetRole(ctx, userID, domain.RoleViewer, userID, now); err != nil {
		t.Fatalf("set owner role: %v", err)
	}
	if err := store.Auth().SetScopes(ctx, userID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("set owner scope: %v", err)
	}
	node, err := domain.NewNode("22222222-2222-4222-8222-222222222222", "ceiling-node", now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	agent, err := domain.NewAgentIdentity("33333333-3333-4333-8333-333333333333", node.ID, "fingerprint", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build Agent: %v", err)
	}
	agent.Capabilities = []domain.AgentCapability{{Kind: contract.AgentCapabilityKindMetrics}}
	if err := store.Agents().CreateAgentIdentity(ctx, *agent, userID); err != nil {
		t.Fatalf("create Agent: %v", err)
	}
	if err := store.RBAC().SetAgentPermissionGrants(ctx, agent.ID,
		[]domain.Permission{domain.PermissionNodesRead}, userID, now); err != nil {
		t.Fatalf("set Agent snapshot: %v", err)
	}
	service, err := agents.New(agents.Config{Store: store, TaskRevoker: &stubTaskRevoker{}})
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	actor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: userID},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
	}
	before, err := service.ListCapabilities(ctx, actor, agent.ID)
	if err != nil {
		t.Fatalf("list capabilities before increase: %v", err)
	}
	if !domain.HasPermission(before.EffectivePermissions, domain.PermissionNodesRead) {
		t.Errorf("snapshot permission missing: %v", before.EffectivePermissions)
	}
	if domain.HasPermission(before.EffectivePermissions, domain.PermissionNodesMetricsRead) {
		t.Errorf("capability-derived metric permission appeared without a snapshot grant: %v", before.EffectivePermissions)
	}
	if err := store.Auth().SetRole(ctx, userID, domain.RoleAdmin, userID, now); err != nil {
		t.Fatalf("increase owner role: %v", err)
	}
	after, err := service.ListCapabilities(ctx, actor, agent.ID)
	if err != nil {
		t.Fatalf("list capabilities after increase: %v", err)
	}
	if len(after.EffectivePermissions) != len(before.EffectivePermissions) {
		t.Errorf("owner permission increase changed Agent grants: before=%v after=%v",
			before.EffectivePermissions, after.EffectivePermissions)
	}
	if domain.HasPermission(after.EffectivePermissions, domain.PermissionNodesMetricsRead) {
		t.Errorf("owner permission increase silently broadened the Agent: %v", after.EffectivePermissions)
	}
}
