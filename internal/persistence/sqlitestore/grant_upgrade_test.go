package sqlitestore_test

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestGrantRevisionUpgradeFrom0041 builds a database through migration 0041 with the real
// migration runner, seeds historical Agents with and without scope rows, then upgrades through
// 0042. It verifies the scope marker, preserved grants, the permission-pruning trigger, and that
// an explicit empty scope survives a restart without restoring the historical scope.
func TestGrantRevisionUpgradeFrom0041(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	if _, ok := full.Lookup(42); !ok {
		t.Fatal("migration 0042 is missing")
	}

	preFiles := fstest.MapFS{}
	for _, migration := range full.Migrations() {
		if migration.Version > 41 {
			continue
		}
		preFiles[fmt.Sprintf("pre/%04d_%s.sql", migration.Version, migration.Name)] = &fstest.MapFile{
			Data: []byte(migration.Statements),
		}
	}
	preSet, err := migrate.Load(preFiles, "pre")
	if err != nil {
		t.Fatalf("build pre-0042 migration set: %v", err)
	}

	directory := t.TempDir()
	config := sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	}
	store, err := sqlitestore.New(ctx, config)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if _, err := preSet.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply migrations through 0041: %v", err)
	}
	applied, _, err := store.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("read schema version at 0041: %v", err)
	}
	if applied != 41 {
		t.Fatalf("schema version before upgrade = %d, want 41", applied)
	}

	ownerID := domain.UserID("33333333-3333-4333-8333-333333333333")
	scopedNodeID := domain.NodeID("29000000-0000-4000-8000-000000000004")
	unscopedNodeID := domain.NodeID("44444444-4444-4444-8444-444444444445")
	scopedAgentID := domain.AgentIdentityID("55555555-5555-4555-8555-555555555555")
	unscopedAgentID := domain.AgentIdentityID("66666666-6666-4666-8666-666666666666")
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	grantedAt := "2026-01-02T03:04:05.000000000Z"

	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: ownerID, Username: "grant-upgrade-owner", DisplayName: "Grant Upgrade Owner",
		Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create owner: %v", err)
	}
	scopedNode, err := domain.NewNode(scopedNodeID, "scoped-node", now)
	if err != nil {
		t.Fatalf("build scoped node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *scopedNode); err != nil {
		t.Fatalf("create scoped node: %v", err)
	}
	unscopedNode, err := domain.NewNode(unscopedNodeID, "unscoped-node", now)
	if err != nil {
		t.Fatalf("build unscoped node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *unscopedNode); err != nil {
		t.Fatalf("create unscoped node: %v", err)
	}
	scopedAgent, err := domain.NewAgentIdentity(scopedAgentID, scopedNodeID, "scoped-agent-fingerprint", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build scoped Agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *scopedAgent, ownerID); err != nil {
		t.Fatalf("create scoped Agent: %v", err)
	}
	unscopedAgent, err := domain.NewAgentIdentity(unscopedAgentID, unscopedNodeID, "unscoped-agent-fingerprint", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatalf("build unscoped Agent: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *unscopedAgent, ownerID); err != nil {
		t.Fatalf("create unscoped Agent: %v", err)
	}

	// The current RBAC writers already assume the 0042 revision columns, so the historical rows
	// are seeded directly into the 0041 tables.
	scopedPermissions := []domain.Permission{domain.PermissionNodesRead, domain.PermissionSystemdUnitWrite}
	unscopedPermissions := []domain.Permission{domain.PermissionNodesRead, domain.PermissionTelemetryRead}
	seedPermissions := func(agentID domain.AgentIdentityID, permissions []domain.Permission) {
		t.Helper()
		for _, permission := range permissions {
			if _, err := store.Database().Writer().ExecContext(ctx,
				`INSERT INTO rbac_agent_permission_grants (agent_id, permission, granted_at, granted_by) VALUES (?, ?, ?, ?)`,
				agentID, string(permission), grantedAt, ownerID); err != nil {
				t.Fatalf("seed permission %s for %s: %v", permission, agentID, err)
			}
		}
	}
	seedPermissions(scopedAgentID, scopedPermissions)
	seedPermissions(unscopedAgentID, unscopedPermissions)
	if _, err := store.Database().Writer().ExecContext(ctx,
		`INSERT INTO rbac_agent_scope_grants (agent_id, scope_type, scope_id, granted_at, granted_by) VALUES (?, ?, ?, ?, ?)`,
		scopedAgentID, string(contract.ScopeTypeNode), scopedNodeID, grantedAt, ownerID); err != nil {
		t.Fatalf("seed historical Agent scope: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx,
		`INSERT INTO rbac_agent_grant_state (agent_id, snapshotted_at, granted_by) VALUES (?, ?, ?)`,
		scopedAgentID, grantedAt, ownerID); err != nil {
		t.Fatalf("seed historical Agent permission snapshot: %v", err)
	}

	historicalScope := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: scopedNodeID}}
	assertPermissions := func(s *sqlitestore.Store, agentID domain.AgentIdentityID, want []domain.Permission) {
		t.Helper()
		got, err := s.RBAC().ListAgentPermissionGrants(ctx, agentID)
		if err != nil {
			t.Fatalf("list permission grants for %s: %v", agentID, err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("permission grants for %s = %v, want %v", agentID, got, want)
		}
	}
	assertScopes := func(s *sqlitestore.Store, agentID domain.AgentIdentityID, want []domain.ResourceScope) {
		t.Helper()
		got, err := s.RBAC().ListAgentScopeGrants(ctx, agentID)
		if err != nil {
			t.Fatalf("list scope grants for %s: %v", agentID, err)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("scope grants for %s = %v, want %v", agentID, got, want)
		}
	}
	assertSnapshot := func(s *sqlitestore.Store, agentID domain.AgentIdentityID, want bool) {
		t.Helper()
		exists, err := s.RBAC().AgentPermissionSnapshotExists(ctx, agentID)
		if err != nil {
			t.Fatalf("read permission snapshot marker for %s: %v", agentID, err)
		}
		if exists != want {
			t.Fatalf("permission snapshot marker for %s = %v, want %v", agentID, exists, want)
		}
	}

	assertPermissions(store, scopedAgentID, scopedPermissions)
	assertPermissions(store, unscopedAgentID, unscopedPermissions)
	assertScopes(store, scopedAgentID, historicalScope)
	assertScopes(store, unscopedAgentID, nil)
	assertSnapshot(store, scopedAgentID, true)
	assertSnapshot(store, unscopedAgentID, false)

	upgrade, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade through 0042: %v", err)
	}
	if upgrade.From != 41 {
		t.Fatalf("upgrade started from %d, want 41", upgrade.From)
	}
	if !slices.Contains(upgrade.Applied, 42) {
		t.Fatalf("upgrade applied %v, want 0042", upgrade.Applied)
	}

	scopedVersion, scopedExplicit, err := store.RBAC().AgentGrantVersion(ctx, scopedAgentID)
	if err != nil {
		t.Fatalf("read scoped Agent revision after upgrade: %v", err)
	}
	if !scopedExplicit {
		t.Error("historical Agent with scope rows must be marked scope_explicit after 0042")
	}
	unscopedVersion, unscopedExplicit, err := store.RBAC().AgentGrantVersion(ctx, unscopedAgentID)
	if err != nil {
		t.Fatalf("read unscoped Agent revision after upgrade: %v", err)
	}
	if unscopedExplicit {
		t.Error("historical Agent without scope rows must not be marked scope_explicit by 0042")
	}
	assertPermissions(store, scopedAgentID, scopedPermissions)
	assertPermissions(store, unscopedAgentID, unscopedPermissions)
	assertScopes(store, scopedAgentID, historicalScope)
	assertScopes(store, unscopedAgentID, nil)
	assertSnapshot(store, scopedAgentID, true)
	assertSnapshot(store, unscopedAgentID, false)

	if pruned, err := store.RBAC().RemoveAgentHostWrites(ctx, ownerID, nil, []domain.Permission{domain.PermissionSystemdUnitWrite}); err != nil {
		t.Fatalf("prune historical host write: %v", err)
	} else if pruned != 1 {
		t.Fatalf("pruned host writes = %d, want 1", pruned)
	}
	scopedVersionAfterPrune, _, err := store.RBAC().AgentGrantVersion(ctx, scopedAgentID)
	if err != nil {
		t.Fatalf("read scoped Agent revision after pruning: %v", err)
	}
	if scopedVersionAfterPrune <= scopedVersion {
		t.Errorf("permission pruning trigger did not advance grant_version: before=%d after=%d", scopedVersion, scopedVersionAfterPrune)
	}
	unscopedVersionAfterPrune, _, err := store.RBAC().AgentGrantVersion(ctx, unscopedAgentID)
	if err != nil {
		t.Fatalf("read unscoped Agent revision after pruning: %v", err)
	}
	if unscopedVersionAfterPrune != unscopedVersion {
		t.Errorf("pruning one Agent changed another Agent's grant_version: before=%d after=%d", unscopedVersion, unscopedVersionAfterPrune)
	}
	assertPermissions(store, scopedAgentID, []domain.Permission{domain.PermissionNodesRead})
	assertPermissions(store, unscopedAgentID, unscopedPermissions)

	if err := store.RBAC().SetAgentScopeGrants(ctx, scopedAgentID, nil, ownerID, now); err != nil {
		t.Fatalf("clear scoped Agent scopes explicitly: %v", err)
	}
	scopedVersionAfterClear, scopedExplicit, err := store.RBAC().AgentGrantVersion(ctx, scopedAgentID)
	if err != nil {
		t.Fatalf("read scoped Agent revision after explicit clear: %v", err)
	}
	if !scopedExplicit {
		t.Error("explicit empty scope clear must keep scope_explicit set")
	}
	if scopedVersionAfterClear <= scopedVersionAfterPrune {
		t.Errorf("explicit empty scope clear did not advance grant_version: before=%d after=%d", scopedVersionAfterPrune, scopedVersionAfterClear)
	}
	assertScopes(store, scopedAgentID, nil)

	if err := store.RBAC().SetAgentScopeGrants(ctx, unscopedAgentID, nil, ownerID, now); err != nil {
		t.Fatalf("clear unscoped Agent scopes explicitly: %v", err)
	}
	unscopedVersionAfterClear, unscopedExplicit, err := store.RBAC().AgentGrantVersion(ctx, unscopedAgentID)
	if err != nil {
		t.Fatalf("read unscoped Agent revision after explicit clear: %v", err)
	}
	if !unscopedExplicit {
		t.Error("explicit empty scope clear must mark the legacy Agent explicit")
	}
	if unscopedVersionAfterClear <= unscopedVersionAfterPrune {
		t.Errorf("explicit empty scope clear did not advance legacy Agent grant_version: before=%d after=%d", unscopedVersionAfterPrune, unscopedVersionAfterClear)
	}
	assertScopes(store, unscopedAgentID, nil)

	if err := store.Close(); err != nil {
		t.Fatalf("close store before restart: %v", err)
	}
	reopened, err := sqlitestore.New(ctx, config)
	if err != nil {
		t.Fatalf("reopen store after restart: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	restarted, err := reopened.Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate after restart: %v", err)
	}
	if !restarted.NoOp {
		t.Errorf("migration after restart applied %v, want a no-op", restarted.Applied)
	}

	restartedScopedVersion, restartedScopedExplicit, err := reopened.RBAC().AgentGrantVersion(ctx, scopedAgentID)
	if err != nil {
		t.Fatalf("read scoped Agent revision after restart: %v", err)
	}
	if !restartedScopedExplicit {
		t.Error("explicit empty scope marker was lost across restart")
	}
	if restartedScopedVersion != scopedVersionAfterClear {
		t.Errorf("scoped Agent revision after restart = %d, want %d", restartedScopedVersion, scopedVersionAfterClear)
	}
	assertScopes(reopened, scopedAgentID, nil)
	assertPermissions(reopened, scopedAgentID, []domain.Permission{domain.PermissionNodesRead})
	assertSnapshot(reopened, scopedAgentID, true)

	restartedUnscopedVersion, restartedUnscopedExplicit, err := reopened.RBAC().AgentGrantVersion(ctx, unscopedAgentID)
	if err != nil {
		t.Fatalf("read unscoped Agent revision after restart: %v", err)
	}
	if !restartedUnscopedExplicit {
		t.Error("explicit empty scope marker on the legacy Agent was lost across restart")
	}
	if restartedUnscopedVersion != unscopedVersionAfterClear {
		t.Errorf("unscoped Agent revision after restart = %d, want %d", restartedUnscopedVersion, unscopedVersionAfterClear)
	}
	assertScopes(reopened, unscopedAgentID, nil)
	assertPermissions(reopened, unscopedAgentID, unscopedPermissions)
	assertSnapshot(reopened, unscopedAgentID, false)
}
