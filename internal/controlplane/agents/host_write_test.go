package agents_test

import (
	"context"
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestAgentHostWriteSnapshotIsolation proves that host write permissions are isolated to
// explicit Agent snapshots. An old identity without a snapshot cannot keep residual write
// grants, an explicit empty snapshot stays empty, an explicit grant is effective only inside
// the owning user's ceiling, and granting capabilities never mints a write permission.
func TestAgentHostWriteSnapshotIsolation(t *testing.T) {
	t.Parallel()

	t.Run("scope_clear_is_durable_and_omission_preserves_each_snapshot", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		agent := hostWriteEnrollAgent(t, f)
		ctx := f.ctx
		version := func(explicit bool) int64 {
			t.Helper()
			v, marked, err := f.store.RBAC().AgentGrantVersion(ctx, agent.ID)
			if err != nil || v < 1 || marked != explicit {
				t.Fatalf("version=%d explicit=%v want explicit=%v: %v", v, marked, explicit, err)
			}
			return v
		}
		bound := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: agent.NodeID}
		initial, err := f.agents.ResolveAgentActor(ctx, agent.ID)
		if err != nil || !slices.Equal(initial.Scopes, []domain.ResourceScope{bound}) || len(initial.Permissions) == 0 {
			t.Fatalf("enrollment did not preserve node binding and read grants: %v", err)
		}
		before := version(false)
		view, err := f.agents.SetGrants(ctx, f.actor, agent.ID, app.AgentGrantInput{Scopes: []domain.ResourceScope{}})
		if err != nil || len(view.EffectiveScope) != 0 || !slices.Equal(view.EffectivePermissions, initial.Permissions) {
			t.Fatalf("scope-only clear changed permissions or restored the node: %v", err)
		}
		cleared := version(true)
		if cleared <= before {
			t.Fatal("scope clear did not invalidate the old version")
		}
		read := []domain.Permission{domain.PermissionResourcesRead}
		view, err = f.agents.SetGrants(ctx, f.actor, agent.ID, app.AgentGrantInput{Permissions: read})
		if err != nil || len(view.EffectiveScope) != 0 || !slices.Equal(view.EffectivePermissions, read) {
			t.Fatalf("permission-only update restored the node or lost read grants: %v", err)
		}
		updated := version(true)
		if updated <= cleared {
			t.Fatal("permission change did not invalidate the old version")
		}
		for _, bad := range []app.AgentGrantInput{
			{},
			{Scopes: []domain.ResourceScope{bound, bound}},
			{Permissions: []domain.Permission{read[0], read[0]}},
			{Scopes: []domain.ResourceScope{bound, {Type: contract.ScopeTypeNode, ID: "29000001-0000-4000-8000-000000000001"}}},
		} {
			if _, err := f.agents.SetGrants(ctx, f.actor, agent.ID, bad); !isAuthCode(err, app.AuthCodeValidationFailed) {
				t.Fatalf("malformed or mixed grant accepted: %v", err)
			}
		}
		resolved, err := f.agents.ResolveAgentActor(ctx, agent.ID)
		if err != nil || len(resolved.Scopes) != 0 || !slices.Equal(resolved.Permissions, read) || version(true) != updated {
			t.Fatalf("rejected input changed cleared grants: %v", err)
		}
	})

	t.Run("explicit_empty_snapshot_and_set_capabilities", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		agent := hostWriteEnrollAgent(t, f)

		view, err := f.agents.SetGrants(f.ctx, f.actor, agent.ID, app.AgentGrantInput{
			Permissions: []domain.Permission{},
			Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}},
		})
		if err != nil {
			t.Fatalf("set explicit empty snapshot: %v", err)
		}
		if len(view.EffectivePermissions) != 0 {
			t.Fatalf("explicit empty snapshot effective permissions = %v, want empty", view.EffectivePermissions)
		}

		hasSnapshot, err := f.store.RBAC().AgentPermissionSnapshotExists(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read snapshot state: %v", err)
		}
		if !hasSnapshot {
			t.Fatal("explicit empty snapshot did not persist its snapshot marker")
		}
		stored, err := f.store.RBAC().ListAgentPermissionGrants(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read stored grants: %v", err)
		}
		if len(stored) != 0 {
			t.Fatalf("stored grants for explicit empty snapshot = %v, want none", stored)
		}

		actor, err := f.agents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("resolve explicit empty Agent: %v", err)
		}
		if len(actor.Permissions) != 0 {
			t.Fatalf("explicit empty snapshot resolved permissions = %v, want empty", actor.Permissions)
		}

		if _, err := f.agents.SetCapabilities(f.ctx, f.actor, agent.ID, hostWriteAllCapabilities()); err != nil {
			t.Fatalf("set all capabilities on explicit empty snapshot: %v", err)
		}
		actor, err = f.agents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("resolve after SetCapabilities: %v", err)
		}
		if len(actor.Permissions) != 0 {
			t.Fatalf("SetCapabilities widened explicit empty snapshot to %v", actor.Permissions)
		}
		stored, err = f.store.RBAC().ListAgentPermissionGrants(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read stored grants after SetCapabilities: %v", err)
		}
		if len(stored) != 0 {
			t.Fatalf("SetCapabilities wrote permissions %v into the explicit empty snapshot", stored)
		}
	})

	t.Run("explicit_grant_and_owner_ceiling", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		agent := hostWriteEnrollAgent(t, f)

		view, err := f.agents.SetGrants(f.ctx, f.actor, agent.ID, app.AgentGrantInput{
			Permissions: hostWritePermissions(),
			Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}},
		})
		if err != nil {
			t.Fatalf("set explicit host write grant: %v", err)
		}
		hostWriteAssertAll(t, "explicit grant view", view.EffectivePermissions)

		hasSnapshot, err := f.store.RBAC().AgentPermissionSnapshotExists(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read snapshot state: %v", err)
		}
		if !hasSnapshot {
			t.Fatal("explicit host write grant did not persist its snapshot marker")
		}
		stored, err := f.store.RBAC().ListAgentPermissionGrants(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read persisted grants: %v", err)
		}
		hostWriteAssertAll(t, "persisted explicit grant", stored)

		actor, err := f.agents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("resolve explicitly granted Agent: %v", err)
		}
		hostWriteAssertAll(t, "explicit grant read-back", actor.Permissions)
		for _, permission := range hostWritePermissions() {
			if !actor.Can(permission) {
				t.Errorf("explicit grant read-back actor cannot use %q: %v", permission, actor.Permissions)
			}
		}

		now := f.clock.Now()
		const operatorID = "44444444-4444-4444-8444-444444444444"
		if err := f.store.Users().CreateUser(f.ctx, persistence.UserAccount{
			ID: operatorID, Username: "host-write-operator", DisplayName: "Host Write Operator",
			Status: persistence.UserStatusActive, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("create Operator owner: %v", err)
		}
		if err := f.store.Auth().SetRole(f.ctx, operatorID, domain.RoleOperator, f.actor.Principal.ID, now); err != nil {
			t.Fatalf("set Operator role: %v", err)
		}
		if err := f.store.Auth().SetScopes(f.ctx, operatorID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
			t.Fatalf("set Operator scope: %v", err)
		}

		operatorAgent, err := domain.NewAgentIdentity(
			"55555555-5555-4555-8555-555555555555",
			f.other,
			"operator-agent-fingerprint",
			contract.AgentKeyAlgorithmMLDsaX65,
			now,
		)
		if err != nil {
			t.Fatalf("build Operator Agent: %v", err)
		}
		operatorAgent.DisplayName = "operator-agent"
		if err := operatorAgent.ApplyTrigger("enrollment_consumed", now); err != nil {
			t.Fatalf("activate Operator Agent: %v", err)
		}
		if err := f.store.Agents().CreateAgentIdentity(f.ctx, *operatorAgent, operatorID); err != nil {
			t.Fatalf("create Operator Agent: %v", err)
		}
		if err := f.store.RBAC().SetAgentPermissionGrants(f.ctx, operatorAgent.ID,
			[]domain.Permission{domain.PermissionNodesRead}, operatorID, now); err != nil {
			t.Fatalf("set Operator Agent snapshot: %v", err)
		}

		operatorActor, err := f.agents.ResolveAgentActor(f.ctx, operatorAgent.ID)
		if err != nil {
			t.Fatalf("resolve Operator-owned Agent: %v", err)
		}
		if !domain.HasPermission(operatorActor.Permissions, domain.PermissionNodesRead) {
			t.Errorf("Operator-owned Agent lost its read permission: %v", operatorActor.Permissions)
		}
		hostWriteAssertNone(t, "Operator-owned Agent", operatorActor.Permissions)

		_, err = f.agents.SetGrants(f.ctx, f.actor, operatorAgent.ID, app.AgentGrantInput{
			Permissions: hostWritePermissions(),
			Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: operatorAgent.NodeID}},
		})
		if !isAuthCode(err, app.AuthCodePermissionDenied) {
			t.Fatalf("grant exceeding Operator owner error = %v, want permission denied", err)
		}
		remaining, err := f.store.RBAC().ListAgentPermissionGrants(f.ctx, operatorAgent.ID)
		if err != nil {
			t.Fatalf("read Operator Agent grants after refusal: %v", err)
		}
		if len(remaining) != 1 || remaining[0] != domain.PermissionNodesRead {
			t.Fatalf("refused grant changed stored permissions to %v", remaining)
		}

		// A dormant read grant stays stored but ineffective when only the
		// scope is cleared. It cannot block a manager's attempt to narrow it.
		dormant := []domain.Permission{domain.PermissionUsersRead}
		if err := f.store.RBAC().SetAgentPermissionGrants(f.ctx, operatorAgent.ID, dormant, operatorID, now); err != nil {
			t.Fatal(err)
		}
		snapshot, err := f.agents.AgentGrants(f.ctx, f.actor, operatorAgent.ID)
		if err != nil || !snapshot.PermissionsExplicit || snapshot.ScopesExplicit || !slices.Equal(snapshot.Permissions, dormant) {
			t.Fatalf("stored and effective ceilings were confused: %+v %v", snapshot, err)
		}
		request := app.AgentGrantInput{Scopes: []domain.ResourceScope{}, IdempotencyKey: "scope-03"}
		for _, replay := range []bool{false, true} {
			receipt, err := f.agents.ReplaceGrants(f.ctx, f.actor, operatorAgent.ID, request, snapshot.Version)
			if err != nil || receipt.Replayed != replay || !slices.Equal(receipt.Value.Permissions, dormant) ||
				!receipt.Value.ScopesExplicit || len(receipt.Value.Scopes) != 0 {
				t.Fatalf("scope-only clear did not preserve the read ceiling: %+v %v", receipt, err)
			}
		}
		resolved, err := f.agents.ResolveAgentActor(f.ctx, operatorAgent.ID)
		if err != nil || resolved.Can(domain.PermissionUsersRead) || len(resolved.Scopes) != 0 {
			t.Fatalf("scope-only clear activated a dormant grant: %v", err)
		}

		if _, err := f.agents.SetGrants(f.ctx, f.actor, operatorAgent.ID, app.AgentGrantInput{Scopes: []domain.ResourceScope{}}); err != nil {
			t.Fatal(err)
		}
		var counted int
		err = f.store.Database().Reader().QueryRowContext(f.ctx, `
			SELECT count(*) FROM audit_events WHERE action = ?
			  AND json_extract(detail, '$.agent_id') = ?
			  AND json_extract(detail, '$.permission_count') = 1
			  AND json_extract(detail, '$.scope_count') = 0`,
			domain.AuditActionAgentGrantsChanged, operatorAgent.ID).Scan(&counted)
		if err != nil || counted != 2 {
			t.Fatalf("stored permission count missing on versioned or compatibility write: %d %v", counted, err)
		}

		// A stored row that asks for more than the owner holds is still bounded at read time.
		overgrant := append(hostWritePermissions(), domain.PermissionNodesRead)
		if err := f.store.RBAC().SetAgentPermissionGrants(f.ctx, operatorAgent.ID, overgrant, operatorID, now); err != nil {
			t.Fatalf("persist over-grant for ceiling check: %v", err)
		}
		operatorActor, err = f.agents.ResolveAgentActor(f.ctx, operatorAgent.ID)
		if err != nil {
			t.Fatalf("resolve over-granted Operator Agent: %v", err)
		}
		if !domain.HasPermission(operatorActor.Permissions, domain.PermissionNodesRead) {
			t.Errorf("over-granted Operator Agent lost its read permission: %v", operatorActor.Permissions)
		}
		hostWriteAssertNone(t, "over-granted Operator-owned Agent", operatorActor.Permissions)
	})

	t.Run("restoring_capability_cannot_restore_writes", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		agent := hostWriteEnrollAgent(t, f)
		replace := func(caps []domain.AgentCapability) {
			t.Helper()
			if _, err := f.agents.SetCapabilities(f.ctx, f.actor, agent.ID, caps); err != nil {
				t.Fatal(err)
			}
		}
		replace(hostWriteAllCapabilities())
		write := append(hostWritePermissions(), domain.PermissionResourcesRead)
		if _, err := f.agents.SetGrants(f.ctx, f.actor, agent.ID, app.AgentGrantInput{Permissions: write}); err != nil {
			t.Fatal(err)
		}
		before, _, err := f.store.RBAC().AgentGrantVersion(f.ctx, agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		replace([]domain.AgentCapability{{Kind: contract.AgentCapabilityKindSystemdLifecycle}})
		after, _, err := f.store.RBAC().AgentGrantVersion(f.ctx, agent.ID)
		if err != nil || after <= before {
			t.Fatalf("capability pruning revision %d -> %d: %v", before, after, err)
		}
		var linked int
		err = f.store.Database().Reader().QueryRowContext(f.ctx, `SELECT count(*) FROM audit_events
			WHERE action = ? AND json_extract(detail, '$.agent_id') = ?
			AND json_extract(detail, '$.owner_id') = ?
			AND json_extract(detail, '$.reason_code') = 'capabilities_replaced'
			AND length(json_extract(detail, '$.grant_change_id')) > 0
			AND json_extract(detail, '$.version_before') = ? AND json_extract(detail, '$.version_after') = ?`,
			domain.AuditActionAgentGrantsChanged, agent.ID, f.actor.Principal.ID, before, after).Scan(&linked)
		if err != nil || linked != 1 {
			t.Fatalf("capability pruning audit count = %d: %v", linked, err)
		}
		replace(hostWriteAllCapabilities())
		current, err := f.agents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range write {
			want := p == domain.PermissionResourcesRead || p == domain.PermissionSystemdUnitWrite ||
				p == domain.PermissionSystemdDaemonReload || p == domain.PermissionSystemdDropinWrite
			if current.Can(p) != want {
				t.Errorf("permission %s after capability restoration: want %v", p, want)
			}
		}
		replace(nil)
		replace(hostWriteAllCapabilities())
		current, err = f.agents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil || !current.Can(domain.PermissionResourcesRead) {
			t.Fatalf("read grant lost: %v", err)
		}
		hostWriteAssertNone(t, "restored all server capabilities", current.Permissions)
	})

	t.Run("missing_snapshot_filters_residual_writes", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		agent := hostWriteEnrollAgent(t, f)

		if _, err := f.agents.SetCapabilities(f.ctx, f.actor, agent.ID, hostWriteAllCapabilities()); err != nil {
			t.Fatalf("set all capabilities before legacy read: %v", err)
		}
		residual := append(hostWritePermissions(), domain.PermissionNodesRead)
		if err := f.store.RBAC().SetAgentPermissionGrants(f.ctx, agent.ID, residual, f.actor.Principal.ID, f.clock.Now()); err != nil {
			t.Fatalf("store residual legacy grants: %v", err)
		}

		hasSnapshot, err := f.store.RBAC().AgentPermissionSnapshotExists(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read snapshot state: %v", err)
		}
		if !hasSnapshot {
			t.Fatal("residual grant fixture must persist a real snapshot marker before wrapping")
		}
		stored, err := f.store.RBAC().ListAgentPermissionGrants(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("read residual grants: %v", err)
		}
		hostWriteAssertAll(t, "residual stored grants", stored)
		if !domain.HasPermission(stored, domain.PermissionNodesRead) {
			t.Fatalf("residual stored grants lost nodes.read: %v", stored)
		}

		legacyStore := &legacySnapshotStore{
			Store: f.store,
			rbac:  legacySnapshotRBAC{RBACRepository: f.store.RBAC()},
		}
		legacyAgents, err := agents.New(agents.Config{Store: legacyStore, Clock: f.clock, TaskRevoker: f.tasks})
		if err != nil {
			t.Fatalf("build legacy snapshot service: %v", err)
		}
		legacyActor, err := legacyAgents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("resolve legacy Agent without snapshot: %v", err)
		}
		if !domain.HasPermission(legacyActor.Permissions, domain.PermissionNodesRead) {
			t.Errorf("legacy Agent lost its non-write grant: %v", legacyActor.Permissions)
		}
		hostWriteAssertNone(t, "legacy Agent without snapshot", legacyActor.Permissions)

		view, err := legacyAgents.SetCapabilities(f.ctx, f.actor, agent.ID, hostWriteAllCapabilities())
		if err != nil {
			t.Fatalf("set capabilities on legacy Agent: %v", err)
		}
		if !domain.HasPermission(view.EffectivePermissions, domain.PermissionNodesRead) {
			t.Errorf("legacy SetCapabilities view lost its non-write grant: %v", view.EffectivePermissions)
		}
		hostWriteAssertNone(t, "legacy SetCapabilities view", view.EffectivePermissions)
		legacyActor, err = legacyAgents.ResolveAgentActor(f.ctx, agent.ID)
		if err != nil {
			t.Fatalf("resolve legacy Agent after SetCapabilities: %v", err)
		}
		if !domain.HasPermission(legacyActor.Permissions, domain.PermissionNodesRead) {
			t.Errorf("legacy Agent lost its non-write grant after SetCapabilities: %v", legacyActor.Permissions)
		}
		hostWriteAssertNone(t, "legacy Agent after SetCapabilities", legacyActor.Permissions)
	})
}

func hostWritePermissions() []domain.Permission {
	return []domain.Permission{
		domain.PermissionDockerContainerWrite,
		domain.PermissionComposeServiceWrite,
		domain.PermissionSystemdUnitWrite,
		domain.PermissionSystemdDaemonReload,
		domain.PermissionSystemdDropinWrite,
		domain.PermissionPackageUpgrade,
	}
}

func hostWriteAllCapabilities() []domain.AgentCapability {
	capabilities := make([]domain.AgentCapability, 0, len(contract.AgentCapabilityKindValues))
	for _, kind := range contract.AgentCapabilityKindValues {
		capabilities = append(capabilities, domain.AgentCapability{Kind: kind})
	}
	return capabilities
}

func hostWriteEnrollAgent(t *testing.T, f *fixture) domain.AgentIdentity {
	t.Helper()
	pair, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate Agent key: %v", err)
	}
	issued := issue(t, f, "idem-host-write")
	completed, err := complete(t, f, issued.BootstrapToken, pair)
	if err != nil {
		t.Fatalf("complete enrollment: %v", err)
	}
	return completed.Agent
}

func hostWriteAssertNone(t *testing.T, label string, permissions []domain.Permission) {
	t.Helper()
	for _, permission := range hostWritePermissions() {
		if domain.HasPermission(permissions, permission) {
			t.Errorf("%s: permissions %v contain host write %q", label, permissions, permission)
		}
	}
}

func hostWriteAssertAll(t *testing.T, label string, permissions []domain.Permission) {
	t.Helper()
	for _, permission := range hostWritePermissions() {
		if !domain.HasPermission(permissions, permission) {
			t.Errorf("%s: permissions %v lack host write %q", label, permissions, permission)
		}
	}
}

// legacySnapshotStore hides the explicit snapshot marker while preserving the persisted
// grant rows. It simulates an identity enrolled before the snapshot marker existed.
type legacySnapshotStore struct {
	persistence.Store
	rbac persistence.RBACRepository
}

func (s *legacySnapshotStore) RBAC() persistence.RBACRepository {
	return s.rbac
}

// legacySnapshotRBAC reports no explicit snapshot while delegating every other read to the
// real store, so residual grants remain visible to the legacy authorization path.
type legacySnapshotRBAC struct {
	persistence.RBACRepository
}

func (legacySnapshotRBAC) AgentPermissionSnapshotExists(context.Context, domain.AgentIdentityID) (bool, error) {
	return false, nil
}
