package agents_test

import (
	"slices"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestAgentGroupScopeExpandsDescendantGroups proves that an Agent granted one
// parent node group resolves its effective scope to the concrete parent, child
// and grandchild groups in the same SQLite snapshot, without exposing a sibling
// group or rewriting the unexpanded stored snapshot. It also checks that the
// resolved grant is bounded by the owner's current scope and that an explicit
// empty scope remains empty instead of falling back to the bound node.
func TestAgentGroupScopeExpandsDescendantGroups(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := f.ctx

	root := createAgentGroup(t, f, "43434343-4343-4434-8343-434343434341", "root", nil)
	parent := createAgentGroup(t, f, "43434343-4343-4434-8343-434343434342", "parent", &root)
	child := createAgentGroup(t, f, "43434343-4343-4434-8343-434343434343", "child", &parent)
	grandchild := createAgentGroup(t, f, "43434343-4343-4434-8343-434343434344", "grandchild", &child)
	sibling := createAgentGroup(t, f, "43434343-4343-4434-8343-434343434345", "sibling", &root)

	agent := hostWriteEnrollAgent(t, f)
	parentScope := domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: parent}
	view, err := f.agents.SetGrants(ctx, f.actor, agent.ID, app.AgentGrantInput{
		Scopes: []domain.ResourceScope{parentScope},
	})
	if err != nil {
		t.Fatalf("set parent-group scope: %v", err)
	}

	expanded := []domain.ResourceScope{
		{Type: contract.ScopeTypeNodeGroup, ID: parent},
		{Type: contract.ScopeTypeNodeGroup, ID: child},
		{Type: contract.ScopeTypeNodeGroup, ID: grandchild},
	}
	requireAgentScopes(t, "capability view effective scope", view.EffectiveScope, expanded)

	effective, err := f.agents.ResolveAgentActor(ctx, agent.ID)
	if err != nil {
		t.Fatalf("resolve Agent with parent-group grant: %v", err)
	}
	requireAgentScopes(t, "resolved Agent scope", effective.Scopes, expanded)
	projected := effective.NodeScope()
	if projected.Unrestricted {
		t.Fatal("group-scoped Agent resolved as unrestricted")
	}
	for _, forbidden := range []domain.NodeGroupID{root, sibling} {
		if slices.Contains(projected.GroupIDs, forbidden) {
			t.Errorf("resolved Agent scope includes out-of-lineage group %s: %+v", forbidden, projected.GroupIDs)
		}
	}

	stored, err := f.store.RBAC().ListAgentScopeGrants(ctx, agent.ID)
	if err != nil {
		t.Fatalf("read persisted scope snapshot: %v", err)
	}
	requireAgentScopes(t, "persisted scope snapshot", stored, []domain.ResourceScope{parentScope})
	snapshot, err := f.agents.AgentGrants(ctx, f.actor, agent.ID)
	if err != nil || !snapshot.ScopesExplicit {
		t.Fatalf("read management snapshot: %+v %v", snapshot, err)
	}
	requireAgentScopes(t, "management snapshot", snapshot.Scopes, []domain.ResourceScope{parentScope})

	if effective.OwningUserID == nil || *effective.OwningUserID == "" {
		t.Fatal("resolved Agent has no owner")
	}
	// Narrowing the owning account below the Agent's stored grant must fail
	// closed instead of clipping the grant to the remaining child subtree.
	if err := f.store.Auth().SetScopes(ctx, *effective.OwningUserID, []domain.ResourceScope{
		{Type: contract.ScopeTypeNodeGroup, ID: child},
	}); err != nil {
		t.Fatalf("narrow owner scope: %v", err)
	}
	denied, err := f.agents.ResolveAgentActor(ctx, agent.ID)
	if err != nil {
		t.Fatalf("resolve Agent after owner scope narrowing: %v", err)
	}
	if len(denied.Scopes) != 0 {
		t.Fatalf("Agent retained out-of-bounds scopes after owner ceiling narrowed: %v", denied.Scopes)
	}
	deniedView, err := f.agents.ListCapabilities(ctx, f.actor, agent.ID)
	if err != nil || len(deniedView.EffectiveScope) != 0 {
		t.Fatalf("effective scope after owner ceiling narrowed = %v, err = %v", deniedView.EffectiveScope, err)
	}

	if err := f.store.Auth().SetScopes(ctx, *effective.OwningUserID, []domain.ResourceScope{domain.InstanceScope()}); err != nil {
		t.Fatalf("restore owner scope: %v", err)
	}
	if _, err := f.agents.SetGrants(ctx, f.actor, agent.ID, app.AgentGrantInput{
		Scopes: []domain.ResourceScope{},
	}); err != nil {
		t.Fatalf("clear Agent scopes explicitly: %v", err)
	}
	stored, err = f.store.RBAC().ListAgentScopeGrants(ctx, agent.ID)
	if err != nil || len(stored) != 0 {
		t.Fatalf("explicit empty scope persisted rows %v: %v", stored, err)
	}
	snapshot, err = f.agents.AgentGrants(ctx, f.actor, agent.ID)
	if err != nil || !snapshot.ScopesExplicit || len(snapshot.Scopes) != 0 {
		t.Fatalf("explicit empty management snapshot = %+v: %v", snapshot, err)
	}
	cleared, err := f.agents.ResolveAgentActor(ctx, agent.ID)
	if err != nil || len(cleared.Scopes) != 0 {
		t.Fatalf("explicit empty Agent scope fell back to bound node: %v: %v", cleared.Scopes, err)
	}
}

func createAgentGroup(t *testing.T, f *fixture, id domain.NodeGroupID, name string, parent *domain.NodeGroupID) domain.NodeGroupID {
	t.Helper()
	group, err := domain.NewNodeGroup(id, name, f.clock.Now())
	if err != nil {
		t.Fatalf("build node group %q: %v", name, err)
	}
	group.ParentGroupID = parent
	if err := f.store.NodeGroups().CreateNodeGroup(f.ctx, *group); err != nil {
		t.Fatalf("create node group %q: %v", name, err)
	}
	return group.ID
}

func requireAgentScopes(t *testing.T, label string, got, want []domain.ResourceScope) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s has %d scopes, want %d: %v", label, len(got), len(want), got)
	}
	for _, scope := range want {
		if !slices.Contains(got, scope) {
			t.Errorf("%s is missing scope %+v (got %v)", label, scope, got)
		}
	}
}
