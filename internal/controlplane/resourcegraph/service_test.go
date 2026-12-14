package resourcegraph_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/resourcegraph"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// fixedClock is a controllable domain.Clock.
type fixedClock struct {
	now time.Time
}

// Now implements domain.Clock.
func (c *fixedClock) Now() domain.Timestamp { return c.now.UTC() }

// graphFixture is two nodes with resources, an audit chain and the graph service.
type graphFixture struct {
	service *resourcegraph.Service
	store   *sqlitestore.Store
	clock   *fixedClock
	userID  domain.UserID
	nodeA   domain.NodeID
	agentA  domain.AgentIdentityID
	nodeB   domain.NodeID
	agentB  domain.AgentIdentityID
}

// instant is the fixed test epoch.
func instant() time.Time {
	return time.Date(2026, 2, 3, 10, 0, 0, 0, time.UTC)
}

// newGraphFixture opens a migrated store, seeds two nodes with one container each and builds the
// service over the real SQLite repository and the real audit chain.
func newGraphFixture(t *testing.T) *graphFixture {
	t.Helper()
	ctx := context.Background()
	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	userID := domain.UserID("51111111-1111-1111-1111-111111111111")
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID: userID, Username: "graph-owner",
	}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	nodeA := domain.NodeID("52222222-2222-2222-2222-222222222222")
	agentA := domain.AgentIdentityID("53333333-3333-3333-3333-333333333333")
	nodeB := domain.NodeID("54222222-2222-2222-2222-222222222222")
	agentB := domain.AgentIdentityID("55333333-3333-3333-3333-333333333333")
	seedNodeAndAgent(t, store, userID, nodeA, agentA, "graph-host-a")
	seedNodeAndAgent(t, store, userID, nodeB, agentB, "graph-host-b")

	clock := &fixedClock{now: instant()}
	audit, err := controlplaneaudit.New(controlplaneaudit.Config{Store: store, Clock: clock})
	if err != nil {
		t.Fatalf("build audit service: %v", err)
	}
	service, err := resourcegraph.New(resourcegraph.Config{
		Store:   store,
		Audit:   audit,
		Denials: &graphDenials{store: store, clock: clock},
		Clock:   clock,
	})
	if err != nil {
		t.Fatalf("build graph service: %v", err)
	}

	fixture := &graphFixture{
		service: service, store: store, clock: clock, userID: userID,
		nodeA: nodeA, agentA: agentA, nodeB: nodeB, agentB: agentB,
	}
	fixture.seedResources(t)
	return fixture
}

// seedNodeAndAgent creates one node and one active Agent owned by userID.
func seedNodeAndAgent(t *testing.T, store *sqlitestore.Store, userID domain.UserID,
	nodeID domain.NodeID, agentID domain.AgentIdentityID, name string) {
	t.Helper()
	ctx := context.Background()
	node, err := domain.NewNode(nodeID, name, instant())
	if err != nil {
		t.Fatalf("construct node %s: %v", nodeID, err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node %s: %v", nodeID, err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint-"+agentID,
		contract.AgentKeyAlgorithmMLDsaX65, instant())
	if err != nil {
		t.Fatalf("construct agent %s: %v", agentID, err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create agent %s: %v", agentID, err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", instant()); err != nil {
		t.Fatalf("activate agent %s: %v", agentID, err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent %s: %v", agentID, err)
	}
}

// seedResources writes the node resources and two containers through the inventory path.
func (f *graphFixture) seedResources(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for _, report := range []domain.InventoryReport{
		{
			BatchID:     "graph-seed-a",
			NodeID:      f.nodeA,
			AgentID:     f.agentA,
			CollectedAt: instant(),
			Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
			Resources: []domain.Resource{
				seedResource(f.nodeA, contract.ResourceKindNode, f.nodeA),
				seedResource("container-a", contract.ResourceKindContainer, f.nodeA),
				seedResource("project-a", contract.ResourceKindComposeProject, f.nodeA),
			},
		},
		{
			BatchID:     "graph-seed-b",
			NodeID:      f.nodeB,
			AgentID:     f.agentB,
			CollectedAt: instant(),
			Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
			Resources: []domain.Resource{
				seedResource(f.nodeB, contract.ResourceKindNode, f.nodeB),
				seedResource("container-b", contract.ResourceKindContainer, f.nodeB),
				seedResource("project-b", contract.ResourceKindComposeProject, f.nodeB),
			},
		},
	} {
		if _, err := f.store.Telemetry().ApplyInventoryReport(ctx, report, instant(),
			domain.RelationshipPolicy{}); err != nil {
			t.Fatalf("seed inventory %s: %v", report.BatchID, err)
		}
	}
}

// seedResource builds one observed resource.
func seedResource(id domain.ResourceID, kind domain.ResourceKind,
	nodeID domain.NodeID) domain.Resource {
	owner := nodeID
	return domain.Resource{
		ID:          id,
		Kind:        kind,
		NodeID:      &owner,
		DisplayName: string(kind) + " " + id,
		Visibility:  contract.ResourceVisibilityActive,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: instant(),
		},
	}
}

// instanceActor is an Owner/Admin-equivalent caller with instance scope.
func (f *graphFixture) instanceActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: f.userID},
		Permissions: []domain.Permission{
			domain.PermissionGraphRead,
			domain.PermissionResourcesRead,
			domain.PermissionNodesWrite,
		},
		Scopes: []domain.ResourceScope{domain.InstanceScope()},
	}
}

// nodeActor is a human caller scoped to one node.
func (f *graphFixture) nodeActor(t *testing.T, nodeID domain.NodeID) app.Actor {
	t.Helper()
	scope, err := domain.NewResourceScope(contract.ScopeTypeNode, nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	actor := f.instanceActor()
	actor.Scopes = []domain.ResourceScope{scope}
	return actor
}

// serviceActor is an internal operation executor principal.
func serviceActor() app.Actor {
	return app.Actor{Principal: domain.Principal{
		Kind: contract.PrincipalKindService, ID: "task-engine",
	}}
}

// relationship builds one observation for the service tests.
func relationship(from, to domain.ResourceID, kind domain.RelationshipType,
	source domain.RelationshipSource, observedAt time.Time) domain.RelationshipObservation {
	visibility := domain.RelationshipVisibilityUnverified
	confirmedBy := ""
	if source != domain.RelationshipSourceAgentDiscovery {
		visibility = domain.RelationshipVisibilityActive
	}
	if source == domain.RelationshipSourceAdmin {
		confirmedBy = "admin-test"
	}
	return domain.RelationshipObservation{
		FromResourceID: from,
		ToResourceID:   to,
		Type:           kind,
		Source:         source,
		Visibility:     visibility,
		ObservedAt:     observedAt,
		ConfirmedBy:    confirmedBy,
	}
}

// TestFullGraphReturnsEveryEdgeButTheAuthorizedViewFiltersBothEndpoints proves the internal view
// and the caller-facing view are different surfaces, not a filter an adapter applies.
func TestFullGraphReturnsEveryEdgeButTheAuthorizedViewFiltersBothEndpoints(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	actor := f.instanceActor()
	if _, err := f.service.RecordAdminRelationship(ctx, actor, relationship(
		"container-a", "project-a", domain.RelationshipTypeContains,
		domain.RelationshipSourceAdmin, instant())); err != nil {
		t.Fatalf("record in-node relationship: %v", err)
	}
	if _, err := f.service.RecordAdminRelationship(ctx, actor, relationship(
		"container-b", "container-a", domain.RelationshipTypeDependsOn,
		domain.RelationshipSourceAdmin, instant())); err != nil {
		t.Fatalf("record cross-node relationship: %v", err)
	}

	full, err := f.service.FullGraph(ctx, app.ResourceGraphFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("full graph: %v", err)
	}
	if len(full.Items) != 2 {
		t.Fatalf("full graph edges = %d, want 2", len(full.Items))
	}
	scoped, err := f.service.ListRelationships(ctx, f.nodeActor(t, f.nodeA),
		app.ResourceGraphFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("scoped graph: %v", err)
	}
	if len(scoped.Items) != 1 {
		t.Fatalf("scoped edges = %d, want 1 (the cross-node edge must be hidden)", len(scoped.Items))
	}
	if scoped.Items[0].ToResourceID != "project-a" {
		t.Errorf("scoped target = %q, want project-a", scoped.Items[0].ToResourceID)
	}

	// A concrete node filter outside the scope is refused instead of narrowed.
	if _, err := f.service.ListRelationships(ctx, f.nodeActor(t, f.nodeA),
		app.ResourceGraphFilter{NodeID: &f.nodeB}, app.PageRequest{}); err == nil {
		t.Fatal("an out-of-scope node filter was accepted")
	} else {
		var authErr *app.AuthError
		if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeNotFound {
			t.Errorf("error = %v, want authCodeNotFound", err)
		}
	}
}

// TestGraphReadIsDenyByDefault proves permission, principal kind and scope are all required.
func TestGraphReadIsDenyByDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	if _, err := f.service.ListRelationships(ctx, app.Actor{},
		app.ResourceGraphFilter{}, app.PageRequest{}); err == nil {
		t.Fatal("an anonymous read was accepted")
	}
	agent := f.instanceActor()
	agent.Principal = domain.Principal{Kind: contract.PrincipalKindAgent, ID: f.agentA}
	if _, err := f.service.ListRelationships(ctx, agent,
		app.ResourceGraphFilter{}, app.PageRequest{}); err == nil {
		t.Fatal("an Agent principal read the graph")
	}
	noGraph := f.instanceActor()
	noGraph.Permissions = []domain.Permission{domain.PermissionResourcesRead}
	if _, err := f.service.ListRelationships(ctx, noGraph,
		app.ResourceGraphFilter{}, app.PageRequest{}); err == nil {
		t.Fatal("a caller without graph.read read the graph")
	}
	noScope := f.instanceActor()
	noScope.Scopes = nil
	if _, err := f.service.ListRelationships(ctx, noScope,
		app.ResourceGraphFilter{}, app.PageRequest{}); err == nil {
		t.Fatal("a caller without a node scope read the graph")
	}
}

// TestConflictResolutionIsAuditedAndUpdatesTheEffectiveEdge proves the queue and the audit chain
// are part of one decision.
func TestConflictResolutionIsAuditedAndUpdatesTheEffectiveEdge(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	if _, err := f.service.RecordOperationRelationships(ctx, serviceActor(), []domain.RelationshipObservation{
		relationship("container-a", "project-a", domain.RelationshipTypeRunsOn,
			domain.RelationshipSourceOperationExecutor, instant()),
	}); err != nil {
		t.Fatalf("record first operation edge: %v", err)
	}
	result, err := f.service.RecordOperationRelationships(ctx, serviceActor(), []domain.RelationshipObservation{
		relationship("container-a", "project-b", domain.RelationshipTypeRunsOn,
			domain.RelationshipSourceOperationExecutor, instant().Add(time.Minute)),
	})
	if err != nil {
		t.Fatalf("record conflicting operation edge: %v", err)
	}
	if len(result) != 0 {
		t.Errorf("a conflicting declaration changed %d effective edges", len(result))
	}

	actor := f.instanceActor()
	conflicts, err := f.service.ListConflicts(ctx, actor,
		app.RelationshipConflictFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list conflicts: %v", err)
	}
	if len(conflicts.Items) != 1 {
		t.Fatalf("open conflicts = %d, want 1", len(conflicts.Items))
	}
	resolved, err := f.service.ResolveConflict(ctx, actor, conflicts.Items[0].ID, true)
	if err != nil {
		t.Fatalf("resolve conflict: %v", err)
	}
	if resolved.State != domain.RelationshipConflictConfirmed {
		t.Errorf("resolved state = %q, want confirmed", resolved.State)
	}
	effective, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: "container-a", To: "project-b", Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read effective edge: %v", err)
	}
	if effective.Source != domain.RelationshipSourceAdmin ||
		effective.Visibility != domain.RelationshipVisibilityActive {
		t.Errorf("effective source/visibility = %q/%q, want admin/active",
			effective.Source, effective.Visibility)
	}

	action := domain.AuditActionRelationshipConflictConfirmed
	events, err := f.store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{Action: &action},
		persistence.Page{Limit: 10, Descending: true})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	if len(events.Items) != 1 {
		t.Fatalf("confirmation audit events = %d, want 1", len(events.Items))
	}
	if events.Items[0].Actor.Principal.ID != f.userID {
		t.Errorf("audit actor = %q, want %q", events.Items[0].Actor.Principal.ID, f.userID)
	}
}

// TestAdminCorrectionWinsOverDiscoveryAndOperation proves the precedence order end to end.
func TestAdminCorrectionWinsOverDiscoveryAndOperation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	key := domain.RelationshipKey{From: "container-a", To: "project-a",
		Type: domain.RelationshipTypeRunsOn}
	if _, err := f.store.ResourceGraph().ApplyRelationships(ctx,
		[]domain.RelationshipObservation{relationship("container-a", "project-a",
			domain.RelationshipTypeRunsOn, domain.RelationshipSourceAgentDiscovery, instant())},
		instant()); err != nil {
		t.Fatalf("seed discovery edge: %v", err)
	}

	if _, err := f.service.RecordAdminRelationship(ctx, f.instanceActor(), relationship(
		"container-a", "project-b", domain.RelationshipTypeRunsOn,
		domain.RelationshipSourceAdmin, instant().Add(time.Minute))); err != nil {
		t.Fatalf("record admin correction: %v", err)
	}
	effective, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: "container-a", To: "project-b", Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read corrected edge: %v", err)
	}
	if effective.Source != domain.RelationshipSourceAdmin {
		t.Fatalf("source = %q, want admin", effective.Source)
	}
	replaced, err := f.store.ResourceGraph().GetRelationship(ctx, key)
	if err != nil {
		t.Fatalf("read replaced edge: %v", err)
	}
	if replaced.Visibility != domain.RelationshipVisibilityRemoved {
		t.Errorf("replaced edge = %q, want removed", replaced.Visibility)
	}

	// A later operation declaration is lower priority and changes nothing.
	if _, err := f.service.RecordOperationRelationships(ctx, serviceActor(),
		[]domain.RelationshipObservation{relationship("container-a", "project-a",
			domain.RelationshipTypeRunsOn, domain.RelationshipSourceOperationExecutor,
			instant().Add(2*time.Minute))}); err != nil {
		t.Fatalf("record lower-priority operation edge: %v", err)
	}
	stillAdmin, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: "container-a", To: "project-b", Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read edge after operation declaration: %v", err)
	}
	if stillAdmin.Source != domain.RelationshipSourceAdmin {
		t.Errorf("source after operation declaration = %q, want admin", stillAdmin.Source)
	}
}

// TestResolveConflictRejectsAnOutOfScopeEndpoint proves a resolver cannot decide a conflict it
// cannot see, and the candidate stays open for an authorized administrator.
func TestResolveConflictRejectsAnOutOfScopeEndpoint(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newGraphFixture(t)
	if _, err := f.store.ResourceGraph().ApplyRelationships(ctx, []domain.RelationshipObservation{
		relationship("container-a", "project-a", domain.RelationshipTypeRunsOn,
			domain.RelationshipSourceOperationExecutor, instant()),
		relationship("container-a", "project-b", domain.RelationshipTypeRunsOn,
			domain.RelationshipSourceOperationExecutor, instant().Add(time.Minute)),
	}, instant().Add(time.Minute)); err != nil {
		t.Fatalf("seed conflicting edges: %v", err)
	}
	conflicts, err := f.store.ResourceGraph().ListConflicts(ctx,
		persistence.RelationshipConflictFilter{States: []domain.RelationshipConflictState{
			domain.RelationshipConflictOpen,
		}}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list conflicts: %v", err)
	}
	if len(conflicts.Items) != 1 {
		t.Fatalf("open conflicts = %d, want 1", len(conflicts.Items))
	}
	if _, err := f.service.ResolveConflict(ctx, f.nodeActor(t, f.nodeB),
		conflicts.Items[0].ID, true); err == nil {
		t.Fatal("an out-of-scope resolver was accepted")
	}
	stillOpen, err := f.store.ResourceGraph().GetConflict(ctx, conflicts.Items[0].ID)
	if err != nil {
		t.Fatalf("read candidate after refusal: %v", err)
	}
	if stillOpen.State != domain.RelationshipConflictOpen {
		t.Errorf("candidate state = %q, want open", stillOpen.State)
	}
}
