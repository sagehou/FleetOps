package telemetry_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// submitSystemdInventory stores one inventory snapshot containing the given unit names.
func (f *fixture) submitSystemdInventory(t *testing.T, batchID string, units ...string) {
	t.Helper()
	resources := make([]domain.Resource, 0, len(units))
	for _, name := range units {
		owner := f.nodeID
		resources = append(resources, domain.Resource{
			ID:          "unit-" + name,
			Kind:        contract.ResourceKindSystemdUnit,
			NodeID:      &owner,
			DisplayName: name,
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: instant(),
			},
		})
	}
	report := domain.InventoryReport{
		BatchID:     batchID,
		NodeID:      f.nodeID,
		AgentID:     f.agentID,
		CollectedAt: instant(),
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:   resources,
	}
	if _, err := f.service.SubmitInventory(context.Background(), f.agentActor(), report); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
}

// TestListResourcesReadsBackTheCollectedUnits proves the service exposes what Issue #18 collected,
// so the inventory is verifiable rather than write-only.
func TestListResourcesReadsBackTheCollectedUnits(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	f.submitSystemdInventory(t, "systemd-batch", "nginx.service", "certbot.timer")

	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, f.nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	result, err := f.service.ListResources(ctx, f.humanActor(nodeScope), app.ResourceFilter{
		Kinds: []domain.ResourceKind{contract.ResourceKindSystemdUnit},
	}, app.PageRequest{})
	if err != nil {
		t.Fatalf("list resources: %v", err)
	}
	if len(result.Items) != 2 {
		t.Fatalf("resources = %d, want 2", len(result.Items))
	}
	names := make(map[string]bool, len(result.Items))
	for _, resource := range result.Items {
		if resource.Kind != contract.ResourceKindSystemdUnit {
			t.Errorf("kind = %q, want systemd_unit", resource.Kind)
		}
		names[resource.DisplayName] = true
	}
	for _, want := range []string{"nginx.service", "certbot.timer"} {
		if !names[want] {
			t.Errorf("unit %q is missing from the read-back", want)
		}
	}
}

// TestListResourcesIsDenyByDefault proves authorization is a service-side decision: no scope, no
// permission and no identity are each refused rather than returning an empty page.
func TestListResourcesIsDenyByDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	f.submitSystemdInventory(t, "systemd-batch", "nginx.service")

	// No scope at all.
	if _, err := f.service.ListResources(ctx, f.humanActor(), app.ResourceFilter{},
		app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Errorf("scope-less read returned %v, want ErrForbidden", err)
	}

	// A scope but no resources.read permission: a scoped caller is not automatically authorized.
	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, f.nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	actor := f.humanActor(nodeScope)
	actor.Permissions = []domain.Permission{domain.PermissionFleetRead}
	if _, err := f.service.ListResources(ctx, actor, app.ResourceFilter{},
		app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Errorf("unpermitted read returned %v, want ErrForbidden", err)
	}

	// An Agent principal has no read path: giving it one would be a second authorization edge.
	agentActor := f.agentActor()
	agentActor.Permissions = []domain.Permission{domain.PermissionResourcesRead}
	agentActor.Scopes = []domain.ResourceScope{nodeScope}
	if _, err := f.service.ListResources(ctx, agentActor, app.ResourceFilter{},
		app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Errorf("agent read returned %v, want ErrForbidden", err)
	}

	// An unresolved principal.
	if _, err := f.service.ListResources(ctx, app.Actor{},
		app.ResourceFilter{}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Errorf("anonymous read returned %v, want ErrForbidden", err)
	}
}

// TestListResourcesRefusesANodeOutsideTheScope proves a concrete node filter is checked against the
// caller's scope, and that an out-of-scope node yields an empty page rather than a denied-looking
// error or another node's data.
func TestListResourcesRefusesANodeOutsideTheScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	f.submitSystemdInventory(t, "systemd-batch", "nginx.service")

	otherNode := domain.NodeID("89999999-9999-9999-9999-999999999999")
	otherScope, err := domain.NewResourceScope(contract.ScopeTypeNode, otherNode)
	if err != nil {
		t.Fatalf("build other scope: %v", err)
	}
	if _, err := f.service.ListResources(ctx, f.humanActor(otherScope), app.ResourceFilter{
		NodeID: &f.nodeID,
	}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("cross-node filter returned %v, want ErrForbidden", err)
	}

	// The same caller reading without a filter sees nothing: its scope covers no reported unit.
	result, err := f.service.ListResources(ctx, f.humanActor(otherScope), app.ResourceFilter{},
		app.PageRequest{})
	if err != nil {
		t.Fatalf("other-node read: %v", err)
	}
	if len(result.Items) != 0 {
		t.Errorf("other-node read returned %d resources", len(result.Items))
	}
}

// TestListResourcesRejectsAnUndeclaredKind proves the filter is validated against the frozen
// contract instead of being passed to storage as free text.
func TestListResourcesRejectsAnUndeclaredKind(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, f.nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	_, err = f.service.ListResources(ctx, f.humanActor(nodeScope), app.ResourceFilter{
		Kinds: []domain.ResourceKind{"container_image"},
	}, app.PageRequest{})
	if !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("error = %v, want ErrInvalidReport", err)
	}
}

// TestListResourcesRejectsAnUnknownSortOrder proves an unsupported order is refused rather than
// silently treated as ascending, which would make a page boundary ambiguous.
func TestListResourcesRejectsAnUnknownSortOrder(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, f.nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	_, err = f.service.ListResources(ctx, f.humanActor(nodeScope), app.ResourceFilter{},
		app.PageRequest{Order: "random"})
	if !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("error = %v, want ErrInvalidReport", err)
	}
}

// TestInventoryAppliesAgentRelationshipsAndRefusesAuthority proves the Agent may report an edge
// but cannot claim a confirmation or an operation executor's authority.
func TestInventoryAppliesAgentRelationshipsAndRefusesAuthority(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	containerID := domain.ResourceID("container-graph")
	projectID := domain.ResourceID("project-graph")
	resources := []domain.Resource{
		{
			ID: f.nodeID, Kind: contract.ResourceKindNode, NodeID: &f.nodeID,
			DisplayName: "node", Visibility: contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery,
				ObservedAt: instant()},
		},
		{
			ID: containerID, Kind: contract.ResourceKindContainer, NodeID: &f.nodeID,
			DisplayName: "container", Visibility: contract.ResourceVisibilityUnverified,
			Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery,
				ObservedAt: instant()},
		},
		{
			ID: projectID, Kind: contract.ResourceKindComposeProject, NodeID: &f.nodeID,
			DisplayName: "project", Visibility: contract.ResourceVisibilityUnverified,
			Provenance: domain.ResourceProvenance{Source: contract.RelationshipSourceAgentDiscovery,
				ObservedAt: instant()},
		},
	}
	report := domain.InventoryReport{
		BatchID: "graph-inventory", NodeID: f.nodeID, AgentID: f.agentID,
		CollectedAt: instant(),
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:   resources,
		Relationships: []domain.RelationshipObservation{{
			FromResourceID: domain.ResourceID(f.nodeID),
			ToResourceID:   containerID,
			Type:           domain.RelationshipTypeContains,
			Source:         domain.RelationshipSourceAgentDiscovery,
			Visibility:     domain.RelationshipVisibilityUnverified,
			ObservedAt:     instant(),
		}},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), report); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
	edge, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: domain.ResourceID(f.nodeID), To: containerID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read reported relationship: %v", err)
	}
	if edge.Source != contract.RelationshipSourceAgentDiscovery ||
		edge.Visibility != contract.ResourceVisibilityUnverified {
		t.Errorf("edge source/visibility = %q/%q, want agent_discovery/unverified",
			edge.Source, edge.Visibility)
	}

	// An Agent cannot claim an administrator source.
	report.BatchID = "graph-inventory-admin"
	report.Relationships[0].Source = domain.RelationshipSourceAdmin
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), report); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Errorf("admin-sourced Agent report returned %v, want ErrInvalidReport", err)
	}
	// Nor can it confirm a discovery edge by reporting active.
	report.BatchID = "graph-inventory-active"
	report.Relationships[0].Source = domain.RelationshipSourceAgentDiscovery
	report.Relationships[0].Visibility = domain.RelationshipVisibilityActive
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), report); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Errorf("active Agent report returned %v, want ErrInvalidReport", err)
	}
	// An endpoint the snapshot did not observe is refused rather than stored as a dangling edge.
	report.BatchID = "graph-inventory-dangling"
	report.Relationships[0].Visibility = domain.RelationshipVisibilityUnverified
	report.Relationships[0].ToResourceID = "not-observed"
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), report); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Errorf("dangling relationship returned %v, want ErrInvalidReport", err)
	}
}
