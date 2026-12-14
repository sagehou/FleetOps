package sqlitestore_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestIncidentRelationshipsAreBoundedAndOrdered proves the traversal primitive is deterministic,
// bounds a layer before it can grow without limit, and returns the graph-facing resource
// projection without inventing fields.
func TestIncidentRelationshipsAreBoundedAndOrdered(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"81111111-1111-1111-1111-111111111111",
		"82222222-2222-2222-2222-222222222222",
		"83333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("83333333-3333-3333-3333-333333333333")
	instant := timeAt(t)
	containerA := domain.ResourceID("impact-container-a")
	containerB := domain.ResourceID("impact-container-b")
	project := domain.ResourceID("impact-project")
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, graphInventory(
		"impact-storage",
		nodeID,
		agentID,
		instant,
		[]domain.Resource{
			graphNodeResource(nodeID, instant),
			graphResource(containerA, contract.ResourceKindContainer, nodeID, instant),
			graphResource(containerB, contract.ResourceKindContainer, nodeID, instant),
			graphResource(project, contract.ResourceKindComposeProject, nodeID, instant),
		},
		[]domain.RelationshipObservation{
			graphObservation(nodeID, containerA, contract.RelationshipTypeContains,
				contract.RelationshipSourceAgentDiscovery, instant),
			graphObservation(nodeID, containerB, contract.RelationshipTypeContains,
				contract.RelationshipSourceAgentDiscovery, instant),
			graphObservation(containerA, project, contract.RelationshipTypeDependsOn,
				contract.RelationshipSourceAgentDiscovery, instant),
		},
	), instant, graphPolicy); err != nil {
		t.Fatalf("seed graph: %v", err)
	}

	bounded, err := store.ResourceGraph().IncidentRelationships(ctx,
		persistence.RelationshipIncidentFilter{
			Frontier: []domain.ResourceID{nodeID},
			Limit:    1,
		})
	if err != nil {
		t.Fatalf("bounded incident query: %v", err)
	}
	if len(bounded.Items) != 1 || !bounded.Truncated {
		t.Fatalf("bounded incident query = %d items, truncated=%t; want 1 and true",
			len(bounded.Items), bounded.Truncated)
	}
	if bounded.Items[0].ToResourceID != containerA {
		t.Errorf("first bounded edge target = %q, want %q", bounded.Items[0].ToResourceID, containerA)
	}

	all, err := store.ResourceGraph().IncidentRelationships(ctx,
		persistence.RelationshipIncidentFilter{
			Frontier: []domain.ResourceID{nodeID},
			Limit:    10,
		})
	if err != nil {
		t.Fatalf("full incident query: %v", err)
	}
	if len(all.Items) != 2 || all.Truncated {
		t.Fatalf("full incident query = %d items, truncated=%t; want 2 and false",
			len(all.Items), all.Truncated)
	}
	if all.Items[0].ToResourceID != containerA || all.Items[1].ToResourceID != containerB {
		t.Fatalf("incident order = %q, %q; want container-a then container-b",
			all.Items[0].ToResourceID, all.Items[1].ToResourceID)
	}

	reverse, err := store.ResourceGraph().IncidentRelationships(ctx,
		persistence.RelationshipIncidentFilter{
			Frontier: []domain.ResourceID{containerA},
			Limit:    10,
		})
	if err != nil {
		t.Fatalf("reverse incident query: %v", err)
	}
	if len(reverse.Items) != 2 {
		t.Fatalf("reverse incident query = %d items, want the inbound contains and outbound depends_on",
			len(reverse.Items))
	}

	resources, err := store.ResourceGraph().GraphResources(ctx,
		[]domain.ResourceID{containerA, nodeID})
	if err != nil {
		t.Fatalf("graph resources: %v", err)
	}
	if len(resources) != 2 {
		t.Fatalf("graph resources = %d, want 2", len(resources))
	}
	byID := make(map[domain.ResourceID]persistence.GraphResource, len(resources))
	for _, resource := range resources {
		byID[resource.ResourceID] = resource
	}
	container, present := byID[containerA]
	if !present || container.Kind != contract.ResourceKindContainer {
		t.Errorf("container projection = %+v, want the container kind", container)
	}
	if container.NodeID == nil || *container.NodeID != nodeID {
		t.Errorf("container owner = %v, want %q", container.NodeID, nodeID)
	}
	if container.Visibility != contract.ResourceVisibilityActive {
		t.Errorf("container visibility = %q, want active", container.Visibility)
	}

	candidates, truncated, err := store.ResourceGraph().ListOpenConflicts(ctx,
		[]domain.ResourceID{nodeID}, 10)
	if err != nil {
		t.Fatalf("open conflicts: %v", err)
	}
	if truncated || len(candidates) != 0 {
		t.Fatalf("fresh graph conflicts = %d, truncated=%t; want none", len(candidates), truncated)
	}
}
