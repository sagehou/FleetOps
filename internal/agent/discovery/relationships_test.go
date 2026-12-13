package discovery_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/domain"
)

// relationshipKey is the comparable edge identity used by these assertions.
type relationshipKey struct {
	from domain.ResourceID
	kind domain.RelationshipType
	to   domain.ResourceID
}

// keysOf converts observations into a set of edge identities.
func keysOf(observations []domain.RelationshipObservation) map[relationshipKey]domain.RelationshipObservation {
	out := make(map[relationshipKey]domain.RelationshipObservation, len(observations))
	for _, observation := range observations {
		out[relationshipKey{from: observation.FromResourceID,
			kind: observation.Type, to: observation.ToResourceID}] = observation
	}
	return out
}

// TestDeriveReportsTypedDirectedRelationships proves the four declared relation directions are
// produced with the Agent discovery source and the unverified confidence state.
func TestDeriveReportsTypedDirectedRelationships(t *testing.T) {
	t.Parallel()

	result := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)
	if len(result.Relationships) == 0 {
		t.Fatal("discovery produced no relationships")
	}
	nodeResource := domain.ResourceID(testNodeID)
	projectID := result.Projects[0].ID
	webID := discovery.ServiceResourceID(testNodeID, "shop", "web")
	dbID := discovery.ServiceResourceID(testNodeID, "shop", "db")
	webContainer := discovery.ContainerResourceID(testNodeID, "aaa111")
	dbContainer := discovery.ContainerResourceID(testNodeID, "bbb222")
	standalone := discovery.ContainerResourceID(testNodeID, "ccc333")

	edges := keysOf(result.Relationships)
	wanted := []relationshipKey{
		{from: nodeResource, kind: domain.RelationshipTypeContains, to: webContainer},
		{from: nodeResource, kind: domain.RelationshipTypeContains, to: dbContainer},
		{from: nodeResource, kind: domain.RelationshipTypeContains, to: standalone},
		{from: nodeResource, kind: domain.RelationshipTypeContains, to: projectID},
		{from: nodeResource, kind: domain.RelationshipTypeContains, to: webID},
		{from: nodeResource, kind: domain.RelationshipTypeContains, to: dbID},
		{from: projectID, kind: domain.RelationshipTypeContains, to: webID},
		{from: projectID, kind: domain.RelationshipTypeContains, to: dbID},
		{from: webID, kind: domain.RelationshipTypeContains, to: webContainer},
		{from: dbID, kind: domain.RelationshipTypeContains, to: dbContainer},
		{from: webContainer, kind: domain.RelationshipTypeRunsOn, to: nodeResource},
		{from: dbContainer, kind: domain.RelationshipTypeRunsOn, to: nodeResource},
		{from: standalone, kind: domain.RelationshipTypeRunsOn, to: nodeResource},
		{from: webID, kind: domain.RelationshipTypeRunsOn, to: nodeResource},
		{from: dbID, kind: domain.RelationshipTypeRunsOn, to: nodeResource},
	}
	for _, key := range wanted {
		observation, found := edges[key]
		if !found {
			t.Errorf("missing relationship %s -[%s]-> %s", key.from, key.kind, key.to)
			continue
		}
		if observation.Source != domain.RelationshipSourceAgentDiscovery {
			t.Errorf("%s -[%s]-> %s source = %q", key.from, key.kind, key.to, observation.Source)
		}
		if observation.Visibility != domain.RelationshipVisibilityUnverified {
			t.Errorf("%s -[%s]-> %s visibility = %q", key.from, key.kind, key.to, observation.Visibility)
		}
		if err := observation.Validate(); err != nil {
			t.Errorf("%s -[%s]-> %s is invalid: %v", key.from, key.kind, key.to, err)
		}
	}
	if len(result.Relationships) != len(wanted) {
		t.Errorf("relationships = %d, want %d", len(result.Relationships), len(wanted))
	}
}

// TestRelationshipIdentitySurvivesRenameAndRebuild proves a metadata rename keeps the same edges,
// while a rebuilt container gets a new edge identity instead of inheriting the old one.
func TestRelationshipIdentitySurvivesRenameAndRebuild(t *testing.T) {
	t.Parallel()

	before := discovery.Derive(testNodeID, composeStack(), discovery.MapStates{}, observedAt)
	projectID := before.Projects[0].ID
	webServiceID := discovery.ServiceResourceID(testNodeID, "shop", "web")

	renamedStack := composeStack()
	renamedStack[0].Name = "shop-web-primary"
	renamed := discovery.Derive(testNodeID, renamedStack, discovery.MapStates{}, observedAt)

	beforeEdges := keysOf(before.Relationships)
	renamedEdges := keysOf(renamed.Relationships)
	// The project/service containment survives a container rename.
	for _, key := range []relationshipKey{
		{from: projectID, kind: domain.RelationshipTypeContains, to: webServiceID},
		{from: webServiceID, kind: domain.RelationshipTypeRunsOn, to: domain.ResourceID(testNodeID)},
	} {
		if _, found := beforeEdges[key]; !found {
			t.Fatalf("missing baseline edge %+v", key)
		}
		if _, found := renamedEdges[key]; !found {
			t.Errorf("rename removed the stable edge %+v", key)
		}
	}

	rebuiltStack := composeStack()
	rebuiltStack[0].ID = "ddd444"
	rebuilt := discovery.Derive(testNodeID, rebuiltStack, discovery.MapStates{}, observedAt)
	rebuiltEdges := keysOf(rebuilt.Relationships)
	oldContainer := discovery.ContainerResourceID(testNodeID, "aaa111")
	newContainer := discovery.ContainerResourceID(testNodeID, "ddd444")
	if _, found := rebuiltEdges[relationshipKey{from: domain.ResourceID(testNodeID),
		kind: domain.RelationshipTypeContains, to: oldContainer}]; found {
		t.Error("the old container identity remained in the graph after a rebuild")
	}
	if _, found := rebuiltEdges[relationshipKey{from: domain.ResourceID(testNodeID),
		kind: domain.RelationshipTypeContains, to: newContainer}]; !found {
		t.Error("the rebuilt container did not get its own identity")
	}
	if oldContainer == newContainer {
		t.Error("a rebuild reused the old container identity")
	}
}

// TestRelationshipSetIsSortedAndDeduplicated proves the wire order is deterministic and that two
// containers in one service do not duplicate the service containment edge.
func TestRelationshipSetIsSortedAndDeduplicated(t *testing.T) {
	t.Parallel()

	stack := []struct {
		ID      string
		Project string
		Service string
	}{
		{ID: "aaa111", Project: "shop", Service: "web"},
		{ID: "bbb222", Project: "shop", Service: "web"},
		{ID: "ccc333", Project: "shop", Service: "db"},
	}
	containers := make([]adapters.ContainerState, 0, len(stack))
	for _, item := range stack {
		containers = append(containers, adapters.ContainerState{
			ID: item.ID, ComposeProject: item.Project, ComposeService: item.Service,
		})
	}
	result := discovery.Derive(testNodeID, containers, discovery.MapStates{}, observedAt)
	seen := make(map[relationshipKey]struct{}, len(result.Relationships))
	previous := relationshipKey{}
	for index, observation := range result.Relationships {
		key := relationshipKey{from: observation.FromResourceID, kind: observation.Type,
			to: observation.ToResourceID}
		if _, duplicate := seen[key]; duplicate {
			t.Errorf("duplicate relationship %+v", key)
		}
		seen[key] = struct{}{}
		if index > 0 {
			if previous.from > key.from ||
				(previous.from == key.from && previous.kind > key.kind) ||
				(previous.from == key.from && previous.kind == key.kind && previous.to > key.to) {
				t.Errorf("relationships are not sorted at %d: %+v then %+v", index, previous, key)
			}
		}
		previous = key
	}
}
