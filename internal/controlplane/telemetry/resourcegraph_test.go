package telemetry_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// graphObservedResource builds one resource for the graph ingestion tests.
func graphObservedResource(id domain.ResourceID, kind domain.ResourceKind,
	nodeID domain.NodeID, observedAt domain.Timestamp) domain.Resource {
	owner := nodeID
	return domain.Resource{
		ID:          id,
		Kind:        kind,
		NodeID:      &owner,
		DisplayName: string(kind) + " " + id,
		Visibility:  contract.ResourceVisibilityActive,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: observedAt,
		},
	}
}

// graphObservedEdge builds one Agent-discovered edge.
func graphObservedEdge(from, to domain.ResourceID, kind domain.RelationshipType,
	observedAt domain.Timestamp) domain.RelationshipObservation {
	return domain.RelationshipObservation{
		FromResourceID: from,
		ToResourceID:   to,
		Type:           kind,
		Source:         contract.RelationshipSourceAgentDiscovery,
		Visibility:     contract.ResourceVisibilityUnverified,
		ObservedAt:     observedAt,
	}
}

// graphCollector builds one collector availability report.
func graphCollector(name string, state contract.CollectorAvailability,
	observedAt domain.Timestamp) domain.CollectorStatus {
	return domain.CollectorStatus{
		Collector:  name,
		State:      string(state),
		ObservedAt: observedAt,
	}
}

// TestUnavailableCollectorKeepsItsResources proves the Control Plane uses per-collector
// completeness: a complete snapshot in which Docker is not installed must not tombstone the
// Docker resources or age their edges.
func TestUnavailableCollectorKeepsItsResources(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	instant := instant()

	containerID := domain.ResourceID("container-collector")
	unitID := domain.ResourceID("unit-collector")
	seed := domain.InventoryReport{
		BatchID:     "collector-seed",
		NodeID:      f.nodeID,
		AgentID:     f.agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			graphObservedResource(f.nodeID, contract.ResourceKindNode, f.nodeID, instant),
			graphObservedResource(containerID, contract.ResourceKindContainer, f.nodeID, instant),
			graphObservedResource(unitID, contract.ResourceKindSystemdUnit, f.nodeID, instant),
		},
		Relationships: []domain.RelationshipObservation{
			graphObservedEdge(f.nodeID, containerID, domain.RelationshipTypeContains, instant),
			graphObservedEdge(containerID, f.nodeID, domain.RelationshipTypeRunsOn, instant),
			graphObservedEdge(f.nodeID, unitID, domain.RelationshipTypeContains, instant),
		},
		Collectors: []domain.CollectorStatus{
			graphCollector(domain.CollectorDocker,
				contract.CollectorAvailabilityAvailable, instant),
			graphCollector(domain.CollectorSystemd,
				contract.CollectorAvailabilityAvailable, instant),
		},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), seed); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}

	// The node and systemd unit are observed; the container is absent. Docker reports
	// not_installed and the snapshot itself claims to be complete. Only the per-collector rule
	// stands between this normal configuration and a false tombstone.
	next := domain.InventoryReport{
		BatchID:     "collector-docker-missing",
		NodeID:      f.nodeID,
		AgentID:     f.agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			graphObservedResource(f.nodeID, contract.ResourceKindNode, f.nodeID, instant),
			graphObservedResource(unitID, contract.ResourceKindSystemdUnit, f.nodeID, instant),
		},
		Relationships: []domain.RelationshipObservation{
			graphObservedEdge(f.nodeID, unitID, domain.RelationshipTypeContains, instant),
		},
		Collectors: []domain.CollectorStatus{
			graphCollector(domain.CollectorDocker,
				contract.CollectorAvailabilityNotInstalled, instant),
			graphCollector(domain.CollectorSystemd,
				contract.CollectorAvailabilityAvailable, instant),
		},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), next); err != nil {
		t.Fatalf("submit unavailable-collector inventory: %v", err)
	}

	if _, err := f.store.ResourceGraph().Tombstone(ctx, containerID); !errors.Is(err,
		persistence.ErrNotFound) {
		t.Fatalf("Docker resource tombstone = %v, want not found", err)
	}
	edge, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: f.nodeID, To: containerID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read Docker relationship: %v", err)
	}
	if edge.Visibility == domain.RelationshipVisibilityRemoved || edge.MissCount != 0 {
		t.Errorf("Docker relationship was aged by an unavailable collector: %+v", edge)
	}
	placement, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: f.nodeID, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read Docker placement relationship: %v", err)
	}
	if placement.Visibility == domain.RelationshipVisibilityRemoved || placement.MissCount != 0 {
		t.Errorf("Docker placement was aged by an unavailable collector: %+v", placement)
	}
	if _, err := f.store.ResourceGraph().Tombstone(ctx, unitID); !errors.Is(err,
		persistence.ErrNotFound) {
		t.Errorf("systemd unit tombstone = %v, want not found", err)
	}
}

// TestCollectorUnconfiguredKeepsSystemdResources proves the supported empty
// `-systemd-units` configuration is not a complete systemd read. The Agent reports no systemd
// collector status, so the Control Plane must keep the previously observed unit and its edge.
func TestCollectorUnconfiguredKeepsSystemdResources(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	instant := instant()

	unitID := domain.ResourceID("unit-unconfigured")
	seed := domain.InventoryReport{
		BatchID:     "unconfigured-seed",
		NodeID:      f.nodeID,
		AgentID:     f.agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			graphObservedResource(f.nodeID, contract.ResourceKindNode, f.nodeID, instant),
			graphObservedResource(unitID, contract.ResourceKindSystemdUnit, f.nodeID, instant),
		},
		Relationships: []domain.RelationshipObservation{
			graphObservedEdge(f.nodeID, unitID, domain.RelationshipTypeContains, instant),
		},
		Collectors: []domain.CollectorStatus{
			graphCollector(domain.CollectorDocker,
				contract.CollectorAvailabilityAvailable, instant),
			graphCollector(domain.CollectorSystemd,
				contract.CollectorAvailabilityAvailable, instant),
		},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), seed); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}

	// systemd is now unconfigured: it contributes no collector status at all. Docker is still
	// available, and the snapshot is complete for every collector that ran.
	next := domain.InventoryReport{
		BatchID:     "unconfigured-systemd-missing",
		NodeID:      f.nodeID,
		AgentID:     f.agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			graphObservedResource(f.nodeID, contract.ResourceKindNode, f.nodeID, instant),
		},
		Collectors: []domain.CollectorStatus{
			graphCollector(domain.CollectorDocker,
				contract.CollectorAvailabilityAvailable, instant),
		},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), next); err != nil {
		t.Fatalf("submit unconfigured-systemd inventory: %v", err)
	}

	if _, err := f.store.ResourceGraph().Tombstone(ctx, unitID); !errors.Is(err,
		persistence.ErrNotFound) {
		t.Fatalf("systemd resource tombstone = %v, want not found", err)
	}
	edge, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: f.nodeID, To: unitID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read systemd relationship: %v", err)
	}
	if edge.Visibility == domain.RelationshipVisibilityRemoved || edge.MissCount != 0 {
		t.Errorf("systemd relationship was aged by an unconfigured collector: %+v", edge)
	}
}

// TestOfflineAgentDoesNotDeleteAndAgesByGrace proves an offline Agent is not evidence of a
// deletion: nothing is tombstoned while it is offline, and when a complete snapshot resumes the
// edge follows the repeated-miss and grace sequence instead of disappearing immediately.
func TestOfflineAgentDoesNotDeleteAndAgesByGrace(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	start := instant()

	containerID := domain.ResourceID("container-offline")
	seed := domain.InventoryReport{
		BatchID:     "offline-seed",
		NodeID:      f.nodeID,
		AgentID:     f.agentID,
		CollectedAt: start,
		Platform:    domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources: []domain.Resource{
			graphObservedResource(f.nodeID, contract.ResourceKindNode, f.nodeID, start),
			graphObservedResource(containerID, contract.ResourceKindContainer, f.nodeID, start),
		},
		Relationships: []domain.RelationshipObservation{
			graphObservedEdge(f.nodeID, containerID, domain.RelationshipTypeContains, start),
		},
		Collectors: []domain.CollectorStatus{
			graphCollector(domain.CollectorDocker,
				contract.CollectorAvailabilityAvailable, start),
		},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), seed); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}

	// One heartbeat, then silence: the liveness sweep declares the Agent offline. No inventory
	// report follows, so the graph must remain exactly as last observed.
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), domain.Heartbeat{
		AgentID: f.agentID, SentAt: start,
	}); err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}
	f.clock.now = start.Add(2 * time.Hour)
	transitions, err := f.service.EvaluateConnectivity(ctx, f.clock.now)
	if err != nil {
		t.Fatalf("evaluate connectivity: %v", err)
	}
	offline := false
	for _, transition := range transitions {
		if transition.NodeID == f.nodeID && transition.To == domain.ConnectivityOffline {
			offline = true
		}
	}
	if !offline {
		t.Fatalf("node was not classified offline: %+v", transitions)
	}
	if _, err := f.store.ResourceGraph().Tombstone(ctx, containerID); !errors.Is(err,
		persistence.ErrNotFound) {
		t.Fatalf("offline Agent tombstoned a resource: %v", err)
	}
	current, err := f.store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: f.nodeID, To: containerID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship while offline: %v", err)
	}
	if current.Visibility == domain.RelationshipVisibilityRemoved {
		t.Fatalf("offline Agent removed the relationship: %+v", current)
	}

	// A complete snapshot resumes two hours later. The edge is missing, but the first miss is
	// unverified, not a removal.
	if err := f.submitCompleteGraphSnapshot(t, "offline-resume-1", start.Add(2*time.Hour),
		containerID, false); err != nil {
		t.Fatalf("resume 1: %v", err)
	}
	current = f.requireRelationship(t, containerID)
	if current.Visibility != domain.RelationshipVisibilityUnverified || current.MissCount != 1 {
		t.Fatalf("first post-offline miss = %q miss=%d, want unverified/1",
			current.Visibility, current.MissCount)
	}

	// The second complete miss is stale, not removed.
	if err := f.submitCompleteGraphSnapshot(t, "offline-resume-2", start.Add(4*time.Hour),
		containerID, false); err != nil {
		t.Fatalf("resume 2: %v", err)
	}
	current = f.requireRelationship(t, containerID)
	if current.Visibility != domain.RelationshipVisibilityStale {
		t.Fatalf("second post-offline miss = %q, want stale", current.Visibility)
	}

	// The grace period is measured from the last observed instant, so the edge leaves the active
	// graph only after the grace has elapsed.
	if err := f.submitCompleteGraphSnapshot(t, "offline-resume-3", start.Add(30*time.Hour),
		containerID, false); err != nil {
		t.Fatalf("resume 3: %v", err)
	}
	current = f.requireRelationship(t, containerID)
	if current.Visibility != domain.RelationshipVisibilityRemoved {
		t.Fatalf("post-grace visibility = %q, want removed", current.Visibility)
	}
	if _, err := f.store.ResourceGraph().Tombstone(ctx, containerID); !errors.Is(err,
		persistence.ErrNotFound) {
		t.Errorf("the observed resource was tombstoned: %v", err)
	}
}

// submitCompleteGraphSnapshot submits a complete Docker snapshot that either includes the
// container or omits its edge.
func (f *fixture) submitCompleteGraphSnapshot(t *testing.T, batchID string, at time.Time,
	containerID domain.ResourceID, includeEdge bool) error {
	t.Helper()
	f.clock.now = at
	resources := []domain.Resource{
		graphObservedResource(f.nodeID, contract.ResourceKindNode, f.nodeID, at),
		graphObservedResource(containerID, contract.ResourceKindContainer, f.nodeID, at),
	}
	var relationships []domain.RelationshipObservation
	if includeEdge {
		relationships = []domain.RelationshipObservation{
			graphObservedEdge(f.nodeID, containerID, domain.RelationshipTypeContains, at),
		}
	}
	_, err := f.service.SubmitInventory(context.Background(), f.agentActor(), domain.InventoryReport{
		BatchID:       batchID,
		NodeID:        f.nodeID,
		AgentID:       f.agentID,
		CollectedAt:   at,
		Platform:      domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:     resources,
		Relationships: relationships,
		Collectors: []domain.CollectorStatus{
			graphCollector(domain.CollectorDocker, contract.CollectorAvailabilityAvailable, at),
		},
	})
	return err
}

// requireRelationship reads one edge in the offline test.
func (f *fixture) requireRelationship(t *testing.T, containerID domain.ResourceID) domain.Relationship {
	t.Helper()
	relationship, err := f.store.ResourceGraph().GetRelationship(context.Background(),
		domain.RelationshipKey{From: f.nodeID, To: containerID,
			Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship: %v", err)
	}
	return relationship
}
