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

// graphPolicy is the presence policy used by the graph tests. The small grace period keeps the
// aging assertions fast and deterministic without a fake clock.
var graphPolicy = domain.RelationshipPolicy{
	RepeatedMissThreshold: 2,
	GracePeriod:           time.Hour,
}

// graphNodeResource builds the node's own stable Resource identity.
func graphNodeResource(nodeID domain.NodeID, observedAt domain.Timestamp) domain.Resource {
	owner := nodeID
	return domain.Resource{
		ID:          nodeID,
		Kind:        contract.ResourceKindNode,
		NodeID:      &owner,
		DisplayName: "node",
		Visibility:  contract.ResourceVisibilityActive,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: observedAt,
		},
	}
}

// graphResource builds one observed resource of the given kind.
func graphResource(id domain.ResourceID, kind domain.ResourceKind, nodeID domain.NodeID,
	observedAt domain.Timestamp) domain.Resource {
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

// graphObservation builds one asserted edge.
func graphObservation(from, to domain.ResourceID, kind domain.RelationshipType,
	source domain.RelationshipSource, observedAt domain.Timestamp) domain.RelationshipObservation {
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

// graphInventory builds one complete inventory snapshot.
func graphInventory(batchID string, nodeID domain.NodeID, agentID domain.AgentIdentityID,
	observedAt domain.Timestamp, resources []domain.Resource,
	relationships []domain.RelationshipObservation) domain.InventoryReport {
	return domain.InventoryReport{
		BatchID:       batchID,
		NodeID:        nodeID,
		AgentID:       agentID,
		CollectedAt:   observedAt,
		Platform:      domain.PlatformInfo{OS: "linux", Architecture: "amd64"},
		Resources:     resources,
		Relationships: relationships,
		Collectors: []domain.CollectorStatus{{
			Collector:  domain.CollectorDocker,
			State:      string(contract.CollectorAvailabilityAvailable),
			ObservedAt: observedAt,
		}},
	}
}

// TestRelationshipPriorityKeepsHigherSourceAndRecordsHistory proves an administrator correction
// outranks discovery, a later Agent report cannot undo it, and the replaced value is retained.
func TestRelationshipPriorityKeepsHigherSourceAndRecordsHistory(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"61111111-1111-1111-1111-111111111111",
		"62222222-2222-2222-2222-222222222222",
		"63333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("63333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	containerID := domain.ResourceID("container-a")
	projectOne := domain.ResourceID("project-one")
	projectTwo := domain.ResourceID("project-two")
	resources := []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(containerID, contract.ResourceKindContainer, nodeID, instant),
		graphResource(projectOne, contract.ResourceKindComposeProject, nodeID, instant),
		graphResource(projectTwo, contract.ResourceKindComposeProject, nodeID, instant),
	}
	first := graphInventory("graph-priority-1", nodeID, agentID, instant, resources,
		[]domain.RelationshipObservation{graphObservation(containerID, projectOne,
			domain.RelationshipTypeRunsOn, domain.RelationshipSourceAgentDiscovery, instant)})
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, first, instant, graphPolicy); err != nil {
		t.Fatalf("apply first inventory: %v", err)
	}

	admin := graphObservation(containerID, projectTwo, domain.RelationshipTypeRunsOn,
		domain.RelationshipSourceAdmin, instant.Add(time.Minute))
	admin.ConfirmedBy = "admin-1"
	if _, err := store.ResourceGraph().ApplyRelationships(ctx,
		[]domain.RelationshipObservation{admin}, instant.Add(time.Minute)); err != nil {
		t.Fatalf("apply admin correction: %v", err)
	}

	effective, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectTwo, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read effective relationship: %v", err)
	}
	if effective.Source != domain.RelationshipSourceAdmin ||
		effective.Visibility != domain.RelationshipVisibilityActive {
		t.Errorf("effective source/visibility = %q/%q, want admin/active",
			effective.Source, effective.Visibility)
	}
	replaced, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectOne, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read replaced relationship: %v", err)
	}
	if replaced.Visibility != domain.RelationshipVisibilityRemoved {
		t.Errorf("replaced visibility = %q, want removed", replaced.Visibility)
	}

	// A newer Agent claim for the old target is lower priority and must change nothing.
	agentRetry := graphObservation(containerID, projectOne, domain.RelationshipTypeRunsOn,
		domain.RelationshipSourceAgentDiscovery, instant.Add(2*time.Minute))
	result, err := store.ResourceGraph().ApplyRelationships(ctx,
		[]domain.RelationshipObservation{agentRetry}, instant.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("apply lower-priority retry: %v", err)
	}
	if len(result.Relationships) != 0 {
		t.Errorf("lower-priority retry changed %d relationships", len(result.Relationships))
	}
	stillAdmin, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectTwo, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read relationship after retry: %v", err)
	}
	if stillAdmin.Source != domain.RelationshipSourceAdmin {
		t.Errorf("source after retry = %q, want admin", stillAdmin.Source)
	}

	var history int
	if err := store.Database().Reader().QueryRowContext(ctx, `
SELECT COUNT(*) FROM resource_relationship_history
 WHERE from_resource_id = ? AND to_resource_id = ? AND relationship_type = ?`,
		containerID, projectOne, string(domain.RelationshipTypeRunsOn)).Scan(&history); err != nil {
		t.Fatalf("read relationship history: %v", err)
	}
	if history != 1 {
		t.Errorf("history rows = %d, want 1", history)
	}
}

// TestSamePriorityConflictKeepsEffectiveEdgeAndCreatesCandidate proves a same-priority
// contradiction is not applied until an administrator confirms it.
func TestSamePriorityConflictKeepsEffectiveEdgeAndCreatesCandidate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"71111111-1111-1111-1111-111111111111",
		"72222222-2222-2222-2222-222222222222",
		"73333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("73333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	containerID := domain.ResourceID("container-conflict")
	projectOne := domain.ResourceID("project-current")
	projectTwo := domain.ResourceID("project-challenger")
	resources := []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(containerID, contract.ResourceKindContainer, nodeID, instant),
		graphResource(projectOne, contract.ResourceKindComposeProject, nodeID, instant),
		graphResource(projectTwo, contract.ResourceKindComposeProject, nodeID, instant),
	}
	seed := graphInventory("graph-conflict-seed", nodeID, agentID, instant, resources, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, seed, instant, graphPolicy); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}

	current := graphObservation(containerID, projectOne, domain.RelationshipTypeRunsOn,
		domain.RelationshipSourceOperationExecutor, instant)
	if _, err := store.ResourceGraph().ApplyRelationships(ctx,
		[]domain.RelationshipObservation{current}, instant); err != nil {
		t.Fatalf("apply current operation edge: %v", err)
	}
	challenger := graphObservation(containerID, projectTwo, domain.RelationshipTypeRunsOn,
		domain.RelationshipSourceOperationExecutor, instant.Add(time.Minute))
	result, err := store.ResourceGraph().ApplyRelationships(ctx,
		[]domain.RelationshipObservation{challenger}, instant.Add(time.Minute))
	if err != nil {
		t.Fatalf("apply challenger: %v", err)
	}
	if len(result.Conflicts) != 1 {
		t.Fatalf("conflicts = %d, want 1", len(result.Conflicts))
	}
	effective, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectOne, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read effective relationship: %v", err)
	}
	if effective.ToResourceID != projectOne ||
		effective.Visibility == domain.RelationshipVisibilityRemoved {
		t.Errorf("effective edge changed before confirmation: %+v", effective)
	}

	page, err := store.ResourceGraph().ListConflicts(ctx, persistence.RelationshipConflictFilter{
		States: []domain.RelationshipConflictState{domain.RelationshipConflictOpen},
	}, persistence.Page{Limit: 10, Descending: true})
	if err != nil {
		t.Fatalf("list conflicts: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("open conflicts = %d, want 1", len(page.Items))
	}
	candidate := page.Items[0]
	if candidate.ToResourceID != projectTwo || candidate.CurrentToResourceID != projectOne {
		t.Errorf("candidate/current = %q/%q, want %q/%q",
			candidate.ToResourceID, candidate.CurrentToResourceID, projectTwo, projectOne)
	}

	resolved, err := store.ResourceGraph().ResolveConflict(ctx, candidate.ID, true,
		"admin-1", instant.Add(2*time.Minute), "audit-conflict-1")
	if err != nil {
		t.Fatalf("resolve conflict: %v", err)
	}
	if resolved.State != domain.RelationshipConflictConfirmed ||
		resolved.AuditEventID != "audit-conflict-1" {
		t.Errorf("resolved candidate = %+v", resolved)
	}
	confirmed, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectTwo, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read confirmed relationship: %v", err)
	}
	if confirmed.Source != domain.RelationshipSourceAdmin ||
		confirmed.Visibility != domain.RelationshipVisibilityActive {
		t.Errorf("confirmed source/visibility = %q/%q, want admin/active",
			confirmed.Source, confirmed.Visibility)
	}
	superseded, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectOne, Type: domain.RelationshipTypeRunsOn})
	if err != nil {
		t.Fatalf("read superseded relationship: %v", err)
	}
	if superseded.Visibility != domain.RelationshipVisibilityRemoved {
		t.Errorf("superseded visibility = %q, want removed", superseded.Visibility)
	}
}

// TestCompleteSnapshotsAgeRelationshipsAndIncompleteDoNot proves a collector failure is not a
// deletion and that the unverified/stale/removed sequence follows the declared state machine.
func TestCompleteSnapshotsAgeRelationshipsAndIncompleteDoNot(t *testing.T) {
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

	containerID := domain.ResourceID("container-aging")
	projectID := domain.ResourceID("project-aging")
	resources := []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(containerID, contract.ResourceKindContainer, nodeID, instant),
		graphResource(projectID, contract.ResourceKindComposeProject, nodeID, instant),
	}
	edge := graphObservation(containerID, projectID, domain.RelationshipTypeContains,
		domain.RelationshipSourceAgentDiscovery, instant)
	first := graphInventory("graph-aging-1", nodeID, agentID, instant, resources,
		[]domain.RelationshipObservation{edge})
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, first, instant, graphPolicy); err != nil {
		t.Fatalf("apply first snapshot: %v", err)
	}

	// An incomplete snapshot must not age the edge, even though the edge is absent.
	incomplete := graphInventory("graph-aging-2", nodeID, agentID, instant, resources, nil)
	incomplete.Incomplete = true
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, incomplete,
		instant.Add(time.Minute), graphPolicy); err != nil {
		t.Fatalf("apply incomplete snapshot: %v", err)
	}
	current, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship after incomplete snapshot: %v", err)
	}
	if current.Visibility != domain.RelationshipVisibilityUnverified || current.MissCount != 0 {
		t.Fatalf("incomplete snapshot aged the edge: %+v", current)
	}

	// First complete miss: still unverified, one miss recorded.
	complete := graphInventory("graph-aging-3", nodeID, agentID, instant, resources, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, complete,
		instant.Add(2*time.Minute), graphPolicy); err != nil {
		t.Fatalf("apply first complete miss: %v", err)
	}
	current, err = store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship after first miss: %v", err)
	}
	if current.Visibility != domain.RelationshipVisibilityUnverified || current.MissCount != 1 {
		t.Fatalf("first miss = %q miss=%d, want unverified/1",
			current.Visibility, current.MissCount)
	}

	// Second complete miss: stale.
	second := graphInventory("graph-aging-4", nodeID, agentID, instant, resources, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, second,
		instant.Add(3*time.Minute), graphPolicy); err != nil {
		t.Fatalf("apply second complete miss: %v", err)
	}
	current, err = store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship after second miss: %v", err)
	}
	if current.Visibility != domain.RelationshipVisibilityStale {
		t.Fatalf("second miss visibility = %q, want stale", current.Visibility)
	}

	// After the grace period the edge leaves the active graph; history remains.
	graced := graphInventory("graph-aging-5", nodeID, agentID, instant, resources, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, graced,
		instant.Add(2*time.Hour), graphPolicy); err != nil {
		t.Fatalf("apply grace-expiry snapshot: %v", err)
	}
	current, err = store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship after grace: %v", err)
	}
	if current.Visibility != domain.RelationshipVisibilityRemoved {
		t.Fatalf("grace-expiry visibility = %q, want removed", current.Visibility)
	}

	// Rediscovery cannot resurrect a removed auto-discovered edge.
	again := graphInventory("graph-aging-6", nodeID, agentID, instant, resources,
		[]domain.RelationshipObservation{edge})
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, again,
		instant.Add(3*time.Hour), graphPolicy); err != nil {
		t.Fatalf("apply rediscovery snapshot: %v", err)
	}
	current, err = store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship after rediscovery: %v", err)
	}
	if current.Visibility != domain.RelationshipVisibilityRemoved {
		t.Fatalf("removed edge was resurrected: %q", current.Visibility)
	}
}

// TestAdminConfirmedRelationshipSurvivesMissingSnapshots proves the human decision is never aged
// by an Agent's absence.
func TestAdminConfirmedRelationshipSurvivesMissingSnapshots(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"91111111-1111-1111-1111-111111111111",
		"92222222-2222-2222-2222-222222222222",
		"93333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("93333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	containerID := domain.ResourceID("container-admin")
	projectID := domain.ResourceID("project-admin")
	resources := []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(containerID, contract.ResourceKindContainer, nodeID, instant),
		graphResource(projectID, contract.ResourceKindComposeProject, nodeID, instant),
	}
	seed := graphInventory("graph-admin-seed", nodeID, agentID, instant, resources, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, seed, instant, graphPolicy); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}
	admin := graphObservation(containerID, projectID, domain.RelationshipTypeContains,
		domain.RelationshipSourceAdmin, instant)
	admin.ConfirmedBy = "admin-1"
	if _, err := store.ResourceGraph().ApplyRelationships(ctx,
		[]domain.RelationshipObservation{admin}, instant); err != nil {
		t.Fatalf("apply admin relationship: %v", err)
	}

	missing := graphInventory("graph-admin-missing", nodeID, agentID, instant, resources, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, missing,
		instant.Add(48*time.Hour), graphPolicy); err != nil {
		t.Fatalf("apply missing snapshot: %v", err)
	}
	current, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read admin relationship: %v", err)
	}
	if current.Visibility != domain.RelationshipVisibilityActive || current.MissCount != 0 {
		t.Errorf("admin relationship was aged: %+v", current)
	}
}

// TestContainerRebuildTombstonesTheOldIdentity proves a rebuild produces a new stable identity
// while the old ID remains addressable as a tombstone and never redirects.
func TestContainerRebuildTombstonesTheOldIdentity(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"a1111111-1111-1111-1111-111111111111",
		"a2222222-2222-2222-2222-222222222222",
		"a3333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("a3333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	oldID := domain.ResourceID("container-old")
	newID := domain.ResourceID("container-new")
	first := graphInventory("graph-rebuild-1", nodeID, agentID, instant, []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(oldID, contract.ResourceKindContainer, nodeID, instant),
	}, []domain.RelationshipObservation{graphObservation(nodeID, oldID,
		domain.RelationshipTypeContains, domain.RelationshipSourceAgentDiscovery, instant)})
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, first, instant, graphPolicy); err != nil {
		t.Fatalf("apply first snapshot: %v", err)
	}
	second := graphInventory("graph-rebuild-2", nodeID, agentID, instant, []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(newID, contract.ResourceKindContainer, nodeID, instant),
	}, []domain.RelationshipObservation{graphObservation(nodeID, newID,
		domain.RelationshipTypeContains, domain.RelationshipSourceAgentDiscovery, instant)})
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, second,
		instant.Add(time.Minute), graphPolicy); err != nil {
		t.Fatalf("apply rebuilt snapshot: %v", err)
	}

	tombstone, err := store.ResourceGraph().Tombstone(ctx, oldID)
	if err != nil {
		t.Fatalf("read old tombstone: %v", err)
	}
	if tombstone.State != domain.TombstoneRemoved || tombstone.Reason != "not_observed" {
		t.Errorf("old tombstone = %+v", tombstone)
	}
	if _, err := store.ResourceGraph().Tombstone(ctx, newID); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("new identity has a tombstone: %v", err)
	}

	resources, err := store.Telemetry().ListResources(ctx, persistence.ResourceFilter{
		NodeID:       &nodeID,
		Unrestricted: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list resources: %v", err)
	}
	visibility := make(map[domain.ResourceID]domain.ResourceVisibility, len(resources.Items))
	for _, resource := range resources.Items {
		visibility[resource.ID] = resource.Visibility
	}
	if visibility[oldID] != domain.RelationshipVisibilityRemoved {
		t.Errorf("old resource visibility = %q, want removed", visibility[oldID])
	}
	if visibility[newID] != domain.RelationshipVisibilityActive {
		t.Errorf("new resource visibility = %q, want active", visibility[newID])
	}

	active, err := store.ResourceGraph().ListRelationships(ctx, persistence.RelationshipFilter{
		Unrestricted: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list active relationships: %v", err)
	}
	for _, relationship := range active.Items {
		if relationship.ToResourceID == oldID {
			t.Errorf("removed identity is still in the active graph: %+v", relationship)
		}
	}
	history, err := store.ResourceGraph().ListRelationships(ctx, persistence.RelationshipFilter{
		Unrestricted:   true,
		IncludeRemoved: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list historical relationships: %v", err)
	}
	foundOld := false
	for _, relationship := range history.Items {
		if relationship.ToResourceID == oldID {
			foundOld = true
		}
	}
	if !foundOld {
		t.Error("the old relationship history was not retained")
	}
}

// TestLateSnapshotDoesNotChangeRelationships proves a late report is history, not graph evidence.
func TestLateSnapshotDoesNotChangeRelationships(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"b1111111-1111-1111-1111-111111111111",
		"b2222222-2222-2222-2222-222222222222",
		"b3333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("b3333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	containerID := domain.ResourceID("container-late")
	projectID := domain.ResourceID("project-late")
	resources := []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(containerID, contract.ResourceKindContainer, nodeID, instant),
		graphResource(projectID, contract.ResourceKindComposeProject, nodeID, instant),
	}
	newer := graphInventory("graph-late-newer", nodeID, agentID, instant, resources,
		[]domain.RelationshipObservation{graphObservation(containerID, projectID,
			domain.RelationshipTypeContains, domain.RelationshipSourceAgentDiscovery, instant)})
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, newer, instant, graphPolicy); err != nil {
		t.Fatalf("apply newer snapshot: %v", err)
	}
	late := graphInventory("graph-late-older", nodeID, agentID, instant.Add(-time.Hour), resources, nil)
	result, err := store.Telemetry().ApplyInventoryReport(ctx, late,
		instant.Add(time.Minute), graphPolicy)
	if err != nil {
		t.Fatalf("apply late snapshot: %v", err)
	}
	if result.Applied {
		t.Fatal("a late snapshot was reported as applied")
	}
	current, err := store.ResourceGraph().GetRelationship(ctx, domain.RelationshipKey{
		From: containerID, To: projectID, Type: domain.RelationshipTypeContains})
	if err != nil {
		t.Fatalf("read relationship after late snapshot: %v", err)
	}
	if current.Visibility == domain.RelationshipVisibilityRemoved || current.MissCount != 0 {
		t.Errorf("late snapshot changed the graph: %+v", current)
	}
}

// TestRelationshipReadRequiresBothEndpointsInScope proves the authorized view cannot reveal an
// edge whose target is outside the caller's scope.
func TestRelationshipReadRequiresBothEndpointsInScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	instant := timeAt(t)
	nodeA := seedTelemetryNode(t, store,
		"c1111111-1111-1111-1111-111111111111",
		"c2222222-2222-2222-2222-222222222222",
		"c3333333-3333-3333-3333-333333333333")
	nodeB := seedTelemetryNode(t, store,
		"d1111111-1111-1111-1111-111111111111",
		"d2222222-2222-2222-2222-222222222222",
		"d3333333-3333-3333-3333-333333333333")
	agentA := domain.AgentIdentityID("c3333333-3333-3333-3333-333333333333")
	agentB := domain.AgentIdentityID("d3333333-3333-3333-3333-333333333333")

	containerA := domain.ResourceID("container-a-scope")
	projectA := domain.ResourceID("project-a-scope")
	containerB := domain.ResourceID("container-b-scope")
	for _, report := range []domain.InventoryReport{
		graphInventory("graph-scope-a", nodeA, agentA, instant, []domain.Resource{
			graphNodeResource(nodeA, instant),
			graphResource(containerA, contract.ResourceKindContainer, nodeA, instant),
			graphResource(projectA, contract.ResourceKindComposeProject, nodeA, instant),
		}, nil),
		graphInventory("graph-scope-b", nodeB, agentB, instant, []domain.Resource{
			graphNodeResource(nodeB, instant),
			graphResource(containerB, contract.ResourceKindContainer, nodeB, instant),
		}, nil),
	} {
		if _, err := store.Telemetry().ApplyInventoryReport(ctx, report, instant, graphPolicy); err != nil {
			t.Fatalf("seed inventory %s: %v", report.BatchID, err)
		}
	}
	// One edge wholly inside node A and one crossing to node B, both explicit and therefore
	// allowed to cross the node boundary.
	if _, err := store.ResourceGraph().ApplyRelationships(ctx, []domain.RelationshipObservation{
		graphObservation(containerA, projectA, domain.RelationshipTypeContains,
			domain.RelationshipSourceAdmin, instant),
		graphObservation(containerA, containerB, domain.RelationshipTypeDependsOn,
			domain.RelationshipSourceAdmin, instant),
	}, instant); err != nil {
		t.Fatalf("seed relationships: %v", err)
	}

	scoped, err := store.ResourceGraph().ListRelationships(ctx, persistence.RelationshipFilter{
		Scoped:         true,
		AllowedNodeIDs: []domain.NodeID{nodeA},
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list scoped relationships: %v", err)
	}
	if len(scoped.Items) != 1 {
		t.Fatalf("scoped edges = %d, want 1 (the cross-node edge must be hidden)", len(scoped.Items))
	}
	if scoped.Items[0].ToResourceID != projectA {
		t.Errorf("scoped edge target = %q, want %q", scoped.Items[0].ToResourceID, projectA)
	}
	full, err := store.ResourceGraph().ListRelationships(ctx, persistence.RelationshipFilter{
		Unrestricted: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list full relationships: %v", err)
	}
	if len(full.Items) != 2 {
		t.Errorf("full edges = %d, want 2", len(full.Items))
	}
}

// TestTombstoneStatesCoverArchivedAndTerminated proves the storage vocabulary is wired for the
// task and evidence lifecycles that will own those resources, not only for discovery removal.
func TestTombstoneStatesCoverArchivedAndTerminated(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"e1111111-1111-1111-1111-111111111111",
		"e2222222-2222-2222-2222-222222222222",
		"e3333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("e3333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	archivedID := domain.ResourceID("project-archived")
	terminatedID := domain.ResourceID("task-terminated")
	seed := graphInventory("graph-tombstone-seed", nodeID, agentID, instant, []domain.Resource{
		graphNodeResource(nodeID, instant),
		graphResource(archivedID, contract.ResourceKindComposeProject, nodeID, instant),
		graphResource(terminatedID, contract.ResourceKindTask, nodeID, instant),
	}, nil)
	if _, err := store.Telemetry().ApplyInventoryReport(ctx, seed, instant, graphPolicy); err != nil {
		t.Fatalf("seed inventory: %v", err)
	}
	for _, tombstone := range []domain.ResourceTombstone{
		{ResourceID: archivedID, State: domain.TombstoneArchived,
			Reason: "archived_by_operator", TombstonedAt: instant},
		{ResourceID: terminatedID, State: domain.TombstoneTerminated,
			Reason: "task_terminated", TombstonedAt: instant},
	} {
		inserted, err := store.ResourceGraph().TombstoneResource(ctx, tombstone)
		if err != nil {
			t.Fatalf("tombstone %s: %v", tombstone.ResourceID, err)
		}
		if !inserted {
			t.Errorf("tombstone %s was not inserted", tombstone.ResourceID)
		}
		stored, err := store.ResourceGraph().Tombstone(ctx, tombstone.ResourceID)
		if err != nil {
			t.Fatalf("read tombstone %s: %v", tombstone.ResourceID, err)
		}
		if stored.State != tombstone.State || stored.Reason != tombstone.Reason {
			t.Errorf("tombstone %s = %+v", tombstone.ResourceID, stored)
		}
	}
}

// TestRelationshipEndpointMustBeObserved proves a dangling edge cannot be stored.
func TestRelationshipEndpointMustBeObserved(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_, err := store.ResourceGraph().ApplyRelationships(ctx, []domain.RelationshipObservation{
		graphObservation("missing-a", "missing-b", domain.RelationshipTypeContains,
			domain.RelationshipSourceAdmin, timeAt(t)),
	}, timeAt(t))
	if !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("error = %v, want ErrInvalidRecord", err)
	}
}
