package sqlitestore_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// seedTelemetryAgent creates one active Agent bound to one node.
//
// Enrollment (#9) is not implemented yet, so the fixture performs exactly the two durable
// steps enrollment would: create the identity, then apply the documented activation
// trigger. Nothing about the telemetry path depends on how the identity became active.
func seedTelemetryAgent(t *testing.T, store interface {
	Users() persistence.UserRepository
	Nodes() persistence.NodeRepository
	Agents() persistence.AgentRepository
}, userID, nodeID, agentID string) domain.NodeID {
	t.Helper()
	ctx := context.Background()
	seedUser(t, store, userID, "telemetry-owner")

	node, err := domain.NewNode(nodeID, "telemetry-host", timeAt(t))
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint-"+agentID,
		contract.AgentKeyAlgorithmMLDsaX65, timeAt(t))
	if err != nil {
		t.Fatalf("construct agent identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create agent identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", timeAt(t)); err != nil {
		t.Fatalf("activate agent identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active agent identity: %v", err)
	}
	return node.ID
}

// TestTelemetryMigrationAddsLivenessSchema proves migration 0003 is additive and applied.
func TestTelemetryMigrationAddsLivenessSchema(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var column int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info('nodes') WHERE name = 'last_heartbeat_at'`,
	).Scan(&column); err != nil {
		t.Fatalf("read nodes columns: %v", err)
	}
	if column != 1 {
		t.Fatalf("nodes.last_heartbeat_at exists %d times, want 1", column)
	}
	for _, table := range []string{"agent_heartbeats", "node_connectivity"} {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table,
		).Scan(&count); err != nil {
			t.Fatalf("read table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s exists %d times, want 1", table, count)
		}
	}
}

// TestRecordHeartbeatIsIdempotent proves duplicate delivery neither advances liveness twice
// nor emits a second recovery event.
func TestRecordHeartbeatIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"11111111-1111-1111-1111-111111111111",
		"22222222-2222-2222-2222-222222222222",
		"33333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("33333333-3333-3333-3333-333333333333")
	instant := timeAt(t)
	heartbeat := domain.Heartbeat{
		AgentID:        agentID,
		SentAt:         instant,
		AgentVersion:   "test-agent",
		ConfigRevision: 3,
	}
	recovery := &domain.Event{
		ID:         "event-recovery-1",
		Type:       contract.EventTypeNodeRecovered,
		Severity:   contract.SeverityInfo,
		OccurredAt: instant,
		NodeID:     &nodeID,
		Source:     "test",
		Payload:    map[string]any{"reason": "heartbeat_received"},
	}

	first, err := store.Telemetry().RecordHeartbeat(ctx, heartbeat, instant, recovery)
	if err != nil {
		t.Fatalf("record heartbeat: %v", err)
	}
	if first.Duplicate || first.Recovered {
		t.Fatalf("first heartbeat = %+v, want a non-duplicate online record", first)
	}
	second, err := store.Telemetry().RecordHeartbeat(ctx, heartbeat, instant.Add(1), recovery)
	if err != nil {
		t.Fatalf("replay heartbeat: %v", err)
	}
	if !second.Duplicate {
		t.Fatal("a replayed (agent, sent_at) heartbeat was not reported as a duplicate")
	}

	node, err := store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if node.LastHeartbeatAt == nil || !node.LastHeartbeatAt.Equal(instant) {
		t.Fatalf("node last heartbeat = %v, want %s", node.LastHeartbeatAt, instant)
	}
	states, err := store.Telemetry().HeartbeatStates(ctx)
	if err != nil {
		t.Fatalf("read heartbeat states: %v", err)
	}
	if len(states) != 1 || states[0].State != domain.ConnectivityOnline {
		t.Fatalf("heartbeat states = %+v, want one online state", states)
	}

	// Simulate the sweep classifying the Agent offline, then prove the next heartbeat emits
	// exactly one recovery event with the prepared id.
	offline := domain.ConnectivityTransition{
		NodeID:          nodeID,
		From:            domain.ConnectivityOnline,
		To:              domain.ConnectivityOffline,
		At:              instant.Add(30 * time.Minute),
		LastHeartbeatAt: &instant,
	}
	applied, err := store.Telemetry().ApplyConnectivityTransition(ctx, offline, nil)
	if err != nil || !applied {
		t.Fatalf("apply offline transition: applied=%v err=%v", applied, err)
	}
	applied, err = store.Telemetry().ApplyConnectivityTransition(ctx, offline, nil)
	if err != nil {
		t.Fatalf("repeat offline transition: %v", err)
	}
	if applied {
		t.Fatal("the same connectivity transition was applied twice")
	}

	recovered, err := store.Telemetry().RecordHeartbeat(ctx,
		domain.Heartbeat{AgentID: agentID, SentAt: instant.Add(31 * time.Minute), ConfigRevision: 3},
		instant.Add(31*time.Minute), recovery)
	if err != nil {
		t.Fatalf("record recovery heartbeat: %v", err)
	}
	if !recovered.Recovered || recovered.Previous != domain.ConnectivityOffline {
		t.Fatalf("recovery heartbeat = %+v, want previous=offline recovered=true", recovered)
	}

	var events int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM events WHERE node_id = ?`, nodeID).Scan(&events); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != 1 {
		t.Errorf("events after one offline transition and one recovery = %d, want 1", events)
	}
}

// TestConnectivityTransitionRefusesStaleHeartbeatEvidence covers the sweep/heartbeat race:
// the sweep reads evidence, a heartbeat arrives, and the stale transition must not apply.
func TestConnectivityTransitionRefusesStaleHeartbeatEvidence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"12111111-1111-1111-1111-111111111111",
		"12222222-2222-2222-2222-222222222222",
		"12333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("12333333-3333-3333-3333-333333333333")
	first := timeAt(t)
	if _, err := store.Telemetry().RecordHeartbeat(ctx,
		domain.Heartbeat{AgentID: agentID, SentAt: first, ConfigRevision: 1}, first, nil); err != nil {
		t.Fatalf("record first heartbeat: %v", err)
	}

	// A sweep observes this evidence before the next heartbeat arrives.
	states, err := store.Telemetry().HeartbeatStates(ctx)
	if err != nil {
		t.Fatalf("read heartbeat states: %v", err)
	}
	if len(states) != 1 || states[0].LastHeartbeatAt == nil {
		t.Fatalf("heartbeat states = %+v, want one state with evidence", states)
	}
	observed := *states[0].LastHeartbeatAt

	// The Agent reports again while the sweep is still deciding.
	fresh := first.Add(time.Second)
	if _, err := store.Telemetry().RecordHeartbeat(ctx,
		domain.Heartbeat{AgentID: agentID, SentAt: fresh, ConfigRevision: 1}, fresh, nil); err != nil {
		t.Fatalf("record fresh heartbeat: %v", err)
	}

	stale := domain.ConnectivityTransition{
		NodeID:          nodeID,
		From:            domain.ConnectivityOnline,
		To:              domain.ConnectivityUnstable,
		At:              first.Add(15 * time.Minute),
		LastHeartbeatAt: &observed,
	}
	applied, err := store.Telemetry().ApplyConnectivityTransition(ctx, stale, nil)
	if err != nil {
		t.Fatalf("apply stale transition: %v", err)
	}
	if applied {
		t.Fatal("a transition computed from replaced heartbeat evidence was applied")
	}
	states, err = store.Telemetry().HeartbeatStates(ctx)
	if err != nil {
		t.Fatalf("read heartbeat states after stale transition: %v", err)
	}
	if len(states) != 1 || states[0].State != domain.ConnectivityOnline ||
		states[0].LastHeartbeatAt == nil || !states[0].LastHeartbeatAt.Equal(fresh) {
		t.Fatalf("state after stale transition = %+v, want online with the fresh instant", states)
	}
	var events int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM events WHERE node_id = ?`, nodeID).Scan(&events); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != 0 {
		t.Fatalf("stale transition recorded %d events, want 0", events)
	}

	// The same transition succeeds once it carries the current evidence.
	stale.LastHeartbeatAt = &fresh
	applied, err = store.Telemetry().ApplyConnectivityTransition(ctx, stale, nil)
	if err != nil {
		t.Fatalf("apply transition with current evidence: %v", err)
	}
	if !applied {
		t.Fatal("a transition with current heartbeat evidence was refused")
	}
}

// TestHeartbeatFromUnstableDoesNotRecordRecovery proves leaving the intermediate warning
// state is not a recovery: only offline -> online records node.recovered.
func TestHeartbeatFromUnstableDoesNotRecordRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"13111111-1111-1111-1111-111111111111",
		"13222222-2222-2222-2222-222222222222",
		"13333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("13333333-3333-3333-3333-333333333333")
	start := timeAt(t)
	if _, err := store.Telemetry().RecordHeartbeat(ctx,
		domain.Heartbeat{AgentID: agentID, SentAt: start, ConfigRevision: 1}, start, nil); err != nil {
		t.Fatalf("record heartbeat: %v", err)
	}
	unstable := domain.ConnectivityTransition{
		NodeID:          nodeID,
		From:            domain.ConnectivityOnline,
		To:              domain.ConnectivityUnstable,
		At:              start.Add(15 * time.Minute),
		LastHeartbeatAt: &start,
	}
	if applied, err := store.Telemetry().ApplyConnectivityTransition(ctx, unstable, nil); err != nil || !applied {
		t.Fatalf("apply unstable transition: applied=%v err=%v", applied, err)
	}

	recovery := &domain.Event{
		ID:         "event-should-not-be-written",
		Type:       contract.EventTypeNodeRecovered,
		Severity:   contract.SeverityInfo,
		OccurredAt: start.Add(16 * time.Minute),
		NodeID:     &nodeID,
		Source:     "test",
		Payload:    map[string]any{"reason": "heartbeat_received"},
	}
	record, err := store.Telemetry().RecordHeartbeat(ctx,
		domain.Heartbeat{AgentID: agentID, SentAt: start.Add(16 * time.Minute), ConfigRevision: 1},
		start.Add(16*time.Minute), recovery)
	if err != nil {
		t.Fatalf("record heartbeat from unstable: %v", err)
	}
	if record.Recovered {
		t.Fatal("a heartbeat from unstable was recorded as a recovery")
	}
	if record.Previous != domain.ConnectivityUnstable {
		t.Fatalf("previous state = %s, want unstable", record.Previous)
	}
	var events int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM events WHERE node_id = ?`, nodeID).Scan(&events); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != 0 {
		t.Fatalf("heartbeat from unstable wrote %d events, want 0", events)
	}
}

// TestMetricBatchDeduplicatesBatchAndSampleIDs proves a replay is acknowledged and overlapping
// samples are ignored rather than double-counted.
func TestMetricBatchDeduplicatesBatchAndSampleIDs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"41111111-1111-1111-1111-111111111111",
		"42222222-2222-2222-2222-222222222222",
		"43333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("43333333-3333-3333-3333-333333333333")
	instant := timeAt(t)

	batch := domain.MetricBatch{
		BatchID:        "batch-1",
		NodeID:         nodeID,
		AgentID:        agentID,
		Tier:           contract.UploadTierNormal,
		ConfigRevision: 1,
		Samples: []domain.MetricSample{
			metricSample("sample-1", "system.cpu.usage_percent", 10, instant),
			metricSample("sample-2", "system.memory.used_bytes", 20, instant),
		},
	}
	first, err := store.Telemetry().ApplyMetricBatch(ctx, batch, instant)
	if err != nil {
		t.Fatalf("apply batch: %v", err)
	}
	if first.Duplicate || first.AcceptedSamples != 2 || first.RejectedSamples != 0 {
		t.Fatalf("first batch result = %+v", first)
	}
	replay, err := store.Telemetry().ApplyMetricBatch(ctx, batch, instant.Add(1))
	if err != nil {
		t.Fatalf("replay batch: %v", err)
	}
	if !replay.Duplicate || replay.AcceptedSamples != 2 {
		t.Fatalf("replay = %+v, want duplicate with the original count", replay)
	}

	overlapping := domain.MetricBatch{
		BatchID: "batch-2",
		NodeID:  nodeID,
		AgentID: agentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{
			metricSample("sample-2", "system.memory.used_bytes", 30, instant),
			metricSample("sample-3", "system.load.1", 0.5, instant),
		},
	}
	second, err := store.Telemetry().ApplyMetricBatch(ctx, overlapping, instant)
	if err != nil {
		t.Fatalf("apply overlapping batch: %v", err)
	}
	if second.AcceptedSamples != 1 || second.RejectedSamples != 1 {
		t.Fatalf("overlapping batch = %+v, want 1 accepted and 1 rejected", second)
	}

	var batches, samples int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_batches`).Scan(&batches); err != nil {
		t.Fatalf("count batches: %v", err)
	}
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_samples`).Scan(&samples); err != nil {
		t.Fatalf("count samples: %v", err)
	}
	if batches != 2 || samples != 3 {
		t.Errorf("batches/samples = %d/%d, want 2/3", batches, samples)
	}
}

// TestMetricAggregatesPersistAndDeduplicate proves a rollup is stored in the same transaction
// as its batch and a replay cannot double-count it.
func TestMetricAggregatesPersistAndDeduplicate(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"45111111-1111-1111-1111-111111111111",
		"45222222-2222-2222-2222-222222222222",
		"45333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("45333333-3333-3333-3333-333333333333")
	instant := timeAt(t)
	minimum, maximum, average, last := 1.0, 3.0, 2.0, 3.0
	batch := domain.MetricBatch{
		BatchID: "batch-aggregate",
		NodeID:  nodeID,
		AgentID: agentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{
			metricSample("aggregate-sample-1", "system.cpu.usage_percent", 3, instant),
		},
		Aggregates: []domain.MetricAggregate{{
			SeriesKey:   "system.cpu.usage_percent",
			Kind:        contract.MetricKindGauge,
			Unit:        contract.MetricUnitPercent,
			WindowStart: instant.Add(-time.Minute),
			WindowEnd:   instant,
			SampleCount: 3,
			Min:         &minimum,
			Max:         &maximum,
			Avg:         &average,
			Last:        &last,
		}},
	}
	first, err := store.Telemetry().ApplyMetricBatch(ctx, batch, instant)
	if err != nil {
		t.Fatalf("apply batch: %v", err)
	}
	if first.AcceptedAggregates != 1 || first.AcceptedSamples != 1 {
		t.Fatalf("first result = %+v, want one sample and one aggregate", first)
	}
	replay, err := store.Telemetry().ApplyMetricBatch(ctx, batch, instant.Add(time.Second))
	if err != nil {
		t.Fatalf("replay batch: %v", err)
	}
	if !replay.Duplicate {
		t.Fatalf("replay = %+v, want duplicate", replay)
	}
	var aggregates int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_aggregates`).Scan(&aggregates); err != nil {
		t.Fatalf("count aggregates: %v", err)
	}
	if aggregates != 1 {
		t.Fatalf("aggregates after replay = %d, want 1", aggregates)
	}
}

// TestHighFrequencyMetricWritesStayWithinLatencyTarget proves a window of ordinary batches is
// written in bounded transactions rather than one statement per sample across the network.
func TestHighFrequencyMetricWritesStayWithinLatencyTarget(t *testing.T) {
	// This case measures elapsed write time. Running it in the parallel pool would make the
	// number depend on concurrent backup/corruption tests, so it stays sequential.
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"46111111-1111-1111-1111-111111111111",
		"46222222-2222-2222-2222-222222222222",
		"46333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("46333333-3333-3333-3333-333333333333")
	instant := timeAt(t)
	start := time.Now()
	for batchIndex := 0; batchIndex < 20; batchIndex++ {
		samples := make([]domain.MetricSample, 0, 100)
		for sampleIndex := 0; sampleIndex < 100; sampleIndex++ {
			samples = append(samples, metricSample(
				fmt.Sprintf("latency-%d-%d", batchIndex, sampleIndex),
				"system.load.1", float64(sampleIndex), instant))
		}
		batch := domain.MetricBatch{
			BatchID: fmt.Sprintf("latency-batch-%d", batchIndex),
			NodeID:  nodeID,
			AgentID: agentID,
			Tier:    contract.UploadTierNormal,
			Samples: samples,
		}
		if _, err := store.Telemetry().ApplyMetricBatch(ctx, batch, instant); err != nil {
			t.Fatalf("apply latency batch %d: %v", batchIndex, err)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 10*time.Second {
		t.Fatalf("20 batches of 100 samples took %s, over the 10s latency target", elapsed)
	}
	t.Logf("20 batches of 100 samples applied in %s", elapsed)
}

// TestEventReportDeduplicatesEventIDs proves replaying a report does not create a second event.
func TestEventReportDeduplicatesEventIDs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"51111111-1111-1111-1111-111111111111",
		"52222222-2222-2222-2222-222222222222",
		"53333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("53333333-3333-3333-3333-333333333333")
	instant := timeAt(t)
	report := domain.EventReport{
		BatchID: "event-batch-1",
		NodeID:  nodeID,
		AgentID: agentID,
		Events: []domain.Event{
			telemetryEvent("event-1", instant),
			telemetryEvent("event-2", instant),
		},
	}
	first, err := store.Telemetry().ApplyEventReport(ctx, report, instant)
	if err != nil {
		t.Fatalf("apply event report: %v", err)
	}
	if first.Duplicate || first.Duplicates != 0 || len(first.AcceptedEventIDs) != 2 {
		t.Fatalf("first event report = %+v", first)
	}
	replay, err := store.Telemetry().ApplyEventReport(ctx, report, instant.Add(1))
	if err != nil {
		t.Fatalf("replay event report: %v", err)
	}
	if !replay.Duplicate || replay.Duplicates != 2 || len(replay.AcceptedEventIDs) != 2 {
		t.Fatalf("replay = %+v, want a duplicate acknowledging both ids", replay)
	}

	partial := domain.EventReport{
		BatchID: "event-batch-2",
		NodeID:  nodeID,
		AgentID: agentID,
		Events: []domain.Event{
			telemetryEvent("event-2", instant),
			telemetryEvent("event-3", instant.Add(time.Minute)),
		},
	}
	second, err := store.Telemetry().ApplyEventReport(ctx, partial, instant)
	if err != nil {
		t.Fatalf("apply partial event report: %v", err)
	}
	if second.Duplicates != 1 || len(second.AcceptedEventIDs) != 2 {
		t.Fatalf("partial event report = %+v", second)
	}
	var events int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM events`).Scan(&events); err != nil {
		t.Fatalf("count events: %v", err)
	}
	if events != 3 {
		t.Errorf("stored events = %d, want 3", events)
	}
}

// TestInventoryDeduplicatesAndRespectsCollectionOrder proves a replay does not rewrite current
// inventory and a late snapshot cannot overwrite a newer observation.
func TestInventoryDeduplicatesAndRespectsCollectionOrder(t *testing.T) {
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

	newer := domain.InventoryReport{
		BatchID:     "inventory-1",
		NodeID:      nodeID,
		AgentID:     agentID,
		CollectedAt: instant,
		Platform:    domain.PlatformInfo{OS: "linux", OSVersion: "6.0", Kernel: "6.1", Architecture: "amd64", Virtualization: "kvm"},
		Resources: []domain.Resource{{
			ID:          "resource-1",
			Kind:        contract.ResourceKindNode,
			DisplayName: "second",
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: instant,
			},
		}},
	}
	first, err := store.Telemetry().ApplyInventoryReport(ctx, newer, instant, domain.RelationshipPolicy{})
	if err != nil {
		t.Fatalf("apply inventory: %v", err)
	}
	if first.Duplicate || !first.Applied || first.Resources != 1 {
		t.Fatalf("first inventory = %+v", first)
	}
	replay, err := store.Telemetry().ApplyInventoryReport(ctx, newer, instant.Add(time.Second), domain.RelationshipPolicy{})
	if err != nil {
		t.Fatalf("replay inventory: %v", err)
	}
	if !replay.Duplicate {
		t.Fatalf("replay inventory = %+v, want duplicate", replay)
	}

	late := newer
	late.BatchID = "inventory-0"
	late.CollectedAt = instant.Add(-time.Minute)
	late.Platform = domain.PlatformInfo{OS: "linux", OSVersion: "5.0", Kernel: "5.0", Architecture: "amd64", Virtualization: "xen"}
	late.Resources = []domain.Resource{{
		ID:          "resource-1",
		Kind:        contract.ResourceKindNode,
		DisplayName: "older",
		Visibility:  contract.ResourceVisibilityActive,
		Provenance: domain.ResourceProvenance{
			Source:     contract.RelationshipSourceAgentDiscovery,
			ObservedAt: late.CollectedAt,
		},
	}}
	result, err := store.Telemetry().ApplyInventoryReport(ctx, late, instant.Add(time.Minute), domain.RelationshipPolicy{})
	if err != nil {
		t.Fatalf("apply late inventory: %v", err)
	}
	if result.Applied {
		t.Fatal("an older inventory snapshot was applied over a newer one")
	}

	var displayName string
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT display_name FROM resources WHERE id = 'resource-1'`).Scan(&displayName); err != nil {
		t.Fatalf("read resource: %v", err)
	}
	if displayName != "second" {
		t.Errorf("resource display name = %q, want the newer observation", displayName)
	}
	node, err := store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if node.Platform.OSVersion != "6.0" {
		t.Errorf("node platform version = %q, want the newer snapshot", node.Platform.OSVersion)
	}
	if node.Platform.Virtualization != "kvm" {
		t.Errorf("node platform virtualization = %q, want kvm from the newer snapshot",
			node.Platform.Virtualization)
	}
}

// TestListEventsPaginatesInBothDirections proves keyset pagination returns every event once.
func TestListEventsPaginatesInBothDirections(t *testing.T) {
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
	for index := 0; index < 3; index++ {
		report := domain.EventReport{
			BatchID: "page-batch-" + string(rune('a'+index)),
			NodeID:  nodeID,
			AgentID: agentID,
			Events: []domain.Event{
				telemetryEvent("page-event-"+string(rune('a'+index)), instant.Add(time.Duration(index)*time.Minute)),
			},
		}
		if _, err := store.Telemetry().ApplyEventReport(ctx, report, instant); err != nil {
			t.Fatalf("apply event %d: %v", index, err)
		}
	}

	first, err := store.Telemetry().ListEvents(ctx, persistence.EventFilter{}, persistence.Page{Limit: 2})
	if err != nil {
		t.Fatalf("list first page: %v", err)
	}
	if len(first.Items) != 2 || !first.HasMore {
		t.Fatalf("first page has %d items, hasMore=%v", len(first.Items), first.HasMore)
	}
	second, err := store.Telemetry().ListEvents(ctx, persistence.EventFilter{},
		persistence.Page{Limit: 2, Cursor: first.NextCursor})
	if err != nil {
		t.Fatalf("list second page: %v", err)
	}
	if len(second.Items) != 1 || second.HasMore {
		t.Fatalf("second page has %d items, hasMore=%v", len(second.Items), second.HasMore)
	}
	if first.Items[0].ID == second.Items[0].ID {
		t.Fatal("pagination returned a duplicate event")
	}

	descending, err := store.Telemetry().ListEvents(ctx, persistence.EventFilter{},
		persistence.Page{Limit: 3, Descending: true})
	if err != nil {
		t.Fatalf("list descending: %v", err)
	}
	if len(descending.Items) != 3 {
		t.Fatalf("descending page has %d items, want 3", len(descending.Items))
	}
	if descending.Items[0].OccurredAt.Before(descending.Items[1].OccurredAt) {
		t.Fatal("descending page is not ordered newest first")
	}

	filtered, err := store.Telemetry().ListEvents(ctx,
		persistence.EventFilter{AllowedNodeIDs: []domain.NodeID{"not-this-node"}},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list filtered: %v", err)
	}
	if len(filtered.Items) != 0 {
		t.Errorf("authorization filter returned %d events", len(filtered.Items))
	}
}

// metricSample builds one gauge sample.
func metricSample(id, series string, value float64, instant domain.Timestamp) domain.MetricSample {
	return domain.MetricSample{
		SampleID:  id,
		SeriesKey: series,
		Kind:      contract.MetricKindGauge,
		Category:  contract.MetricCategoryBasic,
		Unit:      contract.MetricUnitPercent,
		Value:     value,
		SampledAt: instant,
	}
}

// telemetryEvent builds one valid event.
func telemetryEvent(id string, instant domain.Timestamp) domain.Event {
	return domain.Event{
		ID:         id,
		Type:       contract.EventTypeNodeRecovered,
		Severity:   contract.SeverityInfo,
		OccurredAt: instant,
		Source:     "test",
		Payload:    map[string]any{"reason": "test"},
	}
}
