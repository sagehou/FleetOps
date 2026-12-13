package telemetry_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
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
func (c *fixedClock) Now() domain.Timestamp {
	return c.now.UTC()
}

// fixture is one Control Plane store with an active Agent.
type fixture struct {
	service *controltelemetry.Service
	store   *sqlitestore.Store
	clock   *fixedClock
	nodeID  domain.NodeID
	agentID domain.AgentIdentityID
	userID  domain.UserID
}

// newFixture opens a migrated SQLite store and seeds one active Agent.
func newFixture(t *testing.T, policy *domain.ConnectivityPolicy, options ...func(*controltelemetry.Config)) *fixture {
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

	userID := domain.UserID("81111111-1111-1111-1111-111111111111")
	nodeID := domain.NodeID("82222222-2222-2222-2222-222222222222")
	agentID := domain.AgentIdentityID("83333333-3333-3333-3333-333333333333")
	if err := store.Users().CreateUser(ctx, persistenceUser(userID)); err != nil {
		t.Fatalf("create user: %v", err)
	}
	node, err := domain.NewNode(nodeID, "telemetry-host", instant())
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint", contract.AgentKeyAlgorithmMLDsaX65, instant())
	if err != nil {
		t.Fatalf("construct identity: %v", err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatalf("create identity: %v", err)
	}
	if err := identity.ApplyTrigger("enrollment_consumed", instant()); err != nil {
		t.Fatalf("activate identity: %v", err)
	}
	if err := store.Agents().UpdateAgentIdentity(ctx, *identity); err != nil {
		t.Fatalf("store active identity: %v", err)
	}

	clock := &fixedClock{now: instant()}
	config := controltelemetry.Config{
		Repository: store.Telemetry(),
		Clock:      clock,
	}
	if policy != nil {
		config.Connectivity = *policy
	}
	for _, apply := range options {
		apply(&config)
	}
	service, err := controltelemetry.New(config)
	if err != nil {
		t.Fatalf("build service: %v", err)
	}
	return &fixture{
		service: service,
		store:   store,
		clock:   clock,
		nodeID:  nodeID,
		agentID: agentID,
		userID:  userID,
	}
}

// persistenceUser builds the account row the fixture needs.
func persistenceUser(userID domain.UserID) persistence.UserAccount {
	return persistence.UserAccount{ID: userID, Username: "telemetry-owner"}
}

// instant is the fixed test epoch.
func instant() time.Time {
	return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
}

// agentActor is the principal a signed Agent request produces.
func (f *fixture) agentActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: f.agentID},
		Capabilities: []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindInventory,
			contract.AgentCapabilityKindMetrics,
			contract.AgentCapabilityKindEvents,
			contract.AgentCapabilityKindConfigSnapshot,
		},
		GrantsResolved: true,
	}
}

// humanActor builds a human caller with the given scopes.
func (f *fixture) humanActor(scopes ...domain.ResourceScope) app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: f.userID},
		Role:      domain.RoleViewer,
		Scopes:    scopes,
	}
}

// heartbeat builds a report at the fixture clock.
func (f *fixture) heartbeat(sentAt time.Time) domain.Heartbeat {
	return domain.Heartbeat{
		AgentID:        f.agentID,
		SentAt:         sentAt,
		AgentVersion:   "test-agent",
		ConfigRevision: 2,
	}
}

// metricBatch builds one valid batch.
func (f *fixture) metricBatch(batchID string, samples ...domain.MetricSample) domain.MetricBatch {
	return domain.MetricBatch{
		BatchID:        batchID,
		NodeID:         f.nodeID,
		AgentID:        f.agentID,
		Tier:           contract.UploadTierNormal,
		ConfigRevision: 2,
		Samples:        samples,
	}
}

// TestHeartbeatPersistsAndDeduplicates proves the liveness report is stored and a replay is
// acknowledged without advancing state twice.
func TestHeartbeatPersistsAndDeduplicates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	sentAt := instant()

	first, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(sentAt))
	if err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}
	if first.Duplicate {
		t.Fatal("first heartbeat was reported as a duplicate")
	}
	if first.NextHeartbeatAfterSeconds != 300 {
		t.Errorf("heartbeat hint = %d, want 300", first.NextHeartbeatAfterSeconds)
	}
	// The server stores no configuration revision of its own yet, so it must not echo the
	// Agent's claimed revision back as if it were a server-held fact.
	if first.ConfigRevision != 0 {
		t.Errorf("ack config revision = %d, want 0 while no server revision is stored", first.ConfigRevision)
	}
	second, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(sentAt))
	if err != nil {
		t.Fatalf("replay heartbeat: %v", err)
	}
	if !second.Duplicate {
		t.Fatal("a replayed heartbeat was not reported as a duplicate")
	}

	node, err := f.store.Nodes().GetNode(ctx, f.nodeID)
	if err != nil {
		t.Fatalf("read node: %v", err)
	}
	if node.LastHeartbeatAt == nil || !node.LastHeartbeatAt.Equal(sentAt) {
		t.Fatalf("node last heartbeat = %v, want %s", node.LastHeartbeatAt, sentAt)
	}
}

// TestAgentCannotReportForAnotherIdentityOrNode proves the report's claimed identity and node
// are both checked against the stored binding.
func TestAgentCannotReportForAnotherIdentityOrNode(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)

	other := f.agentActor()
	other.Principal.ID = "99999999-9999-9999-9999-999999999999"
	if _, err := f.service.SubmitHeartbeat(ctx, other, f.heartbeat(instant())); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("heartbeat for another identity returned %v, want ErrForbidden", err)
	}

	batch := f.metricBatch("batch-wrong-node", metricSample("sample-1", instant()))
	batch.NodeID = "99999999-9999-9999-9999-999999999999"
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("batch for another node returned %v, want ErrForbidden", err)
	}

	identity, err := f.store.Agents().GetAgentIdentity(ctx, f.agentID)
	if err != nil {
		t.Fatalf("read identity: %v", err)
	}
	if err := identity.ApplyTrigger("permission_reduced", instant()); err != nil {
		t.Fatalf("suspend identity: %v", err)
	}
	if err := f.store.Agents().UpdateAgentIdentity(ctx, identity); err != nil {
		t.Fatalf("store suspended identity: %v", err)
	}
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(instant())); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("suspended identity heartbeat returned %v, want ErrForbidden", err)
	}
}

// TestMetricBatchReplayIsAcknowledgedWithoutDoubleCounting proves one batch row survives a
// replay and the acknowledgement is stable.
func TestMetricBatchReplayIsAcknowledgedWithoutDoubleCounting(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	batch := f.metricBatch("batch-replay", metricSample("sample-replay", instant()))

	first, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch)
	if err != nil {
		t.Fatalf("submit batch: %v", err)
	}
	second, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch)
	if err != nil {
		t.Fatalf("replay batch: %v", err)
	}
	if !first.Accepted || !second.Accepted {
		t.Fatalf("acknowledgements = %+v / %+v, want both accepted", first, second)
	}
	if first.AcceptedSamples != second.AcceptedSamples || second.AcceptedSamples != 1 {
		t.Errorf("accepted samples = %d then %d, want 1 both times", first.AcceptedSamples, second.AcceptedSamples)
	}
	var batches, samples int
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_batches`).Scan(&batches); err != nil {
		t.Fatalf("count batches: %v", err)
	}
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_samples`).Scan(&samples); err != nil {
		t.Fatalf("count samples: %v", err)
	}
	if batches != 1 || samples != 1 {
		t.Errorf("batches/samples after replay = %d/%d, want 1/1", batches, samples)
	}
}

// TestMetricBatchValidatesAggregates proves the kind-specific rollup shapes are enforced
// before persistence, so a malformed aggregate cannot become unreadable evidence.
func TestMetricBatchValidatesAggregates(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	minimum, maximum, average, last := 1.0, 3.0, 2.0, 3.0
	batch := f.metricBatch("batch-aggregate", metricSample("sample-aggregate", instant()))
	batch.Aggregates = []domain.MetricAggregate{{
		SeriesKey:   "system.cpu.usage_percent",
		Kind:        contract.MetricKindGauge,
		Unit:        contract.MetricUnitPercent,
		WindowStart: instant().Add(-time.Minute),
		WindowEnd:   instant(),
		SampleCount: 3,
		Min:         &minimum,
		Max:         &maximum,
		Avg:         &average,
		Last:        &last,
	}}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatalf("submit aggregate batch: %v", err)
	}
	var stored int
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_aggregates`).Scan(&stored); err != nil {
		t.Fatalf("count aggregates: %v", err)
	}
	if stored != 1 {
		t.Fatalf("stored aggregates = %d, want 1", stored)
	}

	invalid := batch
	invalid.BatchID = "batch-aggregate-invalid"
	invalid.Aggregates = append([]domain.MetricAggregate(nil), batch.Aggregates...)
	invalid.Aggregates[0].Min = nil
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), invalid); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("invalid aggregate returned %v, want ErrInvalidReport", err)
	}
}

// TestConnectivitySweepTransitionsOnceAndEmitsRecovery proves the 15m/30m defaults, the
// no-op repeat, and the recovery event.
func TestConnectivitySweepTransitionsOnceAndEmitsRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	start := instant()
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(start)); err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}

	transitions, err := f.service.EvaluateConnectivity(ctx, start.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("evaluate at 15m: %v", err)
	}
	if len(transitions) != 1 || transitions[0].To != domain.ConnectivityUnstable {
		t.Fatalf("transitions at 15m = %+v, want one unstable transition", transitions)
	}
	transitions, err = f.service.EvaluateConnectivity(ctx, start.Add(30*time.Minute))
	if err != nil {
		t.Fatalf("evaluate at 30m: %v", err)
	}
	if len(transitions) != 1 || transitions[0].To != domain.ConnectivityOffline {
		t.Fatalf("transitions at 30m = %+v, want one offline transition", transitions)
	}
	transitions, err = f.service.EvaluateConnectivity(ctx, start.Add(31*time.Minute))
	if err != nil {
		t.Fatalf("repeat evaluation: %v", err)
	}
	if len(transitions) != 0 {
		t.Fatalf("a repeated sweep applied %d transitions, want 0", len(transitions))
	}

	// The Agent comes back. The heartbeat is accepted and a recovery event is stored in the
	// same transaction.
	f.clock.now = start.Add(31 * time.Minute)
	ack, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(start.Add(31*time.Minute)))
	if err != nil {
		t.Fatalf("submit recovery heartbeat: %v", err)
	}
	if ack.Duplicate {
		t.Fatal("the recovery heartbeat was treated as a duplicate")
	}

	events, err := f.service.ListEvents(ctx, f.humanActor(domain.InstanceScope()),
		app.EventFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != 2 {
		t.Fatalf("events = %d, want unreachable plus recovered", len(events.Items))
	}
	seen := map[domain.EventType]bool{}
	for _, event := range events.Items {
		seen[event.Type] = true
	}
	if !seen[contract.EventTypeNodeUnreachable] || !seen[contract.EventTypeNodeRecovered] {
		t.Errorf("event types = %v, want node.unreachable and node.recovered", seen)
	}
}

// TestHeartbeatFromUnstableEmitsNoRecovery proves leaving the warning state is silent: the
// contract has no intermediate-recovery event, and the sweep and the heartbeat path agree.
func TestHeartbeatFromUnstableEmitsNoRecovery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	start := instant()
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(start)); err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}
	transitions, err := f.service.EvaluateConnectivity(ctx, start.Add(15*time.Minute))
	if err != nil {
		t.Fatalf("evaluate at 15m: %v", err)
	}
	if len(transitions) != 1 || transitions[0].To != domain.ConnectivityUnstable {
		t.Fatalf("transitions at 15m = %+v, want one unstable transition", transitions)
	}

	f.clock.now = start.Add(16 * time.Minute)
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(start.Add(16*time.Minute))); err != nil {
		t.Fatalf("submit heartbeat from unstable: %v", err)
	}
	events, err := f.service.ListEvents(ctx, f.humanActor(domain.InstanceScope()),
		app.EventFilter{}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != 0 {
		t.Fatalf("events after unstable -> online = %d, want none: %+v", len(events.Items), events.Items)
	}
}

// TestConnectivityThresholdsAreConfigurable proves the defaults are not hard-coded.
func TestConnectivityThresholdsAreConfigurable(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	policy := domain.ConnectivityPolicy{
		UnstableAfter: 60,
		OfflineAfter:  120,
	}
	f := newFixture(t, &policy)
	start := instant()
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(start)); err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}
	if transitions, err := f.service.EvaluateConnectivity(ctx, start.Add(59*time.Second)); err != nil {
		t.Fatalf("evaluate at 59s: %v", err)
	} else if len(transitions) != 0 {
		t.Fatalf("transitions at 59s = %+v, want none", transitions)
	}
	if transitions, err := f.service.EvaluateConnectivity(ctx, start.Add(60*time.Second)); err != nil {
		t.Fatalf("evaluate at 60s: %v", err)
	} else if len(transitions) != 1 || transitions[0].To != domain.ConnectivityUnstable {
		t.Fatalf("transitions at 60s = %+v, want unstable", transitions)
	}
	if transitions, err := f.service.EvaluateConnectivity(ctx, start.Add(120*time.Second)); err != nil {
		t.Fatalf("evaluate at 120s: %v", err)
	} else if len(transitions) != 1 || transitions[0].To != domain.ConnectivityOffline {
		t.Fatalf("transitions at 120s = %+v, want offline", transitions)
	}
}

// TestInvalidConnectivityPolicyIsRejected proves a threshold inversion fails at construction.
func TestInvalidConnectivityPolicyIsRejected(t *testing.T) {
	t.Parallel()

	f := newFixture(t, nil)
	if _, err := controltelemetry.New(controltelemetry.Config{
		Repository:   f.store.Telemetry(),
		Connectivity: domain.ConnectivityPolicy{UnstableAfter: 120, OfflineAfter: 60},
	}); err == nil {
		t.Fatal("an inverted connectivity policy was accepted")
	}
	if _, err := controltelemetry.New(controltelemetry.Config{
		Repository:           f.store.Telemetry(),
		HeartbeatHintSeconds: 1,
	}); err == nil {
		t.Fatal("a heartbeat hint below the contract minimum was accepted")
	}
}

// TestCriticalEventMustBeReportedAlone proves the contract's immediate critical rule is
// enforced server-side, not left to the Agent's batching code.
func TestCriticalEventMustBeReportedAlone(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	report := domain.EventReport{
		BatchID: "critical-batch",
		NodeID:  f.nodeID,
		AgentID: f.agentID,
		Events: []domain.Event{
			agentEvent("critical-1", instant(), contract.SeverityCritical),
			agentEvent("critical-2", instant(), contract.SeverityInfo),
		},
	}
	if _, err := f.service.SubmitEvents(ctx, f.agentActor(), report); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("batched critical events returned %v, want ErrInvalidReport", err)
	}
	report.Events = report.Events[:1]
	if _, err := f.service.SubmitEvents(ctx, f.agentActor(), report); err != nil {
		t.Fatalf("single critical event was rejected: %v", err)
	}
}

// TestHeartbeatRejectsFutureSourceTime proves a badly skewed Agent cannot move liveness
// forward.
func TestHeartbeatRejectsFutureSourceTime(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	if _, err := f.service.SubmitHeartbeat(ctx, f.agentActor(), f.heartbeat(instant().Add(6*time.Minute))); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("future heartbeat returned %v, want ErrInvalidReport", err)
	}
}

// TestInventoryVirtualizationPersistsAndReadsBack proves the platform field the Agent
// collects reaches the stored node and comes back through the node repository, instead of
// being dropped on the way in.
func TestInventoryVirtualizationPersistsAndReadsBack(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	nodeID := f.nodeID
	report := domain.InventoryReport{
		BatchID:     "inventory-virtualization",
		NodeID:      nodeID,
		AgentID:     f.agentID,
		CollectedAt: instant(),
		Platform: domain.PlatformInfo{
			OS:             "linux",
			OSVersion:      "6.0",
			Kernel:         "6.1",
			Architecture:   "amd64",
			Virtualization: "kvm",
		},
		Resources: []domain.Resource{{
			ID:          nodeID,
			Kind:        contract.ResourceKindNode,
			NodeID:      &nodeID,
			DisplayName: "telemetry-host",
			Visibility:  contract.ResourceVisibilityActive,
			Provenance: domain.ResourceProvenance{
				Source:     contract.RelationshipSourceAgentDiscovery,
				ObservedAt: instant(),
			},
		}},
	}
	if _, err := f.service.SubmitInventory(ctx, f.agentActor(), report); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
	node, err := f.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		t.Fatalf("read stored node: %v", err)
	}
	if node.Platform.Virtualization != "kvm" {
		t.Fatalf("stored virtualization = %q, want kvm", node.Platform.Virtualization)
	}
}

// TestListEventsIsDenyByDefault proves the event read surface requires a scope and honours a
// node restriction.
func TestListEventsIsDenyByDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	report := domain.EventReport{
		BatchID: "scope-batch",
		NodeID:  f.nodeID,
		AgentID: f.agentID,
		Events:  []domain.Event{agentEvent("scope-event", instant(), contract.SeverityInfo)},
	}
	if _, err := f.service.SubmitEvents(ctx, f.agentActor(), report); err != nil {
		t.Fatalf("submit event: %v", err)
	}

	if _, err := f.service.ListEvents(ctx, f.humanActor(), app.EventFilter{}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("scope-less read returned %v, want ErrForbidden", err)
	}
	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, f.nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	result, err := f.service.ListEvents(ctx, f.humanActor(nodeScope), app.EventFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("node-scoped read: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("node-scoped read returned %d events, want 1", len(result.Items))
	}

	otherScope, err := domain.NewResourceScope(contract.ScopeTypeNode, "99999999-9999-9999-9999-999999999999")
	if err != nil {
		t.Fatalf("build other scope: %v", err)
	}
	if _, err := f.service.ListEvents(ctx, f.humanActor(otherScope),
		app.EventFilter{NodeID: &f.nodeID}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("cross-node filter returned %v, want ErrForbidden", err)
	}
	filtered, err := f.service.ListEvents(ctx, f.humanActor(otherScope),
		app.EventFilter{}, app.PageRequest{})
	if err != nil {
		t.Fatalf("other-node read: %v", err)
	}
	if len(filtered.Items) != 0 {
		t.Errorf("other-node read returned %d events", len(filtered.Items))
	}
}

// agentEvent builds one valid Agent event.
func agentEvent(id string, at time.Time, severity contract.Severity) domain.Event {
	return domain.Event{
		ID:         id,
		Type:       contract.EventTypeNodeRecovered,
		Severity:   severity,
		OccurredAt: at,
		Source:     "agent",
		Payload:    map[string]any{"reason": "test"},
	}
}

// metricSample builds one valid sample.
func metricSample(id string, at time.Time) domain.MetricSample {
	return domain.MetricSample{
		SampleID:  id,
		SeriesKey: "system.cpu.usage_percent",
		Kind:      contract.MetricKindGauge,
		Category:  contract.MetricCategoryBasic,
		Unit:      contract.MetricUnitPercent,
		Value:     1,
		SampledAt: at,
	}
}

// TestBaselineResetRequestIsScopedAndDelivered proves the administrator entry uses the
// existing nodes.write permission and node scope, and that the token reaches the Agent.
func TestBaselineResetRequestIsScopedAndDelivered(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	nodeScope := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: f.nodeID}
	admin := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: f.userID},
		Role:      domain.RoleAdmin,
		Scopes:    []domain.ResourceScope{nodeScope},
	}
	token, err := f.service.RequestBaselineReset(ctx, admin, f.nodeID)
	if err != nil {
		t.Fatalf("request baseline reset: %v", err)
	}
	if token == "" {
		t.Fatal("reset request returned an empty token")
	}
	delivered, err := f.service.BaselineResetToken(ctx, f.agentActor())
	if err != nil {
		t.Fatalf("read baseline reset token: %v", err)
	}
	if delivered != token {
		t.Fatalf("delivered token = %q, want %q", delivered, token)
	}

	var stored string
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT token FROM telemetry_baseline_resets WHERE node_id = ?`, f.nodeID).Scan(&stored); err != nil {
		t.Fatalf("read stored token: %v", err)
	}
	if stored != token {
		t.Fatalf("stored token = %q, want %q", stored, token)
	}

	viewer := f.humanActor(nodeScope)
	if _, err := f.service.RequestBaselineReset(ctx, viewer, f.nodeID); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("viewer reset returned %v, want ErrForbidden", err)
	}
	unscoped := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: f.userID},
		Role:      domain.RoleAdmin,
	}
	if _, err := f.service.RequestBaselineReset(ctx, unscoped, f.nodeID); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("unscoped reset returned %v, want ErrForbidden", err)
	}
	if _, err := f.service.BaselineResetToken(ctx, admin); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("human token read returned %v, want ErrForbidden", err)
	}
}

// TestRetentionCategoriesExpireIndependently proves raw samples, aggregates, events and task
// results have separate retention cutoffs on the Control Plane.
func TestRetentionCategoriesExpireIndependently(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil, func(config *controltelemetry.Config) {
		config.Retention = controltelemetry.RetentionPolicy{
			RawSamples:  time.Hour,
			Aggregates:  3 * time.Hour,
			Events:      time.Hour,
			TaskResults: 4 * time.Hour,
		}
	})
	now := instant()
	old := now.Add(-2 * time.Hour)
	older := now.Add(-4 * time.Hour)
	recent := now.Add(-30 * time.Minute)

	rawBatch := domain.MetricBatch{
		BatchID: "retention-raw", NodeID: f.nodeID, AgentID: f.agentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{metricSample("retention-raw-old", old)},
	}
	if _, err := f.store.Telemetry().ApplyMetricBatch(ctx, rawBatch, old); err != nil {
		t.Fatalf("apply raw batch: %v", err)
	}
	minimum, maximum, average, last := 1.0, 1.0, 1.0, 1.0
	aggregateBatch := domain.MetricBatch{
		BatchID: "retention-agg", NodeID: f.nodeID, AgentID: f.agentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{metricSample("retention-agg-sample", recent)},
		Aggregates: []domain.MetricAggregate{{
			SeriesKey: "system.cpu.usage_percent", Kind: contract.MetricKindGauge,
			Unit: contract.MetricUnitPercent, WindowStart: older, WindowEnd: older,
			SampleCount: 1, Min: &minimum, Max: &maximum, Avg: &average, Last: &last,
		}},
	}
	if _, err := f.store.Telemetry().ApplyMetricBatch(ctx, aggregateBatch, older); err != nil {
		t.Fatalf("apply aggregate batch: %v", err)
	}
	if err := f.store.Telemetry().RequestBaselineReset(ctx, f.nodeID, "retention-token", now, "test"); err != nil {
		t.Fatalf("record reset token: %v", err)
	}
	if _, err := f.store.Telemetry().RecordEvent(ctx, domain.Event{
		ID: "retention-event-old", Type: contract.EventTypeNodeRecovered, Severity: contract.SeverityInfo,
		OccurredAt: old, Source: "test", Payload: map[string]any{},
	}, old); err != nil {
		t.Fatalf("record old event: %v", err)
	}
	if _, err := f.store.Telemetry().RecordEvent(ctx, domain.Event{
		ID: "retention-event-new", Type: contract.EventTypeNodeRecovered, Severity: contract.SeverityInfo,
		OccurredAt: recent, Source: "test", Payload: map[string]any{},
	}, recent); err != nil {
		t.Fatalf("record new event: %v", err)
	}
	taskIDs := []string{
		"a1111111-1111-1111-1111-111111111111",
		"b1111111-1111-1111-1111-111111111111",
	}
	for index, finished := range []time.Time{now.Add(-5 * time.Hour), now.Add(-3 * time.Hour)} {
		if _, err := f.store.Database().Writer().ExecContext(ctx, `
INSERT INTO tasks (id, type, risk, status, plan_fingerprint, created_by_kind, created_by_id,
                   created_at, updated_at, finished_at, result_outcome, result_exit_summary)
VALUES (?, 'test', 'low', 'succeeded', '', 'user', ?, ?, ?, ?, 'succeeded', '{}')`,
			taskIDs[index], f.userID,
			finished.UTC().Format(time.RFC3339Nano),
			finished.UTC().Format(time.RFC3339Nano),
			finished.UTC().Format(time.RFC3339Nano)); err != nil {
			t.Fatalf("insert task %d: %v", index, err)
		}
	}

	result, err := f.service.SweepRetention(ctx, now)
	if err != nil {
		t.Fatalf("sweep retention: %v", err)
	}
	if result.RawSamples != 1 || result.Aggregates != 1 || result.Events != 1 || result.TaskResults != 1 {
		t.Fatalf("retention result = %+v, want one row per category", result)
	}

	var rawSamples, aggregates, events int
	for query, destination := range map[string]*int{
		`SELECT COUNT(*) FROM metric_samples`:    &rawSamples,
		`SELECT COUNT(*) FROM metric_aggregates`: &aggregates,
		`SELECT COUNT(*) FROM events`:            &events,
	} {
		if err := f.store.Database().Reader().QueryRowContext(ctx, query).Scan(destination); err != nil {
			t.Fatalf("count %s: %v", query, err)
		}
	}
	if rawSamples != 1 || aggregates != 0 || events != 1 {
		t.Fatalf("remaining raw/aggregate/event rows = %d/%d/%d, want 1/0/1",
			rawSamples, aggregates, events)
	}
	var oldOutcome, newOutcome sql.NullString
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT result_outcome FROM tasks WHERE id = 'a1111111-1111-1111-1111-111111111111'`).Scan(&oldOutcome); err != nil {
		t.Fatalf("read old task result: %v", err)
	}
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT result_outcome FROM tasks WHERE id = 'b1111111-1111-1111-1111-111111111111'`).Scan(&newOutcome); err != nil {
		t.Fatalf("read new task result: %v", err)
	}
	if oldOutcome.Valid || !newOutcome.Valid || newOutcome.String != "succeeded" {
		t.Fatalf("task outcomes after retention = old %+v new %+v", oldOutcome, newOutcome)
	}
}
