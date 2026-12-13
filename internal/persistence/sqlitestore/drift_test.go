package sqlitestore_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func driftPayloadMap(t *testing.T, payload drift.Payload) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("encode drift payload: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(encoded, &raw); err != nil {
		t.Fatalf("decode drift payload: %v", err)
	}
	return raw
}

func driftChange(t *testing.T, image string) drift.Change {
	t.Helper()
	change := drift.Change{
		Kind:           drift.KindDockerContainer,
		Key:            "container-1",
		ResourceID:     "11111111-1111-1111-1111-111111111111",
		DisplayName:    "api-1",
		Type:           drift.ChangeModified,
		Classification: drift.ClassificationUnplanned,
		Fields: []drift.FieldChange{{
			Field:  "image",
			Change: drift.ChangeModified,
			Before: "nginx:1.27",
			After:  image,
		}},
		DiffDigest: "sha256:" + image,
	}
	return change
}

func driftEvent(t *testing.T, id string, nodeID domain.NodeID, eventType contract.EventType,
	change drift.Change, at time.Time) domain.Event {
	t.Helper()
	payload := change.Payload(2, 5*time.Minute)
	resourceID := domain.ResourceID(change.ResourceID)
	return domain.Event{
		ID:         domain.EventID(id),
		Type:       eventType,
		Severity:   contract.SeverityWarning,
		OccurredAt: domain.Timestamp(at),
		NodeID:     &nodeID,
		ResourceID: &resourceID,
		Source:     "agent_drift",
		Payload:    driftPayloadMap(t, payload),
	}
}

func applyDriftEvent(t *testing.T, store interface {
	Telemetry() persistence.TelemetryRepository
}, nodeID domain.NodeID, agentID domain.AgentIdentityID, batch string, event domain.Event) {
	t.Helper()
	_, err := store.Telemetry().ApplyEventReport(context.Background(), domain.EventReport{
		BatchID: domain.BatchID(batch),
		NodeID:  nodeID,
		AgentID: agentID,
		Events:  []domain.Event{event},
	}, timeAt(t))
	if err != nil {
		t.Fatalf("apply drift event: %v", err)
	}
}

func TestDriftProjectionStoresAndReadsBackTheStructuredDiff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"14111111-1111-1111-1111-111111111111",
		"14222222-2222-2222-2222-222222222222",
		"14333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("14333333-3333-3333-3333-333333333333")
	at := timeAt(t)
	change := driftChange(t, "nginx:1.28")
	applyDriftEvent(t, store, nodeID, agentID, "batch-drift-1",
		driftEvent(t, "event-drift-1", nodeID, contract.EventTypeConfigDriftDetected, change, at))

	record, err := store.Drift().GetDrift(ctx, nodeID, string(drift.KindDockerContainer), "container-1")
	if err != nil {
		t.Fatalf("read drift record: %v", err)
	}
	if record.State != domain.DriftStateActive {
		t.Fatalf("state = %s, want active", record.State)
	}
	if record.ChangeType != string(drift.ChangeModified) ||
		record.Classification != string(drift.ClassificationUnplanned) {
		t.Fatalf("change = %s/%s", record.ChangeType, record.Classification)
	}
	if record.ResourceID == nil || *record.ResourceID != domain.ResourceID(change.ResourceID) {
		t.Fatalf("resource id = %v", record.ResourceID)
	}
	if record.OccurrenceCount != 2 || record.FieldCount != 1 {
		t.Fatalf("counts = occurrence %d fields %d, want 2/1",
			record.OccurrenceCount, record.FieldCount)
	}
	if record.Payload["diff_digest"] != change.DiffDigest {
		t.Fatalf("payload diff digest = %v, want %s", record.Payload["diff_digest"], change.DiffDigest)
	}
	fields, ok := record.Payload["fields"].([]any)
	if !ok || len(fields) != 1 {
		t.Fatalf("payload fields = %+v", record.Payload["fields"])
	}

	page, err := store.Drift().ListDrifts(ctx, persistence.DriftFilter{Unrestricted: true},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list drift records: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].ResourceKey != "container-1" {
		t.Fatalf("listed = %+v, want the container record", page.Items)
	}
}

func TestDriftProjectionIsIdempotentAndAggregatesByResource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"15111111-1111-1111-1111-111111111111",
		"15222222-2222-2222-2222-222222222222",
		"15333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("15333333-3333-3333-3333-333333333333")
	at := timeAt(t)
	change := driftChange(t, "nginx:1.28")
	first := driftEvent(t, "event-drift-idem", nodeID, contract.EventTypeConfigDriftDetected, change, at)
	applyDriftEvent(t, store, nodeID, agentID, "batch-idem-1", first)
	// The same event id is a replay. The projection must not count the episode twice.
	applyDriftEvent(t, store, nodeID, agentID, "batch-idem-2", first)
	record, err := store.Drift().GetDrift(ctx, nodeID, string(drift.KindDockerContainer), "container-1")
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	if record.OccurrenceCount != 2 {
		t.Fatalf("occurrence after replay = %d, want 2", record.OccurrenceCount)
	}

	// A genuinely new event with the same diff increments the occurrence count.
	second := driftEvent(t, "event-drift-idem-2", nodeID, contract.EventTypeConfigDriftDetected,
		change, at.Add(time.Minute))
	applyDriftEvent(t, store, nodeID, agentID, "batch-idem-3", second)
	record, err = store.Drift().GetDrift(ctx, nodeID, string(drift.KindDockerContainer), "container-1")
	if err != nil {
		t.Fatalf("read record after second event: %v", err)
	}
	if record.OccurrenceCount != 2 {
		t.Fatalf("occurrence = %d, want 2: the count is the agent's evidence, not a row tally",
			record.OccurrenceCount)
	}

	// Add a different kind so the summary is meaningful.
	fileChange := drift.Change{
		Kind:           drift.KindFile,
		Key:            "/etc/nginx/nginx.conf",
		Type:           drift.ChangePermission,
		Classification: drift.ClassificationUnplanned,
		Fields: []drift.FieldChange{{
			Field: "mode", Change: drift.ChangeModified, Before: "0644", After: "0600",
		}},
		DiffDigest: "sha256:mode",
	}
	applyDriftEvent(t, store, nodeID, agentID, "batch-idem-4",
		driftEvent(t, "event-drift-file", nodeID, contract.EventTypeConfigDriftDetected, fileChange, at))
	summaries, err := store.Drift().SummarizeDrifts(ctx, persistence.DriftFilter{Unrestricted: true})
	if err != nil {
		t.Fatalf("summarise: %v", err)
	}
	counts := make(map[string]int, len(summaries))
	for _, summary := range summaries {
		counts[summary.Kind] = summary.Count
	}
	if counts[string(drift.KindDockerContainer)] != 1 || counts[string(drift.KindFile)] != 1 {
		t.Fatalf("summary = %+v, want one container and one file", summaries)
	}
}

func TestDriftProjectionClearsOnRecovery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"16111111-1111-1111-1111-111111111111",
		"16222222-2222-2222-2222-222222222222",
		"16333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("16333333-3333-3333-3333-333333333333")
	at := timeAt(t)
	change := driftChange(t, "nginx:1.28")
	applyDriftEvent(t, store, nodeID, agentID, "batch-clear-1",
		driftEvent(t, "event-clear-1", nodeID, contract.EventTypeConfigDriftDetected, change, at))
	recovered := change
	recovered.Type = drift.ChangeRecovered
	recovered.DiffDigest = "sha256:recovered"
	applyDriftEvent(t, store, nodeID, agentID, "batch-clear-2",
		driftEvent(t, "event-clear-2", nodeID, contract.EventTypeConfigDriftCleared, recovered,
			at.Add(time.Minute)))
	record, err := store.Drift().GetDrift(ctx, nodeID, string(drift.KindDockerContainer), "container-1")
	if err != nil {
		t.Fatalf("read cleared record: %v", err)
	}
	if record.State != domain.DriftStateCleared || record.ClearedAt == nil {
		t.Fatalf("record = %+v, want cleared with an instant", record)
	}
}

func TestDriftProjectionRefusesAMalformedPayload(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"17111111-1111-1111-1111-111111111111",
		"17222222-2222-2222-2222-222222222222",
		"17333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("17333333-3333-3333-3333-333333333333")
	event := domain.Event{
		ID:         "event-bad-drift",
		Type:       contract.EventTypeConfigDriftDetected,
		Severity:   contract.SeverityWarning,
		OccurredAt: domain.Timestamp(timeAt(t)),
		NodeID:     &nodeID,
		Source:     "agent_drift",
		Payload:    map[string]any{"fingerprint_version": "v0"},
	}
	_, err := store.Telemetry().ApplyEventReport(ctx, domain.EventReport{
		BatchID: "batch-bad-drift", NodeID: nodeID, AgentID: agentID,
		Events: []domain.Event{event},
	}, timeAt(t))
	if err == nil {
		t.Fatal("a malformed drift payload was accepted")
	}
	if _, err := store.Drift().GetDrift(ctx, nodeID, string(drift.KindDockerContainer), "container-1"); err == nil {
		t.Fatal("a rejected event left a drift projection")
	}
}

func TestDriftListAppliesTheNodeScopeBeforePaging(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"18111111-1111-1111-1111-111111111111",
		"18222222-2222-2222-2222-222222222222",
		"18333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("18333333-3333-3333-3333-333333333333")
	change := driftChange(t, "nginx:1.28")
	applyDriftEvent(t, store, nodeID, agentID, "batch-scope",
		driftEvent(t, "event-scope", nodeID, contract.EventTypeConfigDriftDetected, change, timeAt(t)))

	scoped, err := store.Drift().ListDrifts(ctx, persistence.DriftFilter{
		Scoped: true, AllowedNodeIDs: []domain.NodeID{nodeID},
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("scoped list: %v", err)
	}
	if len(scoped.Items) != 1 {
		t.Fatalf("scoped list returned %d rows, want 1", len(scoped.Items))
	}
	denied, err := store.Drift().ListDrifts(ctx, persistence.DriftFilter{
		Scoped: true, AllowedNodeIDs: []domain.NodeID{"some-other-node"},
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("denied list: %v", err)
	}
	if len(denied.Items) != 0 {
		t.Fatalf("a scope with no matching node returned %d rows, want 0", len(denied.Items))
	}
}
