package sqlitestore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

func watchtowerObservationReport(t *testing.T, nodeID domain.NodeID,
	agentID domain.AgentIdentityID, eventID, batchID string, collectedAt time.Time,
	state string, instances []shared.Instance) domain.EventReport {
	t.Helper()
	payload, err := shared.MarshalObservation(shared.ObservationPayload{
		Version:     shared.PayloadVersion,
		State:       state,
		Detail:      shared.DetailWatchtowerFound,
		CollectedAt: collectedAt,
		Instances:   instances,
	})
	if err != nil {
		t.Fatalf("marshal observation: %v", err)
	}
	node := nodeID
	return domain.EventReport{
		BatchID: batchID,
		NodeID:  nodeID,
		AgentID: agentID,
		Events: []domain.Event{{
			ID:         eventID,
			Type:       contract.EventTypeWatchtowerObserved,
			Severity:   contract.SeverityInfo,
			OccurredAt: collectedAt,
			NodeID:     &node,
			Source:     shared.EventSource,
			Payload:    payload,
		}},
	}
}

func watchtowerUpdateReport(t *testing.T, nodeID domain.NodeID,
	agentID domain.AgentIdentityID, eventID, batchID, eventType string,
	payload shared.UpdatePayload) domain.EventReport {
	t.Helper()
	raw, err := shared.MarshalUpdate(payload)
	if err != nil {
		t.Fatalf("marshal update: %v", err)
	}
	node := nodeID
	severity := contract.SeverityInfo
	if payload.Outcome == shared.OutcomeFailed {
		severity = contract.SeverityError
	}
	return domain.EventReport{
		BatchID: batchID,
		NodeID:  nodeID,
		AgentID: agentID,
		Events: []domain.Event{{
			ID:         eventID,
			Type:       contract.EventType(eventType),
			Severity:   severity,
			OccurredAt: payload.ObservedAt,
			NodeID:     &node,
			Source:     shared.EventSource,
			Payload:    raw,
		}},
	}
}

func TestWatchtowerProjectionIsIdempotentAndRecordsOldAndNewDigest(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const (
		userID  = "91111111-1111-4111-8111-111111111111"
		nodeID  = domain.NodeID("92222222-2222-4222-8222-222222222222")
		agentID = domain.AgentIdentityID("93333333-3333-4333-8333-333333333333")
	)
	seedTelemetryNode(t, store, userID, nodeID, agentID)
	base := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	scan := base.Add(5 * time.Minute)
	observed := []shared.Instance{{
		ContainerID:    "watchtower-container",
		Name:           "watchtower",
		Image:          "containrrr/watchtower:1.7.1",
		Version:        "1.7.1",
		VersionKnown:   true,
		Status:         "running",
		Health:         "healthy",
		LogFormat:      shared.LogFormatLogrusText,
		LastActivityAt: &scan,
		LastScanAt:     &scan,
	}}
	observation := watchtowerObservationReport(t, nodeID, agentID, "observation-1",
		"observation-batch-1", scan, shared.StateAvailable, observed)
	if _, err := store.Telemetry().ApplyEventReport(ctx, observation, scan.Add(time.Minute)); err != nil {
		t.Fatalf("apply observation: %v", err)
	}
	status, err := store.Watchtower().GetStatus(ctx, nodeID)
	if err != nil {
		t.Fatalf("get status: %v", err)
	}
	if status.State != shared.StateAvailable || status.InstanceCount != 1 {
		t.Fatalf("status = %+v", status)
	}
	instances, err := store.Watchtower().ListInstances(ctx, nodeID)
	if err != nil {
		t.Fatalf("list instances: %v", err)
	}
	if len(instances) != 1 || instances[0].Version != "1.7.1" || instances[0].LogFormat != shared.LogFormatLogrusText {
		t.Fatalf("instances = %+v", instances)
	}

	// A replay with a new batch id but the same event id is a duplicate event: the projection
	// must not add a second instance row or a second correlation.
	replay := watchtowerObservationReport(t, nodeID, agentID, "observation-1",
		"observation-batch-2", scan, shared.StateAvailable, observed)
	if _, err := store.Telemetry().ApplyEventReport(ctx, replay, scan.Add(2*time.Minute)); err != nil {
		t.Fatalf("replay observation: %v", err)
	}
	instances, err = store.Watchtower().ListInstances(ctx, nodeID)
	if err != nil {
		t.Fatalf("list instances after replay: %v", err)
	}
	if len(instances) != 1 {
		t.Fatalf("instances after replay = %d, want 1", len(instances))
	}

	const oldDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const newDigest = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	update := shared.UpdatePayload{
		Version:                     shared.PayloadVersion,
		UpdateID:                    "11111111-1111-4111-8111-111111111111",
		WatchtowerContainerID:       "watchtower-container",
		WatchtowerName:              "watchtower",
		WatchtowerVersion:           "1.7.1",
		ContainerKey:                "compose:shop/web",
		ContainerResourceID:         "22222222-2222-4222-8222-222222222222",
		PreviousContainerResourceID: "33333333-3333-4333-8333-333333333333",
		ContainerName:               "web",
		ComposeProject:              "shop",
		ComposeService:              "web",
		Image:                       "nginx:1.27",
		PreviousDigest:              oldDigest,
		ImageDigest:                 newDigest,
		Outcome:                     shared.OutcomeSucceeded,
		ScanAt:                      scan,
		ObservedAt:                  scan,
	}
	updateReport := watchtowerUpdateReport(t, nodeID, agentID, "update-event-1",
		"update-batch-1", string(contract.EventTypeWatchtowerUpdateDetected), update)
	if _, err := store.Telemetry().ApplyEventReport(ctx, updateReport, scan.Add(time.Minute)); err != nil {
		t.Fatalf("apply update: %v", err)
	}
	page, err := store.Watchtower().ListUpdates(ctx, nodeID, persistence.WatchtowerUpdateFilter{},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list updates: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("updates = %d, want 1", len(page.Items))
	}
	stored := page.Items[0]
	if stored.PreviousDigest != oldDigest || stored.ImageDigest != newDigest {
		t.Errorf("digests = %q -> %q", stored.PreviousDigest, stored.ImageDigest)
	}
	if stored.ContainerResourceID != update.ContainerResourceID ||
		stored.PreviousContainerResourceID != update.PreviousContainerResourceID {
		t.Errorf("resources = %q / %q", stored.PreviousContainerResourceID, stored.ContainerResourceID)
	}
	if stored.AuditSequence < 1 {
		t.Error("the correlation has no audit sequence")
	}

	// A new event carrying the same update id must not create a second row or a second audit
	// record: the update id is the idempotency key, not the event id alone.
	duplicate := watchtowerUpdateReport(t, nodeID, agentID, "update-event-2",
		"update-batch-2", string(contract.EventTypeWatchtowerUpdateDetected), update)
	if _, err := store.Telemetry().ApplyEventReport(ctx, duplicate, scan.Add(2*time.Minute)); err != nil {
		t.Fatalf("apply duplicate update: %v", err)
	}
	page, err = store.Watchtower().ListUpdates(ctx, nodeID, persistence.WatchtowerUpdateFilter{},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list updates after duplicate: %v", err)
	}
	if len(page.Items) != 1 {
		t.Fatalf("updates after duplicate = %d, want 1", len(page.Items))
	}
	action := domain.AuditActionWatchtowerUpdate
	audit, err := store.Audit().ListAuditEvents(ctx,
		persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(audit.Items) != 1 {
		t.Fatalf("watchtower audit events = %d, want exactly 1", len(audit.Items))
	}
	if audit.Items[0].Outcome != contract.AuditOutcomeSuccess {
		t.Errorf("audit outcome = %q, want success", audit.Items[0].Outcome)
	}

	one, err := store.Watchtower().GetUpdate(ctx, nodeID, update.UpdateID)
	if err != nil {
		t.Fatalf("get update: %v", err)
	}
	if one.EventID != "update-event-1" || one.AuditSequence != stored.AuditSequence {
		t.Errorf("stored update = %+v", one)
	}
	if _, err := store.Watchtower().GetUpdate(ctx, nodeID,
		"44444444-4444-4444-8444-444444444444"); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("missing update error = %v, want ErrNotFound", err)
	}

	// An older observation is retained as history but cannot replace the newer instance set.
	older := watchtowerObservationReport(t, nodeID, agentID, "observation-old",
		"observation-batch-old", scan.Add(-time.Hour), shared.StateNotInstalled, nil)
	if _, err := store.Telemetry().ApplyEventReport(ctx, older, scan); err != nil {
		t.Fatalf("apply older observation: %v", err)
	}
	status, err = store.Watchtower().GetStatus(ctx, nodeID)
	if err != nil {
		t.Fatalf("get status after older observation: %v", err)
	}
	if status.State != shared.StateAvailable || status.InstanceCount != 1 {
		t.Errorf("older observation replaced newer status: %+v", status)
	}
	instances, err = store.Watchtower().ListInstances(ctx, nodeID)
	if err != nil {
		t.Fatalf("list instances after older observation: %v", err)
	}
	if len(instances) != 1 {
		t.Errorf("older observation changed the instance set: %d", len(instances))
	}
}

func TestWatchtowerFailureProjectionIsAuditedAsAFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	const (
		userID  = "a1111111-1111-4111-8111-111111111111"
		nodeID  = domain.NodeID("a2222222-2222-4222-8222-222222222222")
		agentID = domain.AgentIdentityID("a3333333-3333-4333-8333-333333333333")
	)
	seedTelemetryNode(t, store, userID, nodeID, agentID)
	scan := time.Date(2026, 12, 13, 10, 5, 0, 0, time.UTC)
	payload := shared.UpdatePayload{
		Version:               shared.PayloadVersion,
		UpdateID:              "55555555-5555-4555-8555-555555555555",
		WatchtowerContainerID: "watchtower-container",
		ContainerKey:          "compose:shop/web",
		ContainerResourceID:   "66666666-6666-4666-8666-666666666666",
		ContainerName:         "web",
		Outcome:               shared.OutcomeFailed,
		Reason:                shared.ReasonUnhealthyAfterUpdate,
		ScanAt:                scan,
		ObservedAt:            scan,
	}
	report := watchtowerUpdateReport(t, nodeID, agentID, "failure-event-1",
		"failure-batch-1", string(contract.EventTypeWatchtowerUpdateFailed), payload)
	if _, err := store.Telemetry().ApplyEventReport(ctx, report, scan.Add(time.Minute)); err != nil {
		t.Fatalf("apply failure event: %v", err)
	}
	page, err := store.Watchtower().ListUpdates(ctx, nodeID,
		persistence.WatchtowerUpdateFilter{Outcome: domain.WatchtowerOutcomeFailed},
		persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list failed updates: %v", err)
	}
	if len(page.Items) != 1 || page.Items[0].Reason != shared.ReasonUnhealthyAfterUpdate {
		t.Fatalf("failed updates = %+v", page.Items)
	}
	action := domain.AuditActionWatchtowerUpdate
	audit, err := store.Audit().ListAuditEvents(ctx,
		persistence.AuditEventFilter{Action: &action}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(audit.Items) != 1 || audit.Items[0].Outcome != contract.AuditOutcomeFailure {
		t.Fatalf("failure audit = %+v", audit.Items)
	}
	if audit.Items[0].Detail["reason"] != shared.ReasonUnhealthyAfterUpdate {
		t.Errorf("audit reason = %v", audit.Items[0].Detail["reason"])
	}
}
