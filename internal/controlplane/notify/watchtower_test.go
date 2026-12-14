package notify_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

func insertWatchtowerUpdate(t *testing.T, f *fixture, eventID, batchID string,
	eventType contract.EventType, resourceID domain.ResourceID, payload shared.UpdatePayload) {
	t.Helper()
	raw, err := shared.MarshalUpdate(payload)
	if err != nil {
		t.Fatalf("marshal watchtower update: %v", err)
	}
	owner := f.nodeID
	severity := contract.SeverityInfo
	if payload.Outcome == shared.OutcomeFailed {
		severity = contract.SeverityError
	}
	report := domain.EventReport{
		BatchID: batchID,
		NodeID:  f.nodeID,
		AgentID: f.agentID,
		Events: []domain.Event{{
			ID:         eventID,
			Type:       eventType,
			Severity:   severity,
			OccurredAt: payload.ObservedAt,
			NodeID:     &owner,
			ResourceID: &resourceID,
			Source:     shared.EventSource,
			Payload:    raw,
		}},
	}
	if _, err := f.store.Telemetry().ApplyEventReport(context.Background(), report,
		payload.ObservedAt); err != nil {
		t.Fatalf("insert watchtower event %s: %v", eventID, err)
	}
}

func TestWatchtowerFailureNotifiesOnceAndRecovers(t *testing.T) {
	t.Parallel()

	sender := &scriptedSender{fallback: delivered()}
	f := newFixture(t, sender, nil)
	base := testInstant()
	resourceID := domain.ResourceID("e1111111-1111-4111-8111-111111111111")
	failure := shared.UpdatePayload{
		Version:               shared.PayloadVersion,
		UpdateID:              "e2222222-2222-4222-8222-222222222222",
		WatchtowerContainerID: "watchtower-container",
		WatchtowerName:        "watchtower",
		ContainerKey:          "compose:shop/web",
		ContainerResourceID:   string(resourceID),
		ContainerName:         "web",
		Image:                 "nginx:1.27",
		Outcome:               shared.OutcomeFailed,
		Reason:                shared.ReasonUnhealthyAfterUpdate,
		ScanAt:                base.Add(time.Minute),
		ObservedAt:            base.Add(time.Minute),
	}
	insertWatchtowerUpdate(t, f, "failure-event-1", "failure-batch-1",
		contract.EventTypeWatchtowerUpdateFailed, resourceID, failure)

	result := mustProcess(t, f.service, base.Add(2*time.Minute))
	if result.Queued != 1 || result.Delivered != 1 {
		t.Fatalf("first pass queued/delivered = %d/%d, want 1/1", result.Queued, result.Delivered)
	}
	stored := listNotifications(t, f.store, domain.NotificationFilter{})
	if len(stored) != 1 || stored[0].Title != "FleetOps alert: Watchtower update failed" {
		t.Fatalf("notifications = %+v", stored)
	}

	// The same event id in a new batch is a duplicate: the repository does not store it, so
	// the pipeline cannot notify twice even if the Agent retries.
	insertWatchtowerUpdate(t, f, "failure-event-1", "failure-batch-2",
		contract.EventTypeWatchtowerUpdateFailed, resourceID, failure)
	result = mustProcess(t, f.service, base.Add(3*time.Minute))
	if result.Queued != 0 || result.Delivered != 0 {
		t.Fatalf("duplicate pass queued/delivered = %d/%d, want 0/0", result.Queued, result.Delivered)
	}
	if got := len(sender.sent()); got != 1 {
		t.Fatalf("sender delivered %d messages after a duplicate, want 1", got)
	}

	recovery := failure
	recovery.UpdateID = "e3333333-3333-4333-8333-333333333333"
	recovery.Outcome = shared.OutcomeSucceeded
	recovery.Reason = shared.ReasonHealthyAfterUpdate
	recovery.ImageDigest = "sha256:healthy"
	recovery.ScanAt = base.Add(4 * time.Minute)
	recovery.ObservedAt = base.Add(4 * time.Minute)
	insertWatchtowerUpdate(t, f, "recovery-event-1", "recovery-batch-1",
		contract.EventTypeWatchtowerUpdateRecovered, resourceID, recovery)
	result = mustProcess(t, f.service, base.Add(5*time.Minute))
	if result.Queued != 1 || result.Delivered != 1 {
		t.Fatalf("recovery pass queued/delivered = %d/%d, want 1/1", result.Queued, result.Delivered)
	}
	stored = listNotifications(t, f.store, domain.NotificationFilter{})
	if len(stored) != 2 {
		t.Fatalf("notifications after recovery = %d, want 2", len(stored))
	}
	titles := map[string]int{}
	for _, notification := range stored {
		titles[notification.Title]++
	}
	if titles["FleetOps alert: Watchtower update failed"] != 1 ||
		titles["FleetOps recovery: Watchtower update recovered"] != 1 {
		t.Errorf("notification titles = %v", titles)
	}
	if got := len(sender.sent()); got != 2 {
		t.Errorf("sender delivered %d messages, want 2", got)
	}
}
