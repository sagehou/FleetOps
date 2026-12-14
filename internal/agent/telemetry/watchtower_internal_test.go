package telemetry

import (
	"log/slog"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	agentwatchtower "github.com/sagehou/FleetOps/internal/agent/watchtower"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

func TestWatchtowerCollectorStatusUsesTheCollectorVocabulary(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	manager := &Manager{
		config: Config{NodeID: "node"},
		logger: slog.New(slog.DiscardHandler),
		watchtower: &WatchtowerState{
			State:      adapters.CapabilityStateUnavailable,
			Detail:     shared.DetailWatchtowerAbsent,
			ObservedAt: now,
		},
	}
	status := manager.watchtowerCollectorStatus()
	if status == nil {
		t.Fatal("a completed observation produced no collector status")
	}
	if status.Collector != domain.CollectorWatchtower {
		t.Errorf("collector = %q, want %q", status.Collector, domain.CollectorWatchtower)
	}
	if status.State != generated.CollectorAvailabilityNotInstalled {
		t.Errorf("state = %q, want not_installed: no Watchtower is not 'no updates'", status.State)
	}
	if status.ObservedAt == nil || !status.ObservedAt.Equal(now) {
		t.Errorf("observed_at = %v, want %s", status.ObservedAt, now)
	}

	manager.watchtower.State = adapters.CapabilityStatePermissionDenied
	manager.watchtower.Detail = shared.DetailLogUnreadable
	if got := manager.watchtowerCollectorStatus(); got.State != generated.CollectorAvailabilityPermissionDenied {
		t.Errorf("state = %q, want permission_denied", got.State)
	}
}

func TestWatchtowerEventTranslationKeepsTheCorrelation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	manager := &Manager{
		config: Config{NodeID: "node-id"},
		logger: slog.New(slog.DiscardHandler),
	}
	update := shared.UpdatePayload{
		Version:               shared.PayloadVersion,
		UpdateID:              "11111111-1111-4111-8111-111111111111",
		WatchtowerContainerID: "watchtower-container",
		ContainerKey:          "compose:shop/web",
		ContainerResourceID:   "22222222-2222-4222-8222-222222222222",
		ContainerName:         "web",
		Image:                 "nginx:1.27",
		PreviousDigest:        "sha256:old",
		ImageDigest:           "sha256:new",
		Outcome:               shared.OutcomeSucceeded,
		ScanAt:                now.Add(-time.Minute),
		ObservedAt:            now,
	}
	event, err := manager.watchtowerEvent(agentwatchtower.Event{
		ID:         "33333333-3333-4333-8333-333333333333",
		Type:       contract.EventTypeWatchtowerUpdateDetected,
		Severity:   contract.SeverityInfo,
		ResourceID: domain.ResourceID(update.ContainerResourceID),
		Update:     &update,
	})
	if err != nil {
		t.Fatalf("translate: %v", err)
	}
	if event.Type != contract.EventTypeWatchtowerUpdateDetected ||
		event.Severity != contract.SeverityInfo {
		t.Errorf("event type/severity = %s/%s", event.Type, event.Severity)
	}
	if event.Source != shared.EventSource {
		t.Errorf("source = %q, want %q", event.Source, shared.EventSource)
	}
	if event.CorrelationID != update.UpdateID {
		t.Errorf("correlation = %q, want %q", event.CorrelationID, update.UpdateID)
	}
	if event.ResourceID == nil || *event.ResourceID != update.ContainerResourceID {
		t.Errorf("resource id = %v", event.ResourceID)
	}
	if event.NodeID == nil || *event.NodeID != "node-id" {
		t.Errorf("node id = %v", event.NodeID)
	}
	if !event.OccurredAt.Equal(now) {
		t.Errorf("occurred_at = %s, want %s", event.OccurredAt, now)
	}
	raw, err := shared.ParseUpdate(event.Payload)
	if err != nil {
		t.Fatalf("the translated payload does not parse: %v", err)
	}
	if raw.PreviousDigest != "sha256:old" || raw.ImageDigest != "sha256:new" {
		t.Errorf("translated digests = %q -> %q", raw.PreviousDigest, raw.ImageDigest)
	}
}
