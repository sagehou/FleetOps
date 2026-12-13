package state_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
)

// TestOutboxPreservesAnomalyRawOverNormalMetrics proves the offline buffer drops ordinary
// batches before the raw evidence an anomaly produced.
func TestOutboxPreservesAnomalyRawOverNormalMetrics(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	outbox, err := state.NewOutbox(openTestDB(t), state.OutboxOptions{
		MaxBytes: 2048,
		MaxItems: 100,
	})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "normal-1",
		Payload:   make([]byte, 1024),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("enqueue normal batch: %v", err)
	}
	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "anomaly-raw",
		Payload:   make([]byte, 1024),
		Priority:  state.PriorityAnomalyRaw,
		CreatedAt: testNow.Add(time.Second),
	}); err != nil {
		t.Fatalf("enqueue anomaly raw: %v", err)
	}
	// The third item does not fit, so the least important class must give way: the ordinary
	// batch, not the anomaly raw data.
	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "normal-2",
		Payload:   make([]byte, 1024),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow.Add(2 * time.Second),
	}); err != nil {
		t.Fatalf("enqueue second normal batch: %v", err)
	}

	ready, err := outbox.NextReady(ctx, testNow.Add(time.Minute), 10)
	if err != nil {
		t.Fatalf("NextReady: %v", err)
	}
	if len(ready) != 2 {
		t.Fatalf("buffered deliveries = %d, want 2", len(ready))
	}
	if ready[0].ItemID != "anomaly-raw" {
		t.Errorf("first delivery = %q, want the anomaly raw sample", ready[0].ItemID)
	}
	for _, delivery := range ready {
		if delivery.ItemID == "normal-1" {
			t.Error("the oldest ordinary batch was preserved while anomaly data competed for room")
		}
	}
}

// TestOutboxCriticalEventSurvivesMetricFlood proves a full ordinary-metric buffer cannot
// prevent a critical event from being admitted.
func TestOutboxCriticalEventSurvivesMetricFlood(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	outbox, err := state.NewOutbox(openTestDB(t), state.OutboxOptions{
		MaxBytes: 1 << 20,
		MaxItems: 3,
	})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	for index := 0; index < 3; index++ {
		if err := outbox.Enqueue(ctx, state.Delivery{
			Kind:      state.KindMetricBatch,
			ItemID:    "flood-" + string(rune('a'+index)),
			Payload:   []byte("x"),
			Priority:  state.PriorityMetricBatch,
			CreatedAt: testNow.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("enqueue flood metric %d: %v", index, err)
		}
	}
	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindEventReport,
		ItemID:    "critical-event",
		Payload:   []byte("critical"),
		Priority:  state.PriorityCriticalEvent,
		CreatedAt: testNow.Add(time.Minute),
	}); err != nil {
		t.Fatalf("enqueue critical event: %v", err)
	}

	ready, err := outbox.NextReady(ctx, testNow.Add(2*time.Minute), 10)
	if err != nil {
		t.Fatalf("NextReady: %v", err)
	}
	if len(ready) != 3 {
		t.Fatalf("buffered deliveries = %d, want the critical event plus two metrics", len(ready))
	}
	if ready[0].ItemID != "critical-event" {
		t.Errorf("first delivery = %q, want the critical event", ready[0].ItemID)
	}
}
