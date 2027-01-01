package telemetry

import (
	"testing"
	"time"
)

func TestMetricCursorStoreIsBoundedAndExpires(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
	var store metricCursorStore
	first := ""
	for index := 0; index < metricCursorCapacity+8; index++ {
		handle, err := store.put(metricCursorEntry{expires: now.Add(time.Minute)}, now)
		if err != nil {
			t.Fatal(err)
		}
		if index == 0 {
			first = handle
		}
	}
	if len(store.entries) != metricCursorCapacity {
		t.Fatalf("cursor entries = %d, want %d", len(store.entries), metricCursorCapacity)
	}
	if _, ok := store.get(first, now); ok {
		t.Fatal("oldest cursor survived the capacity bound")
	}
	live, err := store.put(metricCursorEntry{expires: now.Add(time.Minute)}, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.get(live, now.Add(2*time.Minute)); ok {
		t.Fatal("expired cursor was accepted")
	}
}
