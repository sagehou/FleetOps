package tasks

import (
	"testing"
	"time"
)

func TestTaskCursorCapacity(t *testing.T) {
	var cursors taskCursors
	now := time.Now()
	first, err := cursors.issue("first", "reader", now)
	if err != nil {
		t.Fatal(err)
	}
	var last string
	for range taskCursorCapacity {
		last, err = cursors.issue("next", "reader", now)
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(cursors.entries) != taskCursorCapacity || len(cursors.order) != taskCursorCapacity {
		t.Fatal("cursor index exceeded its bound")
	}
	if _, err := cursors.resolve(first, "reader", now); err == nil {
		t.Fatal("evicted cursor still resolved")
	}
	if key, err := cursors.resolve(last, "reader", now); err != nil || key != "next" {
		t.Fatalf("latest cursor failed: %v", err)
	}
}
