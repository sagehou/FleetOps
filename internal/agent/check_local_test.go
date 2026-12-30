package agent

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/identity"
)

func TestCheckLocalPreservesOutbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	seedPollIdentity(t, dir)
	if _, _, err := identity.NewFileStore(dir).LoadOrCreate(); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()
	options := Options{
		DataDir: dir, Logger: slog.New(slog.DiscardHandler),
		ServerURL: server.URL, AllowInsecureHTTP: true,
	}
	open := func() *Runtime {
		t.Helper()
		r, err := New(ctx, options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.db.Close() })
		return r
	}
	first := open()
	if err := first.outbox.Enqueue(ctx, state.Delivery{
		Kind: state.KindMetricBatch, ItemID: "check-pending", Priority: state.PriorityMetricBatch,
		Payload: []byte(`{"batch_id":"check-pending","samples":[]}`), CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := first.db.Close(); err != nil {
		t.Fatal(err)
	}

	report, err := CheckLocal(ctx, options)
	if err != nil || report.State != "ok" || requests.Load() != 0 {
		t.Fatalf("diagnostic: state=%s requests=%d err=%v", report.State, requests.Load(), err)
	}
	second := open()
	rows, err := second.outbox.NextReady(ctx, time.Now().UTC(), 2)
	if err != nil || len(rows) != 1 || rows[0].ItemID != "check-pending" || rows[0].Attempts != 0 {
		t.Fatalf("pending delivery changed: count=%d err=%v", len(rows), err)
	}
	// Positive control: the same row is deliverable by an ordinary shutdown.
	if err := second.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatalf("shutdown sent %d requests, want one", requests.Load())
	}
}
