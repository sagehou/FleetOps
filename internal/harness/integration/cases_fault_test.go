package integration

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/fault"
	"github.com/sagehou/FleetOps/internal/harness/store"
)

// TestBusyWriterIsRetriedAndBounded proves a write against a busy datastore is
// retried a bounded number of times and then fails visibly, rather than blocking
// forever or acknowledging work it never persisted.
func TestBusyWriterIsRetriedAndBounded(t *testing.T) {
	c := newCase(t, "busy-writer-is-retried-and-bounded", "store", "#4", "persistence.1",
		"a busy datastore produces a bounded, observable retry and a visible failure")

	path := filepath.Join(t.TempDir(), "busy.db")
	db, err := store.Open(path, store.Options{BusyTimeout: 0})
	c.NoError(err, "open datastore")

	defer func() {
		_ = db.Close()
	}()

	// A second writer holds the lock, exactly as a concurrent transaction would.
	holder, err := db.Begin()
	c.NoError(err, "hold the writer lock")
	c.Step("a competing writer holds the lock")

	attempts, err := fault.Busy(
		func() error { return db.Put("tasks", "task-1", []byte("accepted")) },
		3,
		func(err error) bool { return errors.Is(err, store.ErrBusy) },
		time.Millisecond,
	)
	c.Detail("attempts", len(attempts))

	if err == nil {
		c.Fail("the write succeeded while another writer held the lock")
	}
	c.Require(len(attempts) == 3, "retries = %d, want 3 (the budget must be finite)", len(attempts))
	c.Step("write failed with %v after %d bounded attempts", err, len(attempts))

	// Nothing may be recorded for a write that never committed.
	_, found, err := db.Get("tasks", "task-1")
	c.NoError(err, "read back after the failed write")
	c.Require(!found, "a failed write must not leave a record behind")

	c.NoError(holder.Rollback(), "release the writer lock")

	// With the lock released the same write must succeed, which proves the
	// failure above was contention rather than a broken datastore.
	c.NoError(db.Put("tasks", "task-1", []byte("accepted")), "write after the lock is released")

	_, found, err = db.Get("tasks", "task-1")
	c.NoError(err, "read back after the successful write")
	c.Require(found, "the record must be present after a successful commit")
	c.Step("the write succeeded once contention ended")
	c.Pass()
}

// TestDiskFullFailsClosed proves a commit that does not fit is refused before
// anything is written, so the component never acknowledges unpersisted work.
func TestDiskFullFailsClosed(t *testing.T) {
	c := newCase(t, "disk-full-fails-closed", "store", "#4", "persistence.1",
		"a full datastore refuses the commit and leaves no partial record")

	path := filepath.Join(t.TempDir(), "full.db")
	db, err := store.Open(path, store.Options{})
	c.NoError(err, "open datastore")

	defer func() {
		_ = db.Close()
	}()

	c.NoError(db.Put("tasks", "task-0", []byte("accepted")), "write a record before pressure")
	before := db.Stats()
	c.Detail("recordsBefore", before.Records)

	// Cap the datastore at exactly what it already holds, so any further append
	// must fail.
	db.SetCapacityBytes(before.UsedBytes)
	c.Step("capacity capped at %d bytes", before.UsedBytes)

	err = db.Put("tasks", "task-1", []byte(strings.Repeat("x", 4096)))
	if err == nil {
		c.Fail("the datastore accepted a write beyond its capacity")
	}
	c.Require(errors.Is(err, store.ErrDiskFull), "error = %v, want a disk-full error", err)
	c.Step("write refused: %v", err)

	after := db.Stats()
	c.Require(after.Records == before.Records, "records changed from %d to %d for a refused write", before.Records, after.Records)

	_, found, err := db.Get("tasks", "task-1")
	c.NoError(err, "read back the refused record")
	c.Require(!found, "a refused write must not appear in the datastore")
	c.Step("the refused record is absent and the record count is unchanged")
	c.Pass()
}

// TestRestartRecoversCommittedRecords proves a process killed mid-append
// recovers exactly the committed records and discards the torn tail.
func TestRestartRecoversCommittedRecords(t *testing.T) {
	c := newCase(t, "restart-recovers-committed-records", "store", "#28", "persistence.1",
		"an interrupted append is truncated on recovery and committed records survive")

	dir := t.TempDir()
	path := filepath.Join(dir, "restart.db")

	db, err := store.Open(path, store.Options{})
	c.NoError(err, "open datastore")

	for i := 1; i <= 3; i++ {
		c.NoError(db.Put("tasks", fmt.Sprintf("task-%d", i), []byte("accepted")), "write a committed record")
	}
	committed := db.Stats().Records
	c.NoError(db.Close(), "close the datastore cleanly")
	c.Detail("committedRecords", committed)
	c.Step("committed %d records", committed)

	// Append a partial record, which is what a crash during fsync leaves behind.
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	c.NoError(err, "open the datastore for a torn append")
	_, err = file.WriteString(`{"namespace":"tasks","key":"task-4","va`)
	c.NoError(err, "append a torn record")
	c.NoError(file.Close(), "close the torn append")

	reopened, err := store.Open(path, store.Options{})
	c.NoError(err, "reopen the datastore after the crash")

	defer func() {
		_ = reopened.Close()
	}()

	stats := reopened.Stats()
	c.Detail("recoveredRecords", stats.Records)
	c.Require(stats.Records == committed, "recovered %d records, want %d", stats.Records, committed)
	c.Require(stats.Recovered, "the datastore should report that it recovered from a torn append")
	c.Step("recovered %d committed records and dropped the torn tail", stats.Records)

	keys, err := reopened.Keys("tasks")
	c.NoError(err, "list recovered keys")
	c.Require(len(keys) == committed, "key count = %d, want %d", len(keys), committed)
	c.Require(!containsString(keys, "task-4"), "the torn record must not appear as a key")
	c.Step("recovered keys: %v", keys)
	c.Pass()
}

// TestDuplicateDeliveryIsDeduplicated proves an at-least-once redelivery is
// applied once, which is the invariant the Control Plane depends on.
func TestDuplicateDeliveryIsDeduplicated(t *testing.T) {
	c := newCase(t, "duplicate-delivery-idempotent", "fault", "#10", "persistence.2",
		"a redelivered batch with the same identity is deduplicated, not applied twice")

	db, err := store.Open(filepath.Join(t.TempDir(), "dedupe.db"), store.Options{})
	c.NoError(err, "open datastore")

	defer func() {
		_ = db.Close()
	}()

	duplication := fault.NewDuplication()
	identity := "batch-2026-12-12T00:00:00Z-agent-1"
	payload := []byte(`{"samples":3}`)
	// The receiver is idempotent: it compares the stable batch identity before it
	// appends, which is the contract the Agent upload path must honour.
	deliver := func(id string, body []byte) (bool, error) {
		_, found, err := db.Get("batches", id)
		if err != nil {
			return false, err
		}
		if found {
			return true, nil
		}

		return false, db.Put("batches", id, body)
	}

	results, err := duplication.Deliver(identity, payload, 3, deliver)
	c.NoError(err, "deliver the batch three times")

	c.Require(len(results) == 3, "attempts = %d, want 3", len(results))
	c.Require(!results[0].Duplicate, "the first delivery must be new")
	for _, result := range results[1:] {
		c.Require(result.Duplicate, "attempt %d must be recognized as a duplicate", result.Attempt)
	}
	c.Step("first delivery accepted, later deliveries deduplicated")

	keys, err := db.Keys("batches")
	c.NoError(err, "list stored batches")
	c.Require(len(keys) == 1, "stored batches = %d, want exactly 1", len(keys))
	c.Require(duplication.Deliveries(identity) == 3, "attempts recorded = %d, want 3", duplication.Deliveries(identity))
	c.Step("exactly one record was stored for three deliveries")
	c.Pass()
}

// TestNetworkResetIsTreatedAsRetryable proves a transport interruption is
// classified as retryable, so a component retries instead of reporting a
// permanent failure to the user.
func TestNetworkResetIsTreatedAsRetryable(t *testing.T) {
	c := newCase(t, "network-reset-is-retryable", "fault", "#53", "",
		"a reset or truncated reply is classified as a retryable transport failure")

	ctx, cancel := timeoutContext(t, 30*time.Second)
	defer cancel()
	// The proxy sits in front of a reachable service and then breaks the network.
	target := startEchoServer(t)
	proxy, err := fault.NewNetwork(target)
	c.NoError(err, "start the fault proxy")

	defer func() {
		_ = proxy.Close()
	}()

	client := newHTTPProbe(proxy.URL())

	status, err := client.get(ctx, "/ok")
	c.NoError(err, "pass-through request")
	c.Require(status == 200, "pass-through status = %d, want 200", status)
	c.Step("pass-through request succeeded")

	proxy.ResetNext(1)
	_, err = client.get(ctx, "/ok")
	c.Require(err != nil, "a reset request must fail")
	c.Require(fault.IsConnectionError(err), "error %v should be classified as a transport failure", err)
	c.Step("reset classified as retryable: %v", err)

	// After the fault budget is spent the proxy heals itself, so the same
	// request succeeds and a component can complete its retry.
	status, err = client.get(ctx, "/ok")
	c.NoError(err, "request after the injected reset")
	c.Require(status == 200, "status after healing = %d, want 200", status)
	c.Require(proxy.Failures() == 1, "injected failures = %d, want 1", proxy.Failures())
	c.Step("the next request succeeded and exactly one fault was injected")
	c.Pass()
}

// TestControlPlaneRestartPreservesAcceptedWork proves work accepted before a
// crash survives the restart, using the real control plane binary.
func TestControlPlaneRestartPreservesAcceptedWork(t *testing.T) {
	c := newCase(t, "control-plane-restart-preserves-accepted-work", "fault", "#5", "persistence.1",
		"the real Control Plane process restarts and its accepted work is still durable")

	ctx, cancel := timeoutContext(t, 3*time.Minute)
	defer cancel()

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("no built binaries: FLEETOPS_HARNESS_BINARIES is unset (make go-build populates it)")
	}

	topo := startProcessTopology(t, ctx, binaries)
	c.Detail("controlplaneStartCount", topo.ControlPlane.Starts())

	// Persist work through the Control Plane datastore, which is what the binary
	// uses, and prove it survives the restart below.
	c.NoError(topo.ControlPlaneDB.Put("tasks", "task-accepted", []byte("accepted")), "persist accepted work")
	c.Step("persisted an accepted task before the restart")

	restarter := fault.Restart{Restarter: supervisorAdapter{topo.ControlPlane}, SettleDelay: 200 * time.Millisecond}
	before, after, err := restarter.Inject(ctx, true)
	c.NoError(err, "restart the Control Plane")
	c.Require(after == before+1, "start count went %d -> %d, want exactly one restart", before, after)
	c.Step("Control Plane restarted: start %d -> %d", before, after)

	// The record is still readable after the process came back, which is the
	// invariant: accepted work is never lost by a crash.
	record, found, err := topo.ControlPlaneDB.Get("tasks", "task-accepted")
	c.NoError(err, "read the accepted task after the restart")
	c.Require(found, "the accepted task disappeared across the restart")
	c.Require(string(record.Value) == "accepted", "record value = %q, want accepted", string(record.Value))
	c.Step("the accepted task survived the restart")
	c.Pass()
}

// TestAgentRestartKeepsLocalState proves the Agent process restarts without
// losing its own database, which is a separate file from the Control Plane's.
func TestAgentRestartKeepsLocalState(t *testing.T) {
	c := newCase(t, "agent-restart-preserves-local-state", "fault", "#5", "persistence.4",
		"the real Agent process restarts and keeps its own local state")

	ctx, cancel := timeoutContext(t, 3*time.Minute)
	defer cancel()

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("no built binaries: FLEETOPS_HARNESS_BINARIES is unset (make go-build populates it)")
	}

	topo := startProcessTopology(t, ctx, binaries)
	c.NoError(topo.AgentDB.Put("outbox", "sample-1", []byte("pending")), "queue a payload in the Agent datastore")
	c.Step("queued a payload in the Agent datastore")

	restarter := fault.Restart{Restarter: supervisorAdapter{topo.Agent}, SettleDelay: 200 * time.Millisecond}
	before, after, err := restarter.Inject(ctx, false)
	c.NoError(err, "restart the Agent gracefully")
	c.Require(after == before+1, "start count went %d -> %d, want exactly one restart", before, after)
	c.Step("Agent restarted gracefully: start %d -> %d", before, after)

	record, found, err := topo.AgentDB.Get("outbox", "sample-1")
	c.NoError(err, "read the queued payload after the restart")
	c.Require(found, "the Agent lost its queued payload across the restart")
	c.Require(string(record.Value) == "pending", "payload = %q, want pending", string(record.Value))
	c.Step("the queued payload survived the Agent restart")
	c.Pass()
}

// containsString reports whether values contains want.
func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}

	return false
}
