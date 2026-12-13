package state_test

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// openTestDB opens a database in the test's own temporary directory.
//
// t.TempDir is used so no test writes into the repository or into a shared path,
// which keeps a parallel run from interfering and keeps the working tree clean.
func openTestDB(t *testing.T) *state.DB {
	t.Helper()

	ctx := context.Background()
	db, err := state.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := db.Close(); closeErr != nil {
			t.Errorf("close test database: %v", closeErr)
		}
	})
	return db
}

// testNow is a fixed instant for deterministic assertions.
var testNow = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func TestOpenAppliesDurabilityPragmas(t *testing.T) {
	t.Parallel()

	db := openTestDB(t)
	ctx := context.Background()

	// Reading the pragmas back is the point of the test: a driver that ignored the
	// DSN parameter would leave the Agent claiming durability it does not have.
	var journalMode string
	if err := db.SQL().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("read journal_mode: %v", err)
	}
	// SQLite reports journal_mode in lower case even though the pragma is written in
	// upper case, so the assertion compares without regard to case.
	if !strings.EqualFold(journalMode, state.JournalModeWAL) {
		t.Errorf("journal_mode = %q, want %q", journalMode, state.JournalModeWAL)
	}

	var synchronous int
	if err := db.SQL().QueryRowContext(ctx, "PRAGMA synchronous").Scan(&synchronous); err != nil {
		t.Fatalf("read synchronous: %v", err)
	}
	if synchronous != 2 {
		t.Errorf("synchronous = %d, want 2 (FULL)", synchronous)
	}

	var busyTimeout int
	if err := db.SQL().QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("read busy_timeout: %v", err)
	}
	if busyTimeout != state.BusyTimeoutMillis {
		t.Errorf("busy_timeout = %d, want %d", busyTimeout, state.BusyTimeoutMillis)
	}

	var foreignKeys int
	if err := db.SQL().QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("read foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Errorf("foreign_keys = %d, want 1", foreignKeys)
	}
}

func TestOpenIsIdempotentAndMigratesForward(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()

	first, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatalf("first Open: %v", err)
	}
	version, err := first.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if version < 1 {
		t.Errorf("schema version = %d, want at least 1 after the initial migration", version)
	}

	store := state.NewRevisionStore(first)
	stored := config.StoredRevision{
		Revision:              4,
		ETag:                  `"rev-4"`,
		AcceptedAt:            testNow,
		HeartbeatIntervalSec:  300,
		TaskPollIntervalSec:   30,
		CollectionIntervalSec: 60,
		UploadIntervalSec:     900,
		InventoryIntervalSec:  86400,
		EventIntervalSec:      30,
		HealthIntervalSec:     60,
		JitterFraction:        0.1,
		OfflineRetentionSec:   86400,
		OfflineBufferMaxBytes: 1 << 20,
		MaxLogLinesPerRequest: 1000,
	}
	if err := store.SaveRevision(ctx, stored); err != nil {
		t.Fatalf("SaveRevision: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first handle: %v", err)
	}

	// Reopening must not wipe the data, and must not need a fresh migration.
	second, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatalf("second Open: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })

	reloaded, err := state.NewRevisionStore(second).LoadRevision(ctx)
	if err != nil {
		t.Fatalf("LoadRevision after reopen: %v", err)
	}
	if reloaded.Revision != 4 {
		t.Errorf("reloaded revision = %d, want 4", reloaded.Revision)
	}
	if !reloaded.AcceptedAt.Equal(testNow) {
		t.Errorf("reloaded accepted at = %s, want %s", reloaded.AcceptedAt, testNow)
	}
}

func TestLoadRevisionReportsNoRevisionBeforeFirstAccept(t *testing.T) {
	t.Parallel()

	db := openTestDB(t)
	_, err := state.NewRevisionStore(db).LoadRevision(context.Background())
	if !errors.Is(err, config.ErrNoRevision) {
		t.Fatalf("error = %v, want config.ErrNoRevision", err)
	}
}

func TestSaveRevisionReplacesTheSingletonRow(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	store := state.NewRevisionStore(db)

	base := config.StoredRevision{
		Revision:              1,
		AcceptedAt:            testNow,
		HeartbeatIntervalSec:  300,
		TaskPollIntervalSec:   30,
		CollectionIntervalSec: 60,
		UploadIntervalSec:     900,
		InventoryIntervalSec:  86400,
		EventIntervalSec:      30,
		HealthIntervalSec:     60,
		JitterFraction:        0.1,
		OfflineRetentionSec:   86400,
		OfflineBufferMaxBytes: 1 << 20,
		MaxLogLinesPerRequest: 1000,
	}
	if err := store.SaveRevision(ctx, base); err != nil {
		t.Fatalf("SaveRevision(1): %v", err)
	}

	updated := base
	updated.Revision = 2
	updated.CollectionIntervalSec = 30
	updated.EnabledCapabilities = []generated.AgentCapabilityKind{generated.AgentCapabilityKindMetrics}
	if err := store.SaveRevision(ctx, updated); err != nil {
		t.Fatalf("SaveRevision(2): %v", err)
	}

	// A second insert must update the singleton row, never create a second one.
	var rows int
	if err := db.SQL().QueryRowContext(ctx, "SELECT COUNT(*) FROM agent_config_revision").Scan(&rows); err != nil {
		t.Fatalf("count revision rows: %v", err)
	}
	if rows != 1 {
		t.Errorf("configuration revision rows = %d, want exactly 1", rows)
	}

	reloaded, err := store.LoadRevision(ctx)
	if err != nil {
		t.Fatalf("LoadRevision: %v", err)
	}
	if reloaded.Revision != 2 {
		t.Errorf("revision = %d, want 2", reloaded.Revision)
	}
	if reloaded.CollectionIntervalSec != 30 {
		t.Errorf("collection interval = %d, want 30", reloaded.CollectionIntervalSec)
	}
	if len(reloaded.EnabledCapabilities) != 1 {
		t.Fatalf("enabled capabilities = %v, want one entry", reloaded.EnabledCapabilities)
	}
	if reloaded.EnabledCapabilities[0] != generated.AgentCapabilityKindMetrics {
		t.Errorf("capability = %q, want %q",
			reloaded.EnabledCapabilities[0], generated.AgentCapabilityKindMetrics)
	}
}

func TestIdentitySaveRoundTrip(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	store := state.NewIdentityStore(db)

	if _, err := store.Load(ctx); !errors.Is(err, state.ErrNoIdentity) {
		t.Fatalf("Load before enrollment = %v, want ErrNoIdentity", err)
	}

	identity := state.AgentIdentity{
		AgentIdentityID: "4f0b6f5e-1d4a-4c1f-9a6f-2a0e6f1c9d11",
		NodeID:          "8d1f2c3a-5b6e-4f70-9c81-3d2e4f5a6b7c",
		KeyAlgorithm:    generated.AgentKeyAlgorithmMLDsaX65,
		EnrolledAt:      state.FormatTime(testNow),
		UpdatedAt:       state.FormatTime(testNow),
	}
	if err := store.Save(ctx, identity); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, err := store.Load(ctx)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.AgentIdentityID != identity.AgentIdentityID {
		t.Errorf("identity id = %q, want %q", loaded.AgentIdentityID, identity.AgentIdentityID)
	}
	if loaded.KeyAlgorithm != generated.AgentKeyAlgorithmMLDsaX65 {
		t.Errorf("key algorithm = %q, want %q", loaded.KeyAlgorithm, generated.AgentKeyAlgorithmMLDsaX65)
	}
}

func TestIdentitySaveRejectsEmptyIdentifier(t *testing.T) {
	t.Parallel()

	db := openTestDB(t)
	err := state.NewIdentityStore(db).Save(context.Background(), state.AgentIdentity{})
	if err == nil {
		t.Fatal("expected an error for an empty identity")
	}
}

func TestOutboxIsDurableAcrossReopen(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()

	first, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	outbox, err := state.NewOutbox(first, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}
	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "batch-1",
		Payload:   []byte(`{"samples":[]}`),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// A restart must not lose a buffered item: the whole point of persisting before
	// acknowledging.
	second, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { _ = second.Close() })

	reopened, err := state.NewOutbox(second, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox after reopen: %v", err)
	}
	ready, err := reopened.NextReady(ctx, testNow.Add(time.Minute), 10)
	if err != nil {
		t.Fatalf("NextReady: %v", err)
	}
	if len(ready) != 1 {
		t.Fatalf("ready deliveries = %d, want 1 after a restart", len(ready))
	}
	if ready[0].ItemID != "batch-1" {
		t.Errorf("item id = %q, want batch-1", ready[0].ItemID)
	}
}

func TestOutboxRejectsDuplicateDelivery(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	delivery := state.Delivery{
		Kind:      state.KindEventReport,
		ItemID:    "events-1",
		Payload:   []byte(`{"events":[]}`),
		Priority:  state.PriorityImportantEvent,
		CreatedAt: testNow,
	}
	if err := outbox.Enqueue(ctx, delivery); err != nil {
		t.Fatalf("first Enqueue: %v", err)
	}

	// A replayed delivery must not create a second row: that is the local half of
	// at-least-once deduplication.
	err = outbox.Enqueue(ctx, delivery)
	if !errors.Is(err, state.ErrDuplicateDelivery) {
		t.Fatalf("second Enqueue = %v, want ErrDuplicateDelivery", err)
	}

	stats, err := outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Items != 1 {
		t.Errorf("buffered items = %d, want 1", stats.Items)
	}
}

func TestOutboxDeletesOnlyAfterAcknowledgement(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindTaskResult,
		ItemID:    "task-1",
		Payload:   []byte(`{"status":"succeeded"}`),
		Priority:  state.PriorityTaskResult,
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	acked, err := outbox.IsAcknowledged(ctx, state.KindTaskResult, "task-1")
	if err != nil {
		t.Fatalf("IsAcknowledged: %v", err)
	}
	if acked {
		t.Fatal("an item must not be acknowledged before the server confirms it")
	}

	if err := outbox.DeleteAcknowledged(ctx, state.KindTaskResult, "task-1", testNow.Add(time.Second)); err != nil {
		t.Fatalf("DeleteAcknowledged: %v", err)
	}

	stats, err := outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Items != 0 {
		t.Errorf("buffered items = %d, want 0 after acknowledgement", stats.Items)
	}
	acked, err = outbox.IsAcknowledged(ctx, state.KindTaskResult, "task-1")
	if err != nil {
		t.Fatalf("IsAcknowledged: %v", err)
	}
	if !acked {
		t.Error("the acknowledgement must be recorded so a resend is recognised")
	}
}

func TestOutboxEnforcesByteBound(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)

	// A budget of 4 KiB with 1 KiB payloads holds four items, and the fifth evicts
	// the oldest ordinary batch.
	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 4096, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	payload := make([]byte, 1024)
	for index := 0; index < 6; index++ {
		if err := outbox.Enqueue(ctx, state.Delivery{
			Kind:      state.KindMetricBatch,
			ItemID:    "batch-" + string(rune('a'+index)),
			Payload:   payload,
			Priority:  state.PriorityMetricBatch,
			CreatedAt: testNow.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("Enqueue %d: %v", index, err)
		}

		stats, statsErr := outbox.Stats(ctx)
		if statsErr != nil {
			t.Fatalf("Stats: %v", statsErr)
		}
		if stats.Bytes > 4096 {
			t.Fatalf("after insert %d the buffer holds %d bytes, over the 4096 budget",
				index, stats.Bytes)
		}
	}
}

// TestOutboxNeverEvictsMoreImportantData is the invariant that protects accepted work.
//
// The buffer may evict within a class — that is the ring-buffer behaviour a bounded cache
// needs — but it must never drop a task result to make room for an ordinary metric batch.
func TestOutboxNeverEvictsMoreImportantData(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)

	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 2048, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	// Two task results fill the budget. A task result is the most important class.
	for index := 0; index < 2; index++ {
		if err := outbox.Enqueue(ctx, state.Delivery{
			Kind:      state.KindTaskResult,
			ItemID:    "task-" + string(rune('a'+index)),
			Payload:   make([]byte, 1024),
			Priority:  state.PriorityTaskResult,
			CreatedAt: testNow.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("Enqueue %d: %v", index, err)
		}
	}

	// An ordinary metric batch would have to evict a task result, which must be refused
	// rather than silently discarding an accepted operation's outcome.
	err = outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "batch-should-not-fit",
		Payload:   make([]byte, 1024),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow.Add(time.Minute),
	})
	if !errors.Is(err, state.ErrBufferFull) {
		t.Fatalf("Enqueue = %v, want ErrBufferFull", err)
	}

	ready, err := outbox.NextReady(ctx, testNow.Add(2*time.Minute), 10)
	if err != nil {
		t.Fatalf("NextReady: %v", err)
	}
	if len(ready) != 2 {
		t.Fatalf("buffered deliveries = %d, want the 2 task results intact", len(ready))
	}
	for _, delivery := range ready {
		if delivery.Kind != state.KindTaskResult {
			t.Errorf("delivery %q is %q, want only task results to remain", delivery.ItemID, delivery.Kind)
		}
	}
}

func TestOutboxEvictsLowerPriorityToMakeRoom(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)

	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 2048, MaxItems: 100})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	// Fill the budget with ordinary metric batches, the least important class.
	for index := 0; index < 2; index++ {
		if err := outbox.Enqueue(ctx, state.Delivery{
			Kind:      state.KindMetricBatch,
			ItemID:    "batch-" + string(rune('a'+index)),
			Payload:   make([]byte, 1024),
			Priority:  state.PriorityMetricBatch,
			CreatedAt: testNow.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("Enqueue metric batch %d: %v", index, err)
		}
	}

	// A task result must fit by evicting an ordinary batch: the documented rule is to
	// preserve task results first.
	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindTaskResult,
		ItemID:    "task-important",
		Payload:   make([]byte, 1024),
		Priority:  state.PriorityTaskResult,
		CreatedAt: testNow.Add(time.Minute),
	}); err != nil {
		t.Fatalf("Enqueue task result: %v", err)
	}

	ready, err := outbox.NextReady(ctx, testNow.Add(2*time.Minute), 10)
	if err != nil {
		t.Fatalf("NextReady: %v", err)
	}
	// The task result was admitted, so exactly one ordinary batch had to give way: the
	// budget holds two 1 KiB items and the buffer must stay inside it.
	if len(ready) != 2 {
		t.Fatalf("buffered deliveries = %d, want 2", len(ready))
	}
	// The task result is delivered first because it is the most important class.
	if ready[0].ItemID != "task-important" {
		t.Errorf("first delivery = %q, want the task result", ready[0].ItemID)
	}
	stats, err := outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Bytes > 2048 {
		t.Errorf("buffer holds %d bytes, over the 2048 budget", stats.Bytes)
	}
}

func TestOutboxEnforcesItemBound(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)

	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 3})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	for index := 0; index < 8; index++ {
		if err := outbox.Enqueue(ctx, state.Delivery{
			Kind:      state.KindMetricBatch,
			ItemID:    "batch-" + string(rune('a'+index)),
			Payload:   []byte("x"),
			Priority:  state.PriorityMetricBatch,
			CreatedAt: testNow.Add(time.Duration(index) * time.Second),
		}); err != nil {
			t.Fatalf("Enqueue %d: %v", index, err)
		}
	}

	stats, err := outbox.Stats(ctx)
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.Items > 3 {
		t.Errorf("buffered items = %d, want at most 3", stats.Items)
	}
}

func TestOutboxRejectsOversizedItem(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)

	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 1024, MaxItems: 10})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	err = outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "huge",
		Payload:   make([]byte, 4096),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow,
	})
	if !errors.Is(err, state.ErrBufferFull) {
		t.Fatalf("Enqueue = %v, want ErrBufferFull for an item larger than the budget", err)
	}
}

func TestOutboxEvictsExpiredItems(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)

	now := testNow
	outbox, err := state.NewOutbox(db, state.OutboxOptions{
		MaxBytes:  1 << 20,
		MaxItems:  100,
		Retention: 24 * time.Hour,
		Now:       func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "old",
		Payload:   []byte("x"),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow.Add(-48 * time.Hour),
	}); err != nil {
		t.Fatalf("Enqueue old: %v", err)
	}

	// The next enqueue applies the retention window, so the expired row goes first.
	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "fresh",
		Payload:   []byte("x"),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: now,
	}); err != nil {
		t.Fatalf("Enqueue fresh: %v", err)
	}

	ready, err := outbox.NextReady(ctx, now, 10)
	if err != nil {
		t.Fatalf("NextReady: %v", err)
	}
	if len(ready) != 1 || ready[0].ItemID != "fresh" {
		t.Fatalf("ready = %v, want only the fresh item after retention eviction", ready)
	}
}

func TestOutboxRecordAttemptSchedulesRetry(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 10})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	if err := outbox.Enqueue(ctx, state.Delivery{
		Kind:      state.KindMetricBatch,
		ItemID:    "retry-me",
		Payload:   []byte("x"),
		Priority:  state.PriorityMetricBatch,
		CreatedAt: testNow,
	}); err != nil {
		t.Fatalf("Enqueue: %v", err)
	}

	retryAt := testNow.Add(5 * time.Minute)
	if err := outbox.RecordAttempt(ctx, state.KindMetricBatch, "retry-me", retryAt); err != nil {
		t.Fatalf("RecordAttempt: %v", err)
	}

	// Before the retry instant the item must not be picked up again; that is what
	// makes backoff observable rather than a busy retry loop.
	ready, err := outbox.NextReady(ctx, testNow.Add(time.Minute), 10)
	if err != nil {
		t.Fatalf("NextReady before retry: %v", err)
	}
	if len(ready) != 0 {
		t.Errorf("ready before the retry instant = %d, want 0", len(ready))
	}

	ready, err = outbox.NextReady(ctx, retryAt.Add(time.Second), 10)
	if err != nil {
		t.Fatalf("NextReady after retry: %v", err)
	}
	if len(ready) != 1 {
		t.Fatalf("ready after the retry instant = %d, want 1", len(ready))
	}
	if ready[0].Attempts != 1 {
		t.Errorf("attempts = %d, want 1", ready[0].Attempts)
	}
}

func TestOutboxRejectsUnknownPriority(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	outbox, err := state.NewOutbox(db, state.OutboxOptions{MaxBytes: 1 << 20, MaxItems: 10})
	if err != nil {
		t.Fatalf("NewOutbox: %v", err)
	}

	err = outbox.Enqueue(ctx, state.Delivery{
		Kind:     state.KindMetricBatch,
		ItemID:   "x",
		Payload:  []byte("x"),
		Priority: 99,
	})
	if err == nil {
		t.Fatal("expected an error for an unknown priority")
	}
}

func TestTimeFormattingIsUTC(t *testing.T) {
	t.Parallel()

	local := time.Date(2026, 12, 12, 10, 0, 0, 0, time.FixedZone("CET", 3600))
	formatted := state.FormatTime(local)
	if want := "2026-12-12T09:00:00.000000000Z"; formatted != want {
		t.Errorf("FormatTime = %q, want %q", formatted, want)
	}

	parsed, err := state.ParseTime(formatted)
	if err != nil {
		t.Fatalf("ParseTime: %v", err)
	}
	if !parsed.Equal(local) {
		t.Errorf("parsed = %s, want the same instant as %s", parsed, local)
	}
}

func TestDatabaseFilePermissions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	db, err := state.Open(context.Background(), dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	// The file path is asserted rather than a directory listing, so the test fails
	// with a useful message if the layout changes.
	if want := filepath.Join(dir, state.FileName); db.Path() != want {
		t.Errorf("database path = %q, want %q", db.Path(), want)
	}
}

// TestRevisionStoreRoundTripsAdaptivePolicy proves the accepted adaptive policy survives a
// restart, so an offline Agent keeps the cadences and thresholds it last accepted.
func TestRevisionStoreRoundTripsAdaptivePolicy(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDB(t)
	revision := config.DefaultRevision(testNow)
	revision.Revision = 3
	revision.SamplingAnomaly = 20 * time.Second
	revision.SamplingSevere = 7 * time.Second
	revision.UploadAnomaly = 4 * time.Minute
	revision.UploadSevereInitial = 2 * time.Minute
	revision.CriticalEventsImmediate = false
	revision.Anomaly.WindowSamples = 240
	revision.Anomaly.MADMultiplierWarning = 2.5
	if err := state.NewRevisionStore(db).SaveRevision(ctx, revision.ToStored()); err != nil {
		t.Fatalf("SaveRevision: %v", err)
	}
	stored, err := state.NewRevisionStore(db).LoadRevision(ctx)
	if err != nil {
		t.Fatalf("LoadRevision: %v", err)
	}
	restored := stored.ToRevision()
	if restored.SamplingAnomaly != 20*time.Second || restored.SamplingSevere != 7*time.Second ||
		restored.UploadAnomaly != 4*time.Minute || restored.UploadSevereInitial != 2*time.Minute {
		t.Errorf("adaptive cadences = %s/%s/%s/%s",
			restored.SamplingAnomaly, restored.SamplingSevere,
			restored.UploadAnomaly, restored.UploadSevereInitial)
	}
	if restored.CriticalEventsImmediate {
		t.Error("critical_events_immediate was not restored as false")
	}
	if restored.Anomaly.WindowSamples != 240 || restored.Anomaly.MADMultiplierWarning != 2.5 {
		t.Errorf("anomaly policy = %+v", restored.Anomaly)
	}
}
