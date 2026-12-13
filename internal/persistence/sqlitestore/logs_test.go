package sqlitestore_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestLogSourceRegistrationIsScopedAndIdempotent proves a registered file is tied to its node,
// cannot be duplicated, and cannot be deleted through another node.
func TestLogSourceRegistrationIsScopedAndIdempotent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeA := createLogNode(t, store, "11111111-1111-4111-8111-111111111111", "node-a")
	nodeB := createLogNode(t, store, "22222222-2222-4222-8222-222222222222", "node-b")

	source := domain.LogSource{
		ID:          "33333333-3333-4333-8333-333333333333",
		NodeID:      nodeA,
		Kind:        contract.LogSourceKindFile,
		Target:      "nginx/access.log",
		DisplayName: "nginx access",
		CreatedBy:   "44444444-4444-4444-8444-444444444444",
		CreatedAt:   time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC),
	}
	created, err := store.Logs().CreateLogSource(ctx, source)
	if err != nil {
		t.Fatalf("create log source: %v", err)
	}
	if created.ID != source.ID || created.Target != source.Target {
		t.Errorf("created = %+v, want the registered source", created)
	}

	// A second registration of the same target on the same node is a conflict; the service
	// turns it into an idempotent replay by re-reading the target.
	if _, err := store.Logs().CreateLogSource(ctx, source); !errors.Is(err, persistence.ErrLogSourceConflict) {
		t.Errorf("duplicate create error = %v, want ErrLogSourceConflict", err)
	}
	found, err := store.Logs().FindLogSourceByTarget(ctx, nodeA, source.Target)
	if err != nil {
		t.Fatalf("find by target: %v", err)
	}
	if found.ID != source.ID {
		t.Errorf("found id = %s, want %s", found.ID, source.ID)
	}

	listed, err := store.Logs().ListLogSources(ctx, nodeA)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(listed) != 1 {
		t.Fatalf("listed %d sources, want 1", len(listed))
	}

	// A node cannot read or delete another node's registration.
	if _, err := store.Logs().GetLogSource(ctx, nodeB, source.ID); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("cross-node get error = %v, want ErrNotFound", err)
	}
	if err := store.Logs().DeleteLogSource(ctx, nodeB, source.ID); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("cross-node delete error = %v, want ErrNotFound", err)
	}
	if err := store.Logs().DeleteLogSource(ctx, nodeA, source.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := store.Logs().GetLogSource(ctx, nodeA, source.ID); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("get after delete error = %v, want ErrNotFound", err)
	}
}

// TestLogSourceRejectsAPathShapeThatCouldEscape proves the storage layer refuses a traversal
// path even when a caller bypasses the service.
func TestLogSourceRejectsAPathShapeThatCouldEscape(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	node := createLogNode(t, store, "55555555-5555-4555-8555-555555555555", "node-c")
	_, err := store.Logs().CreateLogSource(ctx, domain.LogSource{
		ID:          "66666666-6666-4666-8666-666666666666",
		NodeID:      node,
		Kind:        contract.LogSourceKindFile,
		Target:      "../etc/passwd",
		DisplayName: "escape",
		CreatedBy:   "77777777-7777-4777-8777-777777777777",
		CreatedAt:   time.Now().UTC(),
	})
	if !errors.Is(err, persistence.ErrInvalidRecord) {
		t.Fatalf("create traversal error = %v, want ErrInvalidRecord", err)
	}
}

// createLogNode inserts one node for the log-source tests.
func createLogNode(t *testing.T, store *sqlitestore.Store, id, name string) domain.NodeID {
	t.Helper()
	now := time.Date(2026, 12, 13, 8, 0, 0, 0, time.UTC)
	node, err := domain.NewNode(id, name, now)
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(context.Background(), *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	return node.ID
}
