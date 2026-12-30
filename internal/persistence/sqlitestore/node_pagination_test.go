package sqlitestore_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestNodePaginationNonASCIISortKey proves ListNodes cursors use the same lower(display_name)
// value SQLite orders by. SQLite's built-in lower() only folds ASCII, so recomputing the key with
// Go's strings.ToLower() diverges for names such as "Äpfel" and "Éclair" and skips or repeats rows
// across pages in both directions.
func TestNodePaginationNonASCIISortKey(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Insertion order differs from both expected orders, so the assertion cannot pass by accident.
	entries := []struct {
		id   domain.NodeID
		name string
	}{
		{"00000000-0000-0000-0000-000000000104", "äpfel"},
		{"00000000-0000-0000-0000-000000000105", "Éclair"},
		{"00000000-0000-0000-0000-000000000102", "Zebra"},
		{"00000000-0000-0000-0000-000000000106", "éclair"},
		{"00000000-0000-0000-0000-000000000101", "apple"},
		{"00000000-0000-0000-0000-000000000103", "Äpfel"},
	}
	for _, entry := range entries {
		node, err := domain.NewNode(entry.id, entry.name, timeAt(t))
		if err != nil {
			t.Fatalf("construct node %q: %v", entry.name, err)
		}
		if err := store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node %q: %v", entry.name, err)
		}
	}

	wantAscending := []string{"apple", "Zebra", "Äpfel", "Éclair", "äpfel", "éclair"}
	wantDescending := []string{"éclair", "äpfel", "Éclair", "Äpfel", "Zebra", "apple"}
	// A single-row page exercises every name as a cursor boundary.
	for _, limit := range []int{1, 2} {
		assertNodeDisplayNames(t, readNodePages(t, store, false, limit), wantAscending)
		assertNodeDisplayNames(t, readNodePages(t, store, true, limit), wantDescending)
	}
}

// TestNodePaginationSameNameAcrossPages proves the id tie-breaker keeps pages disjoint and
// complete when every row shares a display name, in both directions.
func TestNodePaginationSameNameAcrossPages(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	insertOrder := []domain.NodeID{
		"00000000-0000-0000-0000-000000000203",
		"00000000-0000-0000-0000-000000000201",
		"00000000-0000-0000-0000-000000000205",
		"00000000-0000-0000-0000-000000000202",
		"00000000-0000-0000-0000-000000000204",
	}
	for _, id := range insertOrder {
		node, err := domain.NewNode(id, "same-name", timeAt(t))
		if err != nil {
			t.Fatalf("construct node %s: %v", id, err)
		}
		if err := store.Nodes().CreateNode(ctx, *node); err != nil {
			t.Fatalf("create node %s: %v", id, err)
		}
	}

	wantAscending := []domain.NodeID{
		"00000000-0000-0000-0000-000000000201",
		"00000000-0000-0000-0000-000000000202",
		"00000000-0000-0000-0000-000000000203",
		"00000000-0000-0000-0000-000000000204",
		"00000000-0000-0000-0000-000000000205",
	}
	assertNodeIDs(t, readNodePages(t, store, false, 2), wantAscending)
	wantDescending := []domain.NodeID{
		"00000000-0000-0000-0000-000000000205",
		"00000000-0000-0000-0000-000000000204",
		"00000000-0000-0000-0000-000000000203",
		"00000000-0000-0000-0000-000000000202",
		"00000000-0000-0000-0000-000000000201",
	}
	assertNodeIDs(t, readNodePages(t, store, true, 2), wantDescending)
}

// readNodePages walks every page until HasMore is false.
func readNodePages(t *testing.T, store *sqlitestore.Store, descending bool, limit int) []domain.Node {
	t.Helper()
	ctx := context.Background()
	var all []domain.Node
	page := persistence.Page{Limit: limit, Descending: descending}
	for round := 0; round < 20; round++ {
		result, err := store.Nodes().ListNodes(ctx, persistence.NodeFilter{}, page)
		if err != nil {
			t.Fatalf("list nodes page %d (descending=%v): %v", round, descending, err)
		}
		all = append(all, result.Items...)
		if !result.HasMore {
			return all
		}
		if result.NextCursor == "" {
			t.Fatalf("page %d reports more results but returned no cursor", round)
		}
		if len(result.Items) != limit {
			t.Fatalf("page %d returned %d items with HasMore=true, want %d", round, len(result.Items), limit)
		}
		page.Cursor = result.NextCursor
	}
	t.Fatalf("pagination did not terminate (descending=%v, limit=%d)", descending, limit)
	return nil
}

// assertNodeDisplayNames checks display names in page order.
func assertNodeDisplayNames(t *testing.T, nodes []domain.Node, want []string) {
	t.Helper()
	if len(nodes) != len(want) {
		t.Fatalf("pagination returned %d nodes, want %d", len(nodes), len(want))
	}
	for index, node := range nodes {
		if node.DisplayName != want[index] {
			t.Fatalf("position %d = %q, want %q", index, node.DisplayName, want[index])
		}
	}
}

// assertNodeIDs checks node identifiers in page order.
func assertNodeIDs(t *testing.T, nodes []domain.Node, want []domain.NodeID) {
	t.Helper()
	if len(nodes) != len(want) {
		t.Fatalf("pagination returned %d nodes, want %d", len(nodes), len(want))
	}
	for index, node := range nodes {
		if node.ID != want[index] {
			t.Fatalf("position %d = %q, want %q", index, node.ID, want[index])
		}
	}
}
