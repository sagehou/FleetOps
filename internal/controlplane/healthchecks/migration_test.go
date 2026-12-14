package healthchecks_test

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestHealthcheckMigrationIsAdditiveAndContiguous proves migration 0025 is appended, contiguous,
// creates the integration's tables without a credential column, and leaves an existing table alone.
func TestHealthcheckMigrationIsAdditiveAndContiguous(t *testing.T) {
	t.Parallel()
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migration, ok := set.Lookup(25)
	if !ok {
		t.Fatal("migration 0025 is not embedded")
	}
	if !strings.HasSuffix(migration.Source, "0025_healthchecks.sql") {
		t.Errorf("migration 0025 source = %q, want 0025_healthchecks.sql", migration.Source)
	}
	for index, candidate := range set.Migrations() {
		if candidate.Version != int64(index+1) {
			t.Fatalf("migration version %d at position %d: history is not contiguous",
				candidate.Version, index)
		}
	}
	if latest := set.Latest(); latest < 25 {
		t.Fatalf("latest migration = %d, want at least 25", latest)
	}

	f := newFixture(t, nil)
	ctx := context.Background()
	for _, table := range []string{"healthcheck_bindings", "healthcheck_pings"} {
		var count int
		if err := f.store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("read table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s exists %d times, want 1", table, count)
		}
	}
	for _, index := range []string{
		"healthcheck_bindings_check_idx",
		"healthcheck_bindings_node_task_idx",
		"healthcheck_pings_due_idx",
	} {
		var count int
		if err := f.store.Database().Reader().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, index).Scan(&count); err != nil {
			t.Fatalf("read index %s: %v", index, err)
		}
		if count != 1 {
			t.Errorf("index %s exists %d times, want 1", index, count)
		}
	}

	// The API key is a Secret-file value, never a column. This is a schema-level assertion, not a
	// convention the adapter is trusted to follow.
	for _, table := range []string{"healthcheck_bindings", "healthcheck_pings"} {
		var credentialColumns int
		query := fmt.Sprintf(
			`SELECT COUNT(*) FROM pragma_table_info('%s') WHERE lower(name) IN ('api_key', 'token', 'token_file', 'secret')`,
			table)
		if err := f.store.Database().Reader().QueryRowContext(ctx, query).Scan(&credentialColumns); err != nil {
			t.Fatalf("read %s columns: %v", table, err)
		}
		if credentialColumns != 0 {
			t.Errorf("%s has %d credential columns, want 0", table, credentialColumns)
		}
	}

	// The node inventory predates this migration and keeps its columns.
	var nodeColumns int
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info('nodes') WHERE name IN ('id', 'status', 'display_name')`,
	).Scan(&nodeColumns); err != nil {
		t.Fatalf("read nodes columns: %v", err)
	}
	if nodeColumns != 3 {
		t.Errorf("nodes retained %d of its 3 checked columns, want 3", nodeColumns)
	}
}
