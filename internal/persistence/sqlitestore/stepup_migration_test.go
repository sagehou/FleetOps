package sqlitestore_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// Issue #43 migration acceptance: 0029 is additive, contiguous after 0028 and makes the
// reconciliation ledger append-only in the schema rather than only in the repository.
func TestStepUpMigrationIsAdditiveAndContiguous(t *testing.T) {
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migration, ok := set.Lookup(29)
	if !ok {
		t.Fatal("migration 0029 is missing")
	}
	if migration.Name != "task_reconciliation" {
		t.Fatalf("0029 name = %q, want task_reconciliation", migration.Name)
	}
	if !strings.Contains(migration.Source, "migrations/stepup/") {
		t.Fatalf("0029 source = %q, want the stepup directory", migration.Source)
	}
	// A feature migration appends objects; it must not alter or drop an existing table.
	for _, forbidden := range []string{"ALTER TABLE", "DROP TABLE", "DROP INDEX", "DROP TRIGGER"} {
		if strings.Contains(migration.Statements, forbidden) {
			t.Errorf("0029 contains %q; a feature migration is additive only", forbidden)
		}
	}
	if !strings.Contains(migration.Statements, "CREATE TABLE task_reconciliations") {
		t.Error("0029 does not create task_reconciliations")
	}
	for _, trigger := range []string{"task_reconciliations_no_update", "task_reconciliations_no_delete"} {
		if !strings.Contains(migration.Statements, trigger) {
			t.Errorf("0029 does not create the %q trigger", trigger)
		}
	}
	// The ledger keeps the four declared decisions plus the explicit unresolved one, and the
	// unresolved decision is the only one that may not change the task state.
	for _, decision := range []string{
		"confirmed_applied", "confirmed_not_applied", "partially_applied", "cancelled", "unresolved",
	} {
		if !strings.Contains(migration.Statements, decision) {
			t.Errorf("0029 does not declare the %q decision", decision)
		}
	}
	if !strings.Contains(migration.Statements,
		"CHECK ((decision = 'unresolved') = (to_status = 'unknown'))") {
		t.Error("0029 does not tie the unresolved decision to the unknown state")
	}
}
