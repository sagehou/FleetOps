package sqlitestore_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestSystemdAdminMigrationIsAdditiveAndContiguous covers the Issue #54 migration rule: the next
// version after 0028, additive only, and it creates the two declared tables and the content
// immutability trigger.
func TestSystemdAdminMigrationIsAdditiveAndContiguous(t *testing.T) {
	t.Parallel()
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	migration, ok := set.Lookup(29)
	if !ok {
		t.Fatal("migration 0029 is missing")
	}
	if migration.Name != "systemd_admin" {
		t.Fatalf("0029 name = %q, want systemd_admin", migration.Name)
	}
	if !strings.Contains(migration.Source, "migrations/systemdadmin/") {
		t.Fatalf("0029 source = %q, want the systemdadmin directory", migration.Source)
	}
	for _, forbidden := range []string{"DROP TABLE", "ALTER TABLE", "DELETE FROM"} {
		if strings.Contains(strings.ToUpper(migration.Statements), forbidden) {
			t.Errorf("0029 contains %q; a feature migration is additive only", forbidden)
		}
	}
	for _, table := range []string{"systemd_unit_management", "systemd_dropin_revisions"} {
		if !strings.Contains(migration.Statements, "CREATE TABLE "+table) {
			t.Errorf("0029 does not create %s", table)
		}
	}
	if !strings.Contains(migration.Statements, "systemd_dropin_revisions_content_immutable") {
		t.Error("0029 does not install the revision content immutability trigger")
	}
}
