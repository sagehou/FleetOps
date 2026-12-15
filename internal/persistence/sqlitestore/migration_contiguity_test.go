package sqlitestore_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestMigrationHistoryIsContiguousThrough0037 proves the embedded global migration history has no
// gap and ends at the #48 MCP export preauthorization migration, after #47's export jobs, #49's
// Legal Hold and #84's metric aggregate labels migrations.
//
// The loader rejects a build whose version sequence is not contiguous from 1, so a renumbered
// collision or a forgotten gap-filler would fail here instead of at the first database open.
func TestMigrationHistoryIsContiguousThrough0037(t *testing.T) {
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load embedded migrations: %v", err)
	}
	migrations := set.Migrations()
	if len(migrations) == 0 {
		t.Fatal("no migrations were embedded")
	}
	for index, migration := range migrations {
		want := int64(index + 1)
		if migration.Version != want {
			t.Fatalf("migration at position %d has version %d, want %d (history is not contiguous)",
				index, migration.Version, want)
		}
	}
	if latest := set.Latest(); latest != int64(len(migrations)) {
		t.Fatalf("Latest() = %d, want %d", latest, len(migrations))
	}
	if latest := set.Latest(); latest != 37 {
		t.Fatalf("latest migration version = %d, want 37", latest)
	}
	foundExportJobs := false
	foundLegalHold := false
	foundMetricLabels := false
	foundMCPExport := false
	for _, migration := range migrations {
		if migration.Version == 34 && strings.Contains(migration.Source, "exportjobs") {
			foundExportJobs = true
		}
		if migration.Version == 35 && strings.Contains(migration.Source, "legalhold") {
			foundLegalHold = true
		}
		if migration.Version == 36 && strings.Contains(migration.Source, "metric_aggregate_labels") {
			foundMetricLabels = true
		}
		if migration.Version == 37 && strings.Contains(migration.Source, "mcpexport") {
			foundMCPExport = true
		}
	}
	if !foundExportJobs {
		t.Fatal("the 0034 export-jobs migration is not in the embedded history")
	}
	if !foundLegalHold {
		t.Fatal("the 0035 Legal Hold migration is not in the embedded history")
	}
	if !foundMetricLabels {
		t.Fatal("the 0036 metric aggregate labels migration is not in the embedded history")
	}
	if !foundMCPExport {
		t.Fatal("the 0037 MCP export preauthorization migration is not in the embedded history")
	}
}
