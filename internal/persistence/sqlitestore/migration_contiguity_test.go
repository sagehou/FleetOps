package sqlitestore_test

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestMigrationHistoryIsContiguousThrough0036 proves the embedded global migration history has no
// gap and includes the #49 Legal Hold and #84 metric aggregate labels migrations.
//
// The loader rejects a build whose version sequence is not contiguous from 1, so a renumbered
// collision or a forgotten gap-filler would fail here instead of at the first database open. This
// assertion is also the #49 gate's named evidence, so it stays valid as later Issues append
// migrations: it checks that history through 0036 exists rather than that nothing came after it.
func TestMigrationHistoryIsContiguousThrough0036(t *testing.T) {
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
	if latest := set.Latest(); latest < 36 {
		t.Fatalf("latest migration version = %d, want at least 36", latest)
	}
	foundLegalHold := false
	foundMetricLabels := false
	for _, migration := range migrations {
		if migration.Version == 35 && strings.Contains(migration.Source, "legalhold") {
			foundLegalHold = true
		}
		if migration.Version == 36 && strings.Contains(migration.Source, "metric_aggregate_labels") {
			foundMetricLabels = true
		}
	}
	if !foundLegalHold {
		t.Fatal("the 0035 Legal Hold migration is not in the embedded history")
	}
	if !foundMetricLabels {
		t.Fatal("the 0036 metric aggregate labels migration is not in the embedded history")
	}
}

// TestMigrationHistoryIsContiguousThrough0037 proves the #39 MCP client configuration migration is
// present after the #84 metric aggregate labels migration and that the sequence has no gap. It
// checks at least 0037 so later Issues can append without renumbering this gate.
func TestMigrationHistoryIsContiguousThrough0037(t *testing.T) {
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load embedded migrations: %v", err)
	}
	migrations := set.Migrations()
	if latest := set.Latest(); latest < 37 {
		t.Fatalf("latest migration version = %d, want at least 37", latest)
	}
	found := false
	for _, migration := range migrations {
		if migration.Version == 37 && strings.Contains(migration.Source, "mcp_client_configs") {
			found = true
		}
	}
	if !found {
		t.Fatal("the 0037 MCP client configuration migration is not in the embedded history")
	}
}

// TestMigrationHistoryIsContiguousThrough0038 proves the embedded global migration history has no
// gap and includes the #48 MCP export preauthorization migration after #47, #49, #84 and #39.
// It checks at least 0038 so later Issues can append without renumbering this gate.
func TestMigrationHistoryIsContiguousThrough0038(t *testing.T) {
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load embedded migrations: %v", err)
	}
	migrations := set.Migrations()
	if latest := set.Latest(); latest < 38 {
		t.Fatalf("latest migration version = %d, want at least 38", latest)
	}
	foundExportJobs := false
	foundLegalHold := false
	foundMetricLabels := false
	foundMCPClient := false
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
		if migration.Version == 37 && strings.Contains(migration.Source, "mcp_client_configs") {
			foundMCPClient = true
		}
		if migration.Version == 38 && strings.Contains(migration.Source, "mcpexport") {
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
	if !foundMCPClient {
		t.Fatal("the 0037 MCP client configuration migration is not in the embedded history")
	}
	if !foundMCPExport {
		t.Fatal("the 0038 MCP export preauthorization migration is not in the embedded history")
	}
}

// TestMigrationHistoryIsContiguousThrough0039 proves the #38 Skill migration is present after the
// #48 MCP export preauthorization migration and that the sequence has no gap.
func TestMigrationHistoryIsContiguousThrough0039(t *testing.T) {
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load embedded migrations: %v", err)
	}
	migrations := set.Migrations()
	if latest := set.Latest(); latest < 39 {
		t.Fatalf("latest migration version = %d, want at least 39", latest)
	}
	found := false
	for _, migration := range migrations {
		if migration.Version == 39 && strings.Contains(migration.Source, "skills") {
			found = true
		}
	}
	if !found {
		t.Fatal("the 0039 Skill migration is not in the embedded history")
	}
}
