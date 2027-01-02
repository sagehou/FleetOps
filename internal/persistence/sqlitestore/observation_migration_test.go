package sqlitestore_test

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestUnknownObservationMigration0045(t *testing.T) {
	t.Parallel()
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	migration, ok := full.Lookup(45)
	if !ok {
		t.Fatal("migration 0045 is missing")
	}
	if migration.Name != "unknown_observations" || !strings.Contains(migration.Source, "migrations/tasks/") ||
		!strings.Contains(migration.Statements, "CREATE TABLE unknown_observations") ||
		!strings.Contains(migration.Statements, "unknown_observations_terminal_immutable") ||
		!strings.Contains(migration.Statements, "'systemd_unit_state', 'docker_container_state'") {
		t.Fatalf("0045 statements do not declare the observation ledger:\n%s", migration.Statements)
	}
	preFiles := fstest.MapFS{}
	for _, item := range full.Migrations() {
		if item.Version > 44 {
			continue
		}
		preFiles[fmt.Sprintf("pre/%04d_%s.sql", item.Version, item.Name)] = &fstest.MapFile{Data: []byte(item.Statements)}
	}
	preSet, err := migrate.Load(preFiles, "pre")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(dir, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if _, err := preSet.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply through 0044: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("upgrade through 0045: %v", err)
	}
	applied, _, err := store.SchemaVersion(ctx)
	if err != nil || applied < 45 {
		t.Fatalf("schema version = %d err=%v, want at least 45", applied, err)
	}
	var tableCount, triggerCount, indexCount int
	reader := store.Database().Reader()
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'unknown_observations'`).Scan(&tableCount); err != nil || tableCount != 1 {
		t.Fatalf("unknown_observations table count = %d err=%v", tableCount, err)
	}
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'unknown_observations_terminal_immutable'`).Scan(&triggerCount); err != nil || triggerCount != 1 {
		t.Fatalf("immutable trigger count = %d err=%v", triggerCount, err)
	}
	if err := reader.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('unknown_observations_task_idx', 'unknown_observations_claim_idx', 'unknown_observations_expiry_idx')`).Scan(&indexCount); err != nil || indexCount != 3 {
		t.Fatalf("observation indexes = %d err=%v, want 3", indexCount, err)
	}
}
