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

func TestTaskReconciliationIdempotencyMigration0044(t *testing.T) {
	t.Parallel()
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	migration, ok := full.Lookup(44)
	if !ok {
		t.Fatal("migration 0044 is missing")
	}
	if !strings.Contains(migration.Source, "migrations/tasks/") ||
		!strings.Contains(migration.Statements, "ALTER TABLE task_reconciliations ADD COLUMN idempotency_key") ||
		!strings.Contains(migration.Statements, "CHECK (length(idempotency_key) <= 128)") ||
		!strings.Contains(migration.Statements, "CREATE UNIQUE INDEX task_reconciliations_idempotency_idx") ||
		!strings.Contains(migration.Statements, "WHERE idempotency_key <> ''") {
		t.Fatalf("0044 statements do not declare the bounded per-task idempotency index:\n%s", migration.Statements)
	}
	preFiles := fstest.MapFS{}
	for _, item := range full.Migrations() {
		if item.Version > 43 {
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
		t.Fatalf("apply through 0043: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("upgrade through 0044: %v", err)
	}
	applied, _, err := store.SchemaVersion(ctx)
	if err != nil || applied < 44 {
		t.Fatalf("schema version = %d err=%v, want at least 44", applied, err)
	}
	var columns []string
	rows, err := store.Database().Reader().QueryContext(ctx, `PRAGMA table_info(task_reconciliations)`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var cid int
		var name, columnType string
		var notNull, pk int
		var defaultValue any
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, name)
	}
	_ = rows.Close()
	if !strings.Contains(strings.Join(columns, ","), "idempotency_key") {
		t.Fatalf("task_reconciliations columns = %v", columns)
	}
	var triggerCount int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'task_reconciliations' AND name IN ('task_reconciliations_no_update', 'task_reconciliations_no_delete')`).Scan(&triggerCount); err != nil || triggerCount != 2 {
		t.Fatalf("append-only triggers = %d err=%v, want 2", triggerCount, err)
	}
	var indexSQL string
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'task_reconciliations_idempotency_idx'`).Scan(&indexSQL); err != nil ||
		!strings.Contains(indexSQL, "UNIQUE") || !strings.Contains(indexSQL, "WHERE idempotency_key <> ''") {
		t.Fatalf("idempotency index = %q err=%v", indexSQL, err)
	}
}
