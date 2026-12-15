package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// TestOldFixtureMigratesToTheCurrentSchema proves the release migration check exercises the real
// path: an old ledger, a verified pre-migration backup and the current embedded migrations.
func TestOldFixtureMigratesToTheCurrentSchema(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}

	dir := t.TempDir()
	fixture := filepath.Join(dir, "fleetops.db")
	built, err := build(context.Background(), root, fixture, 34)
	if err != nil {
		t.Fatalf("build old fixture: %v", err)
	}
	if built.SchemaVersion != 34 || built.Migrations != 34 {
		t.Fatalf("fixture = %+v, want schema 34 with 34 migrations", built)
	}

	backupDir := filepath.Join(dir, "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		t.Fatalf("create backup directory: %v", err)
	}
	store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
		Path:             fixture,
		BackupDirectory:  backupDir,
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	defer func() { _ = store.Close() }()

	migrated, err := store.Migrate(context.Background())
	if err != nil {
		t.Fatalf("migrate fixture: %v", err)
	}
	if migrated.From != 34 {
		t.Fatalf("migration started at %d, want 34", migrated.From)
	}
	if migrated.To != migrated.Latest || migrated.NoOp {
		t.Fatalf("migration = %+v, want a real migration to the latest schema", migrated)
	}
	if migrated.Latest < 39 {
		t.Fatalf("current schema is %d, older than the 0039 baseline this gate must migrate to", migrated.Latest)
	}
	if migrated.BackupPath == "" {
		t.Fatal("a non-empty old database must be snapshotted before migration")
	}
	if _, err := os.Stat(migrated.BackupPath); err != nil {
		t.Fatalf("pre-migration backup %s: %v", migrated.BackupPath, err)
	}
	applied, latest, err := store.SchemaVersion(context.Background())
	if err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if applied != latest || applied != migrated.To {
		t.Fatalf("schema after migration = %d/%d, want %d", applied, latest, migrated.To)
	}
}
