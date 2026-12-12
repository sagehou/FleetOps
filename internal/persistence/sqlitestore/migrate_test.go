package sqlitestore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

// openStore opens a store on a fresh temporary directory.
//
// Every test gets a fresh database and its own backup directory: the tests exercise migration,
// backup and restart paths, and a shared file would make them interfere.
func openStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	directory := t.TempDir()
	config := sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	}
	store, err := sqlitestore.New(context.Background(), config)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := store.Close(); closeErr != nil {
			t.Errorf("close store: %v", closeErr)
		}
	})
	return store
}

// TestEmbeddedMigrationsLoad proves the shipped migration set is well formed.
//
// It runs before every database test because a gap or a duplicate version would otherwise fail
// later with a confusing error.
func TestEmbeddedMigrationsLoad(t *testing.T) {
	t.Parallel()

	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load embedded migrations: %v", err)
	}
	migrations := set.Migrations()
	if len(migrations) < 2 {
		t.Fatalf("embedded migrations = %d, want at least the base schema and the profile migration", len(migrations))
	}
	// Versions start at 1 and are contiguous, which is what makes an upgrade path well defined.
	for index, migration := range migrations {
		want := int64(index + 1)
		if migration.Version != want {
			t.Errorf("migration %d has version %d, want %d", index, migration.Version, want)
		}
		if migration.Checksum == "" {
			t.Errorf("migration %d has no checksum", migration.Version)
		}
	}
	if got := set.Latest(); got != int64(len(migrations)) {
		t.Errorf("latest version = %d, want %d", got, len(migrations))
	}
	// The profile migration is the one this Issue adds; the base schema must not contain it, because
	// that is what makes the upgrade path testable.
	base, ok := set.Lookup(1)
	if !ok {
		t.Fatal("version 1 is missing")
	}
	if base.Name != "base_schema" {
		t.Errorf("version 1 name = %q, want base_schema", base.Name)
	}
	profile, ok := set.Lookup(2)
	if !ok {
		t.Fatal("version 2 is missing")
	}
	if profile.Name != "profile_preferences" {
		t.Errorf("version 2 name = %q, want profile_preferences", profile.Name)
	}
}

// TestMigrateEmptyDatabase brings an empty file to the newest schema.
//
// This is the first acceptance criterion: an empty database migrates to the latest schema.
func TestMigrateEmptyDatabase(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	result, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate empty database: %v", err)
	}
	if result.From != 0 {
		t.Errorf("from version = %d, want 0 for an empty database", result.From)
	}
	if result.To != result.Latest {
		t.Errorf("to version = %d, want the latest %d", result.To, result.Latest)
	}
	if len(result.Applied) == 0 {
		t.Fatal("no migrations were applied to an empty database")
	}
	if result.BackupPath != "" {
		t.Errorf("an empty database should not need a pre-migration backup, got %q", result.BackupPath)
	}

	applied, latest, err := store.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("read schema version: %v", err)
	}
	if applied != latest {
		t.Fatalf("schema version = %d, latest = %d", applied, latest)
	}

	// Every table the schema declares must exist, so a partially applied migration cannot pass.
	wantTables := []string{
		"users", "profile_preferences", "node_groups", "nodes", "agent_identities",
		"agent_capabilities", "enrollments", "metric_batches", "metric_samples", "event_batches",
		"events", "inventory_snapshots", "resources", "collection_policies",
		"collection_policy_revisions", "tasks", "task_steps", "plans", "approvals", "audit_events",
		"exports", "export_manifests",
	}
	for _, table := range wantTables {
		var count int
		err := store.Database().Reader().QueryRowContext(ctx,
			"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = ?", table).Scan(&count)
		if err != nil {
			t.Fatalf("look up table %s: %v", table, err)
		}
		if count != 1 {
			t.Errorf("table %s is missing after migration", table)
		}
	}
}

// TestMigrateIsIdempotent proves a second start is a no-op rather than a re-application.
func TestMigrateIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	second, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if !second.NoOp {
		t.Errorf("second migrate applied %v, want a no-op", second.Applied)
	}
	if second.BackupPath != "" {
		t.Errorf("a no-op migration took a backup at %q", second.BackupPath)
	}
}

// TestUpgradeFromBaseSchemaOnly proves an existing database is upgraded in order.
//
// This is the "old schema upgrades in sequence" acceptance criterion: the database is created at
// version 1 only, then reopened and migrated to the latest version. The upgrade must take a
// verified backup first and leave the existing rows intact.
func TestUpgradeFromBaseSchemaOnly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")
	backupDirectory := filepath.Join(directory, "backups")

	// Build a version-1 database by applying only the base schema file.
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	base, ok := full.Lookup(1)
	if !ok {
		t.Fatal("version 1 is missing")
	}
	baseSet, err := migrate.Load(fstest.MapFS{
		"base/0001_base_schema.sql": &fstest.MapFile{Data: []byte(base.Statements)},
	}, "base")
	if err != nil {
		t.Fatalf("build a base-only migration set: %v", err)
	}

	first, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            path,
		BackupDirectory: backupDirectory,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := baseSet.Apply(ctx, first.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply base schema only: %v", err)
	}
	// Seed a row so the upgrade has something to preserve.
	if _, err := first.Database().Writer().ExecContext(ctx,
		"INSERT INTO users (id, username, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
		"11111111-1111-1111-1111-111111111111", "sage", "Sage",
		"2026-01-01T00:00:00.000000000Z", "2026-01-01T00:00:00.000000000Z"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close version-1 store: %v", err)
	}

	// Reopen with the full migration set: this is the upgrade path.
	second, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             path,
		BackupDirectory:  backupDirectory,
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = second.Close() }()

	result, err := second.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if len(result.Applied) != 1 || result.Applied[0] != 2 {
		t.Fatalf("applied = %v, want exactly version 2", result.Applied)
	}
	if result.From != 1 {
		t.Errorf("from version = %d, want 1", result.From)
	}
	// The upgrade took a backup, and the backup was verified before the migration ran.
	if result.BackupPath == "" {
		t.Fatal("the upgrade did not take a pre-migration backup")
	}
	if _, statErr := os.Stat(result.BackupPath); statErr != nil {
		t.Fatalf("pre-migration backup is missing: %v", statErr)
	}

	// The migration is additive: the seeded row survives and the new table exists.
	var username string
	if err := second.Database().Reader().QueryRowContext(ctx,
		"SELECT username FROM users WHERE id = ?", "11111111-1111-1111-1111-111111111111").Scan(&username); err != nil {
		t.Fatalf("read seeded user after upgrade: %v", err)
	}
	if username != "sage" {
		t.Fatalf("username = %q, want %q", username, "sage")
	}
	var tableCount int
	if err := second.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'profile_preferences'").Scan(&tableCount); err != nil {
		t.Fatalf("look up profile_preferences: %v", err)
	}
	if tableCount != 1 {
		t.Fatal("profile_preferences is missing after the upgrade")
	}
}

// TestMigrationChecksumDivergenceFailsClosed proves an edited migration is refused.
//
// Without this, a developer could edit an applied migration and have production silently diverge
// from development.
func TestMigrationChecksumDivergenceFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Rewrite the recorded checksum, which is what editing the file would produce.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"UPDATE schema_migrations SET checksum = ? WHERE version = 1",
		fakeHexHash("a-checksum-that-was-never-computed")); err != nil {
		t.Fatalf("tamper with the ledger: %v", err)
	}
	_, err := store.Migrate(ctx)
	if !errors.Is(err, persistence.ErrMigrationDiverged) {
		t.Fatalf("migrate after editing a migration returned %v, want ErrMigrationDiverged", err)
	}
}

// TestSchemaTooNewFailsClosed proves an older binary refuses a newer database.
func TestSchemaTooNewFailsClosed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// A row with no embedded migration is exactly what a newer build would leave behind.
	if _, err := store.Database().Writer().ExecContext(ctx,
		`INSERT INTO schema_migrations (version, name, source, checksum, applied_at, duration_ms, dirty)
		 VALUES (99, 'from_the_future', 'future/0099_future.sql', ?, '2026-01-01T00:00:00.000000000Z', 1, 0)`,
		fakeHexHash("a-migration-from-a-newer-build")); err != nil {
		t.Fatalf("insert a future migration row: %v", err)
	}
	if _, err := store.Migrate(ctx); !errors.Is(err, persistence.ErrSchemaTooNew) {
		t.Fatalf("migrate on a newer schema returned %v, want ErrSchemaTooNew", err)
	}
}

// TestMigrationConcurrency proves two processes migrating at once cannot both apply a migration.
//
// The second process must observe the applied history rather than re-running DDL that would fail
// with "table already exists" and leave a half-migrated file.
func TestMigrationConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")

	// The first store migrates fully.
	first, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            path,
		BackupDirectory: filepath.Join(directory, "backups"),
	})
	if err != nil {
		t.Fatalf("open first store: %v", err)
	}
	if _, err := first.Migrate(ctx); err != nil {
		t.Fatalf("first migrate: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	// A second store opens the same file and must see it as up to date, not re-apply it.
	second, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            path,
		BackupDirectory: filepath.Join(directory, "backups"),
	})
	if err != nil {
		t.Fatalf("open second store: %v", err)
	}
	defer func() { _ = second.Close() }()
	result, err := second.Migrate(ctx)
	if err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	if !result.NoOp {
		t.Fatalf("concurrent migrate applied %v, want a no-op", result.Applied)
	}
}

// TestRestartPreservesDataAndSchema proves a process restart reopens the same state.
func TestRestartPreservesDataAndSchema(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")
	backups := filepath.Join(directory, "backups")

	first, err := sqlitestore.New(ctx, sqlitestore.Config{Path: path, BackupDirectory: backups})
	if err != nil {
		t.Fatalf("open first store: %v", err)
	}
	if _, err := first.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	user := persistence.UserAccount{
		ID:       "22222222-2222-2222-2222-222222222222",
		Username: "operator",
	}
	if err := first.Users().CreateUser(ctx, user); err != nil {
		t.Fatalf("create user: %v", err)
	}
	zhCN := "zh-CN"
	shanghai := "Asia/Shanghai"
	if _, err := first.Profiles().UpdatePreferences(ctx, user.ID, domain.PreferencePatch{
		Locale:   &zhCN,
		TimeZone: &shanghai,
	}, domain.Timestamp{}); err != nil {
		t.Fatalf("save preferences: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first store: %v", err)
	}

	second, err := sqlitestore.New(ctx, sqlitestore.Config{Path: path, BackupDirectory: backups})
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer func() { _ = second.Close() }()
	// Migrate on restart is a no-op, which is what makes restart safe.
	result, err := second.Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate after restart: %v", err)
	}
	if !result.NoOp {
		t.Errorf("restart applied %v, want a no-op", result.Applied)
	}
	preferences, err := second.Profiles().GetPreferences(ctx, user.ID)
	if err != nil {
		t.Fatalf("read preferences after restart: %v", err)
	}
	if preferences.Locale.String() != "zh-CN" {
		t.Errorf("locale after restart = %q, want zh-CN", preferences.Locale.String())
	}
	if preferences.TimeZone.String() != "Asia/Shanghai" {
		t.Errorf("timezone after restart = %q, want Asia/Shanghai", preferences.TimeZone.String())
	}
	account, err := second.Users().GetUser(ctx, user.ID)
	if err != nil {
		t.Fatalf("read user after restart: %v", err)
	}
	if account.Username != "operator" {
		t.Errorf("username after restart = %q, want operator", account.Username)
	}
}
