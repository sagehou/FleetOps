package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

var (
	migratedTemplateOnce sync.Once
	migratedTemplatePath string
	migratedTemplateDir  string
	migratedTemplateErr  error
)

// TestMain removes the process-wide migrated template after the package's tests finish.
func TestMain(m *testing.M) {
	code := m.Run()
	if migratedTemplateDir != "" {
		_ = os.RemoveAll(migratedTemplateDir)
	}
	os.Exit(code)
}

// migratedTemplatePathForTest builds one fully migrated database for this test binary.
//
// Every test opens its own copy on a fresh temporary directory, so the tests remain isolated.
// Without the template each of roughly a hundred tests repeats all 36 migrations, and every
// migration commits in its own FULL-synchronous transaction; that schema rebuild dominates the
// package runtime. Dedicated migration tests below still start from an empty database with
// openEmptyStore, so the real upgrade paths remain covered.
func migratedTemplatePathForTest(t *testing.T) string {
	t.Helper()
	migratedTemplateOnce.Do(func() {
		directory, err := os.MkdirTemp("", "fleetops-sqlitestore-template-")
		if err != nil {
			migratedTemplateErr = fmt.Errorf("create migrated template directory: %w", err)
			return
		}
		migratedTemplateDir = directory
		path := filepath.Join(directory, "controlplane.sqlite")
		store, err := sqlitestore.New(context.Background(), sqlitestore.Config{
			Path:             path,
			BackupDirectory:  filepath.Join(directory, "backups"),
			RestoreWorkspace: filepath.Join(directory, "restore"),
		})
		if err != nil {
			migratedTemplateErr = fmt.Errorf("open migrated template: %w", err)
			return
		}
		if _, err := store.Migrate(context.Background()); err != nil {
			_ = store.Close()
			migratedTemplateErr = fmt.Errorf("migrate template: %w", err)
			return
		}
		if err := store.Close(); err != nil {
			migratedTemplateErr = fmt.Errorf("close migrated template: %w", err)
			return
		}
		migratedTemplatePath = path
	})
	if migratedTemplateErr != nil {
		t.Fatalf("%v", migratedTemplateErr)
	}
	return migratedTemplatePath
}

// openStore opens an isolated database already at the latest schema by copying the shared
// migrated template into the test's own temporary directory. Tests that need to exercise the
// migration path itself use openEmptyStore instead.
func openStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	directory := t.TempDir()
	config := storeConfig(directory)
	if err := os.MkdirAll(filepath.Dir(config.Path), 0o700); err != nil {
		t.Fatalf("create data directory: %v", err)
	}
	source, err := os.Open(migratedTemplatePathForTest(t))
	if err != nil {
		t.Fatalf("open migrated template: %v", err)
	}
	defer func() { _ = source.Close() }()
	target, err := os.OpenFile(config.Path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		t.Fatalf("create test database: %v", err)
	}
	if _, err := io.Copy(target, source); err != nil {
		_ = target.Close()
		t.Fatalf("copy migrated template: %v", err)
	}
	if err := target.Close(); err != nil {
		t.Fatalf("close test database copy: %v", err)
	}
	return openStoreWithConfig(t, config)
}

// openEmptyStore opens a store on a fresh temporary directory with no schema applied.
func openEmptyStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	return openStoreWithConfig(t, storeConfig(t.TempDir()))
}

// storeConfig builds the standard test configuration for one temporary directory.
func storeConfig(directory string) sqlitestore.Config {
	return sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	}
}

// openStoreWithConfig opens one store and registers its cleanup.
func openStoreWithConfig(t *testing.T, config sqlitestore.Config) *sqlitestore.Store {
	t.Helper()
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

// pendingVersionsAfterBase lists every version a version-1 database must apply.
//
// It is derived from the embedded set instead of hard-coded: a feature migration is additive, and
// a test that names the current latest turns every legitimate append into a false failure.
func pendingVersionsAfterBase(t *testing.T) []int64 {
	t.Helper()
	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	versions := make([]int64, 0, set.Latest()-1)
	for version := int64(2); version <= set.Latest(); version++ {
		versions = append(versions, version)
	}
	return versions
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
	store := openEmptyStore(t)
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
		"exports", "export_manifests", "export_scope_nodes", "export_attempts",
		"export_cleanup_queue", "export_downloads",
		"rbac_custom_roles", "rbac_custom_role_permissions", "rbac_user_role_bindings",
		"rbac_agent_permission_grants", "rbac_agent_grant_state", "rbac_agent_scope_grants",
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

// TestWatchtowerMigrationPreservesDeliveredNotificationsAndAttempts proves the 0026 upgrade on a
// database that already delivered a notification.
//
// `notifications` is referenced by `notification_attempts` with `ON DELETE RESTRICT`, which SQLite
// enforces immediately; a parent-only rebuild would fail on any real deployment that has written an
// attempt. The fixture therefore stops at 0025 (the Healthchecks migration), seeds one delivered
// queue row and its attempt, then upgrades through 0026. The attempt must survive, and the rebuilt
// child must still point at the final `notifications` table.
func TestWatchtowerMigrationPreservesDeliveredNotificationsAndAttempts(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	preFiles := fstest.MapFS{}
	for _, migration := range full.Migrations() {
		if migration.Version > 25 {
			continue
		}
		preFiles[fmt.Sprintf("pre/%04d_pre.sql", migration.Version)] = &fstest.MapFile{
			Data: []byte(migration.Statements),
		}
	}
	preSet, err := migrate.Load(preFiles, "pre")
	if err != nil {
		t.Fatalf("build pre-0026 set: %v", err)
	}

	directory := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "controlplane.sqlite"),
		BackupDirectory:  filepath.Join(directory, "backups"),
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()
	if _, err := preSet.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply pre-0026 set: %v", err)
	}

	const (
		nodeID         = domain.NodeID("26262626-2626-4262-8262-262626262626")
		notificationID = "notification-before-0026"
		attemptAt      = "2026-01-01T00:00:01.000000000Z"
		createdAt      = "2026-01-01T00:00:00.000000000Z"
	)
	node, err := domain.NewNode(nodeID, "migration-host", time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("build node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}

	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO notifications (
	id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id, locale, title,
	message, state, attempts, next_attempt_at, created_at, updated_at, delivered_at,
	last_error_code, last_error, terminal_reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		notificationID, "config.drift_detected|node|resource", "alert", nodeID,
		"resource-before-0026", "config.drift_detected", "warning", "event-before-0026", "en-US",
		"Configuration drift detected", "A resource drifted from its desired state.",
		"delivered", 1, nil, createdAt, createdAt, createdAt, "", "", ""); err != nil {
		t.Fatalf("seed delivered notification: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO notification_attempts (
	notification_id, attempt, attempted_at, outcome, status_code, error_code, latency_ms
) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		notificationID, 1, attemptAt, "delivered", 204, "", 12); err != nil {
		t.Fatalf("seed notification attempt: %v", err)
	}

	var before int
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM notification_attempts WHERE notification_id = ?", notificationID).Scan(&before); err != nil {
		t.Fatalf("count attempts before upgrade: %v", err)
	}
	if before != 1 {
		t.Fatalf("attempts before upgrade = %d, want 1", before)
	}

	result, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade through 0026: %v", err)
	}
	applied := false
	for _, version := range result.Applied {
		if version == 26 {
			applied = true
		}
	}
	if !applied {
		t.Fatalf("applied = %v, want 0026", result.Applied)
	}

	var after int
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM notification_attempts WHERE notification_id = ?", notificationID).Scan(&after); err != nil {
		t.Fatalf("count attempts after upgrade: %v", err)
	}
	if after != before {
		t.Errorf("attempts after upgrade = %d, want %d", after, before)
	}
	var title, outcome string
	if err := store.Database().Reader().QueryRowContext(ctx, `
SELECT n.title, a.outcome
FROM notifications n JOIN notification_attempts a ON a.notification_id = n.id
WHERE n.id = ? AND a.attempt = 1`, notificationID).Scan(&title, &outcome); err != nil {
		t.Fatalf("read preserved notification and attempt: %v", err)
	}
	if title != "Configuration drift detected" || outcome != "delivered" {
		t.Errorf("preserved pair = (%q, %q), want the delivered fixture", title, outcome)
	}

	rows, err := store.Database().Reader().QueryContext(ctx, "PRAGMA foreign_key_list(notification_attempts)")
	if err != nil {
		t.Fatalf("read notification_attempts foreign keys: %v", err)
	}
	defer func() { _ = rows.Close() }()
	found := false
	for rows.Next() {
		var id, sequence int
		var table, from, to, onUpdate, onDelete, match string
		if err := rows.Scan(&id, &sequence, &table, &from, &to, &onUpdate, &onDelete, &match); err != nil {
			t.Fatalf("scan notification_attempts foreign key: %v", err)
		}
		if table == "notifications" && from == "notification_id" {
			found = true
			if onDelete != "RESTRICT" || onUpdate != "RESTRICT" {
				t.Errorf("attempt foreign key actions = (%s, %s), want RESTRICT/RESTRICT", onDelete, onUpdate)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate notification_attempts foreign keys: %v", err)
	}
	if !found {
		t.Fatal("notification_attempts foreign key does not target notifications")
	}

	// The extended CHECK accepts a watchtower alert type; the historical attempt count is unchanged.
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO notifications (
	id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id, locale, title,
	message, state, attempts, next_attempt_at, created_at, updated_at, delivered_at,
	last_error_code, last_error, terminal_reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		"notification-after-0026", "watchtower.update_failed|node|resource", "alert", nodeID,
		"resource-after-0026", "watchtower.update_failed", "error", "event-after-0026", "en-US",
		"Watchtower update failed", "The updated container is unhealthy.",
		"pending", 0, attemptAt, createdAt, createdAt, nil, "", "", ""); err != nil {
		t.Fatalf("store watchtower notification after upgrade: %v", err)
	}
	var attemptsAfterNewType int
	if err := store.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM notification_attempts WHERE notification_id = ?", notificationID).Scan(&attemptsAfterNewType); err != nil {
		t.Fatalf("count attempts after new-type insert: %v", err)
	}
	if attemptsAfterNewType != before {
		t.Errorf("attempts after new-type insert = %d, want %d", attemptsAfterNewType, before)
	}
}

// TestMigrateIsIdempotent proves a second start is a no-op rather than a re-application.
func TestMigrateIsIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openEmptyStore(t)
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
	want := pendingVersionsAfterBase(t)
	if len(result.Applied) != len(want) {
		t.Fatalf("applied = %v, want every pending version %v", result.Applied, want)
	}
	for index, version := range want {
		if result.Applied[index] != version {
			t.Fatalf("applied = %v, want every pending version %v", result.Applied, want)
		}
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
	store := openEmptyStore(t)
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
	store := openEmptyStore(t)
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

// TestMigrationConcurrency proves several processes migrating at once apply each version once.
//
// The racers are independent stores, each with its own connection pools, opened against the same
// file in the same instant. Nothing but SQLite's write lock and the shared ledger serialises them,
// so a version applied twice, or a ledger with duplicate rows, shows up here.
func TestMigrationConcurrency(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")

	const racers = 6
	type outcome struct {
		applied []int64
		err     error
	}
	stores := make([]*sqlitestore.Store, 0, racers)
	for index := 0; index < racers; index++ {
		store, err := sqlitestore.New(ctx, sqlitestore.Config{
			Path:            path,
			BackupDirectory: filepath.Join(directory, "backups"),
			// A two-second busy window is enough for a loser to wait for the winner and then observe
			// the result, and short enough that a genuine deadlock fails the test instead of hanging it.
			Settings:     sqliteconn.Settings{BusyTimeout: 2 * time.Second},
			BusyAttempts: 5,
		})
		if err != nil {
			t.Fatalf("open store %d: %v", index, err)
		}
		stores = append(stores, store)
	}
	t.Cleanup(func() {
		for _, store := range stores {
			if err := store.Close(); err != nil {
				t.Errorf("close store: %v", err)
			}
		}
	})

	start := make(chan struct{})
	outcomes := make(chan outcome, racers)
	var wait sync.WaitGroup
	for _, store := range stores {
		wait.Add(1)
		go func(store *sqlitestore.Store) {
			defer wait.Done()
			<-start
			result, err := store.Migrate(ctx)
			outcomes <- outcome{applied: result.Applied, err: err}
		}(store)
	}
	close(start)
	wait.Wait()
	close(outcomes)

	appliedCount := make(map[int64]int)
	var succeeded, busy int
	for result := range outcomes {
		// A run that loses the lock after committing a prefix still owns those committed
		// versions. Count them before classifying the outcome; otherwise a later racer that
		// observes the prefix already applied would make the evidence disappear.
		for _, version := range result.applied {
			appliedCount[version]++
		}
		if result.err != nil {
			// Losing the lock is a legitimate outcome, but it must be reported as contention rather
			// than swallowed, and it must not leave anything behind.
			if !errors.Is(result.err, persistence.ErrBusy) {
				t.Fatalf("concurrent migrate failed with %v, want ErrBusy or success", result.err)
			}
			busy++
			continue
		}
		succeeded++
	}
	if succeeded == 0 {
		t.Fatalf("no racer migrated: %d reported busy", busy)
	}

	set, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	for _, migration := range set.Migrations() {
		if got := appliedCount[migration.Version]; got != 1 {
			t.Errorf("version %d was reported applied %d times, want exactly once", migration.Version, got)
		}
	}

	// The file itself is the authority: every migration once, a consistent ledger, an intact database.
	verifier, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            path,
		BackupDirectory: filepath.Join(directory, "backups"),
	})
	if err != nil {
		t.Fatalf("reopen after the race: %v", err)
	}
	defer func() { _ = verifier.Close() }()
	applied, latest, err := verifier.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("read schema version after the race: %v", err)
	}
	if applied != latest {
		t.Fatalf("schema version after the race = %d, want %d", applied, latest)
	}
	var ledgerRows int
	if err := verifier.Database().Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM schema_migrations").Scan(&ledgerRows); err != nil {
		t.Fatalf("count ledger rows: %v", err)
	}
	if int64(ledgerRows) != latest {
		t.Fatalf("ledger has %d rows for %d migrations: a version was recorded twice", ledgerRows, latest)
	}
	if err := verifier.Database().IntegrityCheck(ctx); err != nil {
		t.Fatalf("integrity check after the race: %v", err)
	}
	if result, err := verifier.Migrate(ctx); err != nil {
		t.Fatalf("migrate after the race: %v", err)
	} else if !result.NoOp {
		t.Fatalf("a further migrate applied %v, so the race left work behind", result.Applied)
	}
}

// TestMigrationIsPreemptedByAnotherWriter proves a migration that loses the write lock leaves the
// database exactly where it was.
//
// This is the mid-migration preemption case: another process holds the write lock while this one
// tries to upgrade. The failure must be reported as contention, the ledger must not gain a row, and
// the pending migration's table must not exist - a partially applied migration is the one state that
// would need manual repair.
func TestMigrationIsPreemptedByAnotherWriter(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")
	backups := filepath.Join(directory, "backups")

	// Start at version 1 so there is real work to preempt.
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
	seed, err := sqlitestore.New(ctx, sqlitestore.Config{Path: path, BackupDirectory: backups})
	if err != nil {
		t.Fatalf("open seed store: %v", err)
	}
	if _, err := baseSet.Apply(ctx, seed.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply base schema only: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close seed store: %v", err)
	}

	// A held write lock, exactly as another process would hold it during its own migration.
	holder, err := sqliteconn.Open(ctx, sqliteconn.Config{Path: path})
	if err != nil {
		t.Fatalf("open holder: %v", err)
	}
	defer func() { _ = holder.Close() }()
	if _, err := holder.Writer().ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("take the write lock: %v", err)
	}

	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            path,
		BackupDirectory: backups,
		// Short busy window: the point is the refusal, not how long it waits.
		Settings:     sqliteconn.Settings{BusyTimeout: 50 * time.Millisecond},
		BusyAttempts: 2,
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer func() { _ = store.Close() }()

	if _, err := store.Migrate(ctx); err == nil {
		t.Fatal("a migration succeeded while another writer held the lock")
	} else if !errors.Is(err, persistence.ErrBusy) && !errors.Is(err, persistence.ErrMigrationFailed) {
		t.Fatalf("preempted migration returned %v, want ErrBusy or ErrMigrationFailed", err)
	}

	// Nothing may be half-applied while the lock is still held. The ledger is read through the
	// holder's reader rather than through the store: SchemaVersion needs the write lock to create its
	// ledger table if absent, and asking for it here would just reproduce the preemption.
	var applied int64
	if err := holder.Reader().QueryRowContext(ctx,
		"SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&applied); err != nil {
		t.Fatalf("read the applied version after a preempted migration: %v", err)
	}
	if applied != 1 {
		t.Errorf("schema version after a preempted migration = %d, want 1", applied)
	}
	var profileTable int
	if err := holder.Reader().QueryRowContext(ctx,
		"SELECT count(*) FROM sqlite_schema WHERE type = 'table' AND name = 'profile_preferences'").
		Scan(&profileTable); err != nil {
		t.Fatalf("look for the pending table: %v", err)
	}
	if profileTable != 0 {
		t.Error("the pending migration's table exists after a preempted migration")
	}

	// Once the other writer goes away the same store completes the upgrade.
	if _, err := holder.Writer().ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatalf("release the write lock: %v", err)
	}
	result, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("migrate after the lock was released: %v", err)
	}
	want := pendingVersionsAfterBase(t)
	if len(result.Applied) != len(want) {
		t.Fatalf("applied after release = %v, want every pending version %v", result.Applied, want)
	}
	for index, version := range want {
		if result.Applied[index] != version {
			t.Fatalf("applied after release = %v, want every pending version %v", result.Applied, want)
		}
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
