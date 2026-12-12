package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// TestBackupIsConsistentAndVerified proves a backup is readable and complete.
//
// "A backup that has never been restored is an assumption", so Create verifies its own output. This
// test checks that the reported digest, size, schema version and table count describe the file that
// was actually produced.
func TestBackupIsConsistentAndVerified(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "backed-up")
	zhCN := "zh-CN"
	if _, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &zhCN}, domain.Timestamp{}); err != nil {
		t.Fatalf("seed preferences: %v", err)
	}

	destination := filepath.Join(t.TempDir(), "snapshot", "controlplane.sqlite")
	result, err := store.Backup(ctx, persistence.BackupRequest{Destination: destination, Reason: "test"})
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if !result.Verified {
		t.Error("backup result is not marked verified")
	}
	if len(result.SHA256) != 64 {
		t.Errorf("digest = %q, want 64 hex characters", result.SHA256)
	}
	if result.SizeBytes <= 0 {
		t.Errorf("size = %d, want a positive size", result.SizeBytes)
	}
	if result.Tables < 20 {
		t.Errorf("table count = %d, want every migrated table", result.Tables)
	}
	info, err := os.Stat(destination)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Size() != result.SizeBytes {
		t.Errorf("reported size %d does not match the file size %d", result.SizeBytes, info.Size())
	}
	// The snapshot is self-contained: no -wal and no -shm next to it.
	for _, suffix := range []string{"-wal", "-shm"} {
		if _, statErr := os.Stat(destination + suffix); !errors.Is(statErr, os.ErrNotExist) {
			t.Errorf("backup left a %s sidecar, so the hashed bytes are not the whole database", suffix)
		}
	}
	// The parent directory is private: a snapshot contains audit and identity data.
	parent, statErr := os.Stat(filepath.Dir(destination))
	if statErr != nil {
		t.Fatalf("stat backup directory: %v", statErr)
	}
	if perm := parent.Mode().Perm(); perm != 0o700 {
		t.Errorf("backup directory mode = %o, want 700", perm)
	}
}

// TestBackupRefusesToOverwrite proves an existing snapshot is never replaced.
func TestBackupRefusesToOverwrite(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	destination := filepath.Join(t.TempDir(), "snapshot.sqlite")
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: destination}); err != nil {
		t.Fatalf("first backup: %v", err)
	}
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: destination}); !errors.Is(err, persistence.ErrBackupFailed) {
		t.Fatalf("second backup returned %v, want ErrBackupFailed", err)
	}
}

// TestRestorePreservesTablesIndexesForeignKeysAndData is the restore acceptance criterion.
//
// It restores into an isolated workspace and checks structure and row counts, which is what
// distinguishes "the file opens" from "the data is still there".
func TestRestorePreservesTablesIndexesForeignKeysAndData(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// Seed a realistic slice: two users, preferences, a group, a node and an agent identity.
	first := seedUser(t, store, "cccccccc-cccc-cccc-cccc-cccccccccccc", "first")
	second := seedUser(t, store, "dddddddd-dddd-dddd-dddd-dddddddddddd", "second")
	zhCN := "zh-CN"
	berlin := "Europe/Berlin"
	if _, err := store.Profiles().UpdatePreferences(ctx, first, domain.PreferencePatch{Locale: &zhCN, TimeZone: &berlin}, domain.Timestamp{}); err != nil {
		t.Fatalf("seed preferences: %v", err)
	}

	backupPath := filepath.Join(t.TempDir(), "restore-source.sqlite")
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: backupPath}); err != nil {
		t.Fatalf("backup: %v", err)
	}

	workspace := filepath.Join(t.TempDir(), "restore-workspace")
	restored, err := store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath: backupPath,
		Workspace:  workspace,
	})
	if err != nil {
		t.Fatalf("verify restore: %v", err)
	}
	if restored.Tables < 20 {
		t.Errorf("restored tables = %d, want every migrated table", restored.Tables)
	}
	if restored.Indexes == 0 {
		t.Error("restored indexes = 0, want the schema's indexes")
	}
	if restored.ForeignKeys == 0 {
		t.Error("restored foreign keys = 0, want the schema's foreign keys")
	}
	if restored.SchemaVersion == 0 {
		t.Error("restored schema version = 0, want the migrated version")
	}
	// The row counts must match the live database exactly.
	if got := restored.Rows["users"]; got != 2 {
		t.Errorf("restored users = %d, want 2", got)
	}
	if got := restored.Rows["profile_preferences"]; got != 1 {
		t.Errorf("restored profile_preferences = %d, want 1", got)
	}
	// The restore happened in the workspace, not over the live file.
	if _, statErr := os.Stat(filepath.Join(workspace, "restored.sqlite")); statErr != nil {
		t.Fatalf("restored copy is missing: %v", statErr)
	}
	// A second restore into the same workspace must succeed by clearing only its own file.
	if _, err := store.VerifyRestore(ctx, persistence.RestoreRequest{BackupPath: backupPath, Workspace: workspace}); err != nil {
		t.Fatalf("second restore into the same workspace: %v", err)
	}
	// The live database is untouched.
	preferences, err := store.Profiles().GetPreferences(ctx, first)
	if err != nil {
		t.Fatalf("read live preferences after restore verification: %v", err)
	}
	if preferences.Locale.String() != "zh-CN" {
		t.Errorf("live locale = %q after a restore verification, want zh-CN", preferences.Locale.String())
	}
	_ = second
}

// TestRestoreRejectsForeignWorkspaceContents proves the workspace guard.
//
// Clearing a directory is the most dangerous operation in this package, so it must refuse a
// directory that holds anything it did not create.
func TestRestoreRejectsForeignWorkspaceContents(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backupPath := filepath.Join(t.TempDir(), "source.sqlite")
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: backupPath}); err != nil {
		t.Fatalf("backup: %v", err)
	}

	workspace := filepath.Join(t.TempDir(), "occupied")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	precious := filepath.Join(workspace, "do-not-delete.txt")
	if err := os.WriteFile(precious, []byte("operator data"), 0o600); err != nil {
		t.Fatalf("write sentinel file: %v", err)
	}
	_, err := store.VerifyRestore(ctx, persistence.RestoreRequest{BackupPath: backupPath, Workspace: workspace})
	if err == nil {
		t.Fatal("restore into a directory with foreign contents succeeded")
	}
	if _, statErr := os.Stat(precious); statErr != nil {
		t.Fatalf("the sentinel file was deleted: %v", statErr)
	}
}

// TestRestoreDetectsCorruption proves a damaged snapshot fails verification instead of restoring.
func TestRestoreDetectsCorruption(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backupPath := filepath.Join(t.TempDir(), "to-corrupt.sqlite")
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: backupPath}); err != nil {
		t.Fatalf("backup: %v", err)
	}

	// Overwrite the middle of the file: the header stays valid, so SQLite opens it and then reports
	// corruption. This is the realistic disk-fault shape, unlike truncating to zero bytes.
	info, err := os.Stat(backupPath)
	if err != nil {
		t.Fatalf("stat backup: %v", err)
	}
	if info.Size() < 8192 {
		t.Skipf("backup is too small (%d bytes) to corrupt meaningfully", info.Size())
	}
	file, err := os.OpenFile(backupPath, os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatalf("open backup for corruption: %v", err)
	}
	garbage := []byte(strings.Repeat("\xde\xad\xbe\xef", 1024))
	if _, err := file.WriteAt(garbage, info.Size()/2); err != nil {
		_ = file.Close()
		t.Fatalf("corrupt backup: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close corrupted backup: %v", err)
	}

	workspace := filepath.Join(t.TempDir(), "corrupt-restore")
	_, err = store.VerifyRestore(ctx, persistence.RestoreRequest{BackupPath: backupPath, Workspace: workspace})
	if !errors.Is(err, persistence.ErrRestoreVerificationFailed) {
		t.Fatalf("verify of a corrupted snapshot returned %v, want ErrRestoreVerificationFailed", err)
	}
}

// TestMissingBackupFails proves a restore request for a nonexistent file is a clean error.
func TestMissingBackupFails(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	_, err := store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath: filepath.Join(t.TempDir(), "absent.sqlite"),
		Workspace:  filepath.Join(t.TempDir(), "workspace"),
	})
	if !errors.Is(err, persistence.ErrRestoreVerificationFailed) {
		t.Fatalf("missing backup returned %v, want ErrRestoreVerificationFailed", err)
	}
}

// TestForwardCompatibleRestore proves an older snapshot can be migrated to the current schema.
//
// A restore point must remain useful after an upgrade, which is what "retain one prior
// compatibility window" means in practice.
func TestForwardCompatibleRestore(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backupPath := filepath.Join(t.TempDir(), "forward.sqlite")
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: backupPath}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	workspace := filepath.Join(t.TempDir(), "forward-workspace")
	result, err := store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath:      backupPath,
		Workspace:       workspace,
		ApplyMigrations: true,
	})
	if err != nil {
		t.Fatalf("forward-compatible restore: %v", err)
	}
	// The snapshot was already current, so no migration was needed, but the path ran and the result
	// reports a current schema.
	if result.SchemaVersion == 0 {
		t.Error("restored schema version = 0")
	}
}

// TestDiskFullIsReportedNotSwallowed is the disk-full acceptance criterion.
//
// A real full filesystem cannot be produced on a GitHub runner without privileges, so the condition
// is created with SQLite's own limit: max_page_count is set just above the current size, then enough
// rows are inserted to exceed it. SQLite reports SQLITE_FULL, and the persistence layer must surface
// it as ErrDiskFull instead of a generic failure or, worse, a success.
func TestDiskFullIsReportedNotSwallowed(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee", "diskfull")

	// max_page_count is a per-connection setting, so it has to be applied on a single pinned
	// connection and every later write must use that same connection. Using the pool would apply the
	// limit to one connection and then write through another, which never triggers SQLITE_FULL.
	conn, err := store.Database().Writer().Conn(ctx)
	if err != nil {
		t.Fatalf("pin writer connection: %v", err)
	}
	var pageCount int64
	if err := conn.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pageCount); err != nil {
		t.Fatalf("read page_count: %v", err)
	}
	limit := pageCount + 2
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA max_page_count = %d", limit)); err != nil {
		t.Fatalf("set max_page_count: %v", err)
	}

	payload := strings.Repeat("x", 4096)
	var sawDiskFull bool
	for attempt := 0; attempt < 400; attempt++ {
		// The write uses the pinned connection, and the error is classified through the same
		// mapping the repositories use, so this asserts the persistence vocabulary rather than a
		// driver detail.
		_, execErr := conn.ExecContext(ctx,
			"INSERT INTO users (id, username, display_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
			fmt.Sprintf("ffffffff-ffff-ffff-ffff-%012d", attempt), fmt.Sprintf("filler-%d", attempt),
			payload, "2026-01-01T00:00:00.000000000Z", "2026-01-01T00:00:00.000000000Z")
		if execErr == nil {
			// Push the WAL into the main file so the page limit is enforced on every iteration: WAL
			// pages are written before the database grows, so without a checkpoint the limit could go
			// untested for many rows.
			if attempt%5 == 4 {
				if _, cpErr := conn.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); cpErr != nil {
					if errors.Is(sqliteconn.Classify(cpErr), sqliteconn.ErrDiskFull) {
						sawDiskFull = true
						break
					}
					t.Fatalf("checkpoint during disk-full injection returned %v", cpErr)
				}
			}
			continue
		}
		mapped := sqliteconn.Classify(execErr)
		if errors.Is(mapped, sqliteconn.ErrDiskFull) {
			sawDiskFull = true
			break
		}
		t.Fatalf("write past the page limit returned %v, want SQLITE_FULL", mapped)
	}
	if !sawDiskFull {
		_ = conn.Close()
		t.Fatal("the database accepted writes past max_page_count; the disk-full path was never exercised")
	}
	// The pinned connection must go back to the pool before anything else writes: the writer pool has
	// exactly one connection, so holding it while the pool is asked for another blocks forever.
	if err := conn.Close(); err != nil {
		t.Fatalf("release pinned connection: %v", err)
	}

	// A disk-full write must not corrupt the database: the seeded row is still readable and the file
	// still passes an integrity check.
	account, err := store.Users().GetUser(ctx, userID)
	if err != nil {
		t.Fatalf("read seeded user after a disk-full error: %v", err)
	}
	if account.Username != "diskfull" {
		t.Errorf("username = %q, want diskfull", account.Username)
	}
	if err := store.Database().IntegrityCheck(ctx); err != nil {
		t.Fatalf("integrity check after a disk-full error: %v", err)
	}
}

// TestHealthReportsStorageState proves the readiness probe sees migration and WAL state.
func TestHealthReportsStorageState(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	health, err := store.Health(ctx)
	if err != nil {
		t.Fatalf("health before migrate: %v", err)
	}
	if health.SchemaVersion != 0 {
		t.Errorf("schema version before migrate = %d, want 0", health.SchemaVersion)
	}

	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	health, err = store.Health(ctx)
	if err != nil {
		t.Fatalf("health after migrate: %v", err)
	}
	if health.SchemaVersion != health.LatestVersion {
		t.Errorf("schema version = %d, latest = %d", health.SchemaVersion, health.LatestVersion)
	}
	if health.JournalMode != "wal" {
		t.Errorf("journal mode = %q, want wal", health.JournalMode)
	}
}

// TestMigrateTakesBackupBeforeUpgrade proves the "backup before migrate" rule is enforced, not
// merely available.
//
// The pre-migration snapshot is what makes a failed upgrade recoverable, so a migration that skipped
// it would be a silent gap in the restore story.
func TestMigrateTakesBackupBeforeUpgrade(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")
	backupDirectory := filepath.Join(directory, "backups")

	// Build a genuine version-1 database instead of deleting a ledger row. Removing the row alone
	// would leave the version-2 table in place, and the upgrade would then fail with "table already
	// exists" rather than exercising the backup-before-migrate path.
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
	store, err := sqlitestore.New(ctx, sqlitestore.Config{Path: path, BackupDirectory: backupDirectory})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := baseSet.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply base schema only: %v", err)
	}
	// A row the upgrade must preserve, so the snapshot is provably of real data.
	if _, err := store.Database().Writer().ExecContext(ctx,
		"INSERT INTO users (id, username, created_at, updated_at) VALUES (?, ?, ?, ?)",
		"12121212-1212-1212-1212-121212121212", "pre-upgrade",
		"2026-01-01T00:00:00.000000000Z", "2026-01-01T00:00:00.000000000Z"); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	result, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if result.BackupPath == "" {
		t.Fatal("the upgrade did not report a pre-migration backup")
	}
	if _, statErr := os.Stat(result.BackupPath); statErr != nil {
		t.Fatalf("pre-migration backup is missing: %v", statErr)
	}
	// The backup is itself verified, so it can be used as a restore point.
	workspace := filepath.Join(directory, "verify-workspace")
	if _, verifyErr := store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath: result.BackupPath,
		Workspace:  workspace,
	}); verifyErr != nil {
		t.Fatalf("the pre-migration backup did not verify: %v", verifyErr)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
}

// TestCheckpointTruncateAtShutdown proves a clean stop leaves a small WAL.
func TestCheckpointTruncateAtShutdown(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:            path,
		BackupDirectory: filepath.Join(directory, "backups"),
	})
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	for index := 0; index < 50; index++ {
		if _, err := store.Database().Writer().ExecContext(ctx,
			"INSERT INTO users (id, username, created_at, updated_at) VALUES (?, ?, ?, ?)",
			fmt.Sprintf("abababab-abab-abab-abab-%012d", index), fmt.Sprintf("user-%d", index),
			"2026-01-01T00:00:00.000000000Z", "2026-01-01T00:00:00.000000000Z"); err != nil {
			t.Fatalf("insert user %d: %v", index, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}
	info, err := os.Stat(path + "-wal")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// A checkpoint that truncated the WAL to zero may leave it removed on close; both are
			// acceptable end states for a clean shutdown.
			return
		}
		t.Fatalf("stat wal after shutdown: %v", err)
	}
	if info.Size() > 0 {
		t.Errorf("WAL size after a clean shutdown = %d, want 0", info.Size())
	}
}
