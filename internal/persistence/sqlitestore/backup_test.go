package sqlitestore_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// TestBackupProducesVerifiedSelfContainedFile proves the metadata describes the file that was made.
//
// This is the offline case: the database is idle, so the test is about the artefact - digest, size,
// schema version, table count and the absence of sidecar files - not about concurrency. The online
// case is TestOnlineBackupIsConsistentUnderConcurrentWrites.
func TestBackupProducesVerifiedSelfContainedFile(t *testing.T) {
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
	// Skipping verification must not be reported as verified.
	unverified := filepath.Join(t.TempDir(), "unverified.sqlite")
	skipped, err := store.Backup(ctx, persistence.BackupRequest{Destination: unverified, SkipVerification: true})
	if err != nil {
		t.Fatalf("unverified backup: %v", err)
	}
	if skipped.Verified {
		t.Error("a backup that skipped verification reports itself as verified")
	}
}

// TestOnlineBackupIsConsistentUnderConcurrentWrites is the "online" evidence for this Issue.
//
// Four writers commit continuously while the snapshot is taken, so the backup must produce a
// point-in-time cut rather than a torn copy. Two properties are asserted:
//
//   - The snapshot is a cut: a user committed after the backup returned is absent from the snapshot
//     and from the restored copy, while the live database has it. That is deterministic, unlike
//     comparing counts, which would also pass if the backup had copied a live view.
//   - The snapshot is consistent: it passes integrity and foreign-key checks, and restoring it
//     yields exactly the same rows, by count and by digest, as the snapshot itself.
//
// The digest is over the ordered identifiers, because equal counts alone would not detect a
// restored copy that held a different set of rows.
func TestOnlineBackupIsConsistentUnderConcurrentWrites(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	seedUser(t, store, "cccccccc-cccc-cccc-cccc-cccccccccccc", "before-the-backup")

	const writers = 4
	stop := make(chan struct{})
	var wait sync.WaitGroup
	var committed atomic.Int64
	writeErr := make(chan error, writers)
	for worker := 0; worker < writers; worker++ {
		wait.Add(1)
		go func(worker int) {
			defer wait.Done()
			for index := 0; ; index++ {
				select {
				case <-stop:
					return
				default:
				}
				err := store.Users().CreateUser(ctx, persistence.UserAccount{
					ID:       fmt.Sprintf("dddddddd-dddd-dddd-dddd-%02d%010d", worker, index),
					Username: fmt.Sprintf("online-%02d-%06d", worker, index),
				})
				if err != nil {
					writeErr <- fmt.Errorf("writer %d: %w", worker, err)
					return
				}
				committed.Add(1)
			}
		}(worker)
	}

	// Let the writers get going, so the backup starts against a database that is actively changing.
	deadline := time.Now().Add(10 * time.Second)
	for committed.Load() < 20 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if committed.Load() < 20 {
		close(stop)
		wait.Wait()
		t.Fatalf("writers committed only %d rows before the backup; the test cannot prove anything", committed.Load())
	}

	destination := filepath.Join(t.TempDir(), "online.sqlite")
	result, err := store.Backup(ctx, persistence.BackupRequest{Destination: destination, Reason: "online"})
	if err != nil {
		close(stop)
		wait.Wait()
		t.Fatalf("online backup: %v", err)
	}

	// Commit a row after the snapshot exists. It cannot be in the snapshot, and finding it there
	// would mean the "snapshot" was a live view.
	sentinel := "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{
		ID:       sentinel,
		Username: "after-the-backup",
	}); err != nil {
		close(stop)
		wait.Wait()
		t.Fatalf("create the post-backup sentinel: %v", err)
	}

	close(stop)
	wait.Wait()
	close(writeErr)
	for err := range writeErr {
		if err != nil {
			t.Fatalf("concurrent writer failed: %v", err)
		}
	}

	snapshotIDs, snapshotDigest := usersInFile(t, destination)
	if len(snapshotIDs) < 21 {
		t.Fatalf("snapshot holds %d users, want the seed plus the rows committed before it", len(snapshotIDs))
	}
	if containsID(snapshotIDs, sentinel) {
		t.Fatal("the snapshot contains a row committed after it was taken, so it is not a point-in-time cut")
	}

	// Restoring the snapshot must reproduce it exactly.
	workspace := filepath.Join(t.TempDir(), "online-restore")
	restored, err := store.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath: destination,
		Workspace:  workspace,
	})
	if err != nil {
		t.Fatalf("restore the online snapshot: %v", err)
	}
	if restored.Migrated {
		t.Error("the restored copy reports a migration, but the snapshot was taken at the current version")
	}
	restoredIDs, restoredDigest := usersInFile(t, filepath.Join(workspace, "restored.sqlite"))
	if len(restoredIDs) != len(snapshotIDs) {
		t.Fatalf("restored users = %d, snapshot users = %d", len(restoredIDs), len(snapshotIDs))
	}
	if restoredDigest != snapshotDigest {
		t.Fatalf("restored digest %s does not match the snapshot digest %s", restoredDigest, snapshotDigest)
	}
	if containsID(restoredIDs, sentinel) {
		t.Fatal("the restored copy contains a row that was committed after the snapshot")
	}
	if restored.Rows["users"] != int64(len(snapshotIDs)) {
		t.Errorf("reported user rows = %d, measured %d", restored.Rows["users"], len(snapshotIDs))
	}

	// The live database moved on, which is what makes the snapshot a cut rather than a copy.
	liveIDs, liveDigest := usersInFile(t, store.Path())
	if len(liveIDs) <= len(snapshotIDs) {
		t.Errorf("live users = %d, snapshot users = %d: the writers did not advance past the snapshot",
			len(liveIDs), len(snapshotIDs))
	}
	if liveDigest == snapshotDigest {
		t.Error("the live database has the same digest as the snapshot, so nothing changed during the backup")
	}
	if !containsID(liveIDs, sentinel) {
		t.Fatal("the live database is missing the post-backup sentinel")
	}
	if !result.Verified {
		t.Error("the online backup reports itself as unverified")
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
	// The snapshot was already current, so no migration was needed, and the result must say so:
	// reporting Migrated for a no-op would make the flag useless for spotting an old snapshot.
	if result.Migrated {
		t.Error("restored copy reports a migration even though the snapshot was already current")
	}
	if result.SchemaVersion == 0 {
		t.Error("restored schema version = 0")
	}
}

// TestForwardCompatibleRestoreMigratesOlderSnapshot proves the flag is set when work was needed.
//
// A restore point is only useful after an upgrade if this build can bring it forward, and a test
// that never observes Migrated == true would not have exercised that at all.
func TestForwardCompatibleRestoreMigratesOlderSnapshot(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	directory := t.TempDir()
	path := filepath.Join(directory, "data", "controlplane.sqlite")
	backups := filepath.Join(directory, "backups")

	// Take a snapshot from a version-1 database, so the restore genuinely has work to do.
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
	old, err := sqlitestore.New(ctx, sqlitestore.Config{Path: path, BackupDirectory: backups})
	if err != nil {
		t.Fatalf("open an old store: %v", err)
	}
	if _, err := baseSet.Apply(ctx, old.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply base schema only: %v", err)
	}
	if _, err := old.Database().Writer().ExecContext(ctx,
		"INSERT INTO users (id, username, created_at, updated_at) VALUES (?, ?, ?, ?)",
		"ffffffff-ffff-ffff-ffff-ffffffffffff", "pre-upgrade",
		"2026-01-01T00:00:00.000000000Z", "2026-01-01T00:00:00.000000000Z"); err != nil {
		t.Fatalf("seed the old database: %v", err)
	}
	oldSnapshot := filepath.Join(directory, "old-snapshot.sqlite")
	if _, err := old.Backup(ctx, persistence.BackupRequest{Destination: oldSnapshot}); err != nil {
		t.Fatalf("back up the old database: %v", err)
	}
	if err := old.Close(); err != nil {
		t.Fatalf("close the old store: %v", err)
	}

	current, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             filepath.Join(directory, "data", "current.sqlite"),
		BackupDirectory:  backups,
		RestoreWorkspace: filepath.Join(directory, "restore"),
	})
	if err != nil {
		t.Fatalf("open the current store: %v", err)
	}
	defer func() { _ = current.Close() }()
	if _, err := current.Migrate(ctx); err != nil {
		t.Fatalf("migrate the current store: %v", err)
	}

	workspace := filepath.Join(directory, "forward-workspace")
	result, err := current.VerifyRestore(ctx, persistence.RestoreRequest{
		BackupPath:      oldSnapshot,
		Workspace:       workspace,
		ApplyMigrations: true,
	})
	if err != nil {
		t.Fatalf("forward-compatible restore: %v", err)
	}
	if !result.Migrated {
		t.Fatal("restored copy does not report the migration it had to apply")
	}
	_, latest, err := current.SchemaVersion(ctx)
	if err != nil {
		t.Fatalf("read the current schema version: %v", err)
	}
	if result.SchemaVersion != latest {
		t.Errorf("restored schema version = %d, want %d", result.SchemaVersion, latest)
	}
	// The row from the old database survived the migration.
	ids, _ := usersInFile(t, filepath.Join(workspace, "restored.sqlite"))
	if !containsID(ids, "ffffffff-ffff-ffff-ffff-ffffffffffff") {
		t.Error("the pre-upgrade row is missing from the migrated copy")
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
	store := openEmptyStore(t)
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
