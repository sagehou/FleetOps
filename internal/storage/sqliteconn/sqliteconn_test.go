package sqliteconn_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// openTestDatabase opens a database in the test's own temporary directory.
//
// Every test gets its own file: SQLite locking is per file, so a shared path would make tests
// interfere through the very mechanism they are meant to exercise.
func openTestDatabase(t *testing.T, options ...func(*sqliteconn.Config)) *sqliteconn.Database {
	t.Helper()
	config := sqliteconn.Config{
		Path:                   filepath.Join(t.TempDir(), "test.sqlite"),
		RequireLocalFilesystem: false,
	}
	for _, option := range options {
		option(&config)
	}
	db, err := sqliteconn.Open(context.Background(), config)
	if err != nil {
		t.Fatalf("open database: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := db.Close(); closeErr != nil {
			t.Errorf("close database: %v", closeErr)
		}
	})
	return db
}

// TestPragmaContractIsPinned fails if anyone changes the durability settings.
//
// The pragma set is shared with the Agent database (Issue #5), so a change here silently changes
// both. Pinning the exact statements means such a change is a deliberate, reviewable diff instead
// of an accidental edit, and the fingerprint gives both sides a value to compare at runtime.
func TestPragmaContractIsPinned(t *testing.T) {
	t.Parallel()

	want := []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL",
		"PRAGMA foreign_keys = ON",
		"PRAGMA busy_timeout = 5000",
		"PRAGMA wal_autocheckpoint = 1000",
	}
	got := sqliteconn.DefaultSettings().PragmaStatements()
	if len(got) != len(want) {
		t.Fatalf("pragma count = %d, want %d: %v", len(got), len(want), got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Errorf("pragma[%d] = %q, want %q", index, got[index], want[index])
		}
	}

	// The fingerprint is what the Control Plane and the Agent compare, so it must be a hash of
	// exactly the statements above and nothing else. The expectation is derived from this test's own
	// copy of the list rather than written as a hex literal: a 64-character hex string in source is
	// indistinguishable from a real credential to a secret scanner, and pinning a literal would not
	// add protection here. The statements themselves are asserted verbatim above, so any pragma
	// change still fails loudly, and the derived value catches a change to the hashing scheme.
	expected := sha256.Sum256([]byte(strings.Join(want, "\n")))
	if got, wantHash := sqliteconn.DefaultSettings().Fingerprint(), hex.EncodeToString(expected[:]); got != wantHash {
		t.Fatalf("fingerprint = %q, want %q: the pragma contract or its hashing changed, coordinate with Issue #5",
			got, wantHash)
	}
	// A fingerprint that did not depend on the values would be useless as a compatibility check.
	other := sqliteconn.Settings{BusyTimeout: time.Second}
	if sqliteconn.DefaultSettings().Fingerprint() == other.Fingerprint() {
		t.Fatal("a different pragma set produced the same fingerprint")
	}
}

// TestOpenAppliesEveryPragmaOnEveryConnection verifies the pool, not just the first connection.
//
// A pool can silently apply a setting only to the connection that happened to open first; this test
// forces several connections and checks each one.
func TestOpenAppliesEveryPragmaOnEveryConnection(t *testing.T) {
	t.Parallel()

	db := openTestDatabase(t, func(config *sqliteconn.Config) {
		config.ReadConnections = 4
	})
	ctx := context.Background()

	snapshot, err := db.VerifyPragmas(ctx)
	if err != nil {
		t.Fatalf("verify pragmas: %v", err)
	}
	if snapshot.JournalMode != "wal" {
		t.Errorf("journal_mode = %q, want wal", snapshot.JournalMode)
	}
	if snapshot.Synchronous != 2 {
		t.Errorf("synchronous = %d, want 2 (FULL)", snapshot.Synchronous)
	}
	if snapshot.ForeignKeys != 1 {
		t.Errorf("foreign_keys = %d, want 1", snapshot.ForeignKeys)
	}
	if snapshot.BusyTimeoutMS != 5000 {
		t.Errorf("busy_timeout = %d, want 5000", snapshot.BusyTimeoutMS)
	}

	// Four concurrent readers, each on its own pooled connection, all reporting query_only.
	var wg sync.WaitGroup
	for index := 0; index < 4; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := db.Reader().Conn(ctx)
			if err != nil {
				t.Errorf("acquire reader connection: %v", err)
				return
			}
			defer func() { _ = conn.Close() }()
			var queryOnly int
			if err := conn.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly); err != nil {
				t.Errorf("read query_only: %v", err)
				return
			}
			if queryOnly != 1 {
				t.Errorf("reader connection has query_only = %d, want 1", queryOnly)
			}
		}()
	}
	wg.Wait()
}

// TestReaderPoolRefusesWrites proves the query_only setting is effective.
//
// This is what stops a read path from becoming a write path by accident.
func TestReaderPoolRefusesWrites(t *testing.T) {
	t.Parallel()

	db := openTestDatabase(t)
	ctx := context.Background()
	if _, err := db.Writer().ExecContext(ctx, "CREATE TABLE probe (value TEXT NOT NULL) STRICT"); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	if _, err := db.Reader().ExecContext(ctx, "INSERT INTO probe (value) VALUES ('x')"); err == nil {
		t.Fatal("a write through the reader pool succeeded; query_only is not in effect")
	}
}

// TestWriteTxCommitsAndRollsBack covers both outcomes of the transaction helper.
func TestWriteTxCommitsAndRollsBack(t *testing.T) {
	t.Parallel()

	db := openTestDatabase(t)
	ctx := context.Background()
	if _, err := db.Writer().ExecContext(ctx, "CREATE TABLE probe (value TEXT NOT NULL) STRICT"); err != nil {
		t.Fatalf("create probe table: %v", err)
	}

	if err := db.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO probe (value) VALUES ('committed')")
		return err
	}); err != nil {
		t.Fatalf("committed transaction: %v", err)
	}

	sentinel := errors.New("intentional failure")
	if err := db.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO probe (value) VALUES ('rolled back')"); err != nil {
			return err
		}
		return sentinel
	}); !errors.Is(err, sentinel) {
		t.Fatalf("failing transaction returned %v, want the sentinel error", err)
	}

	var count int
	if err := db.Reader().QueryRowContext(ctx, "SELECT count(*) FROM probe").Scan(&count); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	if count != 1 {
		t.Fatalf("row count = %d, want 1: the failed transaction was not rolled back", count)
	}
	var value string
	if err := db.Reader().QueryRowContext(ctx, "SELECT value FROM probe").Scan(&value); err != nil {
		t.Fatalf("read value: %v", err)
	}
	if value != "committed" {
		t.Fatalf("stored value = %q, want %q", value, "committed")
	}
}

// TestForeignKeysAreEnforced proves the setting reaches statements, not only the pragma read.
func TestForeignKeysAreEnforced(t *testing.T) {
	t.Parallel()

	db := openTestDatabase(t)
	ctx := context.Background()
	if _, err := db.Writer().ExecContext(ctx, `
		CREATE TABLE parent (id TEXT NOT NULL PRIMARY KEY) STRICT;
		CREATE TABLE child (
			id        TEXT NOT NULL PRIMARY KEY,
			parent_id TEXT NOT NULL REFERENCES parent (id)
		) STRICT;`); err != nil {
		t.Fatalf("create tables: %v", err)
	}
	err := db.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO child (id, parent_id) VALUES ('c1', 'missing')")
		return err
	})
	if err == nil {
		t.Fatal("insert with a missing parent succeeded; foreign_keys is not enforced")
	}
	if !errors.Is(err, sqliteconn.ErrConstraint) {
		t.Fatalf("insert error = %v, want ErrConstraint", err)
	}
}

// TestBusyIsBoundedAndObservable proves the retry is bounded and counted.
//
// A second database handle on the same file is used as the competing writer: the pragma and retry
// policy are properties of the shared file, so a second handle at a different busy timeout creates
// exactly the contention the retry loop is meant to absorb.
func TestBusyIsBoundedAndObservable(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	path := filepath.Join(directory, "contended.sqlite")

	holder, err := sqliteconn.Open(context.Background(), sqliteconn.Config{Path: path, RequireLocalFilesystem: false})
	if err != nil {
		t.Fatalf("open holder: %v", err)
	}
	defer func() { _ = holder.Close() }()
	ctx := context.Background()
	if _, err := holder.Writer().ExecContext(ctx, "CREATE TABLE probe (value TEXT NOT NULL) STRICT"); err != nil {
		t.Fatalf("create probe table: %v", err)
	}

	contender, err := sqliteconn.Open(ctx, sqliteconn.Config{
		Path:                   path,
		RequireLocalFilesystem: false,
		Settings: sqliteconn.Settings{
			// A short busy timeout so the test does not wait the production five seconds per attempt.
			BusyTimeout: 20 * time.Millisecond,
		},
		BusyAttempts:   3,
		RetryBaseDelay: time.Millisecond,
		RetryMaxDelay:  5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("open contender: %v", err)
	}
	defer func() { _ = contender.Close() }()

	// Hold the write lock on the holder for longer than every contender attempt combined.
	if _, err := holder.Writer().ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatalf("begin immediate on holder: %v", err)
	}
	defer func() { _, _ = holder.Writer().ExecContext(context.Background(), "ROLLBACK") }()

	started := time.Now()
	err = contender.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, execErr := tx.ExecContext(ctx, "INSERT INTO probe (value) VALUES ('contended')")
		return execErr
	})
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("write succeeded while another connection held the write lock")
	}
	if !errors.Is(err, sqliteconn.ErrBusy) {
		t.Fatalf("error = %v, want ErrBusy", err)
	}
	if !errors.Is(err, sqliteconn.ErrBusy) {
		t.Fatalf("error does not classify as busy: %v", err)
	}

	stats := contender.Stats()
	if stats.WriteAttempts != 3 {
		t.Errorf("write attempts = %d, want 3 (the configured budget)", stats.WriteAttempts)
	}
	if stats.BusyRetries != 2 {
		t.Errorf("busy retries = %d, want 2 (attempts minus the last failure)", stats.BusyRetries)
	}
	if stats.BusyFailures != 1 {
		t.Errorf("busy failures = %d, want 1", stats.BusyFailures)
	}
	if stats.WriteTransactions != 0 {
		t.Errorf("committed transactions = %d, want 0", stats.WriteTransactions)
	}
	// The retry budget is bounded: three attempts at 20ms plus backoff must finish quickly rather
	// than hang until the context ends.
	if elapsed > 2*time.Second {
		t.Errorf("contended write took %s, which is not a bounded retry", elapsed)
	}

	// After the lock is released the same handle succeeds, so a busy write is recoverable rather
	// than terminal.
	if _, err := holder.Writer().ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatalf("release lock: %v", err)
	}
	if err := contender.WriteTx(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, execErr := tx.ExecContext(ctx, "INSERT INTO probe (value) VALUES ('after release')")
		return execErr
	}); err != nil {
		t.Fatalf("write after releasing the lock: %v", err)
	}
	if stats := contender.Stats(); stats.WriteTransactions != 1 {
		t.Errorf("committed transactions after release = %d, want 1", stats.WriteTransactions)
	}
}

// TestWriteTxHonoursContextCancellation proves a cancelled request does not keep retrying.
func TestWriteTxHonoursContextCancellation(t *testing.T) {
	t.Parallel()

	db := openTestDatabase(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := db.WriteTx(ctx, func(context.Context, *sql.Tx) error {
		return nil
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
}

// TestCheckpointTruncateShrinksWAL proves the WAL lifecycle an operator depends on.
func TestCheckpointTruncateShrinksWAL(t *testing.T) {
	t.Parallel()

	db := openTestDatabase(t, func(config *sqliteconn.Config) {
		config.Settings = sqliteconn.Settings{
			BusyTimeout: sqliteconn.DefaultBusyTimeout,
			// Disable automatic checkpointing so the test observes the WAL growing.
			AutoCheckpointPages: -1,
		}
	})
	ctx := context.Background()
	if _, err := db.Writer().ExecContext(ctx,
		"CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL) STRICT"); err != nil {
		t.Fatalf("create probe table: %v", err)
	}
	payload := strings.Repeat("x", 512)
	for index := 0; index < 200; index++ {
		if _, err := db.Writer().ExecContext(ctx, "INSERT INTO probe (payload) VALUES (?)", payload); err != nil {
			t.Fatalf("insert row %d: %v", index, err)
		}
	}
	walPath := db.Path() + "-wal"
	before, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat wal before checkpoint: %v", err)
	}
	if before.Size() == 0 {
		t.Fatal("the WAL is empty after 200 inserts; automatic checkpointing was not disabled")
	}

	result, err := db.Checkpoint(ctx, sqliteconn.CheckpointTruncate)
	if err != nil {
		t.Fatalf("checkpoint truncate: %v", err)
	}
	if result.Mode != sqliteconn.CheckpointTruncate {
		t.Errorf("checkpoint mode = %q, want TRUNCATE", result.Mode)
	}
	after, err := os.Stat(walPath)
	if err != nil {
		t.Fatalf("stat wal after checkpoint: %v", err)
	}
	if after.Size() >= before.Size() {
		t.Errorf("WAL size after TRUNCATE = %d, was %d; the checkpoint did not shrink it", after.Size(), before.Size())
	}
}

// TestIntegrityAndForeignKeyChecks runs both checks on a healthy and a broken database.
func TestIntegrityAndForeignKeyChecks(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	db := openTestDatabase(t)
	if _, err := db.Writer().ExecContext(ctx, `
		CREATE TABLE parent (id TEXT NOT NULL PRIMARY KEY) STRICT;
		CREATE TABLE child (
			id        TEXT NOT NULL PRIMARY KEY,
			parent_id TEXT NOT NULL REFERENCES parent (id)
		) STRICT;
		INSERT INTO parent (id) VALUES ('p1');
		INSERT INTO child (id, parent_id) VALUES ('c1', 'p1');`); err != nil {
		t.Fatalf("seed schema: %v", err)
	}
	if err := db.IntegrityCheck(ctx); err != nil {
		t.Fatalf("integrity check on a healthy database: %v", err)
	}
	if err := db.CheckForeignKeys(ctx); err != nil {
		t.Fatalf("foreign key check on a healthy database: %v", err)
	}

	// A truncated file is the realistic corruption: a copy that ran out of disk or a disk that lost
	// its tail. Writing garbage past the header makes SQLite report not-a-database or corrupt.
	path := db.Path()
	if err := db.Close(); err != nil {
		t.Fatalf("close before corrupting: %v", err)
	}
	if err := os.WriteFile(path, []byte("this is not a sqlite database, just some bytes"), 0o600); err != nil {
		t.Fatalf("overwrite database file: %v", err)
	}
	if err := sqliteconn.IntegrityCheckFile(ctx, path); err == nil {
		t.Fatal("integrity check on a corrupted file succeeded")
	} else if !errors.Is(err, sqliteconn.ErrCorrupt) && !strings.Contains(err.Error(), "corrupt") &&
		!strings.Contains(err.Error(), "not a database") {
		t.Fatalf("corrupt file reported %v, want a corruption error", err)
	}
}

// TestFilesystemDetectionRefusesNetworkMounts proves the NFS guard, using a synthetic mount table.
//
// A real network mount cannot be created on a GitHub runner without privileges, so the guard is
// tested through its injectable mount table - which is also the only way to test it deterministically.
func TestFilesystemDetectionRefusesNetworkMounts(t *testing.T) {
	t.Parallel()

	// The kernel reports "overlay" as both the filesystem type and the source for an overlayfs
	// mount. That reads like a duplicated word, so the value is taken from a constant rather than
	// written twice, which keeps the fixture faithful without looking like a typo.
	const overlayfs = "overlay"
	mountInfo := "21 1 8:1 / / rw,relatime - " + overlayfs + " " + overlayfs + " rw\n" +
		"45 21 0:32 / /data rw,relatime - ext4 /dev/vda1 rw\n" +
		"67 21 0:55 / /data/nfs-share rw,relatime - nfs4 nas.local:/export rw,vers=4.2\n" +
		"89 21 0:56 / /data/cifs-share rw,relatime - cifs //nas/share rw\n"
	path := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(path, []byte(mountInfo), 0o600); err != nil {
		t.Fatalf("write mount table: %v", err)
	}

	tests := []struct {
		name        string
		directory   string
		wantNetwork bool
		wantType    string
		wantMount   string
	}{
		{name: "local ext4", directory: "/data/fleetops", wantNetwork: false, wantType: "ext4", wantMount: "/data"},
		{name: "nfs4 share", directory: "/data/nfs-share/db", wantNetwork: true, wantType: "nfs4", wantMount: "/data/nfs-share"},
		{name: "cifs share", directory: "/data/cifs-share/db", wantNetwork: true, wantType: "cifs", wantMount: "/data/cifs-share"},
		{name: "overlay root", directory: "/var/lib/fleetops", wantNetwork: false, wantType: "overlay", wantMount: "/"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			info, err := sqliteconn.DetectFilesystem(path, test.directory)
			if err != nil {
				t.Fatalf("detect filesystem: %v", err)
			}
			if info.IsNetwork() != test.wantNetwork {
				t.Errorf("isNetwork = %v, want %v (%s)", info.IsNetwork(), test.wantNetwork, info)
			}
			if info.Type != test.wantType {
				t.Errorf("type = %q, want %q", info.Type, test.wantType)
			}
			if info.MountPoint != test.wantMount {
				t.Errorf("mount point = %q, want %q", info.MountPoint, test.wantMount)
			}
		})
	}

	// The longest matching mount wins: a bind mount under /data must not be shadowed by /data.
	if _, err := sqliteconn.CheckLocalDisk(path, "/data/nfs-share/db"); !errors.Is(err, sqliteconn.ErrNonLocalFilesystem) {
		t.Fatalf("CheckLocalDisk on an nfs4 mount returned %v, want ErrNonLocalFilesystem", err)
	}
	if _, err := sqliteconn.CheckLocalDisk(path, "/data/fleetops"); err != nil {
		t.Fatalf("CheckLocalDisk on ext4 returned %v, want nil", err)
	}
}

// TestOpenRefusesNetworkFilesystem proves the guard is wired into Open, not merely available.
func TestOpenRefusesNetworkFilesystem(t *testing.T) {
	t.Parallel()

	directory := t.TempDir()
	mountInfo := "45 21 0:32 / /data rw,relatime - ext4 /dev/vda1 rw\n" +
		"67 21 0:55 / /data/nfs rw,relatime - nfs4 nas.local:/export rw\n"
	mountPath := filepath.Join(directory, "mountinfo")
	if err := os.WriteFile(mountPath, []byte(mountInfo), 0o600); err != nil {
		t.Fatalf("write mount table: %v", err)
	}

	_, err := sqliteconn.Open(context.Background(), sqliteconn.Config{
		Path:                   "/data/nfs/fleetops/controlplane.sqlite",
		RequireLocalFilesystem: true,
		MountInfoPath:          mountPath,
	})
	if !errors.Is(err, sqliteconn.ErrNonLocalFilesystem) {
		t.Fatalf("open on nfs4 returned %v, want ErrNonLocalFilesystem", err)
	}
}

// TestDockerVolumeLayout exercises the file lifecycle an operator sees in a container.
//
// A Docker named volume is a plain directory on the host. What matters is that the database, its
// -wal and its -shm behave across a process restart: a clean close removes the -shm file and
// truncates the -wal, and reopening finds the committed data. This test performs exactly that
// sequence on a directory that stands in for the volume.
func TestDockerVolumeLayout(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	volume := filepath.Join(t.TempDir(), "volume")
	path := filepath.Join(volume, "controlplane.sqlite")

	first, err := sqliteconn.Open(ctx, sqliteconn.Config{Path: path, RequireLocalFilesystem: false})
	if err != nil {
		t.Fatalf("open on the simulated volume: %v", err)
	}
	if _, err := first.Writer().ExecContext(ctx,
		"CREATE TABLE probe (value TEXT NOT NULL) STRICT"); err != nil {
		t.Fatalf("create table: %v", err)
	}
	if _, err := first.Writer().ExecContext(ctx, "INSERT INTO probe (value) VALUES ('before restart')"); err != nil {
		t.Fatalf("insert: %v", err)
	}
	// The directory is created by Open with 0700, which is what keeps the volume private.
	info, err := os.Stat(volume)
	if err != nil {
		t.Fatalf("stat volume: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Errorf("volume mode = %o, want 700", mode)
	}
	if _, err := os.Stat(dbSidecar(path, "-shm")); err != nil {
		t.Errorf("shared-memory index is missing while the database is open: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("close first instance: %v", err)
	}
	// A clean close removes -shm and leaves a zero-length or absent WAL, so a stopped instance does
	// not leave stale shared memory behind after a volume snapshot.
	if _, err := os.Stat(dbSidecar(path, "-shm")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("shared-memory index still exists after a clean close: %v", err)
	}

	second, err := sqliteconn.Open(ctx, sqliteconn.Config{Path: path, RequireLocalFilesystem: false})
	if err != nil {
		t.Fatalf("reopen on the simulated volume: %v", err)
	}
	defer func() { _ = second.Close() }()
	var value string
	if err := second.Reader().QueryRowContext(ctx, "SELECT value FROM probe").Scan(&value); err != nil {
		t.Fatalf("read after restart: %v", err)
	}
	if value != "before restart" {
		t.Fatalf("value after restart = %q, want %q", value, "before restart")
	}
}

// dbSidecar appends a SQLite sidecar suffix to a database path.
func dbSidecar(path, suffix string) string {
	return path + suffix
}

// TestCloseIsIdempotent proves a double shutdown does not panic or double-report.
func TestCloseIsIdempotent(t *testing.T) {
	t.Parallel()

	db, err := sqliteconn.Open(context.Background(), sqliteconn.Config{
		Path: filepath.Join(t.TempDir(), "closing.sqlite"),
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("second close: %v", err)
	}
	if err := db.WriteTx(context.Background(), func(context.Context, *sql.Tx) error { return nil }); !errors.Is(err, sqliteconn.ErrClosed) {
		t.Fatalf("write after close returned %v, want ErrClosed", err)
	}
}
