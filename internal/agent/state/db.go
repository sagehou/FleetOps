// Package state owns the Agent's local durable state.
//
// The Agent has its own SQLite database, separate from the Control Plane
// database; the two are never shared (AGENTS.md, docs/ARCHITECTURE.md). This
// package is the only place in the repository that opens a SQLite connection for
// the Agent, and the only place that sets the durability pragmas. A second
// package importing the driver could silently drift from
// docs/PROJECT-BASELINE.md, which is why the layering test forbids the driver
// everywhere else.
//
// Durability contract, applied on every pooled connection:
//
//   - journal_mode=WAL — readers never block the writer, and a crash recovers
//     from the write-ahead log.
//   - synchronous=FULL — a committed transaction is on disk before the call
//     returns. This is what makes "persist before acknowledging" mean anything.
//   - foreign_keys=ON — a dependent row cannot outlive its parent.
//   - busy_timeout — a bounded wait for the writer lock instead of an immediate
//     SQLITE_BUSY. SQLite has no unbounded retry here by design.
//
// Every pragma value lives in exactly one constant below, so a reviewer can
// compare it with the Control Plane implementation without reading SQL.
package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // CGO-free SQLite driver: the only driver import in the repository.
)

// FileName is the database file inside the Agent data directory.
const FileName = "agent-state.db"

// DirMode is the permission of the directory holding the database.
//
// 0700 keeps identity references, outbox payloads and buffered reports
// unreadable by other local accounts, including another Agent on the same host.
const DirMode os.FileMode = 0o700

// FileMode is the permission of the database file itself.
const FileMode os.FileMode = 0o600

// Pragma values required by docs/PROJECT-BASELINE.md and Issue #5.
const (
	// JournalModeWAL enables write-ahead logging.
	JournalModeWAL = "WAL"
	// SynchronousFull makes a commit durable before it returns.
	SynchronousFull = "FULL"
	// BusyTimeoutMillis is how long a writer waits for the lock before failing.
	//
	// Five seconds absorbs a normal checkpoint or a slow disk flush and is short
	// enough that a wedged peer surfaces as an error instead of a hung scheduler
	// loop. It is the value the Control Plane uses, so the two databases behave
	// the same way under contention.
	BusyTimeoutMillis = 5000
)

// BusyTimeout is BusyTimeoutMillis as a duration.
const BusyTimeout = time.Duration(BusyTimeoutMillis) * time.Millisecond

// synchronousFull is the numeric value SQLite reports for synchronous=FULL.
const synchronousFull = 2

// DB is the Agent's local database handle.
type DB struct {
	sql  *sql.DB
	path string
}

// Open creates or opens the Agent database at dataDir/FileName.
//
// Opening is idempotent: an existing database keeps its rows and is migrated
// forward. Pragmas are applied to every connection before any table is touched,
// so a migration can never run in a weaker durability mode than steady state.
func Open(ctx context.Context, dataDir string) (*DB, error) {
	if dataDir == "" {
		return nil, errors.New("agent data directory is required")
	}
	if err := os.MkdirAll(dataDir, DirMode); err != nil {
		return nil, fmt.Errorf("create agent data directory: %w", err)
	}

	path := filepath.Join(dataDir, FileName)

	// The DSN carries the pragmas so every pooled connection inherits them. A
	// PRAGMA executed once on *sql.DB would configure only whichever connection
	// happened to serve that call, leaving the rest of the pool at the defaults.
	dsn := "file:" + path + "?" + pragmaQuery()

	handle, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open agent database: %w", err)
	}

	// A local SQLite database needs very little driver concurrency: one writer and
	// a few readers. Capping the pool keeps lock contention predictable.
	handle.SetMaxOpenConns(4)
	handle.SetMaxIdleConns(4)
	handle.SetConnMaxLifetime(0)

	db := &DB{sql: handle, path: path}
	if err := db.configure(ctx); err != nil {
		_ = handle.Close()
		return nil, err
	}
	if err := db.migrate(ctx); err != nil {
		_ = handle.Close()
		return nil, err
	}
	// The file mode is set after the file exists. Chmod is not a substitute for
	// the 0700 directory, but it keeps the database 0600 even if a future
	// umask change would have created it group-readable.
	if err := os.Chmod(path, FileMode); err != nil {
		_ = handle.Close()
		return nil, fmt.Errorf("restrict agent database permissions: %w", err)
	}
	return db, nil
}

// pragmaQuery renders the connection pragmas as DSN parameters.
//
// The driver accepts a repeated _pragma key and applies each entry on every new
// connection, which makes the durability mode a property of the pool rather than
// of one lucky connection.
func pragmaQuery() string {
	values := url.Values{}
	values.Add("_pragma", "journal_mode("+JournalModeWAL+")")
	values.Add("_pragma", "synchronous("+SynchronousFull+")")
	values.Add("_pragma", "foreign_keys(1)")
	values.Add("_pragma", "busy_timeout("+strconv.Itoa(BusyTimeoutMillis)+")")
	return values.Encode()
}

// configure reads the pragmas back.
//
// Reading them is deliberate: a driver that silently ignored a DSN parameter would
// leave the Agent claiming durability it does not have, and that failure must surface
// at startup rather than during an incident.
//
// The comparison is case-insensitive because SQLite reports journal_mode in lower
// case ("wal") even though the pragma is usually written in upper case. The value the
// Agent requests stays WAL; only the read-back comparison tolerates SQLite's casing.
func (db *DB) configure(ctx context.Context) error {
	checks := []struct {
		pragma string
		want   string
	}{
		{"journal_mode", JournalModeWAL},
		{"synchronous", strconv.Itoa(synchronousFull)},
		{"foreign_keys", "1"},
		{"busy_timeout", strconv.Itoa(BusyTimeoutMillis)},
	}
	for _, check := range checks {
		var got string
		// The pragma name is a compile-time constant from the table above, so no
		// caller input reaches this statement.
		row := db.sql.QueryRowContext(ctx, "PRAGMA "+check.pragma)
		if err := row.Scan(&got); err != nil {
			return fmt.Errorf("read pragma %s: %w", check.pragma, err)
		}
		if !strings.EqualFold(got, check.want) {
			return fmt.Errorf("pragma %s is %q, want %q", check.pragma, got, check.want)
		}
	}
	return nil
}

// Path reports the database file path.
func (db *DB) Path() string { return db.path }

// SQL exposes the handle to the stores in this package and to tests in this
// package's own test files.
func (db *DB) SQL() *sql.DB { return db.sql }

// Close releases the database handle.
func (db *DB) Close() error {
	if db == nil || db.sql == nil {
		return nil
	}
	return db.sql.Close()
}
