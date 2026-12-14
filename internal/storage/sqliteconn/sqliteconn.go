// Package sqliteconn owns every SQLite connection parameter FleetOps uses.
//
// # Why one package
//
// The Control Plane database (Issue #4) and the Agent database (Issue #5) must run with the same
// storage discipline: WAL journalling, synchronous=FULL, foreign keys enforced, a bounded busy
// timeout and short single-writer transactions. Two components that each assemble their own DSN
// drift apart, and the drift stays invisible until a disk-full or a power loss loses a committed
// write. This package is therefore the only place that knows how a FleetOps SQLite database is
// opened, and the only place that imports the driver. Everything else receives a *sql.DB.
//
// The pragma set is public (Settings.PragmaStatements) and has a stable fingerprint
// (Settings.Fingerprint) so a test can pin the exact words and both databases can assert they
// agree.
//
// # Pool layout
//
// One writer pool and one reader pool per database handle:
//
//   - The writer pool has exactly one connection. SQLite admits one writer at a time anyway, so
//     making that structural removes a class of self-inflicted SQLITE_BUSY between our own
//     goroutines, and it makes "a write transaction is short and never nested" checkable.
//   - The reader pool has several connections, each opened with PRAGMA query_only, so a read path
//     cannot accidentally write. WAL means readers never block the writer.
//
// Write transactions are serialized in-process by a mutex and begin as BEGIN IMMEDIATE (the
// driver's _txlock=immediate), so lock acquisition happens at BEGIN instead of failing later at
// COMMIT with a busy error. Contention from other processes is handled with a bounded retry and
// is always reported, never swallowed.
package sqliteconn

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sqlitedriver "modernc.org/sqlite"
)

const (
	// DriverName is the database/sql driver name registered by the pinned driver.
	DriverName = "sqlite"

	// journalModeWAL is the only journal mode FleetOps runs with. WAL lets a reader proceed
	// while a writer holds the write lock, which is what makes the Control Plane's read-heavy
	// API and its background writers coexist on one file.
	journalModeWAL = "wal"

	// synchronousFullValue is what PRAGMA synchronous reports for FULL. FULL is the setting that
	// survives a crash immediately after COMMIT; NORMAL trades that durability for speed and is
	// explicitly rejected by the project baseline.
	synchronousFullValue = 2

	// DefaultBusyTimeout is how long SQLite itself waits for a lock before returning SQLITE_BUSY.
	// The retry loop in WriteTx is layered on top of it, so the effective wait is this value
	// times the bounded attempt count.
	DefaultBusyTimeout = 5 * time.Second

	// DefaultAutoCheckpointPages triggers a passive checkpoint every 1000 pages (about 4 MiB at
	// the default page size), which keeps the WAL from growing without bound between restarts.
	DefaultAutoCheckpointPages = 1000

	// DefaultReadConnections is the reader pool size. Reads are cheap and independent; the writer
	// is not, which is why only the reader pool scales.
	DefaultReadConnections = 4

	// DefaultBusyAttempts bounds how many times a write transaction is replayed after
	// SQLITE_BUSY. A retry replays the whole transaction function, so callers must pass an
	// operation whose side effects are the SQL statements themselves.
	DefaultBusyAttempts = 5

	// DefaultRetryBaseDelay is the first backoff between write attempts.
	DefaultRetryBaseDelay = 10 * time.Millisecond

	// DefaultRetryMaxDelay caps the exponential backoff between write attempts, so a long busy
	// window stays observable within one request timeout instead of outliving the request.
	DefaultRetryMaxDelay = 250 * time.Millisecond
)

// Primary SQLite result codes used for classification. Extended codes share the low byte, so a
// mask is all that is needed to classify SQLITE_BUSY | (1<<8) and friends.
const (
	codeBusy        = 5
	codeLocked      = 6
	codeReadOnly    = 8
	codeIOErr       = 10
	codeCorrupt     = 11
	codeFull        = 13
	codeConstraint  = 19
	codeNotDatabase = 26
)

// Classification errors. They wrap the driver error, so errors.As still reaches *sqlite.Error
// when a caller needs the raw result code.
var (
	// ErrClosed reports use of a database handle after Close.
	ErrClosed = errors.New("sqlite database is closed")
	// ErrBusy reports that a write transaction could not obtain the write lock within the
	// configured attempt budget, or that a single statement hit SQLITE_BUSY/SQLITE_LOCKED.
	ErrBusy = errors.New("sqlite database is busy")
	// ErrDiskFull reports SQLITE_FULL: the database or its temporary store could not grow.
	ErrDiskFull = errors.New("sqlite database is out of disk space")
	// ErrCorrupt reports SQLITE_CORRUPT or SQLITE_NOTADB: the file cannot be trusted.
	ErrCorrupt = errors.New("sqlite database is corrupt")
	// ErrReadOnly reports SQLITE_READONLY: the file or connection refused a write.
	ErrReadOnly = errors.New("sqlite database is read-only")
	// ErrConstraint reports SQLITE_CONSTRAINT: a foreign key, uniqueness or check rule fired.
	ErrConstraint = errors.New("sqlite constraint violated")
	// ErrIO reports SQLITE_IOERR: the storage layer failed the read or write.
	ErrIO = errors.New("sqlite I/O error")
	// ErrNonLocalFilesystem reports a database path on a filesystem that must never host a live
	// WAL database, such as a shared NFS mount.
	ErrNonLocalFilesystem = errors.New("sqlite database is on a non-local filesystem")
	// ErrIntegrity reports a failed PRAGMA integrity_check or foreign_key_check.
	ErrIntegrity = errors.New("sqlite integrity check failed")
	// ErrPragmaMismatch reports a connection that did not receive the required pragmas.
	ErrPragmaMismatch = errors.New("sqlite connection pragmas do not match the required settings")
)

// Classify wraps a driver error in the matching sentinel. Unknown errors are returned unchanged.
//
// Classification exists so callers can react to SQLITE_FULL or SQLITE_BUSY without importing the
// driver: the persistence layer maps these sentinels onto its own vocabulary, and adapters turn
// them into stable API error codes.
func Classify(err error) error {
	if err == nil {
		return nil
	}
	var sqliteErr *sqlitedriver.Error
	if !errors.As(err, &sqliteErr) {
		return err
	}
	switch sqliteErr.Code() & 0xff {
	case codeBusy, codeLocked:
		return fmt.Errorf("%w: %w", ErrBusy, err)
	case codeFull:
		return fmt.Errorf("%w: %w", ErrDiskFull, err)
	case codeCorrupt, codeNotDatabase:
		return fmt.Errorf("%w: %w", ErrCorrupt, err)
	case codeReadOnly:
		return fmt.Errorf("%w: %w", ErrReadOnly, err)
	case codeConstraint:
		return fmt.Errorf("%w: %w", ErrConstraint, err)
	case codeIOErr:
		return fmt.Errorf("%w: %w", ErrIO, err)
	default:
		return err
	}
}

// IsBusy reports whether err is a lock-contention error worth retrying.
func IsBusy(err error) bool {
	return errors.Is(Classify(err), ErrBusy)
}

// Settings is the single source of truth for the pragmas FleetOps requires.
//
// A zero value is valid and means "use the defaults"; normalize fills the gaps so a caller that
// only cares about the path still gets the full contract.
type Settings struct {
	// BusyTimeout is how long SQLite waits for a lock before reporting SQLITE_BUSY.
	BusyTimeout time.Duration
	// AutoCheckpointPages is the wal_autocheckpoint threshold. Zero means "use the default";
	// a negative value disables automatic checkpointing, which tests use to observe WAL growth.
	AutoCheckpointPages int
}

// DefaultSettings returns the production pragma set.
func DefaultSettings() Settings {
	return Settings{
		BusyTimeout:         DefaultBusyTimeout,
		AutoCheckpointPages: DefaultAutoCheckpointPages,
	}
}

func (s Settings) normalize() (Settings, error) {
	if s.BusyTimeout == 0 {
		s.BusyTimeout = DefaultBusyTimeout
	}
	if s.BusyTimeout < time.Millisecond {
		return Settings{}, fmt.Errorf("busy timeout %s is below one millisecond", s.BusyTimeout)
	}
	if s.BusyTimeout > time.Minute {
		return Settings{}, fmt.Errorf("busy timeout %s exceeds the one minute maximum", s.BusyTimeout)
	}
	return s, nil
}

// autoCheckpointPages resolves the configured value into a PRAGMA value.
func (s Settings) autoCheckpointPages() int {
	switch {
	case s.AutoCheckpointPages < 0:
		return 0
	case s.AutoCheckpointPages == 0:
		return DefaultAutoCheckpointPages
	default:
		return s.AutoCheckpointPages
	}
}

// PragmaStatements returns the exact statements this package requires of every connection.
//
// Issue #5 reuses this function rather than copying the strings: the Control Plane and the Agent
// database must be configured word for word identically, and Fingerprint makes that checkable in
// a test instead of in a code review.
func (s Settings) PragmaStatements() []string {
	return []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA synchronous = FULL",
		"PRAGMA foreign_keys = ON",
		fmt.Sprintf("PRAGMA busy_timeout = %d", s.BusyTimeout.Milliseconds()),
		fmt.Sprintf("PRAGMA wal_autocheckpoint = %d", s.autoCheckpointPages()),
	}
}

// Fingerprint is a stable digest of PragmaStatements. Two components that report the same
// fingerprint are configured identically; the value is pinned by a test.
func (s Settings) Fingerprint() string {
	sum := sha256.Sum256([]byte(strings.Join(s.PragmaStatements(), "\n")))
	return hex.EncodeToString(sum[:])
}

// dsnValues builds the driver query parameters. They are the same pragmas as
// PragmaStatements, applied per connection by the driver before anything else runs.
func (s Settings) dsnValues(readOnly bool) url.Values {
	values := url.Values{}
	values.Add("_pragma", "synchronous(FULL)")
	values.Add("_pragma", "foreign_keys(1)")
	values.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", s.BusyTimeout.Milliseconds()))
	values.Add("_pragma", fmt.Sprintf("wal_autocheckpoint(%d)", s.autoCheckpointPages()))
	if readOnly {
		// query_only is applied last by the driver, so it cannot mask an earlier pragma.
		values.Add("_pragma", "query_only(1)")
	} else {
		// Only the writer converts the file to WAL. A reader that tried would need a write lock
		// and would fail against a read-only mount.
		values.Add("_pragma", "journal_mode(WAL)")
		values.Set("_txlock", "immediate")
	}
	return values
}

// Config configures one database handle.
type Config struct {
	// Path is the database file. Its parent directory is created with mode 0700.
	Path string
	// Settings is the pragma contract. The zero value means DefaultSettings.
	Settings Settings
	// ReadConnections is the reader pool size. Zero means DefaultReadConnections.
	ReadConnections int
	// BusyAttempts bounds write-transaction replays after SQLITE_BUSY.
	// Zero means DefaultBusyAttempts.
	BusyAttempts int
	// RetryBaseDelay and RetryMaxDelay shape the backoff between replays.
	RetryBaseDelay time.Duration
	RetryMaxDelay  time.Duration
	// AllowNetworkFilesystem permits a database on a known network or cluster filesystem.
	//
	// The guard is on unless this is set, because the unsafe state must be something a caller names
	// rather than something a caller forgets. The project baseline forbids a live WAL database on
	// shared NFS: the corruption it causes is silent, and no configuration flag should be able to
	// reach it by omission.
	AllowNetworkFilesystem bool
	// MountInfoPath overrides /proc/self/mountinfo for the filesystem check.
	MountInfoPath string
}

func (c Config) normalize() (Config, error) {
	trimmed := strings.TrimSpace(c.Path)
	if trimmed == "" {
		return Config{}, errors.New("sqlite database path is required")
	}
	absolute, err := filepath.Abs(trimmed)
	if err != nil {
		return Config{}, fmt.Errorf("resolve database path %q: %w", c.Path, err)
	}
	c.Path = absolute
	settings, err := c.Settings.normalize()
	if err != nil {
		return Config{}, err
	}
	c.Settings = settings
	if c.ReadConnections <= 0 {
		c.ReadConnections = DefaultReadConnections
	}
	if c.ReadConnections > 64 {
		return Config{}, fmt.Errorf("read connections %d exceeds the 64 maximum", c.ReadConnections)
	}
	if c.BusyAttempts <= 0 {
		c.BusyAttempts = DefaultBusyAttempts
	}
	if c.BusyAttempts > 32 {
		return Config{}, fmt.Errorf("busy attempts %d exceeds the 32 maximum", c.BusyAttempts)
	}
	if c.RetryBaseDelay <= 0 {
		c.RetryBaseDelay = DefaultRetryBaseDelay
	}
	if c.RetryMaxDelay <= 0 {
		c.RetryMaxDelay = DefaultRetryMaxDelay
	}
	if c.RetryMaxDelay < c.RetryBaseDelay {
		return Config{}, fmt.Errorf("retry max delay %s is below the base delay %s", c.RetryMaxDelay, c.RetryBaseDelay)
	}
	if c.MountInfoPath == "" {
		c.MountInfoPath = DefaultMountInfoPath
	}
	return c, nil
}

// Stats is a snapshot of write-path counters. They make contention observable without turning on
// debug logging, which is what "bounded, observable" retry means in practice.
type Stats struct {
	WriteAttempts     uint64
	WriteTransactions uint64
	BusyRetries       uint64
	BusyFailures      uint64
}

// PragmaSnapshot is what a connection reports about itself.
type PragmaSnapshot struct {
	JournalMode         string
	Synchronous         int
	ForeignKeys         int
	BusyTimeoutMS       int
	AutoCheckpointPages int
}

// Check compares a connection against the required settings.
func (p PragmaSnapshot) Check(settings Settings) error {
	if !strings.EqualFold(p.JournalMode, journalModeWAL) {
		return fmt.Errorf("%w: journal_mode is %q, want %q", ErrPragmaMismatch, p.JournalMode, journalModeWAL)
	}
	if p.Synchronous != synchronousFullValue {
		return fmt.Errorf("%w: synchronous is %d, want %d (FULL)", ErrPragmaMismatch, p.Synchronous, synchronousFullValue)
	}
	if p.ForeignKeys != 1 {
		return fmt.Errorf("%w: foreign_keys is %d, want 1", ErrPragmaMismatch, p.ForeignKeys)
	}
	if want := int(settings.BusyTimeout.Milliseconds()); p.BusyTimeoutMS != want {
		return fmt.Errorf("%w: busy_timeout is %d ms, want %d ms", ErrPragmaMismatch, p.BusyTimeoutMS, want)
	}
	if want := settings.autoCheckpointPages(); p.AutoCheckpointPages != want {
		return fmt.Errorf("%w: wal_autocheckpoint is %d, want %d", ErrPragmaMismatch, p.AutoCheckpointPages, want)
	}
	return nil
}

// Database is one open SQLite file with its writer and reader pools.
type Database struct {
	path        string
	settings    Settings
	writer      *sql.DB
	reader      *sql.DB
	readConns   int
	busyAttempt int
	retryBase   time.Duration
	retryMax    time.Duration

	writeMu   sync.Mutex
	closeOnce sync.Once
	closed    atomic.Bool

	stats struct {
		attempts     atomic.Uint64
		transactions atomic.Uint64
		retries      atomic.Uint64
		failures     atomic.Uint64
	}
}

// Open opens (and creates if missing) a database and verifies every pooled connection.
//
// Open is deliberately strict: a connection that does not report WAL, synchronous=FULL, foreign
// keys on and the configured busy timeout fails the open instead of serving requests with weaker
// durability than the project baseline requires.
func Open(ctx context.Context, cfg Config) (*Database, error) {
	normalized, err := cfg.normalize()
	if err != nil {
		return nil, err
	}
	if !normalized.AllowNetworkFilesystem {
		info, detectErr := DetectFilesystem(normalized.MountInfoPath, filepath.Dir(normalized.Path))
		if detectErr != nil {
			return nil, detectErr
		}
		if info.IsNetwork() {
			return nil, fmt.Errorf("%w: %s is on %s mounted at %s; a live WAL database needs a local persistent disk",
				ErrNonLocalFilesystem, normalized.Path, info.Type, info.MountPoint)
		}
	}
	if err := os.MkdirAll(filepath.Dir(normalized.Path), 0o700); err != nil {
		return nil, fmt.Errorf("create database directory for %s: %w", normalized.Path, err)
	}

	writer, err := openPool(normalized.Path, normalized.Settings, false, 1)
	if err != nil {
		return nil, err
	}
	if err := writer.PingContext(ctx); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open database %s: %w", normalized.Path, Classify(err))
	}
	// Verify the writer before opening readers: this is also the connection that converts a new
	// file to WAL, so every later reader sees the final journal mode.
	if _, err := verifyPool(ctx, writer, normalized.Settings, 1); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("open database %s: %w", normalized.Path, err)
	}

	reader, err := openPool(normalized.Path, normalized.Settings, true, normalized.ReadConnections)
	if err != nil {
		_ = writer.Close()
		return nil, err
	}
	if _, err := verifyPool(ctx, reader, normalized.Settings, normalized.ReadConnections); err != nil {
		_ = reader.Close()
		_ = writer.Close()
		return nil, fmt.Errorf("open database %s: %w", normalized.Path, err)
	}

	return &Database{
		path:        normalized.Path,
		settings:    normalized.Settings,
		writer:      writer,
		reader:      reader,
		readConns:   normalized.ReadConnections,
		busyAttempt: normalized.BusyAttempts,
		retryBase:   normalized.RetryBaseDelay,
		retryMax:    normalized.RetryMaxDelay,
	}, nil
}

// openPool opens one database/sql pool with the DSN for the requested role.
func openPool(path string, settings Settings, readOnly bool, maxOpen int) (*sql.DB, error) {
	target := url.URL{Scheme: "file", Path: path}
	target.RawQuery = settings.dsnValues(readOnly).Encode()
	db, err := sql.Open(DriverName, target.String())
	if err != nil {
		return nil, fmt.Errorf("open sqlite pool %s: %w", path, err)
	}
	db.SetMaxOpenConns(maxOpen)
	db.SetMaxIdleConns(maxOpen)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	return db, nil
}

// Path is the absolute database file path.
func (d *Database) Path() string {
	if d == nil {
		return ""
	}
	return d.path
}

// Settings is the pragma contract this handle enforces.
func (d *Database) Settings() Settings {
	if d == nil {
		return Settings{}
	}
	return d.settings
}

// Fingerprint identifies the pragma contract. See Settings.Fingerprint.
func (d *Database) Fingerprint() string {
	return d.Settings().Fingerprint()
}

// Writer exposes the single-connection writer pool. Callers normally use WriteTx instead; the
// pool is exported for migrations, inspection and backup, which need a statement-level handle.
func (d *Database) Writer() *sql.DB {
	if d == nil {
		return nil
	}
	return d.writer
}

// Reader exposes the query-only reader pool.
func (d *Database) Reader() *sql.DB {
	if d == nil {
		return nil
	}
	return d.reader
}

// Stats returns the write-path counters.
func (d *Database) Stats() Stats {
	if d == nil {
		return Stats{}
	}
	return Stats{
		WriteAttempts:     d.stats.attempts.Load(),
		WriteTransactions: d.stats.transactions.Load(),
		BusyRetries:       d.stats.retries.Load(),
		BusyFailures:      d.stats.failures.Load(),
	}
}

// Ping verifies the writer connection is usable.
func (d *Database) Ping(ctx context.Context) error {
	if d == nil || d.writer == nil {
		return ErrClosed
	}
	if d.closed.Load() {
		return ErrClosed
	}
	return Classify(d.writer.PingContext(ctx))
}

// WriteTx runs fn inside one write transaction, replaying the whole function on lock contention.
//
// The function must be safe to run more than once: a replay starts from a fresh transaction, so
// any work done by the abandoned attempt is rolled back by SQLite. Because WriteTx is serialized
// in-process and the pool has one connection, a replay only happens when another process (a
// backup tool, a second instance) held the write lock.
func (d *Database) WriteTx(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if d == nil || d.writer == nil {
		return ErrClosed
	}
	if d.closed.Load() {
		return ErrClosed
	}
	if fn == nil {
		return errors.New("write transaction function is required")
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	var lastErr error
	for attempt := 1; attempt <= d.busyAttempt; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		d.stats.attempts.Add(1)
		lastErr = d.runWriteTx(ctx, fn)
		if lastErr == nil {
			d.stats.transactions.Add(1)
			return nil
		}
		lastErr = Classify(lastErr)
		if !errors.Is(lastErr, ErrBusy) {
			return lastErr
		}
		// The counter is incremented only when another attempt will actually follow. Counting the
		// final failure as a retry would overstate contention, and an operator sizing the retry
		// budget from this number would size it against an event that never happened.
		if attempt == d.busyAttempt {
			break
		}
		d.stats.retries.Add(1)
		if err := sleepBackoff(ctx, attempt, d.retryBase, d.retryMax); err != nil {
			return fmt.Errorf("%w: retry cancelled after %d attempts: %w", ErrBusy, attempt, lastErr)
		}
	}
	d.stats.failures.Add(1)
	return fmt.Errorf("%w: write lock not acquired after %d attempts: %w", ErrBusy, d.busyAttempt, lastErr)
}

// runWriteTx performs exactly one attempt.
func (d *Database) runWriteTx(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	// The DSN sets _txlock=immediate, so this BEGIN already takes the write lock and the busy
	// timeout applies here rather than at the first write statement.
	tx, err := d.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			// Rollback after a failed Commit or an error inside fn is the expected path; a
			// closed transaction reports driver.ErrTxDone, which is not actionable here.
			_ = tx.Rollback()
		}
	}()
	if err := fn(ctx, tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	committed = true
	return nil
}

// sleepBackoff waits for the retry delay or returns when the context ends.
func sleepBackoff(ctx context.Context, attempt int, base, maxDelay time.Duration) error {
	delay := base
	for step := 1; step < attempt && delay < maxDelay; step++ {
		delay *= 2
		if delay > maxDelay {
			delay = maxDelay
		}
	}
	// Up to 25% jitter keeps two contending processes from retrying in lockstep.
	window := int64(delay) / 4
	if window > 0 {
		delay += time.Duration(rand.Int64N(window))
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// VerifyPragmas re-reads the pragma contract on every pooled connection.
//
// It is exported because "every connection, not just the first one" is exactly the property a
// pool can silently lose: a DSN change that only applies to new connections would show up here.
func (d *Database) VerifyPragmas(ctx context.Context) (PragmaSnapshot, error) {
	if d == nil || d.writer == nil || d.reader == nil {
		return PragmaSnapshot{}, ErrClosed
	}
	if d.closed.Load() {
		return PragmaSnapshot{}, ErrClosed
	}
	if _, err := verifyPool(ctx, d.writer, d.settings, 1); err != nil {
		return PragmaSnapshot{}, err
	}
	return verifyPool(ctx, d.reader, d.settings, d.readConns)
}

// queryer is satisfied by *sql.DB, *sql.Conn and *sql.Tx.
type queryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// verifyPool opens every connection of a pool concurrently and checks the pragmas on each one.
func verifyPool(ctx context.Context, db *sql.DB, settings Settings, connections int) (PragmaSnapshot, error) {
	if connections < 1 {
		connections = 1
	}
	type result struct {
		snapshot PragmaSnapshot
		err      error
	}
	results := make([]result, connections)
	var wg sync.WaitGroup
	for index := 0; index < connections; index++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			conn, err := db.Conn(ctx)
			if err != nil {
				results[slot] = result{err: err}
				return
			}
			defer func() { _ = conn.Close() }()
			snapshot, err := readPragmaSnapshot(ctx, conn)
			results[slot] = result{snapshot: snapshot, err: err}
		}(index)
	}
	wg.Wait()
	for index, item := range results {
		if item.err != nil {
			return PragmaSnapshot{}, fmt.Errorf("read pragmas on connection %d: %w", index, item.err)
		}
		if err := item.snapshot.Check(settings); err != nil {
			return PragmaSnapshot{}, fmt.Errorf("connection %d: %w", index, err)
		}
	}
	return results[0].snapshot, nil
}

// readPragmaSnapshot reads the five settings from one connection.
func readPragmaSnapshot(ctx context.Context, q queryer) (PragmaSnapshot, error) {
	var snapshot PragmaSnapshot
	if err := q.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&snapshot.JournalMode); err != nil {
		return PragmaSnapshot{}, fmt.Errorf("read journal_mode: %w", err)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&snapshot.Synchronous); err != nil {
		return PragmaSnapshot{}, fmt.Errorf("read synchronous: %w", err)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA foreign_keys").Scan(&snapshot.ForeignKeys); err != nil {
		return PragmaSnapshot{}, fmt.Errorf("read foreign_keys: %w", err)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&snapshot.BusyTimeoutMS); err != nil {
		return PragmaSnapshot{}, fmt.Errorf("read busy_timeout: %w", err)
	}
	if err := q.QueryRowContext(ctx, "PRAGMA wal_autocheckpoint").Scan(&snapshot.AutoCheckpointPages); err != nil {
		return PragmaSnapshot{}, fmt.Errorf("read wal_autocheckpoint: %w", err)
	}
	return snapshot, nil
}

// CheckpointMode is one of the four documented PRAGMA wal_checkpoint modes.
type CheckpointMode string

// Checkpoint modes. Only these four values exist, which is why Checkpoint can build the PRAGMA
// text from the constant instead of taking a caller-supplied string.
const (
	CheckpointPassive  CheckpointMode = "PASSIVE"
	CheckpointFull     CheckpointMode = "FULL"
	CheckpointRestart  CheckpointMode = "RESTART"
	CheckpointTruncate CheckpointMode = "TRUNCATE"
)

// CheckpointResult reports what a checkpoint did. Busy is 1 when another connection blocked the
// checkpoint before it could finish; the remaining counters describe WAL frames.
type CheckpointResult struct {
	Mode              CheckpointMode
	Busy              int
	LogFrames         int
	CheckpointedFrame int
}

// Checkpoint runs a WAL checkpoint. TRUNCATE is the mode used at shutdown and before an offline
// copy because it also shrinks the WAL file to zero bytes.
func (d *Database) Checkpoint(ctx context.Context, mode CheckpointMode) (CheckpointResult, error) {
	if d == nil || d.writer == nil {
		return CheckpointResult{}, ErrClosed
	}
	if d.closed.Load() {
		return CheckpointResult{}, ErrClosed
	}
	switch mode {
	case CheckpointPassive, CheckpointFull, CheckpointRestart, CheckpointTruncate:
	default:
		return CheckpointResult{}, fmt.Errorf("unknown checkpoint mode %q", mode)
	}
	result := CheckpointResult{Mode: mode}
	row := d.writer.QueryRowContext(ctx, "PRAGMA wal_checkpoint("+string(mode)+")")
	if err := row.Scan(&result.Busy, &result.LogFrames, &result.CheckpointedFrame); err != nil {
		return CheckpointResult{}, fmt.Errorf("run wal_checkpoint(%s): %w", mode, Classify(err))
	}
	return result, nil
}

// IntegrityCheck runs PRAGMA integrity_check and fails unless SQLite reports "ok".
//
// The full report is summarised to a bounded number of lines: an integrity failure on a large
// file can list thousands of broken pages, and a log line is not a report.
func (d *Database) IntegrityCheck(ctx context.Context) error {
	if d == nil || d.writer == nil {
		return ErrClosed
	}
	return runIntegrityCheck(ctx, d.writer)
}

// Vacuum rewrites the database to reclaim free pages.
//
// VACUUM is an operator action, not a background one: it takes the writer for the whole
// operation, needs room for a second copy of the file and can fail with SQLITE_FULL. It therefore
// holds the same in-process write mutex as WriteTx, so a concurrent application write cannot
// interleave with the rewrite. It must not run inside a transaction, and SQLite rejects it.
func (d *Database) Vacuum(ctx context.Context) error {
	if d == nil || d.writer == nil {
		return ErrClosed
	}
	if d.closed.Load() {
		return ErrClosed
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if _, err := d.writer.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("vacuum database: %w", Classify(err))
	}
	return nil
}

// runIntegrityCheck is shared with the read-only inspection path in the backup package.
func runIntegrityCheck(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA integrity_check")
	if err != nil {
		return fmt.Errorf("run integrity_check: %w", Classify(err))
	}
	defer func() { _ = rows.Close() }()
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return fmt.Errorf("scan integrity_check: %w", err)
		}
		if strings.EqualFold(strings.TrimSpace(line), "ok") {
			continue
		}
		if len(problems) < 5 {
			problems = append(problems, line)
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read integrity_check: %w", Classify(err))
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", ErrIntegrity, strings.Join(problems, "; "))
	}
	return nil
}

// CheckForeignKeys runs PRAGMA foreign_key_check and reports the first violations.
//
// integrity_check does not validate foreign keys, so a restore is only proven consistent when
// both run.
func (d *Database) CheckForeignKeys(ctx context.Context) error {
	if d == nil || d.writer == nil {
		return ErrClosed
	}
	return runForeignKeyCheck(ctx, d.writer)
}

func runForeignKeyCheck(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return fmt.Errorf("run foreign_key_check: %w", Classify(err))
	}
	defer func() { _ = rows.Close() }()
	var violations []string
	for rows.Next() {
		var (
			table  string
			rowid  sql.NullInt64
			parent string
			fkID   sql.NullInt64
		)
		if err := rows.Scan(&table, &rowid, &parent, &fkID); err != nil {
			return fmt.Errorf("scan foreign_key_check: %w", err)
		}
		if len(violations) < 5 {
			violations = append(violations, fmt.Sprintf("%s row %d references %s", table, rowid.Int64, parent))
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("read foreign_key_check: %w", Classify(err))
	}
	if len(violations) > 0 {
		return fmt.Errorf("%w: %s", ErrIntegrity, strings.Join(violations, "; "))
	}
	return nil
}

// Close closes both pools. It is idempotent.
//
// Closing the last connection is what makes SQLite checkpoint the WAL and remove the -wal and
// -shm files, so Close returns the error of that cleanup rather than discarding it.
func (d *Database) Close() error {
	if d == nil {
		return nil
	}
	var err error
	d.closeOnce.Do(func() {
		d.closed.Store(true)
		d.writeMu.Lock()
		defer d.writeMu.Unlock()
		if d.reader != nil {
			err = errors.Join(err, d.reader.Close())
		}
		if d.writer != nil {
			err = errors.Join(err, d.writer.Close())
		}
	})
	return err
}

// OpenReadOnly opens an existing database file for inspection.
//
// The handle is intentionally weaker than Database: it cannot set synchronous or convert the
// journal mode, because SQLite refuses those on a read-only file. It exists for verifying a
// backup before restoring it, and must not be used to serve application reads.
func OpenReadOnly(ctx context.Context, path string) (*sql.DB, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return nil, fmt.Errorf("resolve database path %q: %w", path, err)
	}
	if _, statErr := os.Stat(absolute); statErr != nil {
		return nil, fmt.Errorf("open read-only database %s: %w", absolute, statErr)
	}
	values := url.Values{}
	values.Set("mode", "ro")
	values.Add("_pragma", fmt.Sprintf("busy_timeout(%d)", DefaultBusyTimeout.Milliseconds()))
	target := url.URL{Scheme: "file", Path: absolute}
	target.RawQuery = values.Encode()
	db, err := sql.Open(DriverName, target.String())
	if err != nil {
		return nil, fmt.Errorf("open read-only sqlite pool %s: %w", absolute, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("open read-only database %s: %w", absolute, Classify(err))
	}
	return db, nil
}

// IntegrityCheckFile runs an integrity check on a closed database file.
func IntegrityCheckFile(ctx context.Context, path string) error {
	db, err := OpenReadOnly(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return runIntegrityCheck(ctx, db)
}

// ForeignKeyCheckFile runs a foreign-key check on a closed database file.
func ForeignKeyCheckFile(ctx context.Context, path string) error {
	db, err := OpenReadOnly(ctx, path)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	return runForeignKeyCheck(ctx, db)
}

// Version reports the SQLite library version, which the backup summary records so a restore can
// be compared against the version that produced the file.
func (d *Database) Version(ctx context.Context) (string, error) {
	if d == nil || d.writer == nil {
		return "", ErrClosed
	}
	var version string
	if err := d.writer.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		return "", fmt.Errorf("read sqlite_version: %w", err)
	}
	return version, nil
}
