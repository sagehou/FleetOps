// Package store provides the disposable datastore fixture used by the
// integration harness.
//
// Issue #4 owns the real Control Plane SQLite persistence layer. This package
// is deliberately a test double and not a product API: it is a small,
// append-only database file with WAL-like commit grouping, an exclusive writer
// lock and a configurable capacity, so the harness can inject "SQLite busy" and
// "disk full" deterministically using the standard library only. The harness
// consumes it through the narrow surface below, so #4 and #5 can swap in the
// real driver without touching the cases.
package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Sentinel errors returned by the fixture datastore.
var (
	// ErrBusy reports that another writer holds the datastore lock past the
	// configured busy timeout. Callers are expected to retry a bounded number of
	// times, exactly as they must for a real SQLite busy handler.
	ErrBusy = errors.New("store: datastore is busy")
	// ErrDiskFull reports that a commit would exceed the configured capacity.
	// Nothing is written, so a caller can still fail closed and stop
	// acknowledging work.
	ErrDiskFull = errors.New("store: not enough space for the write")
	// ErrClosed reports use of a closed datastore or transaction.
	ErrClosed = errors.New("store: datastore is closed")
)

// Options configures a datastore fixture.
type Options struct {
	// CapacityBytes bounds the size of the data file. Zero means unbounded.
	// Lower it at runtime to simulate a disk that fills up mid-run.
	CapacityBytes int64
	// BusyTimeout is how long a writer waits for another writer's lock before
	// reporting ErrBusy. Zero fails immediately.
	BusyTimeout   time.Duration
	// BusyRetry is the interval between lock attempts. Zero uses 5ms.
	BusyRetry     time.Duration
}

// Record is one stored value together with its commit metadata.
type Record struct {
	Namespace string    `json:"namespace"`
	Key       string    `json:"key"`
	Value     []byte    `json:"value,omitempty"`
	Revision  uint64    `json:"revision"`
	Committed time.Time `json:"committedAt"`
	Deleted   bool      `json:"deleted,omitempty"`
}

// Stats describes the datastore after a commit.
type Stats struct {
	Records    int
	Revision   uint64
	UsedBytes  int64
	Capacity   int64
	Recovered  bool
	BusyWaited time.Duration
}

type pending struct {
	namespace string
	key       string
	value     []byte
	deleted   bool
}

// DB is one open datastore fixture.
type DB struct {
	path     string
	lockPath string
	options  Options

	mu        sync.Mutex
	file      *os.File
	state     map[string]Record
	revision  uint64
	used      int64
	capacity  int64
	recovered bool
	closed    bool
	// lockMu guards the lock-file handle. Only the transaction holding the
	// exclusive lock may release it, but the handle itself is read from Commit
	// and Close, which can run on different goroutines.
	lockMu    sync.Mutex
	lock      *os.File
}

// Open creates or recovers a datastore at path.
//
// A file whose last record was interrupted mid-write is truncated back to the
// last complete record, which mirrors what a WAL recovery does after a crash.
func Open(path string, opts Options) (*DB, error) {
	if path == "" {
		return nil, errors.New("store: empty datastore path")
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("store: create datastore directory: %w", err)
	}

	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("store: open datastore: %w", err)
	}

	db := &DB{
		path:     path,
		lockPath: path + ".lock",
		options:  withDefaults(opts),
		file:     file,
		state:    make(map[string]Record),
		capacity: opts.CapacityBytes,
	}
	if err := db.replay(); err != nil {
		_ = file.Close()

		return nil, err
	}

	return db, nil
}

func withDefaults(opts Options) Options {
	if opts.BusyRetry <= 0 {
		opts.BusyRetry = 5 * time.Millisecond
	}
	if opts.BusyTimeout < 0 {
		opts.BusyTimeout = 0
	}

	return opts
}

func (db *DB) replay() error {
	data, err := io.ReadAll(db.file)
	if err != nil {
		return fmt.Errorf("store: read datastore: %w", err)
	}

	complete := data
	truncateTo := int64(-1)
	if len(data) > 0 && data[len(data)-1] != '\n' {
		// The process died during an append: keep only complete records.
		db.recovered = true
		if idx := bytes.LastIndexByte(data, '\n'); idx >= 0 {
			complete = data[:idx+1]
			truncateTo = int64(idx + 1)
		} else {
			complete = nil
			truncateTo = 0
		}
	}

	for _, line := range bytes.Split(complete, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}

		var record Record
		if err := json.Unmarshal(line, &record); err != nil {
			return fmt.Errorf("store: corrupt record in %s: %w", db.path, err)
		}
		if record.Deleted {
			delete(db.state, indexKey(record.Namespace, record.Key))
		} else {
			db.state[indexKey(record.Namespace, record.Key)] = record
		}
		if record.Revision > db.revision {
			db.revision = record.Revision
		}
	}

	db.used = int64(len(complete))
	if truncateTo >= 0 {
		if err := db.file.Truncate(truncateTo); err != nil {
			return fmt.Errorf("store: truncate recovered datastore: %w", err)
		}
	}
	if _, err := db.file.Seek(0, io.SeekEnd); err != nil {
		return fmt.Errorf("store: position datastore: %w", err)
	}

	return nil
}

func indexKey(namespace, key string) string {
	return namespace + "\x00" + key
}

// Path reports the data file location.
func (db *DB) Path() string {
	return db.path
}

// LockPath reports the writer lock location.
func (db *DB) LockPath() string {
	return db.lockPath
}

// Begin starts an exclusive write transaction. The lock is held until Commit or
// Rollback, so a second writer can observe a busy datastore.
func (db *DB) Begin() (*Tx, error) {
	db.mu.Lock()
	closed := db.closed
	db.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}

	if err := db.acquireLock(); err != nil {
		return nil, err
	}

	return &Tx{db: db}, nil
}

func (db *DB) acquireLock() error {
	deadline := time.Now().Add(db.options.BusyTimeout)
	for {
		lock, err := os.OpenFile(db.lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = fmt.Fprintf(lock, "%d %s\n", os.Getpid(), time.Now().UTC().Format(time.RFC3339Nano))
			db.lockMu.Lock()
			db.lock = lock
			db.lockMu.Unlock()

			return nil
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("store: acquire write lock: %w", err)
		}
		if !time.Now().Before(deadline) {
			return fmt.Errorf("%w: writer lock %s held by another transaction", ErrBusy, db.lockPath)
		}
		time.Sleep(db.options.BusyRetry)
	}
}

func (db *DB) releaseLock() error {
	db.lockMu.Lock()
	lock := db.lock
	db.lock = nil
	db.lockMu.Unlock()

	if lock == nil {
		return nil
	}

	closeErr := lock.Close()
	removeErr := os.Remove(db.lockPath)
	if closeErr != nil {
		return fmt.Errorf("store: release write lock: %w", closeErr)
	}
	if removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
		return fmt.Errorf("store: remove write lock: %w", removeErr)
	}

	return nil
}

// Put writes one value in its own short transaction, like a single-statement
// commit.
func (db *DB) Put(namespace, key string, value []byte) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}

	defer func() {
		_ = tx.Rollback()
	}()

	if err := tx.Put(namespace, key, value); err != nil {
		return err
	}

	return tx.Commit()
}

// Get reads one value. Reads do not take the writer lock, which mirrors WAL
// readers running alongside a writer.
func (db *DB) Get(namespace, key string) (Record, bool, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.closed {
		return Record{}, false, ErrClosed
	}

	record, ok := db.state[indexKey(namespace, key)]

	return record, ok, nil
}

// Delete removes one value in its own short transaction.
func (db *DB) Delete(namespace, key string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}

	defer func() {
		_ = tx.Rollback()
	}()

	if err := tx.Delete(namespace, key); err != nil {
		return err
	}

	return tx.Commit()
}

// Keys lists the keys in a namespace in sorted order.
func (db *DB) Keys(namespace string) ([]string, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.closed {
		return nil, ErrClosed
	}

	keys := make([]string, 0, len(db.state))
	prefix := namespace + "\x00"
	for key := range db.state {
		if after, ok := strings.CutPrefix(key, prefix); ok {
			keys = append(keys, after)
		}
	}
	sort.Strings(keys)

	return keys, nil
}

// Snapshot returns every visible record ordered by revision.
func (db *DB) Snapshot() ([]Record, error) {
	db.mu.Lock()
	defer db.mu.Unlock()

	if db.closed {
		return nil, ErrClosed
	}

	records := make([]Record, 0, len(db.state))
	for _, record := range db.state {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].Revision < records[j].Revision
	})

	return records, nil
}

// SetCapacityBytes changes the write budget at runtime. A value at or below the
// space already used makes every further commit fail with ErrDiskFull.
func (db *DB) SetCapacityBytes(capacity int64) {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.capacity = capacity
}

// Stats reports the current datastore state.
func (db *DB) Stats() Stats {
	db.mu.Lock()
	defer db.mu.Unlock()

	return Stats{
		Records:   len(db.state),
		Revision:  db.revision,
		UsedBytes: db.used,
		Capacity:  db.capacity,
		Recovered: db.recovered,
	}
}

// Close releases the file handle and any held writer lock.
func (db *DB) Close() error {
	db.mu.Lock()
	if db.closed {
		db.mu.Unlock()

		return nil
	}
	db.closed = true
	file := db.file
	db.mu.Unlock()

	closeErr := file.Close()
	lockErr := db.releaseLock()

	if closeErr != nil {
		return fmt.Errorf("store: close datastore: %w", closeErr)
	}

	return lockErr
}

// Tx groups several writes into one atomic commit.
type Tx struct {
	db     *DB
	staged []pending
	done   bool
}

// Put stages a value.
func (tx *Tx) Put(namespace, key string, value []byte) error {
	if tx.done {
		return ErrClosed
	}

	tx.staged = append(tx.staged, pending{namespace: namespace, key: key, value: value})

	return nil
}

// Delete stages a removal.
func (tx *Tx) Delete(namespace, key string) error {
	if tx.done {
		return ErrClosed
	}

	tx.staged = append(tx.staged, pending{namespace: namespace, key: key, deleted: true})

	return nil
}

// Commit appends every staged record and fsyncs before returning, so a caller
// may acknowledge the work only after Commit succeeds.
func (tx *Tx) Commit() error {
	if tx.done {
		return ErrClosed
	}

	db := tx.db

	db.mu.Lock()
	if db.closed {
		db.mu.Unlock()

		return ErrClosed
	}

	now := time.Now().UTC()
	revision := db.revision
	committed := make([]Record, 0, len(tx.staged))

	var buf bytes.Buffer
	for _, entry := range tx.staged {
		revision++
		record := Record{
			Namespace: entry.namespace,
			Key:       entry.key,
			Value:     entry.value,
			Revision:  revision,
			Committed: now,
			Deleted:   entry.deleted,
		}
		line, err := json.Marshal(record)
		if err != nil {
			db.mu.Unlock()

			return fmt.Errorf("store: encode record: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		committed = append(committed, record)
	}

	if db.capacity > 0 && db.used+int64(buf.Len()) > db.capacity {
		used, capacity := db.used, db.capacity
		db.mu.Unlock()

		return fmt.Errorf("%w: need %d bytes, %d of %d bytes in use", ErrDiskFull, buf.Len(), used, capacity)
	}

	if _, err := db.file.Write(buf.Bytes()); err != nil {
		db.mu.Unlock()

		return fmt.Errorf("store: append records: %w", err)
	}
	if err := db.file.Sync(); err != nil {
		db.mu.Unlock()

		return fmt.Errorf("store: sync datastore: %w", err)
	}

	for _, record := range committed {
		if record.Deleted {
			delete(db.state, indexKey(record.Namespace, record.Key))
			continue
		}
		db.state[indexKey(record.Namespace, record.Key)] = record
	}
	db.revision = revision
	db.used += int64(buf.Len())
	db.mu.Unlock()

	tx.done = true

	return db.releaseLock()
}

// Rollback discards every staged write and releases the writer lock.
func (tx *Tx) Rollback() error {
	if tx.done {
		return nil
	}

	tx.done = true
	tx.staged = nil

	return tx.db.releaseLock()
}
