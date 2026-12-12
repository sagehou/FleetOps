package store

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newDB(t *testing.T, opts Options) *DB {
	t.Helper()

	db, err := Open(filepath.Join(t.TempDir(), "test.db"), opts)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() {
		_ = db.Close()
	})

	return db
}

func TestPutGetDeleteRoundTrip(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{})

	if err := db.Put("tasks", "task-1", []byte("accepted")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	record, found, err := db.Get("tasks", "task-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !found {
		t.Fatal("record not found after Put")
	}
	if string(record.Value) != "accepted" {
		t.Errorf("value = %q, want accepted", record.Value)
	}
	if record.Revision == 0 {
		t.Error("revision must be assigned on commit")
	}

	if err := db.Delete("tasks", "task-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	_, found, err = db.Get("tasks", "task-1")
	if err != nil {
		t.Fatalf("Get after Delete: %v", err)
	}
	if found {
		t.Error("record still present after Delete")
	}
}

func TestKeysAreSortedAndNamespaced(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{})
	for _, key := range []string{"b", "a", "c"} {
		if err := db.Put("tasks", key, []byte("x")); err != nil {
			t.Fatalf("Put %s: %v", key, err)
		}
	}
	if err := db.Put("other", "z", []byte("x")); err != nil {
		t.Fatalf("Put other: %v", err)
	}

	keys, err := db.Keys("tasks")
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	if strings.Join(keys, ",") != "a,b,c" {
		t.Errorf("keys = %v, want sorted a,b,c", keys)
	}
}

func TestBeginReturnsBusyWhenLocked(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{BusyTimeout: 0})

	holder, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	t.Cleanup(func() {
		_ = holder.Rollback()
	})

	if _, err := db.Begin(); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Begin error = %v, want ErrBusy", err)
	}
}

func TestBusyTimeoutWaitsThenFails(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{BusyTimeout: 20 * time.Millisecond, BusyRetry: time.Millisecond})

	holder, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	defer func() {
		_ = holder.Rollback()
	}()

	if _, err := db.Begin(); !errors.Is(err, ErrBusy) {
		t.Fatalf("error = %v, want ErrBusy after the timeout", err)
	}
}

func TestCapacityRefusesOversizedWrite(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{CapacityBytes: 64})

	err := db.Put("tasks", "task-1", []byte(strings.Repeat("x", 512)))
	if !errors.Is(err, ErrDiskFull) {
		t.Fatalf("error = %v, want ErrDiskFull", err)
	}

	_, found, err := db.Get("tasks", "task-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if found {
		t.Error("a refused write must not be stored")
	}
	if db.Stats().Records != 0 {
		t.Errorf("records = %d, want 0", db.Stats().Records)
	}
}

func TestRollbackDiscardsStagedWrites(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{})

	tx, err := db.Begin()
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	if err := tx.Put("tasks", "task-1", []byte("accepted")); err != nil {
		t.Fatalf("staged Put: %v", err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}

	_, found, err := db.Get("tasks", "task-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if found {
		t.Error("a rolled-back write must not be visible")
	}
}

func TestRecoveryTruncatesTornTail(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "recover.db")
	db, err := Open(path, Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := db.Put("tasks", "task-1", []byte("accepted")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	file, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open for torn append: %v", err)
	}
	if _, err := file.WriteString(`{"namespace":"tasks","key":"task-2","val`); err != nil {
		t.Fatalf("write torn record: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close torn append: %v", err)
	}

	reopened, err := Open(path, Options{})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() {
		_ = reopened.Close()
	}()

	stats := reopened.Stats()
	if !stats.Recovered {
		t.Error("expected the datastore to report recovery")
	}
	if stats.Records != 1 {
		t.Errorf("records = %d, want 1", stats.Records)
	}
	_, found, err := reopened.Get("tasks", "task-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if !found {
		t.Error("the committed record must survive recovery")
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	t.Parallel()

	if _, err := Open("", Options{}); err == nil {
		t.Fatal("expected an error for an empty path")
	}
}

func TestClosedDBRejectsOperations(t *testing.T) {
	t.Parallel()

	db, err := Open(filepath.Join(t.TempDir(), "closed.db"), Options{})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if _, err := db.Begin(); !errors.Is(err, ErrClosed) {
		t.Errorf("Begin on a closed datastore = %v, want ErrClosed", err)
	}
	if _, _, err := db.Get("tasks", "task-1"); !errors.Is(err, ErrClosed) {
		t.Errorf("Get on a closed datastore = %v, want ErrClosed", err)
	}
	if _, err := db.Keys("tasks"); !errors.Is(err, ErrClosed) {
		t.Errorf("Keys on a closed datastore = %v, want ErrClosed", err)
	}
}

func TestSnapshotIsOrderedByRevision(t *testing.T) {
	t.Parallel()

	db := newDB(t, Options{})
	for _, key := range []string{"a", "b", "c"} {
		if err := db.Put("tasks", key, []byte("x")); err != nil {
			t.Fatalf("Put %s: %v", key, err)
		}
	}

	records, err := db.Snapshot()
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("records = %d, want 3", len(records))
	}
	for i := 1; i < len(records); i++ {
		if records[i-1].Revision >= records[i].Revision {
			t.Errorf("snapshot is not ordered: %d then %d", records[i-1].Revision, records[i].Revision)
		}
	}
}
