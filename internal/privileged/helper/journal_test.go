package helper_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/privileged/helper"
)

// TestJournalIsAppendOnlyBoundedAndPrivate proves the audit journal's operational properties.
//
// The journal is the helper's own evidence: it must never be rewritten, it must be readable
// only by its owner, and its size must be bounded so a busy host cannot fill the disk with
// privileged-operation records.
func TestJournalIsAppendOnlyBoundedAndPrivate(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "audit.jsonl")
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: path, MaxBytes: 512})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for index := 0; index < 40; index++ {
		record := helper.AuditRecord{
			AuditID:    "audit",
			Phase:      "result",
			Outcome:    "ok",
			OccurredAt: "2026-01-01T00:00:00Z",
			TaskID:     strings.Repeat("t", 20),
		}
		if err := journal.Record(context.Background(), record); err != nil {
			t.Fatalf("record %d: %v", index, err)
		}
	}
	if err := journal.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("journal mode = %#o, want 0600", info.Mode().Perm())
	}
	if info.Size() > 512 {
		t.Fatalf("journal is %d bytes, above its bound", info.Size())
	}
	rotated, err := os.Stat(path + ".1")
	if err != nil {
		t.Fatalf("rotation file: %v", err)
	}
	if rotated.Size() == 0 || rotated.Size() > 512 {
		t.Fatalf("rotation is %d bytes", rotated.Size())
	}
	for _, candidate := range []string{path, path + ".1"} {
		file, err := os.Open(candidate)
		if err != nil {
			t.Fatalf("open %s: %v", candidate, err)
		}
		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			var record helper.AuditRecord
			if err := json.Unmarshal(scanner.Bytes(), &record); err != nil {
				_ = file.Close()
				t.Fatalf("%s holds a non-JSON line: %v", candidate, err)
			}
		}
		if err := scanner.Err(); err != nil {
			_ = file.Close()
			t.Fatalf("scan %s: %v", candidate, err)
		}
		_ = file.Close()
	}

	// Reopening appends instead of truncating: a restart cannot erase the evidence before it.
	reopened, err := helper.OpenJournal(helper.JournalConfig{Path: path})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := reopened.Record(context.Background(), helper.AuditRecord{AuditID: "after-restart", Phase: "result", Outcome: "ok"}); err != nil {
		t.Fatalf("record after reopen: %v", err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatalf("close reopened: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(data), "after-restart") {
		t.Fatal("the reopened journal lost the new record")
	}
}

// TestJournalRefusesAGroupAccessibleFile proves the sink does not silently use a file another
// account could rewrite.
func TestJournalRefusesAGroupAccessibleFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := helper.OpenJournal(helper.JournalConfig{Path: path}); err == nil {
		t.Fatal("a 0644 journal was accepted")
	}
}

// TestMemoryAuditFailsClosed proves the test sink can present an unwritable journal.
func TestMemoryAuditFailsClosed(t *testing.T) {
	sink := &helper.MemoryAudit{}
	if err := sink.Record(context.Background(), helper.AuditRecord{AuditID: "1"}); err != nil {
		t.Fatalf("record: %v", err)
	}
	if len(sink.Records()) != 1 {
		t.Fatalf("records = %d", len(sink.Records()))
	}
	sink.SetError(errors.New("disk full"))
	if err := sink.Record(context.Background(), helper.AuditRecord{AuditID: "2"}); err == nil {
		t.Fatal("the failing sink accepted a record")
	}
}
