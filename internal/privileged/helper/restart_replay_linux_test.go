//go:build linux

package helper_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// TestHelperRejectsReplayAfterRestart proves a signed invocation stays single-use across a
// helper restart and journal rotation, while an unused nonce still executes normally.
func TestHelperRejectsReplayAfterRestart(t *testing.T) {
	directory := t.TempDir()
	journalPath := filepath.Join(directory, "audit.jsonl")

	firstJournal, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath})
	if err != nil {
		t.Fatalf("open the first journal: %v", err)
	}
	first := newFixture(t, func(config *helper.Config) { config.Audit = firstJournal })
	original := first.request(t, nil)
	if response := first.send(t, original); response.Status != protocol.StatusOK || response.ReasonCode != "" {
		t.Fatalf("first execution: status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if calls := first.host.Calls(); len(calls) != 1 {
		t.Fatalf("first helper calls = %v, want exactly one", calls)
	}

	first.cleanup()
	if err := firstJournal.Close(); err != nil {
		t.Fatalf("close the first journal: %v", err)
	}

	rotated, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath, MaxBytes: 512})
	if err != nil {
		t.Fatalf("reopen the journal: %v", err)
	}
	t.Cleanup(func() { _ = rotated.Close() })
	for index := 0; index < 8; index++ {
		if err := rotated.Record(context.Background(), helper.AuditRecord{
			AuditID: "rotation",
			Phase:   "result",
			Outcome: protocol.StatusOK,
		}); err != nil {
			t.Fatalf("rotate the journal record %d: %v", index, err)
		}
	}
	if _, err := os.Stat(journalPath + ".1"); err != nil {
		t.Fatalf("the journal did not rotate: %v", err)
	}

	second := newFixture(t, func(config *helper.Config) {
		config.Audit = rotated
		config.Keys = []helper.TrustedKey{{Fingerprint: first.key.Fingerprint, PublicKey: first.key.PublicKey}}
	})

	replay := second.send(t, original)
	if replay.Status != protocol.StatusDenied || replay.ReasonCode != protocol.ReasonNonceReplayed {
		t.Fatalf("replay after restart: status = %q reason = %q", replay.Status, replay.ReasonCode)
	}
	if calls := second.host.Calls(); len(calls) != 0 {
		t.Fatalf("the second helper executed a replayed request: %v", calls)
	}

	fresh := first.request(t, nil)
	if response := second.send(t, fresh); response.Status != protocol.StatusOK || response.ReasonCode != "" {
		t.Fatalf("fresh request after restart: status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if calls := second.host.Calls(); len(calls) != 1 {
		t.Fatalf("second helper calls = %v, want exactly one fresh execution", calls)
	}
}

// TestHelperDeniesUnavailableReplayStore proves the helper refuses to execute a host operation
// when the durable replay store cannot be used, even though the audit journal itself still opens.
func TestHelperDeniesUnavailableReplayStore(t *testing.T) {
	directory := t.TempDir()
	journalPath := filepath.Join(directory, "audit.jsonl")

	if err := os.WriteFile(journalPath+".replay", []byte("not a replay directory"), 0o600); err != nil {
		t.Fatalf("preset the replay path: %v", err)
	}
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath})
	if err != nil {
		t.Fatalf("open the journal: %v", err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	if err := journal.Record(context.Background(), helper.AuditRecord{
		AuditID: "open-check",
		Phase:   "result",
		Outcome: protocol.StatusOK,
	}); err != nil {
		t.Fatalf("record to the journal: %v", err)
	}

	f := newFixture(t, func(config *helper.Config) { config.Audit = journal })
	response := f.send(t, f.request(t, nil))
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonAuditUnavailable {
		t.Fatalf("unavailable replay store: status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if calls := f.host.Calls(); len(calls) != 0 {
		t.Fatalf("the host executed without a durable replay store: %v", calls)
	}
}

type delayedAcceptance struct {
	helper.AuditSink
	accepted atomic.Bool
}

func (a *delayedAcceptance) Record(ctx context.Context, record helper.AuditRecord) error {
	if err := a.AuditSink.Record(ctx, record); err != nil {
		return err
	}
	if record.Phase == "accepted" {
		a.accepted.Store(true)
	}
	return nil
}

func TestHelperRechecksExpiryAfterAcceptance(t *testing.T) {
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: filepath.Join(t.TempDir(), "audit.jsonl")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	audit := &delayedAcceptance{AuditSink: journal}
	f := newFixture(t, func(config *helper.Config) {
		config.Audit = audit
		config.Now = func() time.Time {
			if audit.accepted.Load() {
				return time.Now().Add(protocol.MaxValidity + protocol.MaxClockSkew)
			}
			return time.Now()
		}
	})
	response := f.send(t, f.request(t, nil))
	if !audit.accepted.Load() || response.Status != protocol.StatusDenied ||
		response.ReasonCode != protocol.ReasonAuthorizationExpired || len(f.host.Calls()) != 0 {
		t.Fatalf("expired during audit: status=%s reason=%s calls=%d", response.Status, response.ReasonCode, len(f.host.Calls()))
	}
}

// TestHelperRejectsConfirmationReplayAfterRestart proves a consumed confirmation stays single-use
// across helper restart and journal rotation even when the replay carries a fresh nonce.
func TestHelperRejectsConfirmationReplayAfterRestart(t *testing.T) {
	directory := t.TempDir()
	journalPath := filepath.Join(directory, "audit.jsonl")
	firstJournal, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath})
	if err != nil {
		t.Fatalf("open the first journal: %v", err)
	}
	first := newFixture(t, func(config *helper.Config) { config.Audit = firstJournal })
	original := first.request(t, nil)
	if response := first.send(t, original); response.Status != protocol.StatusOK || response.ReasonCode != "" {
		t.Fatalf("first execution: status=%s reason=%s", response.Status, response.ReasonCode)
	}
	if calls := first.host.Calls(); len(calls) != 1 {
		t.Fatalf("first host calls = %v, want one", calls)
	}
	first.cleanup()
	if err := firstJournal.Close(); err != nil {
		t.Fatalf("close the first journal: %v", err)
	}
	rotated, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath, MaxBytes: 512})
	if err != nil {
		t.Fatalf("reopen the journal: %v", err)
	}
	t.Cleanup(func() { _ = rotated.Close() })
	for index := 0; index < 8; index++ {
		if err := rotated.Record(context.Background(), helper.AuditRecord{
			AuditID: "rotation", Phase: "result", Outcome: protocol.StatusOK,
		}); err != nil {
			t.Fatalf("rotate journal record %d: %v", index, err)
		}
	}
	second := newFixture(t, func(config *helper.Config) {
		config.Audit = rotated
		config.Keys = []helper.TrustedKey{{Fingerprint: first.key.Fingerprint, PublicKey: first.key.PublicKey}}
	})
	replay := original
	replay.RequestID = "request-confirmation-replay"
	replay.Nonce = uniqueNonce()
	first.sign(t, &replay)
	response := second.send(t, replay)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonConfirmationReplayed {
		t.Fatalf("confirmation replay after restart: status=%s reason=%s", response.Status, response.ReasonCode)
	}
	if calls := second.host.Calls(); len(calls) != 0 {
		t.Fatalf("replayed confirmation reached the host: %v", calls)
	}
}

// TestHelperDeniesUnavailableConfirmationStore proves a broken confirmation ledger refuses the
// call before any host access.
func TestHelperDeniesUnavailableConfirmationStore(t *testing.T) {
	directory := t.TempDir()
	journalPath := filepath.Join(directory, "audit.jsonl")
	if err := os.WriteFile(journalPath+".confirmations", []byte("not a directory"), 0o600); err != nil {
		t.Fatalf("preset the confirmation store path: %v", err)
	}
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath})
	if err != nil {
		t.Fatalf("open the journal: %v", err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	f := newFixture(t, func(config *helper.Config) { config.Audit = journal })
	response := f.send(t, f.request(t, nil))
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonAuditUnavailable {
		t.Fatalf("unavailable confirmation store: status=%s reason=%s", response.Status, response.ReasonCode)
	}
	if calls := f.host.Calls(); len(calls) != 0 {
		t.Fatalf("the host executed without a durable confirmation store: %v", calls)
	}
}

// TestHelperJournalCarriesConfirmationFields checks the raw JSONL keys, including sub_operation=0.
func TestHelperJournalCarriesConfirmationFields(t *testing.T) {
	directory := t.TempDir()
	journalPath := filepath.Join(directory, "audit.jsonl")
	journal, err := helper.OpenJournal(helper.JournalConfig{Path: journalPath})
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	t.Cleanup(func() { _ = journal.Close() })
	f := newFixture(t, func(config *helper.Config) { config.Audit = journal })
	request := f.request(t, nil)
	if response := f.send(t, request); response.Status != protocol.StatusOK || response.ReasonCode != "" {
		t.Fatalf("helper call: status=%s reason=%s", response.Status, response.ReasonCode)
	}
	raw, err := os.ReadFile(journalPath)
	if err != nil {
		t.Fatalf("read journal: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		t.Fatalf("journal lines = %d, want accepted and result", len(lines))
	}
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode journal line: %v", err)
		}
		if record["confirmation_id"] != request.ConfirmationID ||
			record["confirmation_binding_digest"] != request.ConfirmationBindingDigest ||
			record["confirmation_expires_at"] != request.ConfirmationExpiresAt ||
			record["attempt"] != float64(request.Attempt) {
			t.Fatalf("journal record confirmation fields = %v", record)
		}
		value, present := record["sub_operation"]
		if !present || value != float64(request.SubOperation) {
			t.Fatalf("journal record sub_operation present=%t value=%v, want %d", present, value, request.SubOperation)
		}
	}
}
