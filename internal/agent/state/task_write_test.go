package state_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
)

func TestTaskWriteLedgerPersistsAndIsImmutable(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	directory := t.TempDir()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open agent database: %v", err)
	}
	store := state.NewTaskWriteStore(db)
	request := state.TaskWriteRequest{
		TaskID: "task-1", Attempt: 1, StepID: "target-1", SubOperation: 0,
		Operation: "systemd.unit.restart", ParametersHash: "sha256:params",
		PlanFingerprint: "sha256:plan", PlanBindingDigest: "sha256:binding",
		ResourceIDs: []string{"resource-b", "resource-a"}, Now: now,
	}
	if err := store.BeginWrite(ctx, request); err != nil {
		t.Fatalf("begin write: %v", err)
	}
	if err := store.BeginWrite(ctx, request); !errors.Is(err, state.ErrTaskWriteExists) {
		t.Fatalf("duplicate begin error = %v, want ErrTaskWriteExists", err)
	}
	record, err := store.GetWrite(ctx, "task-1", 1, "target-1", 0)
	if err != nil || record.State != state.TaskWriteRequested || len(record.ResourceIDs) != 2 ||
		record.ResourceIDs[0] != "resource-a" {
		t.Fatalf("requested record = %+v, err=%v", record, err)
	}
	expires := now.Add(30 * time.Second)
	confirmation := state.TaskWriteConfirmation{
		ConfirmationID: "confirmation-1", BindingDigest: "sha256:confirm",
		ExpiresAt: expires, AuditID: "audit-1",
	}
	if err := store.MarkConfirmed(ctx, request, confirmation, now.Add(time.Second)); err != nil {
		t.Fatalf("mark confirmed: %v", err)
	}
	record, err = store.GetWrite(ctx, "task-1", 1, "target-1", 0)
	if err != nil || record.State != state.TaskWriteConfirmed || record.ConfirmationID != "confirmation-1" ||
		record.ExpiresAt == nil || !record.ExpiresAt.Equal(expires) || record.AuditID != "audit-1" {
		t.Fatalf("confirmed record = %+v, err=%v", record, err)
	}
	if err := store.MarkRefused(ctx, request, "late", now); !errors.Is(err, state.ErrTaskWriteState) {
		t.Fatalf("refuse after confirm error = %v, want ErrTaskWriteState", err)
	}
	if _, err := db.SQL().ExecContext(ctx,
		`UPDATE agent_task_write SET confirmation_id = 'other' WHERE task_id = 'task-1'`); err == nil {
		t.Fatal("the confirmed write record was mutable")
	}
	if _, err := db.SQL().ExecContext(ctx, `DELETE FROM agent_task_write`); err == nil {
		t.Fatal("the write ledger allowed deletion")
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close agent database: %v", err)
	}
	db, err = state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("reopen agent database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store = state.NewTaskWriteStore(db)
	record, err = store.GetWrite(ctx, "task-1", 1, "target-1", 0)
	if err != nil || record.State != state.TaskWriteConfirmed || record.ConfirmationID != "confirmation-1" {
		t.Fatalf("reopened record = %+v, err=%v", record, err)
	}

	refused := request
	refused.StepID = "target-2"
	refused.Now = now
	if err := store.BeginWrite(ctx, refused); err != nil {
		t.Fatalf("begin refused write: %v", err)
	}
	if err := store.MarkRefused(ctx, refused, "confirmation_refused", now); err != nil {
		t.Fatalf("mark refused: %v", err)
	}
	record, err = store.GetWrite(ctx, "task-1", 1, "target-2", 0)
	if err != nil || record.State != state.TaskWriteRefused || record.FailureReason != "confirmation_refused" {
		t.Fatalf("refused record = %+v, err=%v", record, err)
	}
}
