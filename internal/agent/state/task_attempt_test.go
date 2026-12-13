package state_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
)

// TestTaskAttemptPersistsAcrossRestartAndLeaseChange proves the local ledger does what the task
// loop needs:
//
//   - a started attempt stays marked as started across a reopen, so the caller refuses to execute it;
//   - a new lease on a claimed-but-not-started attempt advances the attempt number;
//   - an accepted `unknown` result is remembered instead of being executed again.
func TestTaskAttemptPersistsAcrossRestartAndLeaseChange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	directory := t.TempDir()
	now := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	firstLease := now.Add(time.Minute)
	secondLease := now.Add(2 * time.Minute)
	const startedTask = "55555555-5555-4555-8555-555555555555"
	const reclaimedTask = "66666666-6666-4666-8666-666666666666"

	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open agent database: %v", err)
	}
	store := state.NewTaskStore(db)

	attempt, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:          startedTask,
		PlanFingerprint: "sha256:restart",
		LeaseExpiresAt:  firstLease,
		ConfigRevision:  7,
		Now:             now,
	})
	if err != nil {
		t.Fatalf("begin first attempt: %v", err)
	}
	if attempt.Attempt != 1 || attempt.Started() {
		t.Fatalf("first attempt = %+v, want attempt 1 not started", attempt)
	}

	// A replayed claim for the same lease is the same attempt.
	replay, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         startedTask,
		LeaseExpiresAt: firstLease,
		Now:            now.Add(time.Second),
	})
	if err != nil {
		t.Fatalf("replay claim: %v", err)
	}
	if replay.Attempt != 1 {
		t.Fatalf("replayed claim advanced to attempt %d", replay.Attempt)
	}

	if err := store.MarkStarted(ctx, startedTask, replay.Attempt, now.Add(2*time.Second)); err != nil {
		t.Fatalf("mark started: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close agent database: %v", err)
	}

	// Reopening is the restart: the started marker must survive it.
	db, err = state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("reopen agent database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store = state.NewTaskStore(db)

	restarted, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         startedTask,
		LeaseExpiresAt: firstLease,
		Now:            now.Add(time.Minute),
	})
	if err != nil {
		t.Fatalf("begin after restart: %v", err)
	}
	if restarted.Attempt != 1 || !restarted.Started() || restarted.StartedAt == nil {
		t.Fatalf("restarted attempt = %+v, want attempt 1 already started with its instant", restarted)
	}

	// A new lease advances the local attempt even when the previous one started: the Control
	// Plane grants a new attempt for every lease, and a local number that did not follow it would
	// be refused as stale. The started attempt is kept as previous_attempt so the loop can report
	// it as unknown instead of running the new attempt.
	superseded, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         startedTask,
		LeaseExpiresAt: secondLease,
		Now:            now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("begin new lease on started row: %v", err)
	}
	if superseded.Attempt != 2 || !superseded.Superseded() || superseded.PreviousAttempt != 1 || superseded.Started() {
		t.Fatalf("started row after a new lease = %+v, want attempt 2 superseded by attempt 1", superseded)
	}

	// Replaying the new lease is idempotent: it must not walk to attempt 3 or forget the started
	// attempt that still has to be reported as unknown.
	replayedSuperseded, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         startedTask,
		LeaseExpiresAt: secondLease,
		Now:            now.Add(3 * time.Minute),
	})
	if err != nil {
		t.Fatalf("replay superseded lease: %v", err)
	}
	if replayedSuperseded.Attempt != 2 || replayedSuperseded.PreviousAttempt != 1 || !replayedSuperseded.Superseded() {
		t.Fatalf("replayed superseded row = %+v, want attempt 2 with previous 1", replayedSuperseded)
	}

	// Once the old attempt's unknown is accepted, the local row belongs to the new attempt and
	// is reported/unknown, so a retry cannot execute it.
	if err := store.MarkReported(ctx, startedTask, superseded.Attempt, "unknown"); err != nil {
		t.Fatalf("mark superseded attempt reported: %v", err)
	}
	reportedSuperseded, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         startedTask,
		LeaseExpiresAt: secondLease,
		Now:            now.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatalf("read reported superseded attempt: %v", err)
	}
	if reportedSuperseded.Attempt != 2 || !reportedSuperseded.Reported() || reportedSuperseded.Superseded() {
		t.Fatalf("reported superseded row = %+v, want attempt 2 reported unknown", reportedSuperseded)
	}

	// The other path: a claim that never started and whose lease expired is a new attempt.
	firstClaim, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         reclaimedTask,
		LeaseExpiresAt: firstLease,
		Now:            now,
	})
	if err != nil {
		t.Fatalf("begin reclaimable attempt: %v", err)
	}
	if firstClaim.Attempt != 1 || firstClaim.Started() {
		t.Fatalf("reclaimable attempt = %+v, want attempt 1 not started", firstClaim)
	}
	next, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         reclaimedTask,
		LeaseExpiresAt: secondLease,
		Now:            now.Add(2 * time.Minute),
	})
	if err != nil {
		t.Fatalf("begin new lease: %v", err)
	}
	if next.Attempt != 2 || next.Started() || next.StartedAt != nil {
		t.Fatalf("new lease = %+v, want attempt 2 not started", next)
	}
	if err := store.MarkStarted(ctx, reclaimedTask, next.Attempt, now.Add(3*time.Minute)); err != nil {
		t.Fatalf("mark second attempt started: %v", err)
	}
	if err := store.MarkReported(ctx, reclaimedTask, next.Attempt, "unknown"); err != nil {
		t.Fatalf("mark unknown: %v", err)
	}
	reported, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         reclaimedTask,
		LeaseExpiresAt: secondLease,
		Now:            now.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatalf("read reported attempt: %v", err)
	}
	if !reported.Reported() || reported.ReportedOutcome != "unknown" || reported.Attempt != 2 {
		t.Fatalf("reported attempt = %+v, want attempt 2 reported unknown", reported)
	}

	// An attempt that is not the current one cannot be started: executing it would be the
	// duplicate side effect the ledger exists to prevent.
	if err := store.MarkStarted(ctx, reclaimedTask, 1, now); !errors.Is(err, state.ErrTaskAttemptState) {
		t.Fatalf("stale MarkStarted error = %v, want ErrTaskAttemptState", err)
	}
}
