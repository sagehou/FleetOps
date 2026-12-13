package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

// TestTaskLoopDoesNotReExecuteAfterARestart is the restart guarantee.
//
// The Control Plane hands a running task back to the same Agent after a process restart. The local
// ledger must stop the new process from applying the side effect a second time and the loop must
// report the only honest outcome it has: `unknown`.
func TestTaskLoopDoesNotReExecuteAfterARestart(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	ctx := context.Background()
	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open attempt store: %v", err)
	}
	task := claimedTask()
	firstClient := &fakeTaskClient{
		claimResult: []generated.Task{task},
		resultErr:   errors.New("connection reset before the result was accepted"),
	}
	firstExecutor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	first, err := NewTaskLoop(TaskLoopOptions{
		Client:   firstClient,
		Executor: firstExecutor,
		AgentID:  "44444444-4444-4444-8444-444444444444",
		Attempts: state.NewTaskStore(db),
	})
	if err != nil {
		t.Fatalf("build first loop: %v", err)
	}
	if err := first.RunOnce(ctx); err == nil {
		t.Fatalf("the failed result report must surface as an error")
	}
	if firstExecutor.ran != 1 {
		t.Fatalf("first execution ran %d times, want 1", firstExecutor.ran)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close attempt store: %v", err)
	}

	// The restart: a new database handle, a new loop and a new executor. The Control Plane says
	// the task is running because the first process did report progress before it died.
	db, err = state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("reopen attempt store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	task.Status = generated.TaskStatusRunning
	secondClient := &fakeTaskClient{claimResult: []generated.Task{task}}
	secondExecutor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	second, err := NewTaskLoop(TaskLoopOptions{
		Client:   secondClient,
		Executor: secondExecutor,
		AgentID:  "44444444-4444-4444-8444-444444444444",
		Attempts: state.NewTaskStore(db),
	})
	if err != nil {
		t.Fatalf("build second loop: %v", err)
	}
	if err := second.RunOnce(ctx); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if secondExecutor.ran != 0 {
		t.Fatalf("the restarted loop executed the task %d times; it must report unknown instead", secondExecutor.ran)
	}
	reports := secondClient.resultReports()
	if len(reports) != 1 {
		t.Fatalf("result reports = %d, want 1 unknown report", len(reports))
	}
	if reports[0].Attempt != 1 {
		t.Fatalf("attempt = %d, want the persisted attempt 1", reports[0].Attempt)
	}
	if reports[0].Result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("outcome = %q, want unknown", reports[0].Result.Outcome)
	}
	if reports[0].Result.ExitSummary["reason_code"] != "restart_outcome_unknown" {
		t.Fatalf("reason_code = %v, want restart_outcome_unknown", reports[0].Result.ExitSummary["reason_code"])
	}
}

// TestTaskLoopStopsWhenTheControlPlaneRequestsCancellation proves the progress response is not
// discarded: it is the Control Plane's way of telling a working Agent that the task moved to
// `cancelling`. The executor is cancelled, its safe-checkpoint result is reported, and the report
// is not dropped the way a lost lease's report is.
func TestTaskLoopStopsWhenTheControlPlaneRequestsCancellation(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{
		claimResult:    []generated.Task{claimedTask()},
		progressStatus: generated.TaskStatusCancelling,
	}
	executor := &blockingExecutor{started: make(chan struct{}), stopped: make(chan struct{})}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:            client,
		Executor:          executor,
		AgentID:           "44444444-4444-4444-8444-444444444444",
		Attempts:          newTestAttempts(t),
		ExecutorStopGrace: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if !executor.sawCancel.Load() {
		t.Fatalf("the executor was never cancelled after the Control Plane requested a stop")
	}
	reports := client.resultReports()
	if len(reports) != 1 {
		t.Fatalf("result reports = %d, want exactly one cancellation report", len(reports))
	}
	if reports[0].Result.Outcome != string(domain.TaskOutcomeCancelled) {
		t.Fatalf("outcome = %q, want cancelled", reports[0].Result.Outcome)
	}
	if reports[0].Attempt != 1 {
		t.Fatalf("attempt = %d, want 1", reports[0].Attempt)
	}
}

// TestTaskLoopConfirmsACancellationItNeverStarted covers the other restart window: the Agent
// claimed the task but died before starting it, and the Control Plane cancelled the lease. The
// loop may confirm `cancelled` because no side effect can have happened.
func TestTaskLoopConfirmsACancellationItNeverStarted(t *testing.T) {
	t.Parallel()
	task := claimedTask()
	task.Status = generated.TaskStatusCancelling
	client := &fakeTaskClient{claimResult: []generated.Task{task}}
	executor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:   client,
		Executor: executor,
		AgentID:  "44444444-4444-4444-8444-444444444444",
		Attempts: newTestAttempts(t),
	})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if executor.ran != 0 {
		t.Fatalf("a task cancelled before it started executed %d times", executor.ran)
	}
	reports := client.resultReports()
	if len(reports) != 1 || reports[0].Result.Outcome != string(domain.TaskOutcomeCancelled) {
		t.Fatalf("reports = %+v, want one cancelled outcome", reports)
	}
}

// TestTaskLoopReportsUnknownForASupersededAttempt covers the CP `claimed` + local `started` +
// new lease window.
//
// The Agent marks its attempt started before the first progress report. If it dies there, the
// Control Plane still sees `claimed`; the lease expires, the task returns to `approved`, and a new
// attempt is granted. The restarted loop must not run the new attempt. It reports the attempt that
// actually started as `unknown`, using that old attempt number, and closes its local row at the
// new attempt so a retry cannot execute it.
func TestTaskLoopReportsUnknownForASupersededAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newTestAttempts(t)
	task := claimedTask()
	firstLease := *task.LeaseExpiresAt

	first, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         string(task.ID),
		LeaseExpiresAt: firstLease,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("seed first attempt: %v", err)
	}
	if err := store.MarkStarted(ctx, string(task.ID), first.Attempt, time.Now().UTC()); err != nil {
		t.Fatalf("mark first attempt started: %v", err)
	}

	// The Control Plane reissues the same task as attempt 2 while its row is still `claimed`.
	secondLease := firstLease.Add(time.Minute)
	task.LeaseExpiresAt = &secondLease
	task.Status = generated.TaskStatusClaimed
	client := &fakeTaskClient{claimResult: []generated.Task{task}}
	executor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:   client,
		Executor: executor,
		AgentID:  "44444444-4444-4444-8444-444444444444",
		Attempts: store,
	})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(ctx); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if executor.ran != 0 {
		t.Fatalf("the new attempt executed %d times after the previous attempt had started", executor.ran)
	}
	reports := client.resultReports()
	if len(reports) != 1 {
		t.Fatalf("result reports = %d, want one unknown report", len(reports))
	}
	if reports[0].Attempt != first.Attempt {
		t.Fatalf("reported attempt = %d, want the started attempt %d", reports[0].Attempt, first.Attempt)
	}
	if reports[0].Result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("outcome = %q, want unknown", reports[0].Result.Outcome)
	}
	if reports[0].Result.ExitSummary["reason_code"] != "previous_attempt_unknown" {
		t.Fatalf("reason_code = %v, want previous_attempt_unknown", reports[0].Result.ExitSummary["reason_code"])
	}

	// The local row is now at the new attempt and marked unknown. A retry of the same lease must
	// not execute it.
	after, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:         string(task.ID),
		LeaseExpiresAt: secondLease,
		Now:            time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("read local attempt after report: %v", err)
	}
	if after.Attempt != 2 || after.PreviousAttempt != first.Attempt || after.Superseded() || !after.Reported() {
		t.Fatalf("local attempt after report = %+v, want attempt 2 reported unknown", after)
	}
}

// TestTaskLoopRefusesAChangedPlanFingerprint proves the local lease record is authoritative for
// the approval binding: a later delivery of the same task with a different plan fingerprint is
// refused before the executor is called.
func TestTaskLoopRefusesAChangedPlanFingerprint(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	ctx := context.Background()
	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open attempt store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	task := claimedTask()
	lease := time.Now().Add(time.Minute).UTC()
	task.LeaseExpiresAt = &lease
	recorded := "sha256:recorded-plan"
	attemptStore := state.NewTaskStore(db)
	if _, err := attemptStore.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID:          string(task.ID),
		PlanFingerprint: recorded,
		LeaseExpiresAt:  lease,
		Now:             time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed attempt: %v", err)
	}
	changed := "sha256:changed-plan"
	task.PlanFingerprint = &changed
	client := &fakeTaskClient{claimResult: []generated.Task{task}}
	executor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:   client,
		Executor: executor,
		AgentID:  "44444444-4444-4444-8444-444444444444",
		Attempts: attemptStore,
	})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(ctx); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if executor.ran != 0 {
		t.Fatalf("the executor ran %d times after a fingerprint change", executor.ran)
	}
	reports := client.resultReports()
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want one refusal", len(reports))
	}
	if reports[0].Result.Outcome != string(domain.TaskOutcomeFailed) {
		t.Fatalf("outcome = %q, want failed", reports[0].Result.Outcome)
	}
	if reports[0].Result.ExitSummary["reason_code"] != "plan_fingerprint_mismatch" {
		t.Fatalf("reason = %v, want plan_fingerprint_mismatch", reports[0].Result.ExitSummary["reason_code"])
	}
}
