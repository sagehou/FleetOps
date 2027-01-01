package agent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

// newTestAttempts opens a real local attempt ledger for one test.
//
// The task loop refuses to start without it, and the restart test needs the row to survive a new
// loop instance, so the tests use the production store rather than a map.
func newTestAttempts(t *testing.T) state.TaskAttemptStore {
	t.Helper()
	db, err := state.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatalf("open test attempt store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return state.NewTaskStore(db)
}

// fakeTaskClient records every call and returns scripted responses.
type fakeTaskClient struct {
	mu             sync.Mutex
	claims         int
	progress       []generated.TaskProgressReport
	results        []generated.TaskResultReport
	claimResult    []generated.Task
	claimErr       error
	resultErr      error
	progressErr    error
	progressStatus generated.TaskStatus
	confirmErr     error
	confirmFunc    func(generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error)
	confirmCalls   int
	confirmations  []generated.TaskStepConfirmationRequest
}

// ClaimTask implements telemetry.TaskClient.
func (f *fakeTaskClient) ClaimTask(context.Context, telemetry.TaskClaimRequest) (telemetry.TaskClaimResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.claims++
	if f.claimErr != nil {
		return telemetry.TaskClaimResponse{}, f.claimErr
	}
	tasks := f.claimResult
	f.claimResult = nil
	return telemetry.TaskClaimResponse{Tasks: tasks, ServerTime: time.Now().UTC()}, nil
}

// ReportTaskProgress implements telemetry.TaskClient.
func (f *fakeTaskClient) ReportTaskProgress(_ context.Context, taskID string, report generated.TaskProgressReport) (generated.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.progress = append(f.progress, report)
	status := f.progressStatus
	if status == "" {
		status = generated.TaskStatusRunning
	}
	lease := report.ReportedAt.Add(time.Minute)
	return generated.Task{
		ID: generated.TaskID(taskID), Status: status, UpdatedAt: report.ReportedAt,
		ClaimedByAgentID: &report.AgentID, LeaseExpiresAt: &lease,
	}, f.progressErr
}

// ReportTaskResult implements telemetry.TaskClient.
func (f *fakeTaskClient) ReportTaskResult(_ context.Context, taskID string, report generated.TaskResultReport) (generated.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.results = append(f.results, report)
	return generated.Task{ID: generated.TaskID(taskID), Status: generated.TaskStatus(report.Result.Outcome)}, f.resultErr
}

// ConfirmTaskStep implements telemetry.TaskClient and returns a permit bound to the request.
func (f *fakeTaskClient) ConfirmTaskStep(_ context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmCalls++
	f.confirmations = append(f.confirmations, request)
	if f.confirmErr != nil {
		return generated.TaskStepConfirmation{}, f.confirmErr
	}
	if f.confirmFunc != nil {
		return f.confirmFunc(request)
	}
	resources := make([]string, 0, len(request.ResourceIds))
	for _, id := range request.ResourceIds {
		resources = append(resources, string(id))
	}
	digest, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID: taskID, Attempt: request.Attempt, StepID: stepID, SubOperation: request.SubOperation,
		AgentID: string(request.AgentID), Operation: request.Operation,
		ParametersHash: request.ParametersHash, PlanFingerprint: request.PlanFingerprint,
		PlanBindingDigest: request.PlanBindingDigest, ResourceIDs: resources,
	})
	if err != nil {
		return generated.TaskStepConfirmation{}, err
	}
	return generated.TaskStepConfirmation{
		ConfirmationID: "confirmation-" + fmt.Sprintf("%d", f.confirmCalls),
		BindingDigest:  digest,
		ExpiresAt:      time.Now().UTC().Add(time.Minute),
		AuditID:        generated.AuditEventID("audit-" + fmt.Sprintf("%d", f.confirmCalls)),
	}, nil
}

// resultReports returns a copy of the recorded result reports.
func (f *fakeTaskClient) resultReports() []generated.TaskResultReport {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]generated.TaskResultReport, len(f.results))
	copy(out, f.results)
	return out
}

// fakeExecutor returns a scripted outcome.
type fakeExecutor struct {
	outcome string
	result  generated.TaskResult
	steps   []generated.TaskStep
	ran     int
	panics  bool
	// cancelled reports that the executor honoured ctx cancellation.
	observeCancel bool
	sawCancelled  bool
}

// Execute implements TaskExecutor.
func (e *fakeExecutor) Execute(ctx context.Context, _ generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	e.ran++
	if e.panics {
		panic("executor exploded")
	}
	if e.observeCancel {
		select {
		case <-ctx.Done():
			e.sawCancelled = true
		default:
		}
	}
	if progress != nil {
		progress(50, "restart", e.steps)
	}
	result := e.result
	if result.Outcome == "" {
		result.Outcome = e.outcome
	}
	return result, e.steps
}

// claimedTask builds a task the Control Plane would return for a claim.
func claimedTask() generated.Task {
	agentID := generated.AgentIdentityID("44444444-4444-4444-8444-444444444444")
	lease := time.Now().Add(time.Minute).UTC()
	return generated.Task{
		ID:               "55555555-5555-4555-8555-555555555555",
		Type:             "systemd.restart",
		Status:           generated.TaskStatusClaimed,
		Risk:             generated.RiskLevelHigh,
		ClaimedByAgentID: &agentID,
		LeaseExpiresAt:   &lease,
	}
}

// TestTaskLoopExecutesAndReportsOnce covers the happy path: one claim, one execution, one result.
func TestTaskLoopExecutesAndReportsOnce(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimResult: []generated.Task{claimedTask()}}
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
	if !loop.Enabled() {
		t.Fatalf("a loop with a client, executor and identity must be enabled")
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	if executor.ran != 1 {
		t.Fatalf("executor ran %d times, want 1", executor.ran)
	}
	reports := client.resultReports()
	if len(reports) != 1 {
		t.Fatalf("result reports = %d, want 1", len(reports))
	}
	if reports[0].Attempt != 1 {
		t.Fatalf("attempt = %d, want 1 for the first claim", reports[0].Attempt)
	}
	if reports[0].Result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %q", reports[0].Result.Outcome)
	}
	if reports[0].Result.CompletedSteps == nil || reports[0].Result.FailedSteps == nil {
		t.Fatalf("the result report must carry both step arrays")
	}
	if len(client.progress) != 1 {
		t.Fatalf("progress reports = %d, want 1", len(client.progress))
	}
	// A second cycle with an empty queue does no work.
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if executor.ran != 1 {
		t.Fatalf("an empty queue executed work: %d", executor.ran)
	}
	if client.claims != 2 {
		t.Fatalf("claims = %d, want 2 polls", client.claims)
	}
}

// TestTaskLoopReportsUnknownWhenTheExecutorReturnsNothing proves the loop never fabricates a
// success: an executor with no proven outcome becomes `unknown`.
func TestTaskLoopReportsUnknownWhenTheExecutorReturnsNothing(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimResult: []generated.Task{claimedTask()}}
	executor := &fakeExecutor{}
	loop, err := NewTaskLoop(TaskLoopOptions{Client: client, Executor: executor, AgentID: "44444444-4444-4444-8444-444444444444", Attempts: newTestAttempts(t)})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	reports := client.resultReports()
	if len(reports) != 1 || reports[0].Result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("reports = %+v, want one unknown outcome", reports)
	}
}

// TestTaskLoopConvertsAPanicIntoUnknown covers a crashing adapter: the Agent must not die and the
// task must not be reported as failed.
func TestTaskLoopConvertsAPanicIntoUnknown(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimResult: []generated.Task{claimedTask()}}
	executor := &fakeExecutor{panics: true}
	loop, err := NewTaskLoop(TaskLoopOptions{Client: client, Executor: executor, AgentID: "44444444-4444-4444-8444-444444444444", Attempts: newTestAttempts(t)})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("run once: %v", err)
	}
	reports := client.resultReports()
	if len(reports) != 1 || reports[0].Result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("reports = %+v, want one unknown outcome after a panic", reports)
	}
}

// TestTaskLoopStopsWhenTheLeaseIsLost proves a refused report ends the work instead of retrying
// against an attempt the Agent no longer owns.
func TestTaskLoopStopsWhenTheLeaseIsLost(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimResult: []generated.Task{claimedTask()}, resultErr: telemetry.ErrTaskLeaseLost}
	executor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	loop, err := NewTaskLoop(TaskLoopOptions{Client: client, Executor: executor, AgentID: "44444444-4444-4444-8444-444444444444", Attempts: newTestAttempts(t)})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("a lost lease must not be retried, got %v", err)
	}
	if len(client.resultReports()) != 1 {
		t.Fatalf("the loop retried a refused report")
	}
}

// blockingExecutor keeps running until its context is cancelled, and records whether it noticed.
//
// It models the real hazard: a step that is mid-flight when the Control Plane decides this Agent no
// longer owns the task.
type blockingExecutor struct {
	started   chan struct{}
	stopped   chan struct{}
	sawCancel atomic.Bool
	// ignoreCancel models a broken adapter that never checks its context.
	ignoreCancel bool
}

// Execute implements TaskExecutor.
func (e *blockingExecutor) Execute(ctx context.Context, _ generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	close(e.started)
	if progress != nil {
		// The first report is what discovers the lost lease.
		progress(10, "restart", nil)
	}
	if e.ignoreCancel {
		<-time.After(time.Second)
		close(e.stopped)
		return generated.TaskResult{Outcome: string(domain.TaskOutcomeSucceeded)}, nil
	}
	<-ctx.Done()
	e.sawCancel.Store(true)
	close(e.stopped)
	return generated.TaskResult{Outcome: string(domain.TaskOutcomeCancelled)}, nil
}

// TestTaskLoopCancelsTheExecutorWhenTheLeaseIsLost covers the rule the docs state: a lost lease
// stops the work.
//
// Continuing would be a real hazard, not a cosmetic one. The Control Plane returns the task to the
// queue when the lease lapses and another Agent may claim it, so an Agent that keeps executing is
// applying the same operation twice. Logging the loss and carrying on - which is what this loop used
// to do - is exactly that bug.
func TestTaskLoopCancelsTheExecutorWhenTheLeaseIsLost(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimResult: []generated.Task{claimedTask()}, progressErr: telemetry.ErrTaskLeaseLost}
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

	done := make(chan error, 1)
	go func() { done <- loop.RunOnce(context.Background()) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a lost lease must not surface as a delivery error: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("RunOnce blocked after the lease was lost")
	}
	if !executor.sawCancel.Load() {
		t.Fatalf("the executor was never cancelled: the work would keep running on a lost lease")
	}
	// No result is reported: the task belongs to whichever attempt holds the lease now.
	if reports := client.resultReports(); len(reports) != 0 {
		t.Fatalf("a lost lease still reported %d results", len(reports))
	}
}

// TestTaskLoopAbandonsAnExecutorThatIgnoresCancellation proves the loop cannot block forever.
func TestTaskLoopAbandonsAnExecutorThatIgnoresCancellation(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimResult: []generated.Task{claimedTask()}, progressErr: telemetry.ErrTaskLeaseLost}
	executor := &blockingExecutor{
		started: make(chan struct{}), stopped: make(chan struct{}), ignoreCancel: true,
	}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client:            client,
		Executor:          executor,
		AgentID:           "44444444-4444-4444-8444-444444444444",
		Attempts:          newTestAttempts(t),
		ExecutorStopGrace: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	start := time.Now()
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	// It returned on the grace period rather than waiting for the misbehaving executor.
	if elapsed := time.Since(start); elapsed > 900*time.Millisecond {
		t.Fatalf("RunOnce waited %s for an executor that ignores cancellation", elapsed)
	}
	if reports := client.resultReports(); len(reports) != 0 {
		t.Fatalf("an abandoned execution still reported %d results", len(reports))
	}
}

// TestTaskLoopTracksAttemptsAcrossReclaims proves a re-claimed task reports attempt 2, so a
// recovered task stays finishable after its previous lease expired before it started.
func TestTaskLoopTracksAttemptsAcrossReclaims(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newTestAttempts(t)
	task := claimedTask()
	firstLease := *task.LeaseExpiresAt

	// The previous process claimed attempt 1 and died before marking it started. The sweeper
	// returned the task to approved; the local row is still a claimed attempt.
	if _, err := store.BeginAttempt(ctx, state.TaskAttemptClaim{
		TaskID: string(task.ID), LeaseExpiresAt: firstLease, Now: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed the previous attempt: %v", err)
	}

	// The new claim carries a new lease. The loop must advance the attempt instead of reporting
	// the old one, which the Control Plane would refuse as stale.
	secondLease := firstLease.Add(time.Minute)
	task.LeaseExpiresAt = &secondLease
	client := &fakeTaskClient{claimResult: []generated.Task{task}}
	executor := &fakeExecutor{outcome: string(domain.TaskOutcomeFailed)}
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client: client, Executor: executor,
		AgentID: "44444444-4444-4444-8444-444444444444", Attempts: store,
	})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(ctx); err != nil {
		t.Fatalf("run once: %v", err)
	}
	reports := client.resultReports()
	if len(reports) != 1 {
		t.Fatalf("reports = %d, want 1", len(reports))
	}
	if reports[0].Attempt != 2 {
		t.Fatalf("attempt = %d, want 2 after a new lease", reports[0].Attempt)
	}
}

// TestTaskLoopDisabledWithoutATransportOrExecutor proves an Agent that cannot execute claims
// nothing: holding a lease on unperformed work is worse than idling.
func TestTaskLoopDisabledWithoutATransportOrExecutor(t *testing.T) {
	t.Parallel()
	if _, err := NewTaskLoop(TaskLoopOptions{Executor: &fakeExecutor{}, AgentID: "a", Attempts: newTestAttempts(t)}); err != nil {
		t.Fatalf("build loop: %v", err)
	}
	loop, err := NewTaskLoop(TaskLoopOptions{AgentID: "44444444-4444-4444-8444-444444444444", Attempts: newTestAttempts(t)})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if loop.Enabled() {
		t.Fatalf("a loop without a client or executor must be disabled")
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatalf("a disabled loop must be a no-op: %v", err)
	}
}

// TestNewTaskLoopRejectsOutOfRangeOptions pins the option bounds.
func TestNewTaskLoopRejectsOutOfRangeOptions(t *testing.T) {
	t.Parallel()
	if _, err := NewTaskLoop(TaskLoopOptions{PollWaitSeconds: 120}); err == nil {
		t.Fatalf("a poll wait above 60 must be rejected")
	}
}

// TestTaskLoopReturnsTransportErrors proves a claim failure is surfaced so the scheduler backs off
// instead of spinning.
func TestTaskLoopReturnsTransportErrors(t *testing.T) {
	t.Parallel()
	client := &fakeTaskClient{claimErr: errors.New("connection reset")}
	loop, err := NewTaskLoop(TaskLoopOptions{Client: client, Executor: &fakeExecutor{}, AgentID: "44444444-4444-4444-8444-444444444444", Attempts: newTestAttempts(t)})
	if err != nil {
		t.Fatalf("build loop: %v", err)
	}
	if err := loop.RunOnce(context.Background()); err == nil {
		t.Fatalf("a claim transport error must be returned for backoff")
	}
}
