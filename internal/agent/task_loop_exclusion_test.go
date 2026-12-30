package agent

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Pause a single cycle inside each external call without holding the fake client's mutex.
type pausedTaskCycle struct {
	*fakeTaskClient
	stage   chan string
	resume  chan struct{}
	entries atomic.Int32
}

func (p *pausedTaskCycle) ClaimTask(ctx context.Context, request telemetry.TaskClaimRequest) (telemetry.TaskClaimResponse, error) {
	if p.entries.Add(1) == 1 {
		p.stage <- "claim"
		<-p.resume
	}
	return p.fakeTaskClient.ClaimTask(ctx, request)
}

func (p *pausedTaskCycle) Execute(_ context.Context, _ generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	progress(0, "restart", nil)
	p.stage <- "execute"
	<-p.resume
	return generated.TaskResult{Outcome: string(domain.TaskOutcomeSucceeded)}, nil
}

func (p *pausedTaskCycle) ReportTaskResult(ctx context.Context, id string, report generated.TaskResultReport) (generated.Task, error) {
	p.stage <- "result"
	<-p.resume
	return p.fakeTaskClient.ReportTaskResult(ctx, id, report)
}

func runTaskCycle(loop *TaskLoop) <-chan error {
	done := make(chan error, 1)
	go func() { done <- loop.RunOnce(context.Background()) }()
	return done
}

func requireCycleResult(t *testing.T, done <-chan error, want error) {
	t.Helper()
	select {
	case err := <-done:
		if !errors.Is(err, want) {
			t.Fatalf("cycle returned %v, want %v", err, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("task cycle blocked")
	}
}

func TestTaskLoopRejectsOverlappingPolls(t *testing.T) {
	t.Parallel()
	task := claimedTask()
	client := &pausedTaskCycle{
		fakeTaskClient: &fakeTaskClient{claimResult: []generated.Task{task}},
		stage:          make(chan string, 3),
		resume:         make(chan struct{}),
	}
	defer close(client.resume)
	loop, err := NewTaskLoop(TaskLoopOptions{
		Client: client, Executor: client, AgentID: string(*task.ClaimedByAgentID), Attempts: newTestAttempts(t),
	})
	if err != nil {
		t.Fatal(err)
	}
	first := runTaskCycle(loop)
	for _, want := range []string{"claim", "execute", "result"} {
		select {
		case got := <-client.stage:
			if got != want {
				t.Fatalf("reached %s, want %s", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("did not reach %s", want)
		}
		requireCycleResult(t, runTaskCycle(loop), errTaskLoopBusy)
		if client.entries.Load() != 1 {
			t.Fatalf("overlapping claim during %s", want)
		}
		client.resume <- struct{}{}
	}
	requireCycleResult(t, first, nil)
	if len(client.resultReports()) != 1 {
		t.Fatal("original poll did not deliver exactly one result")
	}
	requireCycleResult(t, runTaskCycle(loop), nil)
	client.claimErr = errors.New("transport unavailable")
	requireCycleResult(t, runTaskCycle(loop), client.claimErr)
	client.claimErr = nil
	requireCycleResult(t, runTaskCycle(loop), nil)
	if client.entries.Load() != 4 {
		t.Fatalf("claim count after recovery = %d", client.entries.Load())
	}
}

type delayedTaskExit struct {
	release chan struct{}
	calls   atomic.Int32
}

func (e *delayedTaskExit) Execute(ctx context.Context, _ generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	e.calls.Add(1)
	progress(0, "restart", nil)
	<-ctx.Done()
	<-e.release
	return generated.TaskResult{Outcome: string(domain.TaskOutcomeSucceeded)}, nil
}

func TestTaskLoopWaitsForDetachedExecutor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		failure error
		status  generated.TaskStatus
		reports int
	}{
		{"lease lost", telemetry.ErrTaskLeaseLost, "", 0},
		{"cancellation", nil, generated.TaskStatusCancelling, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task := claimedTask()
			client := &fakeTaskClient{
				claimResult: []generated.Task{task}, progressErr: tc.failure, progressStatus: tc.status,
			}
			executor := &delayedTaskExit{release: make(chan struct{}, 1)}
			defer close(executor.release)
			loop, err := NewTaskLoop(TaskLoopOptions{
				Client: client, Executor: executor, AgentID: string(*task.ClaimedByAgentID),
				Attempts: newTestAttempts(t), ExecutorStopGrace: 10 * time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			requireCycleResult(t, runTaskCycle(loop), nil)
			requireCycleResult(t, runTaskCycle(loop), errTaskLoopBusy)
			if client.claims != 1 || len(client.resultReports()) != tc.reports {
				t.Fatal("unexpected delivery while executor was still active")
			}
			executor.release <- struct{}{}
			select {
			case <-loop.executorDone:
			case <-time.After(5 * time.Second):
				t.Fatal("executor did not return")
			}
			requireCycleResult(t, runTaskCycle(loop), nil)
			reports := client.resultReports()
			if client.claims != 2 || executor.calls.Load() != 1 || len(reports) != tc.reports {
				t.Fatal("late completion affected the following empty poll")
			}
			if tc.reports == 1 && (reports[0].Result.Outcome != string(domain.TaskOutcomeUnknown) ||
				reports[0].Result.ExitSummary["reason_code"] != "stop_unconfirmed") {
				t.Fatal("late success replaced the unknown result")
			}
			client.claimResult = []generated.Task{task}
			requireCycleResult(t, runTaskCycle(loop), nil)
			reports = client.resultReports()
			if executor.calls.Load() != 1 || len(reports) != tc.reports+1 ||
				reports[tc.reports].Result.Outcome != string(domain.TaskOutcomeUnknown) ||
				reports[tc.reports].Result.ExitSummary["reason_code"] != "restart_outcome_unknown" {
				t.Fatal("redelivery did not preserve the started attempt")
			}
		})
	}
}

func TestTaskLoopStopDeadline(t *testing.T) {
	deadline := time.Now()
	t.Run("timer-selected", func(t *testing.T) {
		done := make(chan taskExecution, 1)
		for _, offset := range []time.Duration{-1, 0, 1} {
			done <- taskExecution{completed: deadline.Add(offset)}
			if takeReadyExecution(done).stoppedBefore(deadline) != (offset < 0) {
				t.Fatalf("incorrect completion decision at offset %v", offset)
			}
		}
		if takeReadyExecution(done).stoppedBefore(deadline) {
			t.Fatal("accepted a missing result")
		}
	})
	for _, completed := range []time.Time{{}, deadline, deadline.Add(time.Nanosecond)} {
		result := taskExecution{completed: completed}
		if result.stoppedBefore(deadline) {
			t.Fatal("accepted an absent or late result")
		}
	}
	early := taskExecution{completed: deadline.Add(-time.Nanosecond)}
	if !early.stoppedBefore(deadline) {
		t.Fatal("discarded a timely result")
	}
}

// A final checkpoint can discover lease loss after cancellation has begun.
type competingStops struct {
	*fakeTaskClient
	loseFirst bool
	checks    int
}

func (c *competingStops) ReportTaskProgress(_ context.Context, id string, _ generated.TaskProgressReport) (generated.Task, error) {
	c.checks++
	if (c.checks == 1) == c.loseFirst {
		return generated.Task{}, telemetry.ErrTaskLeaseLost
	}
	return generated.Task{ID: generated.TaskID(id), Status: generated.TaskStatusCancelling}, nil
}

func (c *competingStops) Execute(ctx context.Context, _ generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	progress(0, "restart", nil)
	<-ctx.Done()
	progress(0, "stopped", nil)
	return generated.TaskResult{Outcome: string(domain.TaskOutcomeCancelled)}, nil
}

func TestTaskLoopLeaseLossOverridesStop(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"cancel-first", "loss-first"} {
		t.Run(order, func(t *testing.T) {
			task := claimedTask()
			client := &competingStops{
				fakeTaskClient: &fakeTaskClient{claimResult: []generated.Task{task}},
				loseFirst:      order == "loss-first",
			}
			loop, err := NewTaskLoop(TaskLoopOptions{
				Client: client, Executor: client, AgentID: string(*task.ClaimedByAgentID), Attempts: newTestAttempts(t),
			})
			if err != nil {
				t.Fatal(err)
			}
			requireCycleResult(t, runTaskCycle(loop), nil)
			if client.checks != 2 || len(client.resultReports()) != 0 {
				t.Fatal("lease loss must suppress the cancellation result")
			}
		})
	}
}
