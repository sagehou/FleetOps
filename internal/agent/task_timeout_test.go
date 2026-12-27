package agent

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

type timedClaimClient struct {
	fakeTaskClient
	budget time.Duration
}

func (c *timedClaimClient) ClaimTask(ctx context.Context, request telemetry.TaskClaimRequest) (telemetry.TaskClaimResponse, error) {
	deadline, _ := ctx.Deadline()
	c.budget = time.Until(deadline)
	select {
	case <-ctx.Done():
		return telemetry.TaskClaimResponse{}, ctx.Err()
	case <-time.After(time.Duration(request.WaitSeconds) * time.Second):
		return telemetry.TaskClaimResponse{Tasks: []generated.Task{claimedTask()}}, nil
	}
}

// Stop at the first durable operation, before any execution or real disk access.
type timedAttempts struct {
	state.TaskAttemptStore
	budget time.Duration
}

var errBudgetObserved = errors.New("observed execution budget")

func (a *timedAttempts) BeginAttempt(ctx context.Context, _ state.TaskAttemptClaim) (state.TaskAttempt, error) {
	deadline, _ := ctx.Deadline()
	a.budget = time.Until(deadline)
	return state.TaskAttempt{}, errBudgetObserved
}

func TestTaskLoopSeparatesClaimAndExecutionTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, wait := range []int64{0, 25, 60} {
			client := &timedClaimClient{}
			attempts := &timedAttempts{}
			loop, err := NewTaskLoop(TaskLoopOptions{
				Client: client, Executor: &fakeExecutor{}, Attempts: attempts,
				AgentID: "agent-1", PollWaitSeconds: wait,
			})
			if err != nil {
				t.Fatal(err)
			}
			var timeout time.Duration
			for _, spec := range buildSpecs(&Runtime{taskLoop: loop}) {
				if spec.Name == config.LoopTaskPoll {
					timeout = spec.Timeout
				}
			}
			want := time.Duration(wait)*time.Second + 30*time.Second
			if timeout != want+30*time.Second {
				t.Fatalf("wait %d: scheduler timeout = %s", wait, timeout)
			}
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			err = loop.RunOnce(ctx)
			cancel()
			if !errors.Is(err, errBudgetObserved) || client.budget != want || attempts.budget != 30*time.Second {
				t.Fatalf("wait %d: claim %s execution %s error %v", wait, client.budget, attempts.budget, err)
			}
			if wait > 0 {
				short, stop := context.WithTimeout(context.Background(), time.Second)
				err = loop.RunOnce(short)
				stop()
				if !errors.Is(err, context.DeadlineExceeded) || client.budget != time.Second {
					t.Fatalf("parent deadline: claim %s error %v", client.budget, err)
				}
			}
		}
	})
}
