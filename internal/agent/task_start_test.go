package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

type startClient struct {
	task     generated.Task
	first    generated.Task
	firstErr error
	laterErr error
	reports  int
	results  []generated.TaskResultReport
}

func (c *startClient) ClaimTask(context.Context, telemetry.TaskClaimRequest) (telemetry.TaskClaimResponse, error) {
	return telemetry.TaskClaimResponse{Tasks: []generated.Task{c.task}}, nil
}

func (c *startClient) ReportTaskProgress(context.Context, string, generated.TaskProgressReport) (generated.Task, error) {
	c.reports++
	if c.reports == 1 {
		return c.first, c.firstErr
	}
	return c.first, c.laterErr
}

func (c *startClient) ReportTaskResult(_ context.Context, _ string, report generated.TaskResultReport) (generated.Task, error) {
	c.results = append(c.results, report)
	return c.task, nil
}

func TestTaskStartConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name     string
		firstErr error
		status   generated.TaskStatus
		wrongID  bool
		laterErr error
		run      bool
	}{
		{name: "network", firstErr: context.DeadlineExceeded},
		{name: "retryable", firstErr: telemetry.ErrRetryable},
		{name: "empty"},
		{name: "initial unknown outcome", firstErr: telemetry.ErrTaskUnknownOutcome},
		{name: "later unknown outcome", status: generated.TaskStatusRunning, laterErr: telemetry.ErrTaskUnknownOutcome},
		{name: "transition failed", status: generated.TaskStatusClaimed},
		{name: "other task", status: generated.TaskStatusRunning, wrongID: true},
		{name: "confirmed", status: generated.TaskStatusRunning, run: true},
		{name: "later delivery loss", status: generated.TaskStatusRunning, laterErr: telemetry.ErrRetryable, run: true},
		{name: "later lease loss", status: generated.TaskStatusRunning, laterErr: telemetry.ErrTaskLeaseLost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			update := packageUpdateFixture("curl", "1.0", "1.1")
			host := newFakeUpgradeHost(update)
			client := &startClient{task: packageTask(t, host, update), firstErr: tc.firstErr, laterErr: tc.laterErr}
			if tc.status != "" {
				client.first = generated.Task{ID: client.task.ID, Status: tc.status}
			}
			if tc.wrongID {
				client.first.ID = "different-task"
			}
			checkStart(t, client, newPackageExecutor(t, host, nil), func() int { return len(host.batches()) }, tc.run)
			want := 1
			if tc.status == generated.TaskStatusRunning && !tc.wrongID {
				want = 2
			}
			if client.reports != want {
				t.Fatalf("progress reports = %d, want %d", client.reports, want)
			}
		})
	}
	t.Run("container before confirmation", func(t *testing.T) {
		docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-web-1", Name: "web", Status: "running"}}}
		client := &startClient{task: containerTask(t, domain.OperationDockerRestart, "container-web-1"), firstErr: telemetry.ErrRetryable}
		checkStart(t, client, newExecutor(t, docker, nil, docker, nil), func() int { return len(docker.LifecycleCalls) }, false)
		if client.reports != 1 {
			t.Fatalf("expected one pre-operation checkpoint, got %d", client.reports)
		}
	})
}

func checkStart(t *testing.T, client *startClient, executor agent.TaskExecutor, calls func() int, run bool) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	client.task.Status = generated.TaskStatusClaimed
	lease := time.Now().UTC().Add(time.Minute)
	client.task.LeaseExpiresAt = &lease
	poll := func() {
		t.Helper()
		db, err := state.Open(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		loop, err := agent.NewTaskLoop(agent.TaskLoopOptions{
			Client: client, AgentID: "agent-1", Attempts: state.NewTaskStore(db), Executor: executor,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := loop.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
	}
	poll()
	if run {
		if calls() != 1 || len(client.results) != 1 || client.results[0].Result.Outcome != string(domain.TaskOutcomeSucceeded) {
			t.Fatalf("confirmed execution: calls=%d reports=%d", calls(), len(client.results))
		}
		return
	}
	if calls() != 0 || len(client.results) != 0 {
		t.Fatalf("unsafe execution: calls=%d reports=%d", calls(), len(client.results))
	}
	poll()
	if calls() != 0 || len(client.results) != 1 || client.results[0].Attempt != 1 ||
		client.results[0].Result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("replayed attempt: calls=%d reports=%d", calls(), len(client.results))
	}
}
