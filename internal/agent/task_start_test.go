package agent_test

import (
	"context"
	"errors"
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
	now      func() time.Time
	respond  func(int) (generated.Task, error)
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
	if c.respond != nil {
		return c.respond(c.reports)
	}
	if c.reports == 1 {
		return c.first, c.firstErr
	}
	return c.first, c.laterErr
}

func (c *startClient) ReportTaskResult(_ context.Context, _ string, report generated.TaskResultReport) (generated.Task, error) {
	c.results = append(c.results, report)
	return c.task, nil
}

func (c *startClient) ConfirmTaskStep(_ context.Context, taskID, stepID string, request generated.TaskStepConfirmationRequest) (generated.TaskStepConfirmation, error) {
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
		ConfirmationID: "confirmation-start", BindingDigest: digest,
		ExpiresAt: time.Now().UTC().Add(time.Minute), AuditID: "audit-start",
	}, nil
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
		{name: "later delivery loss", status: generated.TaskStatusRunning, laterErr: telemetry.ErrRetryable},
		{name: "later permanent", status: generated.TaskStatusRunning, laterErr: telemetry.ErrPermanent},
		{name: "later oversized", status: generated.TaskStatusRunning, laterErr: telemetry.ErrPayloadTooLarge},
		{name: "later unclassified", status: generated.TaskStatusRunning, laterErr: errors.New("no acknowledgement")},
		{name: "later retryable permanent", status: generated.TaskStatusRunning, laterErr: errors.Join(telemetry.ErrRetryable, telemetry.ErrPermanent)},
		{name: "later retryable oversized", status: generated.TaskStatusRunning, laterErr: errors.Join(telemetry.ErrRetryable, telemetry.ErrPayloadTooLarge)},
		{name: "later retryable lease loss", status: generated.TaskStatusRunning, laterErr: errors.Join(telemetry.ErrRetryable, telemetry.ErrTaskLeaseLost)},
		{name: "later retryable unknown", status: generated.TaskStatusRunning, laterErr: errors.Join(telemetry.ErrRetryable, telemetry.ErrTaskUnknownOutcome)},
		{name: "later lease loss", status: generated.TaskStatusRunning, laterErr: telemetry.ErrTaskLeaseLost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			update := packageUpdateFixture("curl", "1.0", "1.1")
			host := newFakeUpgradeHost(update)
			client := &startClient{task: packageTask(t, host, update), firstErr: tc.firstErr, laterErr: tc.laterErr}
			if tc.status != "" {
				client.first = runningUpdate(client.task.ID, time.Now().UTC())
				client.first.Status = tc.status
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
			Client: client, AgentID: "agent-1", Attempts: state.NewTaskStore(db), Executor: executor, Now: client.now,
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

func runningUpdate(id generated.TaskID, at time.Time) generated.Task {
	agentID := generated.AgentIdentityID("agent-1")
	until := at.Add(time.Minute)
	return generated.Task{
		ID: id, Status: generated.TaskStatusRunning, UpdatedAt: at,
		ClaimedByAgentID: &agentID, LeaseExpiresAt: &until,
	}
}

func TestRunningLeaseConfirmation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		fault   string
		delay   time.Duration
		reports int
		run     bool
	}{
		{name: "server behind local clock", reports: 2, run: true},
		{name: "renewal extends first budget", fault: "renew", delay: 2 * time.Second, reports: 2, run: true},
		{name: "missing holder", fault: "no holder", reports: 1},
		{name: "missing expiry", fault: "no expiry", reports: 1},
		{name: "missing update", fault: "no update", reports: 1},
		{name: "at ceiling", fault: "equal", reports: 1},
		{name: "past ceiling", fault: "expired", reports: 1},
		{name: "first reply too late", fault: "delay", delay: time.Minute, reports: 1},
		{name: "holder changed", fault: "moved", reports: 2},
		{name: "expired at next checkpoint", fault: "equal", reports: 2},
		{name: "renewal response too late", fault: "delay", delay: time.Minute, reports: 2},
		{name: "loss before expiry", fault: "lost", delay: time.Minute - time.Nanosecond, reports: 2},
		{name: "loss at expiry", fault: "lost", delay: time.Minute, reports: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			update := packageUpdateFixture("curl", "1.0", "1.1")
			host := newFakeUpgradeHost(update)
			local := time.Now().UTC()
			client := &startClient{task: packageTask(t, host, update), now: func() time.Time { return local }}
			client.respond = func(n int) (generated.Task, error) {
				reply := runningUpdate(client.task.ID, local.Add(-3*time.Hour))
				if n != tc.reports {
					if tc.fault == "renew" {
						short := reply.UpdatedAt.Add(time.Second)
						reply.LeaseExpiresAt = &short
					}
					return reply, nil
				}
				local = local.Add(tc.delay)
				switch tc.fault {
				case "no holder":
					reply.ClaimedByAgentID = nil
				case "no expiry":
					reply.LeaseExpiresAt = nil
				case "no update":
					reply.UpdatedAt = time.Time{}
				case "equal":
					reply.LeaseExpiresAt = &reply.UpdatedAt
				case "expired":
					reply.UpdatedAt = reply.UpdatedAt.Add(2 * time.Minute)
				case "moved":
					*reply.ClaimedByAgentID = "another-agent"
				case "lost":
					return generated.Task{}, telemetry.ErrRetryable
				}
				return reply, nil
			}
			checkStart(t, client, newPackageExecutor(t, host, nil), func() int { return len(host.batches()) }, tc.run)
			if client.reports != tc.reports {
				t.Fatalf("progress reports = %d, want %d", client.reports, tc.reports)
			}
		})
	}
}
