package healthchecks_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/healthchecks"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// taskTransition builds one committed transition for a node-targeted task.
func taskTransition(taskID string, status domain.TaskStatus, taskType string, at time.Time) domain.TaskTransition {
	return domain.TaskTransition{
		TaskID:     taskID,
		TaskType:   taskType,
		Status:     status,
		Targets:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		OccurredAt: at,
	}
}

// TestHealthchecksPingsOnTaskStartAndEveryTerminalOutcome proves the start and terminal mapping:
// only success reports success; failed, cancelled, unknown, expired and partially succeeded all
// report failure, and an unconfigured task type is never pinged.
func TestHealthchecksPingsOnTaskStartAndEveryTerminalOutcome(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	statuses := []struct {
		status domain.TaskStatus
		kind   domain.HealthcheckPingKind
	}{
		{contract.TaskStatusRunning, domain.HealthcheckPingStart},
		{contract.TaskStatusSucceeded, domain.HealthcheckPingSuccess},
		{contract.TaskStatusFailed, domain.HealthcheckPingFail},
		{contract.TaskStatusCancelled, domain.HealthcheckPingFail},
		{contract.TaskStatusUnknown, domain.HealthcheckPingFail},
		{contract.TaskStatusExpired, domain.HealthcheckPingFail},
		{contract.TaskStatusPartiallySucceeded, domain.HealthcheckPingFail},
	}
	now := f.clock.Now()
	for index, entry := range statuses {
		transition := taskTransition(fmt.Sprintf("task-%d", index), entry.status, "systemd.restart",
			now.Add(time.Duration(index)*time.Second))
		f.service.TaskTransitioned(context.Background(), transition)
	}
	f.service.TaskTransitioned(context.Background(),
		taskTransition("task-unconfigured", contract.TaskStatusRunning, "package.upgrade", now))

	result, err := f.service.Process(context.Background(), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("process: %v", err)
	}
	if result.Delivered != len(statuses) {
		t.Fatalf("delivered = %d, want %d", result.Delivered, len(statuses))
	}
	pings := f.pingsFor(t, binding.ID)
	if len(pings) != len(statuses) {
		t.Fatalf("stored pings = %d, want %d", len(pings), len(statuses))
	}
	for index, entry := range statuses {
		taskID := fmt.Sprintf("task-%d", index)
		found := false
		for _, ping := range pings {
			if ping.TaskID == taskID {
				found = true
				if ping.Kind != entry.kind {
					t.Fatalf("task %s ping kind = %s, want %s", taskID, ping.Kind, entry.kind)
				}
			}
		}
		if !found {
			t.Fatalf("task %s produced no check-in", taskID)
		}
	}
	recorded := f.api.recordedPings()
	if len(recorded) != len(statuses) {
		t.Fatalf("remote check-ins = %d, want %d", len(recorded), len(statuses))
	}
	for _, call := range recorded {
		if call.URL == "" || !call.Kind.IsKnown() {
			t.Fatalf("recorded check-in = %+v, want a URL and a declared kind", call)
		}
	}
}

// TestHealthchecksPingDeduplicatesAReplayedTransition proves the canonical key makes a replayed
// report harmless while still allowing a genuinely new transition of the same task.
func TestHealthchecksPingDeduplicatesAReplayedTransition(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	now := f.clock.Now()
	transition := taskTransition("task-replayed", contract.TaskStatusRunning, "systemd.restart", now)
	f.service.TaskTransitioned(context.Background(), transition)
	f.service.TaskTransitioned(context.Background(), transition)
	if pings := f.pingsFor(t, binding.ID); len(pings) != 1 {
		t.Fatalf("stored pings after a replay = %d, want 1", len(pings))
	}
	if _, err := f.service.Process(context.Background(), now.Add(time.Minute)); err != nil {
		t.Fatalf("process: %v", err)
	}
	if calls := len(f.api.recordedPings()); calls != 1 {
		t.Fatalf("remote check-ins after a replay = %d, want 1", calls)
	}

	transition.OccurredAt = transition.OccurredAt.Add(time.Second)
	f.service.TaskTransitioned(context.Background(), transition)
	if pings := f.pingsFor(t, binding.ID); len(pings) != 2 {
		t.Fatalf("stored pings after a second attempt = %d, want 2", len(pings))
	}
}

// TestHealthchecksRetryIsBoundedAndObservable proves the retry budget and the last-attempt
// observability fields: a five-hundred is retried, exhaustion is terminal, and the stored row says
// how many attempts were made and what the last status code was.
func TestHealthchecksRetryIsBoundedAndObservable(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(config *healthchecks.Config) {
		config.Retry = domain.HealthcheckRetryPolicy{MaxAttempts: 2, BaseDelay: 10, MaxDelay: 60}
	})
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	f.api.setPingResult(healthchecks.PingResult{
		Outcome: domain.HealthcheckAttemptRetryableFailure, StatusCode: 503,
		ErrorCode: "server_error", Err: errors.New("503"),
	})
	now := f.clock.Now()
	f.service.TaskTransitioned(context.Background(),
		taskTransition("task-retry", contract.TaskStatusRunning, "systemd.restart", now))

	result, err := f.service.Process(context.Background(), now)
	if err != nil {
		t.Fatalf("first pass: %v", err)
	}
	if result.Retried != 1 {
		t.Fatalf("first pass retried = %d, want 1", result.Retried)
	}
	pings := f.pingsFor(t, binding.ID)
	if len(pings) != 1 || pings[0].State != domain.HealthcheckPingPending || pings[0].Attempts != 1 {
		t.Fatalf("first attempt = %+v, want one pending attempt", pings)
	}
	if pings[0].NextAttemptAt == nil || !pings[0].NextAttemptAt.After(now) {
		t.Fatalf("first attempt has no future retry: %+v", pings[0])
	}

	f.clock.Advance(11 * time.Second)
	result, err = f.service.Process(context.Background(), f.clock.Now())
	if err != nil {
		t.Fatalf("second pass: %v", err)
	}
	if result.Failed != 1 {
		t.Fatalf("second pass failed = %d, want 1", result.Failed)
	}
	pings = f.pingsFor(t, binding.ID)
	if len(pings) != 1 || pings[0].State != domain.HealthcheckPingFailed || pings[0].Attempts != 2 {
		t.Fatalf("exhausted attempt = %+v, want one failed row with two attempts", pings)
	}
	if pings[0].TerminalReason != domain.HealthcheckReasonRetryExhausted {
		t.Fatalf("terminal reason = %q, want retry_exhausted", pings[0].TerminalReason)
	}
	if pings[0].StatusCode != 503 || pings[0].LastErrorCode != "server_error" {
		t.Fatalf("last attempt result = %+v, want status 503/server_error", pings[0])
	}
	stored := f.storeBinding(t, binding.ID)
	if stored.ConsecutiveFailures != 1 || stored.LastPingOutcome != domain.HealthcheckAttemptRetryableFailure ||
		stored.LastStatusCode != 503 {
		t.Fatalf("binding delivery state = %+v, want one terminal failure at 503", stored)
	}

	if _, err := f.service.Process(context.Background(), now.Add(time.Hour)); err != nil {
		t.Fatalf("third pass: %v", err)
	}
	if calls := len(f.api.recordedPings()); calls != 2 {
		t.Fatalf("remote check-ins = %d, want the two bounded attempts", calls)
	}
}

// TestHealthchecksPingFailureThresholdIsObservable proves the threshold crossing is edge-triggered:
// one audit alert on the crossing, one recovery audit on the next delivered check-in, and a status
// query that reports the alerting binding.
func TestHealthchecksPingFailureThresholdIsObservable(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(config *healthchecks.Config) {
		config.Retry = domain.HealthcheckRetryPolicy{MaxAttempts: 1, BaseDelay: 1, MaxDelay: 10}
		config.Queue.FailureThreshold = 2
	})
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	f.api.setPingResult(healthchecks.PingResult{
		Outcome: domain.HealthcheckAttemptRetryableFailure, StatusCode: 500,
		ErrorCode: "server_error", Err: errors.New("500"),
	})
	now := f.clock.Now()
	for index := 0; index < 2; index++ {
		f.service.TaskTransitioned(context.Background(),
			taskTransition(fmt.Sprintf("task-alert-%d", index), contract.TaskStatusRunning,
				"systemd.restart", now.Add(time.Duration(index)*time.Minute)))
		result, err := f.service.Process(context.Background(), now.Add(time.Duration(index)*time.Minute))
		if err != nil {
			t.Fatalf("process %d: %v", index, err)
		}
		if result.Failed != 1 {
			t.Fatalf("process %d failed = %d, want 1", index, result.Failed)
		}
		wantAlerts := 0
		if index == 1 {
			wantAlerts = 1
		}
		if result.Alerts != wantAlerts {
			t.Fatalf("process %d alerts = %d, want %d", index, result.Alerts, wantAlerts)
		}
	}
	if events := f.auditEvents(t, domain.AuditActionHealthcheckPingFailed); len(events) != 1 {
		t.Fatalf("failure alert audit events = %d, want 1", len(events))
	}
	status, err := f.service.Status(context.Background(), operatorActor())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if status.AlertingBindings != 1 {
		t.Fatalf("alerting bindings = %d, want 1", status.AlertingBindings)
	}

	f.api.setPingResult(healthchecks.PingResult{
		Outcome: domain.HealthcheckAttemptDelivered, StatusCode: 200,
	})
	f.service.TaskTransitioned(context.Background(),
		taskTransition("task-recovered", contract.TaskStatusSucceeded, "systemd.restart", now.Add(2*time.Minute)))
	result, err := f.service.Process(context.Background(), now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("recovery process: %v", err)
	}
	if result.Delivered != 1 || result.Alerts != 1 {
		t.Fatalf("recovery result = %+v, want one delivery and one recovery alert", result)
	}
	if events := f.auditEvents(t, domain.AuditActionHealthcheckPingRecovered); len(events) != 1 {
		t.Fatalf("recovery audit events = %d, want 1", len(events))
	}
	status, err = f.service.Status(context.Background(), operatorActor())
	if err != nil {
		t.Fatalf("status after recovery: %v", err)
	}
	if status.AlertingBindings != 0 {
		t.Fatalf("alerting bindings after recovery = %d, want 0", status.AlertingBindings)
	}
	if stored := f.storeBinding(t, binding.ID); stored.ConsecutiveFailures != 0 {
		t.Fatalf("consecutive failures after recovery = %d, want 0", stored.ConsecutiveFailures)
	}
}

// TestHealthchecksProcessIsolatesAnExternalOutageFromTheQueue proves a failing delivery pass does
// not return an error, does not drop queued work, and delivers it on a later pass.
func TestHealthchecksProcessIsolatesAnExternalOutageFromTheQueue(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	binding := f.createManaged(t, testNodeID, "systemd.restart")
	now := f.clock.Now()
	f.service.TaskTransitioned(context.Background(),
		taskTransition("task-outage-a", contract.TaskStatusRunning, "systemd.restart", now))
	f.service.TaskTransitioned(context.Background(),
		taskTransition("task-outage-b", contract.TaskStatusSucceeded, "systemd.restart", now))
	f.api.setPingResult(healthchecks.PingResult{
		Outcome: domain.HealthcheckAttemptRetryableFailure, StatusCode: 503,
		ErrorCode: "server_error", Err: errors.New("503"),
	})

	result, err := f.service.Process(context.Background(), now)
	if err != nil {
		t.Fatalf("a delivery outage must not fail the pass: %v", err)
	}
	if result.Retried != 2 {
		t.Fatalf("retried during outage = %d, want 2", result.Retried)
	}
	for _, ping := range f.pingsFor(t, binding.ID) {
		if ping.State != domain.HealthcheckPingPending {
			t.Fatalf("ping during outage = %+v, want pending", ping)
		}
	}

	f.api.setPingResult(healthchecks.PingResult{
		Outcome: domain.HealthcheckAttemptDelivered, StatusCode: 200,
	})
	result, err = f.service.Process(context.Background(), now.Add(time.Minute))
	if err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	if result.Delivered != 2 {
		t.Fatalf("delivered after recovery = %d, want 2", result.Delivered)
	}
	for _, ping := range f.pingsFor(t, binding.ID) {
		if ping.State != domain.HealthcheckPingDelivered {
			t.Fatalf("ping after recovery = %+v, want delivered", ping)
		}
	}
}

// TestHealthchecksOutageDoesNotChangeTheTaskTerminalState drives the real Task Engine and a failing
// Healthchecks endpoint: the task commits `succeeded` while both check-ins fail, and the stored
// task never changes.
func TestHealthchecksOutageDoesNotChangeTheTaskTerminalState(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(config *healthchecks.Config) {
		config.Retry = domain.HealthcheckRetryPolicy{MaxAttempts: 2, BaseDelay: 10, MaxDelay: 60}
	})
	f.seedAgent(t)
	binding := f.createManaged(t, testNodeID, domain.OperationSystemdRestart)
	engine, err := tasks.New(tasks.Config{
		Store:       f.store,
		AuditTx:     f.audit,
		Tx:          f.store,
		ReadTx:      f.store,
		Clock:       f.clock,
		Transitions: f.service,
	})
	if err != nil {
		t.Fatalf("build task engine: %v", err)
	}
	task := f.seedTask(t)
	claim, err := engine.ClaimTask(context.Background(), agentActor(), app.ClaimInput{
		AgentID: testAgentID,
		SupportedCapabilities: []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindSystemdLifecycle,
		},
	})
	if err != nil {
		t.Fatalf("claim task: %v", err)
	}
	if claim.Task == nil {
		t.Fatalf("claim returned no task; refusals = %v", claim.Refusals)
	}
	if _, err := engine.StartExecution(context.Background(), agentActor(), claim.Task.ID, claim.Attempt); err != nil {
		t.Fatalf("start execution: %v", err)
	}
	if _, err := engine.ReportTaskResult(context.Background(), agentActor(), app.TaskResultReport{
		TaskID: claim.Task.ID, AgentID: testAgentID, Attempt: claim.Attempt,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err != nil {
		t.Fatalf("report result: %v", err)
	}
	stored, err := engine.GetTask(context.Background(), operatorActor(), task.ID)
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("task status = %s, want succeeded", stored.Status())
	}
	pings := f.pingsFor(t, binding.ID)
	if len(pings) != 2 {
		t.Fatalf("check-ins for start and success = %d, want 2", len(pings))
	}

	f.api.setPingResult(healthchecks.PingResult{
		Outcome: domain.HealthcheckAttemptRetryableFailure, StatusCode: 500,
		ErrorCode: "server_error", Err: errors.New("500"),
	})
	now := f.clock.Now()
	for index := 0; index < 2; index++ {
		if _, err := f.service.Process(context.Background(), now.Add(time.Duration(index)*time.Minute)); err != nil {
			t.Fatalf("process %d: %v", index, err)
		}
	}
	stored, err = engine.GetTask(context.Background(), operatorActor(), task.ID)
	if err != nil {
		t.Fatalf("get task after outage: %v", err)
	}
	if stored.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("task status after a Healthchecks outage = %s, want succeeded", stored.Status())
	}
	for _, ping := range f.pingsFor(t, binding.ID) {
		if ping.State != domain.HealthcheckPingFailed {
			t.Fatalf("check-in after the outage = %+v, want failed", ping)
		}
	}
	if calls := len(f.api.recordedPings()); calls != 4 {
		t.Fatalf("remote check-ins = %d, want two pings with two attempts each", calls)
	}
}
