package tasks_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Task event broker tests.
//
// These prove the MCP content source has a real feed: the engine publishes after a committed
// change, a slow subscriber cannot block the engine, and cancelling a stream stops delivery.

func waitForEvent(t *testing.T, events <-chan tasks.TaskEvent, taskID domain.TaskID, accept func(tasks.TaskEvent) bool) tasks.TaskEvent {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case event, open := <-events:
			if !open {
				t.Fatal("event channel closed before the expected event")
			}
			if event.TaskID != taskID {
				continue
			}
			if accept == nil || accept(event) {
				return event
			}
		case <-deadline:
			t.Fatalf("no matching event for task %s within the deadline", taskID)
		}
	}
}

// TestTaskEventBrokerDeliversLifecycleAndProgress covers the events the MCP listen source
// translates: submit, claim, progress (including the implicit start) and the terminal result.
func TestTaskEventBrokerDeliversLifecycleAndProgress(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := h.events.Subscribe(ctx)

	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	submitted := waitForEvent(t, events, task.ID, nil)
	if submitted.Status != contract.TaskStatusApproved {
		t.Fatalf("submit event status = %q, want approved", submitted.Status)
	}

	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID})
	if err != nil || claim.Task == nil {
		t.Fatalf("claim: %v (claim %+v)", err, claim)
	}
	claimed := waitForEvent(t, events, task.ID, func(event tasks.TaskEvent) bool {
		return event.Status == contract.TaskStatusClaimed
	})
	if claimed.Status != contract.TaskStatusClaimed {
		t.Fatalf("claim event status = %q, want claimed", claimed.Status)
	}

	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, "systemd.restart")
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	step.Progress = 35
	if err := step.ApplyTrigger("step_started", testNow); err != nil {
		t.Fatalf("start step: %v", err)
	}
	progress, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 35, CurrentStepID: "restart",
		Steps: []domain.TaskStep{*step}, ReportedAt: testNow,
	})
	if err != nil {
		t.Fatalf("report progress: %v", err)
	}
	if progress.Status() != contract.TaskStatusRunning {
		t.Fatalf("task after progress = %q, want running", progress.Status())
	}
	observed := waitForEvent(t, events, task.ID, func(event tasks.TaskEvent) bool {
		return event.Progress == 35
	})
	if observed.CurrentStepID != "restart" {
		t.Errorf("progress event step = %q, want restart", observed.CurrentStepID)
	}

	if _, err := h.engine.ReportTaskResult(ctx, agentActor(testAgentID), app.TaskResultReport{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1,
		Result: domain.TaskResult{Outcome: domain.TaskOutcomeSucceeded},
	}); err != nil {
		t.Fatalf("report result: %v", err)
	}
	finished := waitForEvent(t, events, task.ID, func(event tasks.TaskEvent) bool {
		return event.Status == contract.TaskStatusSucceeded
	})
	if finished.Status != contract.TaskStatusSucceeded {
		t.Fatalf("terminal event status = %q, want succeeded", finished.Status)
	}
}

// TestTaskEventBrokerPublishesCancellation covers the fallback cancel path.
func TestTaskEventBrokerPublishesCancellation(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := h.events.Subscribe(ctx)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	waitForEvent(t, events, task.ID, nil)

	if _, err := h.engine.CancelTask(ctx, operator(), task.ID, app.CancellationReason{Code: "withdraw"}); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	event := waitForEvent(t, events, task.ID, func(event tasks.TaskEvent) bool {
		return event.Status == contract.TaskStatusCancelled
	})
	if event.Status != contract.TaskStatusCancelled {
		t.Fatalf("cancel event status = %q, want cancelled", event.Status)
	}
}

// TestTaskEventBrokerDoesNotBlockTheEngine proves a subscriber that never reads cannot stall a
// committed state change.
func TestTaskEventBrokerDoesNotBlockTheEngine(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = h.events.Subscribe(ctx) // never read

	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID})
	if err != nil || claim.Task == nil {
		t.Fatalf("claim with an unread subscriber: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: task.ID, AgentID: testAgentID, Attempt: 1, Progress: 50, ReportedAt: testNow,
	}); err != nil {
		t.Fatalf("progress with an unread subscriber: %v", err)
	}
}

// TestTaskEventBrokerDropsWhenTheSubscriberIsSlow pins the bounded buffer.
func TestTaskEventBrokerDropsWhenTheSubscriberIsSlow(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	broker := tasks.NewBroker(1)
	events := broker.Subscribe(ctx)
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Status: contract.TaskStatusRunning})
	broker.Publish(tasks.TaskEvent{TaskID: "task-2", Status: contract.TaskStatusRunning})
	broker.Publish(tasks.TaskEvent{TaskID: "task-3", Status: contract.TaskStatusRunning})

	select {
	case event := <-events:
		if event.TaskID != "task-1" {
			t.Errorf("first buffered event = %s, want task-1", event.TaskID)
		}
	case <-time.After(time.Second):
		t.Fatal("the broker blocked instead of dropping")
	}
	select {
	case event := <-events:
		t.Fatalf("buffer kept more than its bound: %+v", event)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestTaskEventBrokerClosesWithTheStream proves a cancelled subscription releases its slot.
func TestTaskEventBrokerClosesWithTheStream(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(context.Background())
	broker := tasks.NewBroker(1)
	events := broker.Subscribe(ctx)
	cancel()
	select {
	case _, open := <-events:
		if open {
			t.Fatal("the channel delivered an event after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("the channel was not closed after cancellation")
	}
}
