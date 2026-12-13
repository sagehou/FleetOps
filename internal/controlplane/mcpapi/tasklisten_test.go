package mcpapi

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// listenTasks is a TaskService stand-in for the source tests. Only GetTask is reachable.
type listenTasks struct {
	app.TaskService
	task  domain.Task
	err   error
	allow func(app.Actor) bool
}

// GetTask implements the one method this source uses.
func (l listenTasks) GetTask(_ context.Context, actor app.Actor, _ domain.TaskID) (domain.Task, error) {
	if l.err != nil {
		return domain.Task{}, l.err
	}
	if l.allow != nil && !l.allow(actor) {
		return domain.Task{}, app.NewAuthError(app.AuthCodePermissionDenied, "the task is outside the caller's scope")
	}
	return l.task, nil
}

func sourceTask(progress float64) domain.Task {
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	return domain.Task{
		ID:              "task-1",
		ProgressPercent: progress,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
}

// TestTaskListenSourceDeliversThePollableView proves a task event becomes a task-status
// notification carrying progress and the correlation fields.
func TestTaskListenSourceDeliversThePollableView(t *testing.T) {
	t.Parallel()

	broker := tasks.NewBroker(4)
	defer broker.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	source := &TaskListenSource{
		Broker: broker,
		Tasks:  listenTasks{task: sourceTask(42)},
	}
	events, err := source.Subscribe(ctx, app.Actor{}, mcphttp.ListenSubscription{
		Filters: mcp.NotificationFilter{TaskIDs: []string{"task-1"}},
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 42})

	select {
	case event := <-events:
		if event.Method != mcp.NotificationTasks {
			t.Errorf("method = %q, want %q", event.Method, mcp.NotificationTasks)
		}
		if event.Params["taskId"] != "task-1" {
			t.Errorf("taskId = %v, want task-1", event.Params["taskId"])
		}
		if event.Params["progressPercent"] != float64(42) {
			t.Errorf("progressPercent = %v, want 42", event.Params["progressPercent"])
		}
		if event.Params["status"] != "working" {
			t.Errorf("status = %v, want working", event.Params["status"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the source delivered no task notification")
	}
}

// TestTaskListenSourceDropsUnsubscribedAndInvisible covers the filter and the per-event
// authorization decision.
func TestTaskListenSourceDropsUnsubscribedAndInvisible(t *testing.T) {
	t.Parallel()

	broker := tasks.NewBroker(4)
	defer broker.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	source := &TaskListenSource{
		Broker: broker,
		Tasks:  listenTasks{task: sourceTask(10)},
	}
	events, err := source.Subscribe(ctx, app.Actor{}, mcphttp.ListenSubscription{
		Filters: mcp.NotificationFilter{TaskIDs: []string{"task-2"}},
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 10})
	select {
	case event := <-events:
		t.Fatalf("an unsubscribed task was delivered: %+v", event)
	case <-time.After(100 * time.Millisecond):
	}

	denied := &TaskListenSource{
		Broker: broker,
		Tasks:  listenTasks{err: app.NewAuthError(app.AuthCodePermissionDenied, "outside the caller's scope")},
	}
	deniedEvents, err := denied.Subscribe(ctx, app.Actor{}, mcphttp.ListenSubscription{
		Filters: mcp.NotificationFilter{TaskIDs: []string{"task-1"}},
	})
	if err != nil {
		t.Fatalf("Subscribe denied: %v", err)
	}
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 10})
	select {
	case event := <-deniedEvents:
		t.Fatalf("an invisible task was delivered: %+v", event)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestTaskListenSourceCoalescesTheLatestState proves a slow subscriber does not receive a
// replay of every intermediate percentage for the same updatedAt.
func TestTaskListenSourceCoalescesTheLatestState(t *testing.T) {
	t.Parallel()

	broker := tasks.NewBroker(8)
	defer broker.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	source := &TaskListenSource{
		Broker: broker,
		Tasks:  listenTasks{task: sourceTask(50)},
	}
	events, err := source.Subscribe(ctx, app.Actor{}, mcphttp.ListenSubscription{
		Filters: mcp.NotificationFilter{TaskIDs: []string{"task-1"}},
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 10})
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 20})
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 30})

	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("the source delivered no notification")
	}
	select {
	case event := <-events:
		t.Fatalf("a duplicate observation was delivered: %+v", event)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestTaskListenSourceUsesTheRefreshedActor proves a permission reduction applies to the
// next task event on an already-open stream, not only on the next listen request.
func TestTaskListenSourceUsesTheRefreshedActor(t *testing.T) {
	t.Parallel()

	broker := tasks.NewBroker(8)
	defer broker.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	allowed := app.Actor{Principal: domain.Principal{Kind: domain.PrincipalKindUser, ID: "user-1"}}
	denied := app.Actor{Principal: domain.Principal{Kind: domain.PrincipalKindUser, ID: "user-2"}}
	var currentMu sync.RWMutex
	current := allowed
	source := &TaskListenSource{
		Broker: broker,
		Tasks: listenTasks{
			task: sourceTask(10),
			allow: func(actor app.Actor) bool {
				return actor.Principal.ID == allowed.Principal.ID
			},
		},
	}
	events, err := source.Subscribe(ctx, allowed, mcphttp.ListenSubscription{
		Filters: mcp.NotificationFilter{TaskIDs: []string{"task-1"}},
		RefreshActor: func(context.Context) (app.Actor, error) {
			currentMu.RLock()
			defer currentMu.RUnlock()
			return current, nil
		},
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 10})
	select {
	case <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("the allowed event was not delivered")
	}

	currentMu.Lock()
	current = denied
	currentMu.Unlock()
	broker.Publish(tasks.TaskEvent{TaskID: "task-1", Progress: 20})
	select {
	case event := <-events:
		t.Fatalf("a task event was delivered after the permission reduction: %+v", event)
	case <-time.After(100 * time.Millisecond):
	}
}

// TestTaskListenSourceClosesWithTheStream proves stream teardown releases the producer.
func TestTaskListenSourceClosesWithTheStream(t *testing.T) {
	t.Parallel()

	broker := tasks.NewBroker(4)
	defer broker.Close()
	ctx, cancel := context.WithCancel(context.Background())
	source := &TaskListenSource{Broker: broker, Tasks: listenTasks{task: sourceTask(1)}}
	events, err := source.Subscribe(ctx, app.Actor{}, mcphttp.ListenSubscription{
		Filters: mcp.NotificationFilter{TaskIDs: []string{"task-1"}},
	})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	cancel()
	select {
	case _, open := <-events:
		if open {
			t.Fatal("the source delivered an event after cancellation")
		}
	case <-time.After(time.Second):
		t.Fatal("the source did not close after cancellation")
	}
}
