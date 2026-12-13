package mcp_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Task subscription tests for the 2026-07-28 listen channel (SEP-2663).

// tasksCapabilityMeta is the per-request capability a task subscription requires.
func tasksCapabilityMeta() map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/clientCapabilities": map[string]any{
			"extensions": map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}},
		},
	}
}

// TestSubscriptionsListenAcceptsTaskSubscription proves a readable task becomes part of the
// acknowledged filter and the ack names it under the extension's `taskIds` key.
func TestSubscriptionsListenAcceptsTaskSubscription(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusRunning))
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{"taskIds": []string{"task-1"}},
		"_meta":         tasksCapabilityMeta(),
	}))
	if reply.Status != 200 {
		t.Fatalf("status = %d, want 200 (%+v)", reply.Status, reply.Body)
	}
	stream := listenStreamOf(t, reply)
	if len(stream.Filters.TaskIDs) != 1 || stream.Filters.TaskIDs[0] != "task-1" {
		t.Fatalf("task ids = %v, want [task-1]", stream.Filters.TaskIDs)
	}
	ack := ackOf(t, stream)
	params := ack["params"].(map[string]any)
	notifications := params["notifications"].(map[string]any)
	subscribed, _ := notifications["taskIds"].([]any)
	if len(subscribed) != 1 || subscribed[0] != "task-1" {
		t.Errorf("acknowledged taskIds = %v, want [task-1]", notifications["taskIds"])
	}
}

// TestSubscriptionsListenRequiresTheTasksCapability pins SEP-2663's -32021 rule for task
// subscriptions: the listen method is core, the task notification type is not.
func TestSubscriptionsListenRequiresTheTasksCapability(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusRunning))
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{"taskIds": []string{"task-1"}},
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := errorOf(t, reply)["code"]; code != float64(-32021) {
		t.Errorf("error code = %v, want -32021", code)
	}
}

// TestSubscriptionsListenRejectsUnreadableTask keeps a stream from probing task existence.
func TestSubscriptionsListenRejectsUnreadableTask(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t)
	tasks.getErr["task-1"] = app.NewAuthError(app.AuthCodePermissionDenied, "outside the caller's scope")
	denials := &failingDenials{}
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, denials)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{"taskIds": []string{"task-1"}},
		"_meta":         tasksCapabilityMeta(),
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := errorOf(t, reply)["code"]; code != float64(-32602) {
		t.Errorf("error code = %v, want -32602", code)
	}
	if len(denials.reasons) == 0 || denials.reasons[0] != "task_scope_not_granted" {
		t.Errorf("denial reasons = %v, want task_scope_not_granted", denials.reasons)
	}
}

// TestListenTaskEventFilter proves a task event is dropped unless the stream opted in.
func TestListenTaskEventFilter(t *testing.T) {
	t.Parallel()

	filter := mcp.NotificationFilter{TaskIDs: []string{"task-1"}}
	if !filter.EventAllowed(mcp.NotificationTasks, map[string]any{"taskId": "task-1"}) {
		t.Error("an acknowledged task status was refused")
	}
	if filter.EventAllowed(mcp.NotificationTasks, map[string]any{"taskId": "task-2"}) {
		t.Error("an unsubscribed task status was allowed")
	}
	if filter.EventAllowed(mcp.NotificationTasks, map[string]any{}) {
		t.Error("a task status without a task id was allowed")
	}
	if filter.EventAllowed("notifications/progress", map[string]any{"taskId": "task-1"}) {
		t.Error("a progress notification was allowed on a task stream")
	}
}
