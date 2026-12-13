package mcp_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Tasks-extension protocol tests.

func taskPermissions() map[mcp.Action][]string {
	return map[mcp.Action][]string{
		mcp.ActionReadTask:    {"*"},
		mcp.ActionOperateTask: {"*"},
	}
}

// TestTasksExtensionRequiresClientCapability proves the -32021 gate is per request.
func TestTasksExtensionRequiresClientCapability(t *testing.T) {
	t.Parallel()

	task := taskInState(t, contract.TaskStatusApproved)
	tasks := newFakeTaskService(t, task)
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), taskRequestWithoutCapability(actor, "tasks/get"))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	rpcError := errorOf(t, reply)
	if rpcError["code"] != float64(-32021) {
		t.Errorf("error code = %v, want -32021", rpcError["code"])
	}
	data, ok := rpcError["data"].(map[string]any)
	if !ok {
		t.Fatalf("error data is not an object: %v", rpcError["data"])
	}
	required, ok := data["requiredCapabilities"].(map[string]any)
	if !ok {
		t.Fatalf("requiredCapabilities is missing: %v", data)
	}
	extensions, ok := required["extensions"].(map[string]any)
	if !ok || extensions["io.modelcontextprotocol/tasks"] == nil {
		t.Errorf("requiredCapabilities.extensions = %v, want the tasks extension", required["extensions"])
	}
}

// TestTasksExtensionIsAdvertised proves the discovery document names the extension and the two
// fallback tools, and that a deployment without the engine advertises neither.
func TestTasksExtensionIsAdvertised(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t)
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")
	result := resultOf(t, server.Handle(context.Background(), request(actor, "server/discover", "", map[string]any{
		"client_info":         map[string]any{"name": "tasks-client", "version": "1.0.0"},
		"client_capabilities": map[string]any{"extensions": map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}}},
	})))

	capabilities, ok := result["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities is not an object: %v", result["capabilities"])
	}
	extensions, ok := capabilities["extensions"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities.extensions is missing: %v", capabilities)
	}
	if _, present := extensions["io.modelcontextprotocol/tasks"]; !present {
		t.Errorf("capabilities.extensions = %v, want the tasks extension", extensions)
	}
	extension, ok := capabilities["tasks_extension"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities.tasks_extension is missing: %v", capabilities)
	}
	methods, _ := extension["methods"].([]any)
	seen := map[string]bool{}
	for _, method := range methods {
		seen[method.(string)] = true
	}
	for _, method := range []string{"tasks/get", "tasks/cancel", "tasks/update"} {
		if !seen[method] {
			t.Errorf("tasks_extension.methods = %v, want %s", methods, method)
		}
	}
	fallbacks, _ := extension["fallback_tools"].([]any)
	if len(fallbacks) != 2 {
		t.Errorf("fallback_tools = %v, want the two fallback tools", fallbacks)
	}

	// Without a Task Engine the capability is not advertised: a client must not call a method
	// this deployment answers with dependency_unavailable.
	withoutEngine := newServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), nil)
	plain := resultOf(t, withoutEngine.Handle(context.Background(), request(actor, "server/discover", "", map[string]any{
		"client_info":         map[string]any{"name": "tasks-client", "version": "1.0.0"},
		"client_capabilities": map[string]any{},
	})))
	plainCapabilities := plain["capabilities"].(map[string]any)
	if _, present := plainCapabilities["tasks_extension"]; present {
		t.Error("a server without the Task Engine advertised the tasks extension")
	}
	if _, present := plainCapabilities["extensions"]; present {
		t.Error("a server without the Task Engine advertised an extensions map")
	}
}

// TestTasksGetMapsEveryEngineStateOverTheWire proves the method path returns the same mapping
// the view unit tests pin.
func TestTasksGetMapsEveryEngineStateOverTheWire(t *testing.T) {
	t.Parallel()

	cases := []struct {
		state  contract.TaskStatus
		status string
	}{
		{contract.TaskStatusQueued, "working"},
		{contract.TaskStatusAwaitingApproval, "working"},
		{contract.TaskStatusApproved, "working"},
		{contract.TaskStatusClaimed, "working"},
		{contract.TaskStatusRunning, "working"},
		{contract.TaskStatusCancelling, "working"},
		{contract.TaskStatusSucceeded, "completed"},
		{contract.TaskStatusPartiallySucceeded, "completed"},
		{contract.TaskStatusFailed, "completed"},
		{contract.TaskStatusCancelled, "cancelled"},
		{contract.TaskStatusExpired, "cancelled"},
		{contract.TaskStatusUnknown, "working"},
	}
	for _, testCase := range cases {
		t.Run(string(testCase.state), func(t *testing.T) {
			task := taskInState(t, testCase.state)
			server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()},
				newFakeNodeService(t), newFakeTaskService(t, task), nil)
			actor := actorFor(contract.PrincipalKindAgent, "agent-1")
			result := resultOf(t, server.Handle(context.Background(), taskRequest(actor, "tasks/get", nil)))
			if result["status"] != testCase.status {
				t.Errorf("status = %v, want %v", result["status"], testCase.status)
			}
			if result["fleetopsStatus"] != string(testCase.state) {
				t.Errorf("fleetopsStatus = %v, want %v", result["fleetopsStatus"], testCase.state)
			}
		})
	}
}

// TestTasksGetRefusesCallerWithoutTaskPermission proves a refusal reaches the denial recorder
// and never reaches the task data.
func TestTasksGetRefusesCallerWithoutTaskPermission(t *testing.T) {
	t.Parallel()

	task := taskInState(t, contract.TaskStatusApproved)
	tasks := newFakeTaskService(t, task)
	server := taskServer(t,
		&fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}},
		newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), taskRequest(actor, "tasks/get", nil))
	if reply.Status != 403 {
		t.Fatalf("status = %d, want 403", reply.Status)
	}
	problem := errorOf(t, reply)["data"].(map[string]any)
	if problem["code"] != "permission_denied" {
		t.Errorf("problem code = %v, want permission_denied", problem["code"])
	}
}

// TestTasksGetRecordsAServiceScopeDenial proves a task the catalogue allows but the engine's
// scope check refuses still writes authz.denied.
func TestTasksGetRecordsAServiceScopeDenial(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t)
	tasks.getErr["task-1"] = app.NewAuthError(app.AuthCodePermissionDenied, "the task is outside the caller's resource scope")
	denials := &failingDenials{}
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()},
		newFakeNodeService(t), tasks, denials)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), taskRequest(actor, "tasks/get", nil))
	if reply.Status != 403 {
		t.Fatalf("status = %d, want 403", reply.Status)
	}
	if len(denials.reasons) == 0 || denials.reasons[0] != "task_scope_not_granted" {
		t.Errorf("denial reasons = %v, want task_scope_not_granted", denials.reasons)
	}
}

// TestTasksGetRequiresNameHeaderAgreement pins the taskId/Mcp-Name rule.
func TestTasksGetRequiresNameHeaderAgreement(t *testing.T) {
	t.Parallel()

	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()},
		newFakeNodeService(t), newFakeTaskService(t, taskInState(t, contract.TaskStatusApproved)), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")
	params := map[string]any{
		"taskId": "task-1",
		"_meta": map[string]any{
			"io.modelcontextprotocol/clientCapabilities": map[string]any{
				"extensions": map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}},
			},
		},
	}
	reply := server.Handle(context.Background(), request(actor, "tasks/get", "other-task", params))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := errorOf(t, reply)["code"]; code != float64(-32020) {
		t.Errorf("error code = %v, want -32020", code)
	}
}

// TestTasksCancelReachesTheTaskService proves cancellation is not simulated in the adapter.
func TestTasksCancelReachesTheTaskService(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusApproved))
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), taskRequest(actor, "tasks/cancel", map[string]any{
		"reasonCode": "operator_withdrawal",
		"reasonNote": "operator withdrew the batch",
	})))
	if result["resultType"] != "complete" {
		t.Errorf("resultType = %v, want complete (SEP-2663 empty acknowledgement)", result["resultType"])
	}
	stored, err := tasks.GetTask(context.Background(), actor, "task-1")
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusCancelled {
		t.Errorf("engine status = %q, want cancelled", stored.Status())
	}
	if len(tasks.cancelCalls) != 1 {
		t.Fatalf("cancel calls = %d, want 1", len(tasks.cancelCalls))
	}
	if tasks.cancelCalls[0].TaskID != "task-1" || tasks.cancelCalls[0].Reason.Code != "operator_withdrawal" {
		t.Errorf("cancel call = %+v, want task-1/operator_withdrawal", tasks.cancelCalls[0])
	}
}

// TestTasksCancelIsIdempotentForTerminalTask covers the extension's required ack.
func TestTasksCancelIsIdempotentForTerminalTask(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusCancelled))
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), taskRequest(actor, "tasks/cancel", nil)))
	if result["resultType"] != "complete" {
		t.Errorf("resultType = %v, want complete", result["resultType"])
	}
	if len(tasks.cancelCalls) != 1 {
		t.Errorf("cancel calls = %d, want the service to see the idempotent request", len(tasks.cancelCalls))
	}
}

// TestTasksUpdateOnlyAcknowledges proves tasks/update cannot mutate the engine.
func TestTasksUpdateOnlyAcknowledges(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusRunning))
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), taskRequest(actor, "tasks/update", map[string]any{
		"inputResponses": map[string]any{"node_id": map[string]any{"action": "accept", "content": map[string]any{"node_id": "n1"}}},
		"requestState":   "opaque-state",
	})))
	if result["resultType"] != "complete" {
		t.Errorf("resultType = %v, want complete", result["resultType"])
	}
	if len(tasks.cancelCalls) != 0 {
		t.Errorf("tasks/update cancelled something: %+v", tasks.cancelCalls)
	}
	stored, err := tasks.GetTask(context.Background(), actor, "task-1")
	if err != nil {
		t.Fatalf("get task: %v", err)
	}
	if stored.Status() != contract.TaskStatusRunning {
		t.Errorf("tasks/update changed the engine state to %q", stored.Status())
	}
}

// TestFallbackTaskToolsUseTheSameEngine proves the documented fallback path.
func TestFallbackTaskToolsUseTheSameEngine(t *testing.T) {
	t.Parallel()

	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusApproved))
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), tasks, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	names := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil))))
	found := map[string]bool{}
	for _, name := range names {
		found[name] = true
	}
	if !found[mcp.ToolGetTask] || !found[mcp.ToolCancelTask] {
		t.Fatalf("tools/list = %v, want both fallback task tools", names)
	}

	read := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolGetTask, map[string]any{"task_id": "task-1"})))
	structured := read["structuredContent"].(map[string]any)
	if structured["taskId"] != "task-1" {
		t.Errorf("fallback read taskId = %v, want task-1", structured["taskId"])
	}

	cancelled := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolCancelTask, map[string]any{
		"task_id":     "task-1",
		"reason_code": "fallback",
	})))
	cancelledTask := cancelled["structuredContent"].(map[string]any)
	if cancelledTask["status"] != "cancelled" {
		t.Errorf("fallback cancel status = %v, want cancelled", cancelledTask["status"])
	}
}

// TestTaskMethodsSpendTheRightRateClass proves a write cannot hide in the read budget once #37
// installs the policy.
func TestTaskMethodsSpendTheRightRateClass(t *testing.T) {
	t.Parallel()

	limiter := &recordingLimiter{}
	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusApproved))
	server, err := mcp.NewServer(mcp.Config{
		Services:    app.Services{Nodes: newFakeNodeService(t), Tasks: tasks},
		Authorizer:  &fakeAuthorizer{allowed: taskPermissions()},
		RateLimiter: limiter,
		Info:        mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")
	server.Handle(context.Background(), taskRequest(actor, "tasks/get", nil))
	server.Handle(context.Background(), taskRequest(actor, "tasks/cancel", nil))
	server.Handle(context.Background(), callTool(actor, mcp.ToolCancelTask, map[string]any{"task_id": "task-1"}))

	want := []mcp.RateClass{mcp.RateClassRead, mcp.RateClassWrite, mcp.RateClassWrite}
	if len(limiter.classes) != len(want) {
		t.Fatalf("rate classes = %v, want %v", limiter.classes, want)
	}
	for index := range want {
		if limiter.classes[index] != want[index] {
			t.Errorf("class %d = %q, want %q", index, limiter.classes[index], want[index])
		}
	}
}

// TestEncodedCancelToolSpendsWriteQuota proves a base64-sentinel tool name cannot smuggle
// the mutating fallback tool into the read budget.
func TestEncodedCancelToolSpendsWriteQuota(t *testing.T) {
	t.Parallel()

	limiter := &recordingLimiter{}
	tasks := newFakeTaskService(t, taskInState(t, contract.TaskStatusApproved))
	server, err := mcp.NewServer(mcp.Config{
		Services:    app.Services{Nodes: newFakeNodeService(t), Tasks: tasks},
		Authorizer:  &fakeAuthorizer{allowed: taskPermissions()},
		RateLimiter: limiter,
		Info:        mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")
	call := callTool(actor, mcp.ToolCancelTask, map[string]any{"task_id": "task-1"})
	call.Name = "=?base64?" + base64.StdEncoding.EncodeToString([]byte(mcp.ToolCancelTask)) + "?="
	server.Handle(context.Background(), call)

	if len(limiter.classes) != 1 || limiter.classes[0] != mcp.RateClassWrite {
		t.Fatalf("rate classes = %v, want one write class for the encoded cancel tool", limiter.classes)
	}
}

// TestFallbackTaskToolsAreHiddenWithoutTheEngine avoids advertising an unserved capability.
func TestFallbackTaskToolsAreHiddenWithoutTheEngine(t *testing.T) {
	t.Parallel()

	server := newServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")
	names := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil))))
	for _, name := range names {
		if name == mcp.ToolGetTask || name == mcp.ToolCancelTask {
			t.Errorf("tools/list advertised %s without a Task Engine", name)
		}
	}
}

// TestTaskViewCarriesProgress pins the progress pass-through and the TTL clock.
func TestTaskViewCarriesProgress(t *testing.T) {
	t.Parallel()

	task := taskInState(t, contract.TaskStatusRunning)
	// The TTL is measured from creation, as SEP-2663 defines it.
	expires := task.CreatedAt.Add(2 * time.Hour)
	task.ExpiresAt = &expires
	server := taskServer(t, &fakeAuthorizer{allowed: taskPermissions()}, newFakeNodeService(t),
		newFakeTaskService(t, task), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), taskRequest(actor, "tasks/get", nil)))
	if result["progressPercent"] != float64(40) {
		t.Errorf("progressPercent = %v, want 40", result["progressPercent"])
	}
	if result["currentStepId"] != "restart" {
		t.Errorf("currentStepId = %v, want restart", result["currentStepId"])
	}
	if result["ttlMs"] != float64(2*60*60*1000) {
		t.Errorf("ttlMs = %v, want two hours", result["ttlMs"])
	}
	if result["pollIntervalMs"] != float64(5000) {
		t.Errorf("pollIntervalMs = %v, want 5000", result["pollIntervalMs"])
	}
}
