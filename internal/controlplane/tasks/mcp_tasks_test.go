package tasks_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// End-to-end MCP tests against the real durable Task Engine and the real audit chain.
//
// These are the "the adapter did not simulate it" evidence: cancellation reaches the same
// service REST uses, and progress read over MCP is the value the engine persisted.

// unusedNodes satisfies the NodeService requirement for a task-only server.
type unusedNodes struct{ app.NodeService }

// taskMCPServer builds the stateless core over the real engine.
func taskMCPServer(t *testing.T, h *harness) *mcp.Server {
	t.Helper()
	server, err := mcp.NewServer(mcp.Config{
		Services:   app.Services{Nodes: unusedNodes{}, Tasks: h.engine},
		Authorizer: &mcp.PermissionAuthorizer{},
		Now:        func() time.Time { return h.clock.Now() },
		Info:       mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new MCP server: %v", err)
	}
	return server
}

// taskMCPCall builds a Tasks-extension request with the per-request capability declaration.
func taskMCPCall(actor app.Actor, method, taskID string, extra map[string]any) mcp.Call {
	params := map[string]any{
		"taskId": taskID,
		"_meta": map[string]any{
			"io.modelcontextprotocol/clientCapabilities": map[string]any{
				"extensions": map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}},
			},
		},
	}
	for name, value := range extra {
		params[name] = value
	}
	body := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
	encoded, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return mcp.Call{
		Actor:           actor,
		ProtocolVersion: "2026-07-28",
		Method:          method,
		Name:            taskID,
		Body:            encoded,
	}
}

// TestTasksCancelReachesTheTaskEngineAndAudits is the cancellation acceptance case.
func TestTasksCancelReachesTheTaskEngineAndAudits(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	server := taskMCPServer(t, h)

	reply := server.Handle(context.Background(), taskMCPCall(operator(), "tasks/cancel", task.ID, map[string]any{
		"reasonCode": "mcp_withdrawal",
	}))
	if reply.Status != 200 {
		t.Fatalf("tasks/cancel status = %d (%+v)", reply.Status, reply.Body)
	}
	result := mcpResult(t, reply)
	if result["resultType"] != "complete" {
		t.Errorf("MCP resultType = %v, want complete (SEP-2663 empty acknowledgement)", result["resultType"])
	}

	stored, err := h.engine.GetTask(context.Background(), operator(), task.ID)
	if err != nil {
		t.Fatalf("engine GetTask: %v", err)
	}
	if stored.Status() != contract.TaskStatusCancelled {
		t.Fatalf("engine status = %q, want cancelled", stored.Status())
	}
	events := h.auditEvents(t, task.ID)
	if len(events) == 0 {
		t.Fatal("cancellation produced no audit event")
	}
	found := false
	for _, event := range events {
		if event.Action != domain.AuditActionTaskTransitioned {
			continue
		}
		if event.Detail["to"] == string(contract.TaskStatusCancelled) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no task.transitioned audit event records the cancellation: %+v", events)
	}
}

// TestTasksGetReadsThePersistedProgress is the progress pass-through acceptance case.
func TestTasksGetReadsThePersistedProgress(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	claim, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID})
	if err != nil || claim.Task == nil {
		t.Fatalf("claim: %v (%+v)", err, claim)
	}
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, "systemd.restart")
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	step.Progress = 55
	if err := step.ApplyTrigger("step_started", testNow); err != nil {
		t.Fatalf("start step: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(context.Background(), agentActor(testAgentID), app.TaskProgress{
		TaskID:        task.ID,
		AgentID:       testAgentID,
		Attempt:       claim.Attempt,
		Progress:      55,
		CurrentStepID: "restart",
		Steps:         []domain.TaskStep{*step},
		ReportedAt:    testNow,
	}); err != nil {
		t.Fatalf("report progress: %v", err)
	}

	server := taskMCPServer(t, h)
	reply := server.Handle(context.Background(), taskMCPCall(operator(), "tasks/get", task.ID, nil))
	if reply.Status != 200 {
		t.Fatalf("tasks/get status = %d (%+v)", reply.Status, reply.Body)
	}
	result := mcpResult(t, reply)
	if result["progressPercent"] != float64(55) {
		t.Errorf("progressPercent = %v, want 55", result["progressPercent"])
	}
	if result["currentStepId"] != "restart" {
		t.Errorf("currentStepId = %v, want restart", result["currentStepId"])
	}
	if result["fleetopsStatus"] != string(contract.TaskStatusRunning) {
		t.Errorf("fleetopsStatus = %v, want running", result["fleetopsStatus"])
	}
}

// TestTasksUnknownOutcomeSurvivesPolling proves the engine's unknown state is not flattened to
// a failure by the MCP view.
func TestTasksUnknownOutcomeSurvivesPolling(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	h.insertPlan(t, testPlanID, "approved", "")
	task := h.submit(t, testPlanID)
	if _, err := h.engine.ClaimTask(context.Background(), agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.StartExecution(context.Background(), agentActor(testAgentID), task.ID, 1); err != nil {
		t.Fatalf("start: %v", err)
	}
	h.clock.Advance(2 * time.Minute)
	if _, err := h.engine.ExpireLeases(context.Background(), h.clock.Now()); err != nil {
		t.Fatalf("expire leases: %v", err)
	}

	server := taskMCPServer(t, h)
	reply := server.Handle(context.Background(), taskMCPCall(operator(), "tasks/get", task.ID, nil))
	if reply.Status != 200 {
		t.Fatalf("tasks/get status = %d (%+v)", reply.Status, reply.Body)
	}
	result := mcpResult(t, reply)
	if result["fleetopsStatus"] != string(contract.TaskStatusUnknown) {
		t.Fatalf("fleetopsStatus = %v, want unknown", result["fleetopsStatus"])
	}
	if result["status"] == "failed" {
		t.Fatal("an unknown outcome was reported as failed over MCP")
	}
	if result["needsReconciliation"] != true {
		t.Fatal("an unknown outcome did not ask for reconciliation")
	}
}

// mcpResult decodes a successful MCP reply's result object.
func mcpResult(t *testing.T, reply mcp.Reply) map[string]any {
	t.Helper()
	if reply.Body == nil {
		t.Fatal("reply has no body")
	}
	encoded, err := json.Marshal(reply.Body)
	if err != nil {
		t.Fatalf("marshal reply: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	result, ok := decoded["result"].(map[string]any)
	if !ok {
		t.Fatalf("reply has no result: %v", decoded)
	}
	return result
}
