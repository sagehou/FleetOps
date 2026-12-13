package mcp_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// fakeOperations is the application-service boundary the operation tools must call.
type fakeOperations struct {
	planInput    app.ActionPlanInput
	planResult   domain.Plan
	planErr      error
	executeCalls int
	executeID    domain.PlanID
	executeFP    string
	executeKey   string
	executeTask  domain.Task
	executeErr   error
}

func (f *fakeOperations) PlanAction(_ context.Context, _ app.Actor, input app.ActionPlanInput) (app.IdempotentResult[domain.Plan], error) {
	f.planInput = input
	if f.planErr != nil {
		return app.IdempotentResult[domain.Plan]{}, f.planErr
	}
	return app.IdempotentResult[domain.Plan]{Value: f.planResult}, nil
}

func (f *fakeOperations) ExecuteApprovedAction(_ context.Context, _ app.Actor, planID domain.PlanID, fingerprint, key string) (app.IdempotentResult[domain.Task], error) {
	f.executeCalls++
	f.executeID = planID
	f.executeFP = fingerprint
	f.executeKey = key
	if f.executeErr != nil {
		return app.IdempotentResult[domain.Task]{}, f.executeErr
	}
	return app.IdempotentResult[domain.Task]{Value: f.executeTask}, nil
}

func operationPlan(t *testing.T) domain.Plan {
	t.Helper()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	principal := domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-a"}
	plan, err := domain.NewPlan("plan-1", domain.OperationDockerRestart, contract.RiskLevelMedium, "sha256:plan-fingerprint", principal, now)
	if err != nil {
		t.Fatalf("build plan: %v", err)
	}
	plan.Targets = []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: "n1"},
		{Type: contract.ScopeTypeResource, ID: resourceid.Container("n1", "container-web-1")},
	}
	plan.Steps = []domain.PlanStep{{
		StepID:         "target-1",
		Operation:      domain.OperationDockerRestart,
		FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
		ParametersHash: "sha256:params",
		ParameterNames: []string{domain.OperationParameterResourceID},
		Reversible:     true,
	}}
	plan.RequiresApproval = true
	plan.ExpiresAt = now.Add(2 * time.Hour)
	approvalID := domain.ApprovalID("approval-1")
	plan.ApprovalID = &approvalID
	return *plan
}

func operationTask(t *testing.T) domain.Task {
	t.Helper()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	task, err := domain.NewTask("task-1", domain.OperationDockerRestart, contract.RiskLevelMedium,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-a"}, now)
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	planID := domain.PlanID("plan-1")
	task.PlanID = &planID
	task.PlanFingerprint = "sha256:plan-fingerprint"
	task.Steps = []domain.TaskStep{{StepID: "target-1", Operation: domain.OperationDockerRestart, FailurePolicy: contract.TaskStepFailurePolicyStopDependents}}
	return *task
}

func newOperationServer(t *testing.T, authorizer mcp.Authorizer, operations app.OperationService) *mcp.Server {
	t.Helper()
	server, err := mcp.NewServer(mcp.Config{
		Services:   app.Services{Nodes: newFakeNodeService(t), Operations: operations},
		Authorizer: authorizer,
		Info:       mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return server
}

func writeAuthorizer() *fakeAuthorizer {
	return &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionPlanOperation:    {"*"},
		mcp.ActionRestartService:   {"*"},
		mcp.ActionRestartContainer: {"*"},
		mcp.ActionExecuteOperation: {"*"},
	}}
}

// TestMCPWriteToolsAreVisibleOnlyWithWriteGrants proves tool visibility follows the same
// per-caller permission filtering as the read catalogue.
func TestMCPWriteToolsAreVisibleOnlyWithWriteGrants(t *testing.T) {
	t.Parallel()
	actor := actorFor(contract.PrincipalKindUser, "user-a")
	readOnly := newOperationServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}, &fakeOperations{})
	for _, name := range toolsOf(t, resultOf(t, readOnly.Handle(context.Background(), request(actor, "tools/list", "", nil)))) {
		if name == mcp.ToolPlanAction || name == mcp.ToolExecuteApprovedAction {
			t.Errorf("a read-only grant exposed %s", name)
		}
	}

	writer := newOperationServer(t, writeAuthorizer(), &fakeOperations{})
	names := toolsOf(t, resultOf(t, writer.Handle(context.Background(), request(actor, "tools/list", "", nil))))
	want := map[string]bool{
		mcp.ToolPlanAction:            true,
		mcp.ToolRestartService:        true,
		mcp.ToolRestartContainer:      true,
		mcp.ToolExecuteApprovedAction: true,
	}
	for _, name := range names {
		delete(want, name)
	}
	for missing := range want {
		t.Errorf("write grant did not expose %s (tools = %v)", missing, names)
	}
}

// TestMCPPlanActionUsesTheSharedOperationService proves the tool is an adapter, not a second
// plan implementation: it passes the operation, node and resource targets to the service and
// returns the immutable fingerprint.
func TestMCPPlanActionUsesTheSharedOperationService(t *testing.T) {
	t.Parallel()
	operations := &fakeOperations{planResult: operationPlan(t)}
	server := newOperationServer(t, writeAuthorizer(), operations)
	actor := actorFor(contract.PrincipalKindUser, "user-a")
	target := resourceid.Container("n1", "container-web-1")

	reply := server.Handle(context.Background(), callTool(actor, mcp.ToolPlanAction, map[string]any{
		"operation":       domain.OperationDockerRestart,
		"node_id":         "n1",
		"targets":         []any{target},
		"idempotency_key": "plan-action-key-1",
	}))
	result := resultOf(t, reply)
	if result["isError"] == true {
		t.Fatalf("plan action failed: %+v", result["fleetops_problem"])
	}
	if operations.planInput.Operation != domain.OperationDockerRestart || operations.planInput.NodeID != "n1" {
		t.Fatalf("service input = %+v", operations.planInput)
	}
	if len(operations.planInput.Targets) != 1 || operations.planInput.Targets[0].ID != target {
		t.Fatalf("targets = %+v", operations.planInput.Targets)
	}
	structured := result["structuredContent"].(map[string]any)
	if structured["plan_id"] != "plan-1" || structured["fingerprint"] != "sha256:plan-fingerprint" {
		t.Fatalf("structured content = %+v", structured)
	}
	if structured["requires_approval"] != true {
		t.Errorf("requires_approval = %v, want true", structured["requires_approval"])
	}
	if structured["next_action"] == "" {
		t.Error("the plan view must tell the caller that a human approval is still required")
	}
	if operations.executeCalls != 0 {
		t.Error("planning must not execute the operation")
	}
}

// TestMCPRestartServiceOnlyPlans proves the convenience tool derives the resource identity and
// never executes or approves.
func TestMCPRestartServiceOnlyPlans(t *testing.T) {
	t.Parallel()
	operations := &fakeOperations{planResult: operationPlan(t)}
	server := newOperationServer(t, writeAuthorizer(), operations)
	actor := actorFor(contract.PrincipalKindUser, "user-a")
	reply := server.Handle(context.Background(), callTool(actor, mcp.ToolRestartService, map[string]any{
		"node_id": "n1", "unit_name": "nginx.service",
	}))
	result := resultOf(t, reply)
	if result["isError"] == true {
		t.Fatalf("restart plan failed: %+v", result["fleetops_problem"])
	}
	if operations.planInput.Operation != domain.OperationSystemdRestart {
		t.Fatalf("operation = %q", operations.planInput.Operation)
	}
	want := resourceid.Unit("n1", "nginx.service")
	if len(operations.planInput.Targets) != 1 || operations.planInput.Targets[0].ID != want {
		t.Fatalf("targets = %+v, want %s", operations.planInput.Targets, want)
	}
	if operations.executeCalls != 0 {
		t.Error("a restart convenience tool must not execute without approval")
	}
}

// TestMCPExecuteRequiresFingerprintAndBindsThePlan covers argument binding and the returned task.
func TestMCPExecuteRequiresFingerprintAndBindsThePlan(t *testing.T) {
	t.Parallel()
	operations := &fakeOperations{executeTask: operationTask(t)}
	server := newOperationServer(t, writeAuthorizer(), operations)
	actor := actorFor(contract.PrincipalKindUser, "user-a")

	missing := server.Handle(context.Background(), callTool(actor, mcp.ToolExecuteApprovedAction, map[string]any{
		"plan_id": "plan-1",
	}))
	if missing.Status != 400 {
		t.Fatalf("missing fingerprint status = %d, want 400", missing.Status)
	}
	if operations.executeCalls != 0 {
		t.Error("a missing fingerprint reached the service")
	}

	reply := server.Handle(context.Background(), callTool(actor, mcp.ToolExecuteApprovedAction, map[string]any{
		"plan_id": "plan-1", "plan_fingerprint": "sha256:plan-fingerprint", "idempotency_key": "execute-key-1",
	}))
	result := resultOf(t, reply)
	if result["isError"] == true {
		t.Fatalf("execute failed: %+v", result["fleetops_problem"])
	}
	if operations.executeID != "plan-1" || operations.executeFP != "sha256:plan-fingerprint" {
		t.Fatalf("service input = %s/%s", operations.executeID, operations.executeFP)
	}
	if operations.executeKey != "execute-key-1" {
		t.Errorf("idempotency key = %q", operations.executeKey)
	}
	structured := result["structuredContent"].(map[string]any)
	if structured["task_id"] != "task-1" || structured["plan_id"] != "plan-1" {
		t.Fatalf("structured content = %+v", structured)
	}
}

// TestMCPOperationToolsRejectUnknownArguments keeps the advertised closed schema honest.
func TestMCPOperationToolsRejectUnknownArguments(t *testing.T) {
	t.Parallel()
	server := newOperationServer(t, writeAuthorizer(), &fakeOperations{planResult: operationPlan(t)})
	actor := actorFor(contract.PrincipalKindUser, "user-a")
	reply := server.Handle(context.Background(), callTool(actor, mcp.ToolPlanAction, map[string]any{
		"operation": domain.OperationDockerRestart,
		"node_id":   "n1",
		"targets":   []any{resourceid.Container("n1", "container-web-1")},
		"command":   "rm -rf /",
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400 for an undeclared argument", reply.Status)
	}
}

// TestMCPOperationToolsFailClosedWithoutTheService proves an unwired pipeline is reported,
// never replaced by a direct host call.
func TestMCPOperationToolsFailClosedWithoutTheService(t *testing.T) {
	t.Parallel()
	server := newOperationServer(t, writeAuthorizer(), nil)
	actor := actorFor(contract.PrincipalKindUser, "user-a")
	result := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolPlanAction, map[string]any{
		"operation": domain.OperationDockerRestart,
		"node_id":   "n1",
		"targets":   []any{"resource-1"},
	})))
	if result["isError"] != true {
		t.Fatalf("result = %+v, want an error result", result)
	}
	problem := result["fleetops_problem"].(map[string]any)
	if problem["code"] != "dependency_unavailable" {
		t.Errorf("problem code = %v", problem["code"])
	}
}

// TestMCPExecuteReportsAnUnapprovedPlan keeps the approval refusal a stable tool error.
func TestMCPExecuteReportsAnUnapprovedPlan(t *testing.T) {
	t.Parallel()
	operations := &fakeOperations{executeErr: app.NewAuthError(app.AuthCodePlanNotExecutable,
		"the plan must be approved before it can execute")}
	server := newOperationServer(t, writeAuthorizer(), operations)
	actor := actorFor(contract.PrincipalKindUser, "user-a")
	result := resultOf(t, server.Handle(context.Background(), callTool(actor, mcp.ToolExecuteApprovedAction, map[string]any{
		"plan_id": "plan-1", "plan_fingerprint": "sha256:plan-fingerprint",
	})))
	if result["isError"] != true {
		t.Fatalf("result = %+v, want an error result", result)
	}
	problem := result["fleetops_problem"].(map[string]any)
	if problem["code"] != "plan_not_executable" {
		t.Errorf("problem code = %v, want plan_not_executable", problem["code"])
	}
}
