package mcp_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Task fixtures for the black-box protocol tests.
//
// The fake implements the whole TaskService so it can be assigned to app.Services.Tasks. The
// engine behaviour itself is proved separately against the real SQLite engine; these tests are
// about the MCP mapping, the capability gate and the authorization order.

// fakeTaskService is a TaskService backed by in-memory tasks.
type fakeTaskService struct {
	t           *testing.T
	tasks       map[domain.TaskID]domain.Task
	getErr      map[domain.TaskID]error
	cancelErr   error
	cancelCalls []cancelCall
	listCalls   int
	now         time.Time
}

// cancelCall records one cancellation that reached the service.
type cancelCall struct {
	TaskID domain.TaskID
	Reason app.CancellationReason
}

func newFakeTaskService(t *testing.T, tasks ...domain.Task) *fakeTaskService {
	t.Helper()
	f := &fakeTaskService{
		t:      t,
		tasks:  make(map[domain.TaskID]domain.Task, len(tasks)),
		getErr: map[domain.TaskID]error{},
		now:    time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC),
	}
	for _, task := range tasks {
		f.tasks[task.ID] = task
	}
	return f
}

// GetTask returns one stored task.
func (f *fakeTaskService) GetTask(_ context.Context, _ app.Actor, id domain.TaskID) (domain.Task, error) {
	if err, ok := f.getErr[id]; ok {
		return domain.Task{}, err
	}
	task, ok := f.tasks[id]
	if !ok {
		return domain.Task{}, app.NewAuthError(app.AuthCodeNotFound, "the task was not found")
	}
	return task, nil
}

// ListTasks returns the stored tasks, paged by limit only.
func (f *fakeTaskService) ListTasks(_ context.Context, _ app.Actor, _ app.TaskFilter, page app.PageRequest) (app.ListResult[domain.Task], error) {
	f.listCalls++
	items := make([]domain.Task, 0, len(f.tasks))
	for _, task := range f.tasks {
		items = append(items, task)
	}
	limit := page.Limit
	if limit <= 0 || limit > len(items) {
		limit = len(items)
	}
	return app.ListResult[domain.Task]{Items: items[:limit], Page: app.Page{Limit: limit}}, nil
}

// CancelTask records the call and applies the cooperative cancellation edge.
func (f *fakeTaskService) CancelTask(_ context.Context, _ app.Actor, id domain.TaskID, reason app.CancellationReason) (app.TaskCancellation, error) {
	f.cancelCalls = append(f.cancelCalls, cancelCall{TaskID: id, Reason: reason})
	if f.cancelErr != nil {
		return app.TaskCancellation{}, f.cancelErr
	}
	task, ok := f.tasks[id]
	if !ok {
		return app.TaskCancellation{}, app.NewAuthError(app.AuthCodeNotFound, "the task was not found")
	}
	if task.IsTerminal() {
		return app.TaskCancellation{}, app.NewAuthError(app.AuthCodeTaskNotCancellable, "the task is already terminal and cannot be cancelled")
	}
	if task.NeedsReconciliation() {
		return app.TaskCancellation{}, app.NewAuthError(app.AuthCodeTaskUnknownOutcome, "the task outcome is unknown; reconcile it instead of cancelling")
	}
	trigger := "cancelled_before_start"
	if task.Status() == contract.TaskStatusClaimed || task.Status() == contract.TaskStatusRunning {
		trigger = "cancel_requested"
	}
	if err := task.ApplyTrigger(trigger, f.now); err != nil {
		return app.TaskCancellation{}, err
	}
	requested := f.now
	task.CancellationRequested = &requested
	f.tasks[id] = task
	return app.TaskCancellation{Task: task, StopRequestedAt: &requested}, nil
}

// ClaimTask is outside the MCP read/control surface.
func (f *fakeTaskService) ClaimTask(context.Context, app.Actor, app.ClaimInput) (app.TaskClaim, error) {
	f.t.Fatal("ClaimTask must not be reachable from the MCP surface")
	return app.TaskClaim{}, nil
}

// ReportTaskProgress is outside the MCP read/control surface.
func (f *fakeTaskService) ReportTaskProgress(context.Context, app.Actor, app.TaskProgress) (domain.Task, error) {
	f.t.Fatal("ReportTaskProgress must not be reachable from the MCP surface")
	return domain.Task{}, nil
}

// ReportTaskResult is outside the MCP read/control surface.
func (f *fakeTaskService) ReportTaskResult(context.Context, app.Actor, app.TaskResultReport) (domain.Task, error) {
	f.t.Fatal("ReportTaskResult must not be reachable from the MCP surface")
	return domain.Task{}, nil
}

// ConfirmTaskStep is outside the MCP read/control surface.
func (f *fakeTaskService) ConfirmTaskStep(context.Context, app.Actor, app.TaskStepConfirmationRequest) (app.TaskStepConfirmation, error) {
	f.t.Fatal("ConfirmTaskStep must not be reachable from the MCP surface")
	return app.TaskStepConfirmation{}, nil
}

// taskInState builds a task in a declared lifecycle state.
func taskInState(t *testing.T, status contract.TaskStatus) domain.Task {
	t.Helper()
	now := time.Date(2026, 12, 13, 9, 0, 0, 0, time.UTC)
	task, err := domain.NewTask("task-1", "systemd.restart", contract.RiskLevelLow,
		domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"}, now)
	if err != nil {
		t.Fatalf("new task: %v", err)
	}
	path := []string{}
	switch status {
	case contract.TaskStatusQueued:
	case contract.TaskStatusAwaitingApproval:
		path = []string{"approval_required"}
	case contract.TaskStatusApproved:
		path = []string{"approval_not_required"}
	case contract.TaskStatusClaimed:
		path = []string{"approval_not_required", "agent_claimed"}
	case contract.TaskStatusRunning:
		path = []string{"approval_not_required", "agent_claimed", "execution_started"}
	case contract.TaskStatusCancelling:
		path = []string{"approval_not_required", "agent_claimed", "execution_started", "cancel_requested"}
	case contract.TaskStatusSucceeded:
		path = []string{"approval_not_required", "agent_claimed", "execution_started", "completed"}
	case contract.TaskStatusPartiallySucceeded:
		path = []string{"approval_not_required", "agent_claimed", "execution_started", "completed_with_partial_application"}
	case contract.TaskStatusFailed:
		path = []string{"approval_not_required", "agent_claimed", "execution_started", "failed"}
	case contract.TaskStatusCancelled:
		path = []string{"cancelled_before_start"}
	case contract.TaskStatusExpired:
		path = []string{"ttl_elapsed"}
	case contract.TaskStatusUnknown:
		path = []string{"approval_not_required", "agent_claimed", "execution_started", "outcome_uncertain"}
	default:
		t.Fatalf("no fixture path for state %q", status)
	}
	for _, trigger := range path {
		if err := task.ApplyTrigger(trigger, now.Add(time.Minute)); err != nil {
			t.Fatalf("apply %s: %v", trigger, err)
		}
	}
	if task.IsTerminal() {
		task.Result = &domain.TaskResult{Outcome: outcomeForStatus(status)}
	}
	if status == contract.TaskStatusRunning || status == contract.TaskStatusCancelling {
		task.ProgressPercent = 40
		step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, "systemd.restart")
		if err != nil {
			t.Fatalf("build step: %v", err)
		}
		step.Progress = 40
		if err := step.ApplyTrigger("step_started", now); err != nil {
			t.Fatalf("start step: %v", err)
		}
		task.Steps = []domain.TaskStep{*step}
	}
	return *task
}

func outcomeForStatus(status contract.TaskStatus) domain.TaskOutcome {
	switch status {
	case contract.TaskStatusSucceeded:
		return domain.TaskOutcomeSucceeded
	case contract.TaskStatusPartiallySucceeded:
		return domain.TaskOutcomePartiallySucceeded
	case contract.TaskStatusFailed:
		return domain.TaskOutcomeFailed
	case contract.TaskStatusCancelled, contract.TaskStatusExpired:
		return domain.TaskOutcomeCancelled
	default:
		return domain.TaskOutcomeUnknown
	}
}

// taskServer builds a server wired to the fake Task Engine.
func taskServer(t *testing.T, authorizer mcp.Authorizer, nodes *fakeNodeService, tasks *fakeTaskService, denials app.DenialRecorder) *mcp.Server {
	t.Helper()
	server, err := mcp.NewServer(mcp.Config{
		Services:   app.Services{Nodes: nodes, Tasks: tasks},
		Authorizer: authorizer,
		Denials:    denials,
		Info:       mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return server
}

// taskRequest builds a Tasks-extension request with the per-request capability declaration.
func taskRequest(actor app.Actor, method string, extra map[string]any) mcp.Call {
	params := map[string]any{
		"taskId": "task-1",
		"_meta": map[string]any{
			"io.modelcontextprotocol/clientCapabilities": map[string]any{
				"extensions": map[string]any{"io.modelcontextprotocol/tasks": map[string]any{}},
			},
		},
	}
	for name, value := range extra {
		params[name] = value
	}
	return request(actor, method, "task-1", params)
}

// taskRequestWithoutCapability is the same request with no client capability declaration.
func taskRequestWithoutCapability(actor app.Actor, method string) mcp.Call {
	return request(actor, method, "task-1", map[string]any{"taskId": "task-1"})
}

// mrtrCall builds a tools/call with MRTR fields.
func mrtrCall(actor app.Actor, arguments map[string]any, meta map[string]any, responses map[string]any, state string) mcp.Call {
	params := map[string]any{
		"name":      mcp.ToolGetNodeStatus,
		"arguments": arguments,
	}
	if meta != nil {
		params["_meta"] = meta
	}
	if responses != nil {
		params["inputResponses"] = responses
	}
	if state != "" {
		params["requestState"] = state
	}
	return request(actor, "tools/call", mcp.ToolGetNodeStatus, params)
}

// elicitationCapability is the per-request capability that permits MRTR.
func elicitationCapability() map[string]any {
	return map[string]any{
		"io.modelcontextprotocol/clientCapabilities": map[string]any{
			"elicitation": map[string]any{},
		},
	}
}

// recordingLimiter records the rate class of each request.
type recordingLimiter struct {
	classes []mcp.RateClass
}

// Allow implements mcp.RateLimiter.
func (r *recordingLimiter) Allow(_ context.Context, _ app.Actor, class mcp.RateClass) (mcp.LimitDecision, error) {
	r.classes = append(r.classes, class)
	return mcp.LimitDecision{Allowed: true}, nil
}

// failingDenials records refusals for the authz.denied assertion.
type failingDenials struct {
	reasons []string
}

// RecordDenial implements app.DenialRecorder.
func (d *failingDenials) RecordDenial(_ context.Context, _ app.Actor, _ []domain.ResourceScope, reason string) error {
	d.reasons = append(d.reasons, reason)
	return nil
}

func (f *fakeTaskService) ReconcileUnknownIdempotent(context.Context, app.Actor, domain.TaskID, app.ReconciliationResolution) (app.IdempotentResult[domain.Task], error) {
	return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodePermissionDenied, "reconciliation is not exposed over MCP")
}

func (f *fakeTaskService) ListReconciliations(context.Context, app.Actor, domain.TaskID) ([]domain.ReconciliationRecord, error) {
	return nil, app.NewAuthError(app.AuthCodePermissionDenied, "reconciliation history is not exposed over MCP")
}

func (f *fakeTaskService) ClaimUnknownObservations(context.Context, app.Actor, domain.AgentIdentityID) ([]domain.UnknownObservation, error) {
	return nil, app.NewAuthError(app.AuthCodePermissionDenied, "observations are not exposed over MCP")
}

func (f *fakeTaskService) ReportUnknownObservation(context.Context, app.Actor, string, app.ObservationResult) (app.ObservationAck, error) {
	return app.ObservationAck{}, app.NewAuthError(app.AuthCodePermissionDenied, "observations are not exposed over MCP")
}
