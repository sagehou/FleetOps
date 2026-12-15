package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// The 2026-07-28 Tasks extension.
//
// The extension is a view over the durable Task Engine, never a second task store: the world
// state is the row #20 persists, and every method here authorizes through app.TaskService and
// maps that engine state onto the extension's five statuses. A client that loses the stream or
// polls late therefore still sees the truth, because polling reads the same row.
const (
	// tasksExtensionID is the extension identifier a client must declare per request.
	tasksExtensionID = "io.modelcontextprotocol/tasks"

	// taskPollIntervalMillis is the polling cadence advertised to clients. The Task Engine
	// sweep and progress reports are the source of changes; polling is always authoritative.
	taskPollIntervalMillis = 5000

	// maxTaskIDLength bounds an untrusted task identifier before it reaches storage.
	maxTaskIDLength = 128
	// maxTaskReasonLength mirrors the REST cancellation note bound.
	maxTaskReasonLength = 512
)

// Fallback task tools exposed when a client lacks the Tasks extension. They call the same
// Task Engine as tasks/get and tasks/cancel; they are not a second implementation.
const (
	// ToolGetTask reads one durable task.
	ToolGetTask = "fleetops_get_task"
	// ToolCancelTask requests a cooperative cancellation.
	ToolCancelTask = "fleetops_cancel_task"
)

// Tasks extension statuses. The extension has five; FleetOps states map onto them, and the
// exact engine state travels beside the mapping in `fleetopsStatus`.
const (
	taskStatusWorking       = "working"
	taskStatusInputRequired = "input_required"
	taskStatusCompleted     = "completed"
	taskStatusCancelled     = "cancelled"
)

// requestMeta is the per-request metadata the 2026-07-28 profile carries in params._meta.
//
// Capabilities are deliberately read from the request, not remembered from discovery: the
// protocol is stateless and a server must not infer capabilities from a prior request.
type requestMeta struct {
	ProtocolVersion    string             `json:"io.modelcontextprotocol/protocolVersion"`
	ClientCapabilities clientCapabilities `json:"io.modelcontextprotocol/clientCapabilities"`
}

// clientCapabilities is the subset of the client capability document this surface reads.
type clientCapabilities struct {
	Extensions     map[string]json.RawMessage `json:"extensions"`
	TasksExtension bool                       `json:"tasks_extension"`
	MRTR           bool                       `json:"mrtr"`
	Elicitation    json.RawMessage            `json:"elicitation"`
}

// parseRequestMeta reads params._meta without rejecting a request that omits it. The
// transport has already validated the protocol header; this helper only answers "what did this
// particular request declare", and absent metadata means "no optional capability declared".
func parseRequestMeta(params json.RawMessage) requestMeta {
	if len(params) == 0 || string(params) == "null" {
		return requestMeta{}
	}
	var envelope struct {
		Meta json.RawMessage `json:"_meta"`
	}
	if err := json.Unmarshal(params, &envelope); err != nil {
		return requestMeta{}
	}
	return parseMetaObject(envelope.Meta)
}

// parseMetaObject decodes one params._meta document. Unknown members are allowed by the
// protocol and ignored here.
func parseMetaObject(raw json.RawMessage) requestMeta {
	if len(raw) == 0 || string(raw) == "null" {
		return requestMeta{}
	}
	var meta requestMeta
	if err := json.Unmarshal(raw, &meta); err != nil {
		return requestMeta{}
	}
	return meta
}

// declaresTasksExtension reports whether this request declared the Tasks extension.
func (m requestMeta) declaresTasksExtension() bool {
	if m.ClientCapabilities.TasksExtension {
		return true
	}
	_, declared := m.ClientCapabilities.Extensions[tasksExtensionID]
	return declared
}

// supportsElicitation reports whether this request declared MRTR interaction support.
func (m requestMeta) supportsElicitation() bool {
	if m.ClientCapabilities.MRTR {
		return true
	}
	value := bytes.TrimSpace(m.ClientCapabilities.Elicitation)
	return len(value) > 0 && string(value) != "null"
}

// taskParams is the shape of the three Tasks-extension requests.
//
// `_meta` is accepted because every 2026-07-28 request carries it; unknown members are
// rejected so a client cannot believe it asked for something this surface ignored.
type taskParams struct {
	TaskID         string                     `json:"taskId"`
	ReasonCode     string                     `json:"reasonCode,omitempty"`
	ReasonNote     string                     `json:"reasonNote,omitempty"`
	InputResponses map[string]json.RawMessage `json:"inputResponses,omitempty"`
	RequestState   string                     `json:"requestState,omitempty"`
	Meta           json.RawMessage            `json:"_meta,omitempty"`
}

// parseTaskParams validates the extension request shape.
func parseTaskParams(raw json.RawMessage) (taskParams, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return taskParams{}, errors.New("params.taskId is required")
	}
	var params taskParams
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil {
		return taskParams{}, fmt.Errorf("the Tasks request is not valid: %w", err)
	}
	if strings.TrimSpace(params.TaskID) == "" {
		return taskParams{}, errors.New("params.taskId is required")
	}
	if len(params.TaskID) > maxTaskIDLength {
		return taskParams{}, fmt.Errorf("params.taskId must be at most %d characters", maxTaskIDLength)
	}
	if len(params.ReasonCode) > 64 {
		return taskParams{}, errors.New("params.reasonCode must be at most 64 characters")
	}
	if len(params.ReasonNote) > maxTaskReasonLength {
		return taskParams{}, fmt.Errorf("params.reasonNote must be at most %d characters", maxTaskReasonLength)
	}
	return params, nil
}

// taskIDFromParams reads the task id used by the Mcp-Name header agreement check.
func taskIDFromParams(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", errors.New("params.taskId is required")
	}
	var params struct {
		TaskID string `json:"taskId"`
	}
	if err := json.Unmarshal(raw, &params); err != nil {
		return "", fmt.Errorf("params are not an object: %w", err)
	}
	if strings.TrimSpace(params.TaskID) == "" {
		return "", errors.New("params.taskId is required")
	}
	if len(params.TaskID) > maxTaskIDLength {
		return "", fmt.Errorf("params.taskId must be at most %d characters", maxTaskIDLength)
	}
	return params.TaskID, nil
}

// requireTasksExtension enforces the extension's per-request capability gate.
//
// -32021 is the protocol code for "the request requires a client capability the client did not
// declare". The required capability is returned in the error data so a client can retry with
// the right declaration instead of parsing prose.
func requireTasksExtension(params json.RawMessage) *protocolFailure {
	if parseRequestMeta(params).declaresTasksExtension() {
		return nil
	}
	return &protocolFailure{
		status: 400,
		err: RPCError{
			Code:    codeMissingClientCapability,
			Message: "this server serves the Tasks extension only to clients that declare it",
			Data: map[string]any{
				"requiredCapabilities": map[string]any{
					"extensions": map[string]any{tasksExtensionID: map[string]any{}},
				},
			},
		},
	}
}

// taskService returns the Task Engine port, or nil when this deployment did not wire it.
func (s *Server) taskService() app.TaskService { return s.services.Tasks }

// taskGet implements tasks/get.
func (s *Server) taskGet(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	if failure := requireTasksExtension(params); failure != nil {
		return nil, failure
	}
	request, err := parseTaskParams(params)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	action := ActionReadTask
	if s.taskService() == nil && s.services.EvidenceExports != nil {
		action = ActionReadEvidenceExport
	}
	if failure := s.requireTaskAction(ctx, actor, request.TaskID, action); failure != nil {
		return nil, failure
	}
	if s.taskService() == nil {
		job, exportErr := s.services.EvidenceExports.GetExport(ctx, actor, domain.ExportID(request.TaskID))
		if exportErr != nil {
			return nil, exportTaskFailure(exportErr)
		}
		return exportTaskViewFor(job), nil
	}
	task, err := s.taskService().GetTask(ctx, actor, request.TaskID)
	if err == nil {
		return taskViewFor(task), nil
	}
	if s.services.EvidenceExports != nil && isTaskNotFound(err) {
		job, exportErr := s.services.EvidenceExports.GetExport(ctx, actor, domain.ExportID(request.TaskID))
		if exportErr == nil {
			return exportTaskViewFor(job), nil
		}
		return nil, exportTaskFailure(exportErr)
	}
	return nil, s.taskFailure(ctx, actor, err)
}

// taskCancel implements tasks/cancel through the same service REST uses.
//
// SEP-2663 makes the answer an empty acknowledgement and the stop cooperative: the client
// reads the resulting status with tasks/get. A terminal task is acknowledged as already
// settled; an unknown outcome is refused, because the side effect may have happened and #43
// must reconcile it first.
func (s *Server) taskCancel(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	if failure := requireTasksExtension(params); failure != nil {
		return nil, failure
	}
	request, err := parseTaskParams(params)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	taskID := request.TaskID
	action := ActionOperateTask
	if s.taskService() == nil && s.services.EvidenceExports != nil {
		action = ActionCancelEvidenceExport
	}
	if failure := s.requireTaskAction(ctx, actor, taskID, action); failure != nil {
		return nil, failure
	}
	reasonCode := strings.TrimSpace(request.ReasonCode)
	if reasonCode == "" {
		reasonCode = "mcp_cancel"
	}
	if s.taskService() == nil {
		if _, err := s.services.EvidenceExports.CancelExport(ctx, actor, domain.ExportID(taskID),
			reasonCode); err != nil {
			if isTaskNotCancellable(err) {
				return taskAckResult{ResultType: resultTypeComplete}, nil
			}
			return nil, exportTaskFailure(err)
		}
		return taskAckResult{ResultType: resultTypeComplete}, nil
	}
	if _, err := s.taskService().CancelTask(ctx, actor, taskID, app.CancellationReason{
		Code: reasonCode,
		Note: strings.TrimSpace(request.ReasonNote),
	}); err != nil {
		if s.services.EvidenceExports != nil && isTaskNotFound(err) {
			if _, exportErr := s.services.EvidenceExports.CancelExport(ctx, actor,
				domain.ExportID(taskID), reasonCode); exportErr != nil {
				if isTaskNotCancellable(exportErr) {
					return taskAckResult{ResultType: resultTypeComplete}, nil
				}
				return nil, exportTaskFailure(exportErr)
			}
			return taskAckResult{ResultType: resultTypeComplete}, nil
		}
		if isTaskNotCancellable(err) {
			// A terminal task is already settled. SEP-2663 makes cancellation an empty
			// acknowledgement; the client reads the settled status with tasks/get.
			return taskAckResult{ResultType: resultTypeComplete}, nil
		}
		return nil, s.taskFailure(ctx, actor, err)
	}
	// SEP-2663: cancellation is cooperative and answered with an empty result. The task's
	// observable status changes independently and is read through tasks/get. The cached state
	// is dropped after the service accepted the request, so the next read observes the change.
	s.InvalidateResource(taskURI(taskID))
	return taskAckResult{ResultType: resultTypeComplete}, nil
}

// taskUpdate implements tasks/update.
//
// It is the MRTR continuation seam for a task-bound interaction: it resolves and authorizes the
// task, then acknowledges. FleetOps does not park a task in input_required for an approval and
// never accepts approval material here; a pending interaction that names another task, or none,
// is ignored as the extension requires. The engine state is never mutated by this method.
func (s *Server) taskUpdate(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	if failure := requireTasksExtension(params); failure != nil {
		return nil, failure
	}
	request, err := parseTaskParams(params)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.taskService() == nil {
		action := ActionReadTask
		if s.services.EvidenceExports != nil {
			action = ActionReadEvidenceExport
		}
		if failure := s.requireTaskAction(ctx, actor, request.TaskID, action); failure != nil {
			return nil, failure
		}
		if _, exportErr := s.services.EvidenceExports.GetExport(ctx, actor,
			domain.ExportID(request.TaskID)); exportErr != nil {
			return nil, exportTaskFailure(exportErr)
		}
		return taskAckResult{ResultType: resultTypeComplete}, nil
	}
	if _, failure := s.loadTask(ctx, actor, request.TaskID, ActionReadTask); failure != nil {
		return nil, failure
	}
	return taskAckResult{ResultType: resultTypeComplete}, nil
}

// taskAckResult is the empty complete result the extension mandates for tasks/update and
// tasks/cancel.
type taskAckResult struct {
	ResultType string `json:"resultType"`
}

// loadTask authorizes the action and then the concrete task through the application service.
//
// The service decides the per-task rule (targets and, for an Agent, the lease). This adapter
// records a denial when the service refuses, so a task hidden by scope is as visible in
// authz.denied as one refused by the catalogue layer.
func (s *Server) loadTask(ctx context.Context, actor app.Actor, taskID domain.TaskID, action Action) (domain.Task, *protocolFailure) {
	if failure := s.requireTaskAction(ctx, actor, taskID, action); failure != nil {
		return domain.Task{}, failure
	}
	task, err := s.taskService().GetTask(ctx, actor, taskID)
	if err != nil {
		return domain.Task{}, s.taskFailure(ctx, actor, err)
	}
	return task, nil
}

// requireTaskAction runs the catalogue authorization and the availability checks.
func (s *Server) requireTaskAction(ctx context.Context, actor app.Actor, taskID domain.TaskID, action Action) *protocolFailure {
	if s.taskService() == nil && s.services.EvidenceExports == nil {
		problem := newProblem(contract.ErrorCodeDependencyUnavailable, 503, "the Task Engine is not wired in this deployment")
		problem.Recovery = ptr("contact_owner")
		return &protocolFailure{status: 503, err: RPCError{Code: codeInternalError, Message: "task service unavailable", Data: problem}}
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: action, TaskID: ptr(taskID)})
	if err != nil {
		return internalFailure()
	}
	if !decision.Allowed {
		return s.taskDenied(ctx, actor, decision.Reason)
	}
	return nil
}

// taskDenied returns a Problem-shaped protocol error for a catalogue refusal. The production
// authorizer records its own denial; this method must not write a second audit event for the
// same decision.
func (s *Server) taskDenied(_ context.Context, _ app.Actor, _ string) *protocolFailure {
	problem := newProblem(contract.ErrorCodePermissionDenied, 403, "this caller is not permitted to perform the requested task action")
	problem.Recovery = ptr("request_permission")
	return &protocolFailure{
		status: 403,
		err: RPCError{
			Code:    codeInvalidParams,
			Message: "permission denied",
			Data:    problem,
		},
	}
}

// taskFailure maps an application-service failure onto a protocol error with the shared
// Problem document. A refusal that reached the service (a task outside the caller's scope, a
// terminal task, an unknown outcome) is recorded as authz.denied when it is an authorization
// refusal; the service's other stable codes travel unchanged.
func (s *Server) taskFailure(ctx context.Context, actor app.Actor, err error) *protocolFailure {
	var authErr *app.AuthError
	if errors.As(err, &authErr) {
		code := contract.ErrorCode(authErr.Code)
		status := authErr.Status
		if status == 0 {
			status = statusForCode(code)
		}
		if code == contract.ErrorCodePermissionDenied && s.denials != nil {
			_ = s.denials.RecordDenial(ctx, actor, nil, "task_scope_not_granted")
		}
		problem := newProblem(code, status, safeDetail(code))
		problem.Recovery = ptr(recoveryForCode(code))
		return &protocolFailure{
			status: status,
			err: RPCError{
				Code:    codeInvalidParams,
				Message: problemTitle(code),
				Data:    problem,
			},
		}
	}
	var coded codedError
	if errors.As(err, &coded) {
		code := coded.Code()
		problem := newProblem(code, statusForCode(code), safeDetail(code))
		problem.Recovery = ptr(recoveryForCode(code))
		return &protocolFailure{status: statusForCode(code), err: RPCError{Code: codeInvalidParams, Message: problemTitle(code), Data: problem}}
	}
	return internalFailure()
}

// isTaskNotCancellable reports the stable "already settled" refusal.
func isTaskNotCancellable(err error) bool {
	var authErr *app.AuthError
	if errors.As(err, &authErr) && authErr.Code == app.AuthCodeTaskNotCancellable {
		return true
	}
	reason, ok := app.ExportFailureReasonOf(err)
	return ok && reason == app.ExportReasonExportNotCancellable
}

// isTaskNotFound reports the stable "no task with this id" refusal.
func isTaskNotFound(err error) bool {
	var authErr *app.AuthError
	return errors.As(err, &authErr) && contract.ErrorCode(authErr.Code) == contract.ErrorCodeNotFound
}

// exportTaskFailure maps an export failure onto the Tasks-extension protocol error.
func exportTaskFailure(err error) *protocolFailure {
	result := exportFailureResult(err)
	status := 500
	message := "the export task is not available"
	if result.Problem != nil {
		if result.Problem.Status > 0 {
			status = int(result.Problem.Status)
		}
		message = result.Problem.Title
	}
	return &protocolFailure{
		status: status,
		err: RPCError{
			Code:    codeInvalidParams,
			Message: message,
			Data:    result.Problem,
		},
	}
}

// exportTaskViewFor maps one export job onto the Tasks-extension shape.
//
// The extension is conceptually a view over the durable Task Engine. Until #47 lands the export
// job is the durable unit this surface can offer; the view carries the exact export state in
// `fleetopsStatus`, so a client that knows #47 is not merged can still reason about it.
func exportTaskViewFor(job app.ExportJob) taskView {
	status, message, fleetopsStatus := mapExportStatus(job)
	view := taskView{
		ResultType:         resultTypeComplete,
		TaskID:             domain.TaskID(job.ExportID),
		Status:             status,
		StatusMessage:      message,
		FleetOpsStatus:     fleetopsStatus,
		CreatedAt:          formatTaskInstant(job.CreatedAt),
		LastUpdatedAt:      formatTaskInstant(job.UpdatedAt),
		PollIntervalMillis: taskPollIntervalMillis,
		ProgressPercent:    job.ProgressPercent,
		CurrentStepID:      job.Stage,
	}
	if !job.ExpiresAt.IsZero() {
		millis := job.ExpiresAt.Sub(job.CreatedAt).Milliseconds()
		if millis < 0 {
			millis = 0
		}
		view.TTLMillis = &millis
	}
	view.Steps = exportTaskSteps(job)
	if status == taskStatusCompleted {
		result := &taskResultView{
			Outcome: "succeeded",
			IsError: false,
		}
		switch job.Status {
		case contract.ExportStatusFailed:
			result.Outcome = "failed"
			result.IsError = true
			result.ExitSummary = map[string]any{"reason": string(job.FailureReason)}
		case contract.ExportStatusReady:
			result.CompletedSteps = []string{"snapshot", "redaction", "package"}
			result.ExitSummary = map[string]any{
				"export_id":         job.ExportID,
				"sha256":            job.SHA256,
				"size_bytes":        job.SizeBytes,
				"format":            string(job.Format),
				"redaction_profile": string(job.RedactionProfile),
				"delivery":          job.Delivery,
				"resource_uri":      exportPackageURI(job.ExportID),
				"download_url":      job.DownloadURL,
			}
		default:
			// A completed export is ready or failed; an unclassified state keeps the
			// extension result without inventing a success.
		}
		view.Result = result
	}
	return view
}

// mapExportStatus maps the export lifecycle onto the extension's four statuses.
func mapExportStatus(job app.ExportJob) (status, message, fleetopsStatus string) {
	switch job.Status {
	case contract.ExportStatusRequested, contract.ExportStatusQueued:
		return taskStatusWorking, "queued for export", string(contract.TaskStatusQueued)
	case contract.ExportStatusPreparing:
		return taskStatusWorking, "collecting and redacting evidence", string(contract.TaskStatusRunning)
	case contract.ExportStatusPackaging:
		return taskStatusWorking, "packaging evidence", string(contract.TaskStatusRunning)
	case contract.ExportStatusReady:
		return taskStatusCompleted, "completed", string(contract.TaskStatusSucceeded)
	case contract.ExportStatusFailed:
		return taskStatusCompleted, "the export failed; the result carries the reason", string(contract.TaskStatusFailed)
	case contract.ExportStatusCancelled:
		return taskStatusCancelled, "cancelled at a safe checkpoint", string(contract.TaskStatusCancelled)
	case contract.ExportStatusExpired:
		return taskStatusCancelled, "expired before it was downloaded", string(contract.TaskStatusExpired)
	case contract.ExportStatusHeld:
		return taskStatusWorking, "held by a legal hold", string(contract.TaskStatusApproved)
	default:
		return taskStatusWorking, "status is not declared by this build", string(contract.TaskStatusUnknown)
	}
}

// exportTaskSteps renders the visible export stages.
func exportTaskSteps(job app.ExportJob) []taskStepView {
	step := func(id, operation string, status contract.StepStatus, percent float64) taskStepView {
		return taskStepView{StepID: id, Operation: operation, Status: string(status), ProgressPercent: percent}
	}
	authorization := contract.StepStatusSucceeded
	snapshot := contract.StepStatusPending
	redaction := contract.StepStatusPending
	packaging := contract.StepStatusPending
	switch job.Status {
	case contract.ExportStatusPreparing:
		snapshot = contract.StepStatusRunning
		redaction = contract.StepStatusRunning
	case contract.ExportStatusPackaging:
		snapshot = contract.StepStatusSucceeded
		redaction = contract.StepStatusSucceeded
		packaging = contract.StepStatusRunning
	case contract.ExportStatusReady:
		snapshot = contract.StepStatusSucceeded
		redaction = contract.StepStatusSucceeded
		packaging = contract.StepStatusSucceeded
	case contract.ExportStatusFailed:
		if job.ProgressPercent >= 60 {
			snapshot = contract.StepStatusSucceeded
			redaction = contract.StepStatusSucceeded
			packaging = contract.StepStatusFailed
		} else {
			snapshot = contract.StepStatusFailed
			redaction = contract.StepStatusSkipped
			packaging = contract.StepStatusSkipped
		}
	case contract.ExportStatusCancelled, contract.ExportStatusExpired:
		snapshot = contract.StepStatusSkipped
		redaction = contract.StepStatusSkipped
		packaging = contract.StepStatusSkipped
	default:
		// requested, queued and held leave every stage pending; the authorization step above
		// still shows that the request was admitted.
	}
	return []taskStepView{
		step("authorization", "evidence.export.authorize", authorization, 100),
		step("snapshot", "evidence.snapshot", snapshot, 25),
		step("redaction", "evidence.redaction", redaction, 50),
		step("package", "evidence.package", packaging, 100),
	}
}

// taskView is the Tasks-extension view of one durable task.
//
// The timestamps are UTC RFC 3339 instants. `ttlMs` is measured from creation, as SEP-2663
// defines it, and is `null` when the task declares no expiry. The engine state travels in
// `fleetopsStatus` because the extension's five statuses cannot express every FleetOps state.
type taskView struct {
	ResultType          string          `json:"resultType"`
	TaskID              domain.TaskID   `json:"taskId"`
	Status              string          `json:"status"`
	StatusMessage       string          `json:"statusMessage,omitempty"`
	FleetOpsStatus      string          `json:"fleetopsStatus"`
	CreatedAt           string          `json:"createdAt"`
	LastUpdatedAt       string          `json:"lastUpdatedAt"`
	TTLMillis           *int64          `json:"ttlMs"`
	PollIntervalMillis  int             `json:"pollIntervalMs"`
	ProgressPercent     float64         `json:"progressPercent"`
	CurrentStepID       string          `json:"currentStepId,omitempty"`
	NeedsApproval       bool            `json:"needsApproval,omitempty"`
	NeedsReconciliation bool            `json:"needsReconciliation,omitempty"`
	Steps               []taskStepView  `json:"steps,omitempty"`
	Result              *taskResultView `json:"result,omitempty"`
}

// taskStepView is one bounded step observation.
type taskStepView struct {
	StepID          string  `json:"stepId"`
	Operation       string  `json:"operation"`
	Status          string  `json:"status"`
	ProgressPercent float64 `json:"progressPercent"`
	StartedAt       *string `json:"startedAt,omitempty"`
	FinishedAt      *string `json:"finishedAt,omitempty"`
}

// taskResultView is the structured terminal result. It is the same data REST returns, not a
// rendered log, and it never inlines untrusted command output.
type taskResultView struct {
	Outcome        string         `json:"outcome"`
	CompletedSteps []string       `json:"completedSteps,omitempty"`
	FailedSteps    []string       `json:"failedSteps,omitempty"`
	IsError        bool           `json:"isError"`
	ExitSummary    map[string]any `json:"exitSummary,omitempty"`
	LogReference   string         `json:"logReference,omitempty"`
}

// taskViewFor maps one engine task onto the extension view.
//
// The mapping is deliberate and lossy; `fleetopsStatus` keeps the exact state so a machine
// client never has to reverse-engineer the prose:
//
//   - queued/approved/claimed/running/cancelling are working;
//   - awaiting_approval is working with needsApproval, because approval requires an
//     independent, fresh-MFA decision in the FleetOps console and is NOT MRTR input;
//   - succeeded, partially_succeeded and failed are completed. The extension reserves
//     `failed` for a JSON-RPC error during execution, while a FleetOps task failure is an
//     operation outcome with a reportable result: it travels as a completed task whose result
//     carries `isError: true`, exactly what the underlying tools/call would have returned;
//   - cancelled and expired are cancelled (explicit says why);
//   - unknown is working with needsReconciliation. Reporting it as failed would invite a
//     retry of an operation that may already have happened, which the task contract forbids.
func taskViewFor(task domain.Task) taskView {
	status, message, needsApproval, needsReconciliation := mapTaskStatus(task)
	view := taskView{
		ResultType:          resultTypeComplete,
		TaskID:              task.ID,
		Status:              status,
		StatusMessage:       message,
		FleetOpsStatus:      string(task.Status()),
		CreatedAt:           formatTaskInstant(task.CreatedAt),
		LastUpdatedAt:       formatTaskInstant(task.UpdatedAt),
		PollIntervalMillis:  taskPollIntervalMillis,
		ProgressPercent:     task.ProgressPercent,
		NeedsApproval:       needsApproval,
		NeedsReconciliation: needsReconciliation,
	}
	if task.ExpiresAt != nil {
		// The extension measures the TTL from creation, not as a remaining budget, so a
		// client can compare it with `createdAt` without knowing when it polled.
		millis := task.ExpiresAt.Sub(task.CreatedAt).Milliseconds()
		if millis < 0 {
			millis = 0
		}
		view.TTLMillis = &millis
	}
	view.CurrentStepID = currentStepID(task)
	if len(task.Steps) > 0 {
		view.Steps = make([]taskStepView, 0, len(task.Steps))
		for _, step := range task.Steps {
			item := taskStepView{
				StepID:          step.StepID,
				Operation:       step.Operation,
				Status:          string(step.Status()),
				ProgressPercent: step.Progress,
			}
			if step.StartedAt != nil {
				started := formatTaskInstant(*step.StartedAt)
				item.StartedAt = &started
			}
			if step.FinishedAt != nil {
				finished := formatTaskInstant(*step.FinishedAt)
				item.FinishedAt = &finished
			}
			view.Steps = append(view.Steps, item)
		}
	}
	if status == taskStatusCompleted {
		// SEP-2663 requires a completed task to carry `result`. The engine normally stores
		// one; the fallback keeps the wire shape valid for a reconciled or legacy row.
		result := &taskResultView{
			Outcome: string(taskOutcomeForTerminal(task.Status())),
			IsError: task.Status() != contract.TaskStatusSucceeded,
		}
		if task.Result != nil {
			result.Outcome = string(task.Result.Outcome)
			result.CompletedSteps = append([]string(nil), task.Result.CompletedSteps...)
			result.FailedSteps = append([]string(nil), task.Result.FailedSteps...)
			result.IsError = task.Result.Outcome != domain.TaskOutcomeSucceeded
			result.ExitSummary = task.Result.ExitSummary
			result.LogReference = task.Result.LogReference
		}
		view.Result = result
	}
	return view
}

// taskOutcomeForTerminal maps a completed engine state onto the outcome a result declares
// when the stored result is missing.
func taskOutcomeForTerminal(status contract.TaskStatus) domain.TaskOutcome {
	switch status {
	case contract.TaskStatusPartiallySucceeded:
		return domain.TaskOutcomePartiallySucceeded
	case contract.TaskStatusFailed:
		return domain.TaskOutcomeFailed
	default:
		return domain.TaskOutcomeSucceeded
	}
}

// mapTaskStatus maps the engine lifecycle onto the extension statuses.
func mapTaskStatus(task domain.Task) (status, message string, needsApproval, needsReconciliation bool) {
	switch task.Status() {
	case contract.TaskStatusQueued:
		return taskStatusWorking, "queued for execution", false, false
	case contract.TaskStatusAwaitingApproval:
		return taskStatusWorking, "awaiting independent approval in the FleetOps console; MCP input cannot approve this task", true, false
	case contract.TaskStatusApproved:
		return taskStatusWorking, "approved and waiting for an Agent lease", false, false
	case contract.TaskStatusClaimed:
		return taskStatusWorking, "claimed by an Agent", false, false
	case contract.TaskStatusRunning:
		return taskStatusWorking, "executing", false, false
	case contract.TaskStatusCancelling:
		return taskStatusWorking, "cancellation requested; waiting for a safe checkpoint", false, false
	case contract.TaskStatusSucceeded:
		return taskStatusCompleted, "completed", false, false
	case contract.TaskStatusPartiallySucceeded:
		return taskStatusCompleted, "partially succeeded; see the result for which steps failed", false, false
	case contract.TaskStatusFailed:
		return taskStatusCompleted, "the operation failed; the result carries isError", false, false
	case contract.TaskStatusCancelled:
		return taskStatusCancelled, "cancelled", false, false
	case contract.TaskStatusExpired:
		return taskStatusCancelled, "expired before execution", false, false
	case contract.TaskStatusUnknown:
		return taskStatusWorking, "the outcome is unknown; an operator must reconcile it before any retry", false, true
	default:
		return taskStatusWorking, "status is not declared by this build", false, true
	}
}

// currentStepID returns the first running step, which is the stage a client should display.
func currentStepID(task domain.Task) string {
	for _, step := range task.Steps {
		if step.Status() == contract.StepStatusRunning {
			return step.StepID
		}
	}
	return ""
}

// formatTaskInstant renders one instant in UTC with a mandatory Z.
func formatTaskInstant(value time.Time) string {
	return value.UTC().Format(time.RFC3339Nano)
}

// taskStatusParams is the payload of one notifications/tasks notification.
//
// SEP-2663 requires the notification to carry the same complete DetailedTask that tasks/get
// would have returned at that moment. Marshalling the single view builder is the only way to
// guarantee the two shapes cannot drift: a field added to the poll response is present in the
// notification as well.
func taskStatusParams(task domain.Task) map[string]any {
	view := taskViewFor(task)
	encoded, err := json.Marshal(view)
	if err != nil {
		return map[string]any{"taskId": view.TaskID, "status": view.Status}
	}
	var params map[string]any
	if err := json.Unmarshal(encoded, &params); err != nil {
		return map[string]any{"taskId": view.TaskID, "status": view.Status}
	}
	// A notification is not a result: `resultType` belongs to tasks/get only. Everything else
	// is the same DetailedTask, including the FleetOps progress fields.
	delete(params, "resultType")
	return params
}

// TaskStatusParams is the exported payload builder for the MCP listen source.
//
// It lives beside the view builder so the notification and the poll response cannot drift:
// both are derived from taskViewFor. The view is time-independent: `ttlMs` is measured from
// `createdAt`, not from the moment of the call.
func TaskStatusParams(task domain.Task) map[string]any {
	return taskStatusParams(task)
}

// tasksCapability is the generated DTO form of the Tasks capability advertisement.
func tasksCapability() generated.MCPTasksExtensionSupport {
	extensionID := tasksExtensionID
	return generated.MCPTasksExtensionSupport{
		Supported:     true,
		ExtensionID:   &extensionID,
		Methods:       []string{string(MethodTasksGet), string(MethodTasksCancel), string(MethodTasksUpdate)},
		FallbackTools: []string{ToolGetTask, ToolCancelTask},
	}
}
