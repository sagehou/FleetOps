package httpapi

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Task Engine routes (Issue #20).
//
// The contract freezes two surfaces: the operator surface under /api/v1/tasks and the Agent
// surface under /api/v1/agent/tasks. Both are mounted here and both delegate every decision to
// app.TaskService, so an adapter cannot widen a claim or skip a transition.
//
// The Agent surface authenticates with the signed Agent request (agentBody), exactly like the
// telemetry routes. The operator surface uses the browser session like every other admin route.

// ParseQuery discards malformed pairs. Recover only the field name so a
// damaged cursor gets the same restart hint as an unknown handle.
func malformedTaskCursor(raw string) bool {
	for pair := range strings.SplitSeq(raw, "&") {
		key, value, _ := strings.Cut(pair, "=")
		name, err := url.QueryUnescape(key)
		if err != nil || name != "cursor" {
			continue
		}
		if _, err := url.QueryUnescape(value); err != nil || strings.Contains(value, ";") {
			return true
		}
	}
	return false
}

// handleListTasks returns one scope-filtered cursor page.
func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || (query.Has("cursor") && (len(query["cursor"]) != 1 || query.Get("cursor") == "")) {
		invalid := app.NewAuthError(app.AuthCodeValidationFailed, "invalid task list query")
		if err == nil || malformedTaskCursor(r.URL.RawQuery) {
			invalid.Field = "cursor"
		}
		problem(w, r, invalid)
		return
	}
	limit, err := queryLimit(query.Get("limit"))
	if err != nil {
		problem(w, r, err)
		return
	}
	statuses := make([]domain.TaskStatus, 0, len(query["status"]))
	for _, raw := range query["status"] {
		if !contract.TaskLifecycleIsKnown(domain.TaskStatus(raw)) {
			problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the status filter contains an undeclared value"))
			return
		}
		statuses = append(statuses, domain.TaskStatus(raw))
	}
	filter := app.TaskFilter{Statuses: statuses}
	if raw := strings.TrimSpace(query.Get("node_id")); raw != "" {
		value := raw
		filter.NodeID = &value
	}
	filter.From = optionalTimestamp(query.Get("from"))
	filter.To = optionalTimestamp(query.Get("to"))
	result, err := s.cfg.Tasks.ListTasks(r.Context(), actx.Actor(domain.TransportREST), filter,
		app.PageRequest{Cursor: query.Get("cursor"), Limit: limit, Order: query.Get("order")})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.TaskList{
		Items:    make([]generated.Task, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, task := range result.Items {
		response.Items = append(response.Items, apiTask(task))
	}
	writeJSON(w, http.StatusOK, response)
}

// handleGetTask returns one task after per-object authorization.
func (s *Server) handleGetTask(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	task, err := s.cfg.Tasks.GetTask(r.Context(), actx.Actor(domain.TransportREST), r.PathValue("taskId"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiTask(task))
}

// handleSubmitTask binds an approved plan to its single execution task.
func (s *Server) handleSubmitTask(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.TaskSubmission
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if strings.TrimSpace(string(request.PlanID)) == "" {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "plan_id is required"))
		return
	}
	result, err := s.cfg.Plans.SubmitTask(r.Context(), actx.Actor(domain.TransportREST),
		domain.PlanID(request.PlanID), request.PlanFingerprint, r.Header.Get(idempotencyKeyHeader))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	status := http.StatusCreated
	if result.Replayed {
		// A duplicate submission of the same plan answers 200 with the original task, which is
		// what the frozen contract promises; the header makes the replay explicit.
		status = http.StatusOK
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, status, apiTask(result.Value))
}

// handleCancelTask records a cancellation request.
func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.TaskCancellation
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	result, err := s.cfg.Tasks.CancelTask(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("taskId"), app.CancellationReason{
			Code: request.ReasonCode,
			Note: optionalString(request.ReasonNote),
		})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.TaskCancellationResult{Task: apiTask(result.Task)}
	response.StopRequestedAt = result.StopRequestedAt
	writeJSON(w, http.StatusAccepted, response)
}

// handleAgentClaimTask is the Agent long poll.
//
// The body is authenticated by the request signature before it is decoded, so the Agent identity
// the service sees is the signed one. The long poll itself is bounded by the contract's
// wait_seconds (0..60). Reserve write time before asking the service for a lease.
func (s *Server) handleAgentClaimTask(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.AgentTaskClaimRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if request.WaitSeconds < 0 || request.WaitSeconds > 60 {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "wait_seconds must be between 0 and 60"))
		return
	}
	capabilities, err := claimCapabilities(request.SupportedCapabilities)
	if err != nil {
		problem(w, r, err)
		return
	}
	if err := setClaimWriteDeadline(w, request.WaitSeconds); err != nil {
		problem(w, r, err)
		return
	}
	input := app.ClaimInput{
		AgentID:               domain.AgentIdentityID(request.AgentID),
		WaitSeconds:           domain.Seconds(request.WaitSeconds),
		SupportedCapabilities: capabilities,
		ConfigRevision:        optionalInt64(request.ConfigRevision),
	}
	claim, err := s.pollClaim(r, actor, input)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.AgentTaskClaimResponse{
		Tasks:      make([]generated.Task, 0, 1),
		ServerTime: claim.ServerTime,
	}
	if claim.Task != nil {
		response.Tasks = append(response.Tasks, apiTask(*claim.Task))
	}
	writeJSON(w, http.StatusOK, response)
}

// Preserve the distinction between omitted/null and an explicit empty array.
func claimCapabilities(raw []generated.AgentCapabilityKind) ([]domain.AgentCapabilityKind, error) {
	var declared []domain.AgentCapabilityKind
	if raw != nil {
		declared = make([]domain.AgentCapabilityKind, len(raw))
		for i, capability := range raw {
			declared[i] = domain.AgentCapabilityKind(capability)
		}
	}
	validated, err := domain.ValidateClaimCapabilities(declared)
	if err != nil {
		return nil, app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
	return validated, nil
}

// setClaimWriteDeadline scopes the extra time to this authenticated response.
// The ordinary server deadline remains in effect for non-waiting claims.
func setClaimWriteDeadline(w http.ResponseWriter, waitSeconds int64) error {
	if waitSeconds <= 0 {
		return nil
	}
	budget := time.Duration(waitSeconds)*time.Second + 30*time.Second
	return http.NewResponseController(w).SetWriteDeadline(time.Now().Add(budget))
}

// handleAgentTaskProgress persists one progress report.
func (s *Server) handleAgentTaskProgress(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.TaskProgressReport
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if domain.TaskID(request.TaskID) != r.PathValue("taskId") {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the body task_id does not match the path"))
		return
	}
	report := app.TaskProgress{
		TaskID:        domain.TaskID(request.TaskID),
		AgentID:       domain.AgentIdentityID(request.AgentID),
		Progress:      request.ProgressPercent,
		ReportedAt:    request.ReportedAt,
		CurrentStepID: optionalString(request.CurrentStepID),
	}
	if request.Attempt != nil {
		report.Attempt = int(*request.Attempt)
	}
	report.Steps = domainTaskSteps(request.StepStatuses)
	task, err := s.cfg.Tasks.ReportTaskProgress(r.Context(), actor, report)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusAccepted, apiTask(task))
}

// handleAgentTaskStepConfirmation issues one short-lived, single-use write permit for a
// fixed step write. The body and the path must name the same task and step.
func (s *Server) handleAgentTaskStepConfirmation(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.TaskStepConfirmationRequest
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if domain.TaskID(request.TaskID) != r.PathValue("taskId") {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the body task_id does not match the path"))
		return
	}
	if request.StepID != r.PathValue("stepId") {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the body step_id does not match the path"))
		return
	}
	if request.Attempt < 1 || request.Attempt > 1<<31 || request.SubOperation < 0 || request.SubOperation > 15 {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "attempt or sub_operation is outside the declared range"))
		return
	}
	resources := make([]domain.ResourceID, 0, len(request.ResourceIds))
	for _, id := range request.ResourceIds {
		resources = append(resources, domain.ResourceID(id))
	}
	confirmation, err := s.cfg.Tasks.ConfirmTaskStep(r.Context(), actor, app.TaskStepConfirmationRequest{
		TaskID:            domain.TaskID(request.TaskID),
		StepID:            request.StepID,
		AgentID:           domain.AgentIdentityID(request.AgentID),
		Attempt:           int(request.Attempt),
		Operation:         request.Operation,
		ParametersHash:    request.ParametersHash,
		PlanFingerprint:   request.PlanFingerprint,
		PlanBindingDigest: request.PlanBindingDigest,
		SubOperation:      int(request.SubOperation),
		ResourceIDs:       resources,
	})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, generated.TaskStepConfirmation{
		ConfirmationID: confirmation.ConfirmationID,
		BindingDigest:  confirmation.BindingDigest,
		ExpiresAt:      confirmation.ExpiresAt,
		AuditID:        generated.AuditEventID(confirmation.AuditID),
	})
}

// handleAgentTaskResult records one idempotent result.
func (s *Server) handleAgentTaskResult(w http.ResponseWriter, r *http.Request) {
	actor, raw, ok := s.agentBody(w, r, true)
	if !ok {
		return
	}
	var request generated.TaskResultReport
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	if domain.TaskID(request.TaskID) != r.PathValue("taskId") {
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed, "the body task_id does not match the path"))
		return
	}
	report := app.TaskResultReport{
		TaskID:     domain.TaskID(request.TaskID),
		AgentID:    domain.AgentIdentityID(request.AgentID),
		Attempt:    int(request.Attempt),
		ReportedAt: request.ReportedAt,
		Steps:      domainTaskSteps(request.StepOutcomes),
		Result: domain.TaskResult{
			Outcome:        domain.TaskOutcome(request.Result.Outcome),
			CompletedSteps: append([]string(nil), request.Result.CompletedSteps...),
			FailedSteps:    append([]string(nil), request.Result.FailedSteps...),
			ExitSummary:    request.Result.ExitSummary,
			LogReference:   optionalString(request.Result.LogReference),
		},
	}
	task, err := s.cfg.Tasks.ReportTaskResult(r.Context(), actor, report)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiTask(task))
}

// apiTask maps a domain task onto the frozen Task schema.
func apiTask(task domain.Task) generated.Task {
	out := generated.Task{
		ID:        generated.TaskID(task.ID),
		Type:      task.Type,
		Status:    generated.TaskStatus(task.Status()),
		Risk:      generated.RiskLevel(task.Risk),
		Targets:   make([]generated.ResourceScope, 0, len(task.Targets)),
		Steps:     make([]generated.TaskStep, 0, len(task.Steps)),
		CreatedAt: task.CreatedAt,
		UpdatedAt: task.UpdatedAt,
		CreatedBy: generated.Principal{Kind: generated.PrincipalKind(task.CreatedBy.Kind), ID: task.CreatedBy.ID},
	}
	if task.CreatedBy.DisplayName != "" {
		out.CreatedBy.DisplayName = pointer(task.CreatedBy.DisplayName)
	}
	if task.PlanID != nil {
		planID := generated.PlanID(*task.PlanID)
		out.PlanID = &planID
	}
	if task.PlanFingerprint != "" {
		fingerprint := task.PlanFingerprint
		out.PlanFingerprint = &fingerprint
	}
	if task.PlanBindingDigest != "" {
		binding := task.PlanBindingDigest
		out.PlanBindingDigest = &binding
	}
	if task.ImpactDigest != "" {
		digest := task.ImpactDigest
		out.ImpactDigest = &digest
	}
	if task.ImpactGraphVersion != "" {
		version := task.ImpactGraphVersion
		out.ImpactGraphVersion = &version
	}
	if task.ImpactCapturedAt != nil {
		captured := *task.ImpactCapturedAt
		out.ImpactCapturedAt = &captured
	}
	if task.ApprovalID != nil {
		approvalID := generated.ApprovalID(*task.ApprovalID)
		out.ApprovalID = &approvalID
	}
	if task.IdempotencyKey != "" {
		key := task.IdempotencyKey
		out.IdempotencyKey = &key
	}
	progress := task.ProgressPercent
	out.ProgressPercent = &progress
	for _, scope := range task.Targets {
		out.Targets = append(out.Targets, apiScope(scope))
	}
	for _, step := range task.Steps {
		out.Steps = append(out.Steps, apiTaskStep(step))
	}
	if task.ClaimedByAgentID != nil {
		agentID := generated.AgentIdentityID(*task.ClaimedByAgentID)
		out.ClaimedByAgentID = &agentID
	}
	out.LeaseExpiresAt = task.LeaseExpiresAt
	out.ExpiresAt = task.ExpiresAt
	out.FinishedAt = task.FinishedAt
	out.CancellationRequestedAt = task.CancellationRequested
	if task.UnknownReason != "" {
		reason := task.UnknownReason
		out.UnknownReason = &reason
	}
	if task.Result != nil {
		result := generated.TaskResult{
			Outcome:        string(task.Result.Outcome),
			CompletedSteps: append([]string{}, task.Result.CompletedSteps...),
			FailedSteps:    append([]string{}, task.Result.FailedSteps...),
			ExitSummary:    task.Result.ExitSummary,
		}
		if result.CompletedSteps == nil {
			result.CompletedSteps = []string{}
		}
		if result.FailedSteps == nil {
			result.FailedSteps = []string{}
		}
		if task.Result.LogReference != "" {
			reference := task.Result.LogReference
			result.LogReference = &reference
		}
		out.Result = &result
	}
	return out
}

// apiTaskStep maps one task step onto the frozen TaskStep schema.
func apiTaskStep(step domain.TaskStep) generated.TaskStep {
	out := generated.TaskStep{
		StepID:        step.StepID,
		Operation:     step.Operation,
		DependsOn:     append([]string{}, step.DependsOn...),
		FailurePolicy: generated.TaskStepFailurePolicy(step.FailurePolicy),
		Status:        generated.StepStatus(step.Status()),
		StartedAt:     step.StartedAt,
		FinishedAt:    step.FinishedAt,
	}
	if step.ParametersHash != "" {
		hash := step.ParametersHash
		out.ParametersHash = &hash
	}
	if out.DependsOn == nil {
		out.DependsOn = []string{}
	}
	if len(step.Checkpoint) > 0 {
		out.Checkpoint = step.Checkpoint
	}
	if len(step.ResultSummary) > 0 {
		out.ResultSummary = step.ResultSummary
	}
	progress := step.Progress
	out.ProgressPercent = &progress
	return out
}

// domainTaskSteps maps reported step states into the domain shape.
func domainTaskSteps(steps []generated.TaskStep) []domain.TaskStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]domain.TaskStep, 0, len(steps))
	for _, step := range steps {
		hydrated, err := domain.HydrateTaskStep(step.StepID, domain.TaskStepStatus(step.Status), step.Operation)
		if err != nil {
			// An undeclared step status is dropped rather than coerced: the service validates the
			// step list again before applying it, and inventing a state here would defeat that.
			continue
		}
		hydrated.DependsOn = append([]string(nil), step.DependsOn...)
		hydrated.FailurePolicy = domain.TaskStepFailurePolicy(step.FailurePolicy)
		hydrated.StartedAt = step.StartedAt
		hydrated.FinishedAt = step.FinishedAt
		if len(step.Checkpoint) > 0 {
			hydrated.Checkpoint = step.Checkpoint
		}
		if len(step.ResultSummary) > 0 {
			hydrated.ResultSummary = step.ResultSummary
		}
		if step.ProgressPercent != nil {
			hydrated.Progress = *step.ProgressPercent
		}
		out = append(out, *hydrated)
	}
	return out
}

// optionalTimestamp reads an RFC 3339 query parameter.
func optionalTimestamp(raw string) *domain.Timestamp {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil
	}
	parsed, err := parseTimestamp(value)
	if err != nil {
		return nil
	}
	return &parsed
}

// optionalInt64 reads an optional integer.
func optionalInt64(value *int64) int64 {
	if value == nil {
		return 0
	}
	return *value
}

// parseTimestamp parses an RFC 3339 instant into UTC.
func parseTimestamp(raw string) (domain.Timestamp, error) {
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return domain.Timestamp{}, err
	}
	return parsed.UTC(), nil
}
