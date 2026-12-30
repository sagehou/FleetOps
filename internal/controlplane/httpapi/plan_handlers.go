package httpapi

import (
	"net/http"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Dry Run plan and approval routes (Issue #25).
//
// The handlers translate the frozen REST contract into the PlanService calls and nothing else:
// risk classification, fingerprinting, approval rules and audit all live in the service, so the
// same capability behaves identically when a later CLI or MCP adapter reaches it.

// handleCreatePlan runs a side-effect-free Dry Run and returns the immutable plan.
func (s *Server) handleCreatePlan(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.PlanCreate
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	input := planInput(request, r.Header.Get(idempotencyKeyHeader))
	result, err := s.cfg.Plans.CreatePlan(r.Context(), actx.Actor(domain.TransportREST), input)
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	status := http.StatusCreated
	if result.Replayed {
		status = http.StatusOK
		w.Header().Set("Idempotency-Replayed", "true")
	}
	writeJSON(w, status, apiPlan(result.Value))
}

// handleGetPlan returns one plan after service-side scope authorization.
func (s *Server) handleGetPlan(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	plan, err := s.cfg.Plans.GetPlan(r.Context(), actx.Actor(domain.TransportREST),
		r.PathValue("planId"))
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiPlan(plan))
}

// handleDecideApproval records an approve/reject decision.
//
// The required request method only confirms the factor verified in this session.
// The plan service checks freshness against its own clock.
func (s *Server) handleDecideApproval(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	raw, err := readBody(w, r, s.cfg.MaxBodyBytes)
	if err != nil {
		problem(w, r, err)
		return
	}
	var request generated.ApprovalDecision
	if err := decodeBody(raw, &request); err != nil {
		problem(w, r, err)
		return
	}
	var approve bool
	switch request.Decision {
	case "approve":
		approve = true
	case "reject":
		approve = false
	default:
		problem(w, r, app.NewAuthError(app.AuthCodeValidationFailed,
			"decision must be approve or reject"))
		return
	}
	session := actx.Session
	if session.ID == "" || actx.User.ID == "" || session.UserID != actx.User.ID ||
		session.RevokedAt != nil || session.MFAAt.IsZero() ||
		(session.MFAMethod != domain.MFAMethodTOTP && session.MFAMethod != domain.MFAMethodRecoveryCode) ||
		string(request.StepUpMethod) != string(session.MFAMethod) {
		problem(w, r, app.NewAuthError(app.AuthCodeStepUpRequired,
			"approval requires a matching verified session factor"))
		return
	}
	actor := actx.Actor(domain.TransportREST)
	actor.StepUpMethod = domain.StepUpMethod(session.MFAMethod)
	actor.StepUpAt = session.MFAAt
	approval, err := s.cfg.Plans.DecideApproval(r.Context(), actor,
		r.PathValue("planId"), domain.DecisionRequest{
			Approve:             approve,
			Reason:              optionalString(request.Reason),
			ExpectedFingerprint: optionalString(request.ExpectedFingerprint),
		})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	writeJSON(w, http.StatusOK, apiApproval(approval))
}

// planInput maps the request schema onto the service input.
func planInput(request generated.PlanCreate, idempotencyKey string) app.PlanInput {
	targets := make([]domain.ResourceScope, 0, len(request.Targets))
	for _, target := range request.Targets {
		id := ""
		if target.ScopeID != nil {
			id = *target.ScopeID
		}
		targets = append(targets, domain.ResourceScope{
			Type: domain.ScopeType(target.ScopeType),
			ID:   id,
		})
	}
	steps := make([]app.PlanStepInput, 0, len(request.Steps))
	for _, step := range request.Steps {
		policy := domain.TaskStepFailurePolicy("")
		if step.FailurePolicy != nil {
			policy = domain.TaskStepFailurePolicy(*step.FailurePolicy)
		}
		steps = append(steps, app.PlanStepInput{
			StepID:        step.StepID,
			Operation:     step.Operation,
			DependsOn:     step.DependsOn,
			FailurePolicy: policy,
			Parameters:    step.Parameters,
		})
	}
	return app.PlanInput{
		TaskType:       request.TaskType,
		Targets:        targets,
		Steps:          steps,
		Parameters:     request.Parameters,
		IdempotencyKey: idempotencyKey,
	}
}

// apiPlan maps a domain plan onto the frozen response schema.
func apiPlan(plan domain.Plan) generated.Plan {
	out := generated.Plan{
		ID:          generated.PlanID(plan.ID),
		Status:      generated.PlanStatus(plan.Status()),
		Risk:        generated.RiskLevel(plan.Risk),
		Fingerprint: plan.Fingerprint,
		Targets:     make([]generated.ResourceScope, 0, len(plan.Targets)),
		Steps:       make([]generated.PlanStep, 0, len(plan.Steps)),
		Impact:      apiImpact(plan.Impact),
		CreatedBy:   apiPrincipal(plan.CreatedBy),
		CreatedAt:   plan.CreatedAt,
		ExpiresAt:   plan.ExpiresAt,
	}
	if plan.TaskType != "" {
		taskType := plan.TaskType
		out.TaskType = &taskType
	}
	requiresApproval := plan.RequiresApproval
	out.RequiresApproval = &requiresApproval
	dryRunOnly := plan.DryRunOnly
	out.DryRunOnly = &dryRunOnly
	for _, target := range plan.Targets {
		out.Targets = append(out.Targets, apiScope(target))
	}
	for _, step := range plan.Steps {
		reversible := step.Reversible
		out.Steps = append(out.Steps, generated.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string{}, step.DependsOn...),
			FailurePolicy:  generated.TaskStepFailurePolicy(step.FailurePolicy),
			ParametersHash: step.ParametersHash,
			Reversible:     &reversible,
		})
	}
	if plan.ApprovalID != nil {
		approvalID := generated.ApprovalID(*plan.ApprovalID)
		out.ApprovalID = &approvalID
	}
	if plan.TaskID != nil {
		taskID := generated.TaskID(*plan.TaskID)
		out.TaskID = &taskID
	}
	return out
}

// apiApproval maps a domain approval onto the frozen response schema.
func apiApproval(approval domain.Approval) generated.Approval {
	out := generated.Approval{
		ID:              generated.ApprovalID(approval.ID),
		PlanID:          generated.PlanID(approval.PlanID),
		PlanFingerprint: approval.PlanFingerprint,
		Status:          generated.ApprovalStatus(approval.Status()),
		Risk:            generated.RiskLevel(approval.Risk),
		RequestedAt:     approval.RequestedAt,
		ExpiresAt:       approval.ExpiresAt,
	}
	requestedBy := apiPrincipal(approval.RequestedBy)
	out.RequestedBy = &requestedBy
	if approval.DecidedBy != nil {
		decidedBy := apiPrincipal(*approval.DecidedBy)
		out.DecidedBy = &decidedBy
	}
	out.DecidedAt = approval.DecidedAt
	if approval.DecisionReason != "" {
		reason := approval.DecisionReason
		out.DecisionReason = &reason
	}
	if approval.StepUp != nil {
		stepUp := generated.StepUpEvidence{
			Method:      generated.StepUpMethod(approval.StepUp.Method),
			SatisfiedAt: approval.StepUp.SatisfiedAt,
			ValidUntil:  approval.StepUp.ValidUntil,
		}
		out.StepUp = &stepUp
	}
	selfApproved := approval.SelfApproved
	out.SelfApproved = &selfApproved
	if approval.EmergencyOverride != nil {
		override := generated.EmergencyOverride{
			PlanID:                 generated.PlanID(approval.EmergencyOverride.PlanID),
			PlanFingerprint:        approval.EmergencyOverride.PlanFingerprint,
			Reason:                 approval.EmergencyOverride.Reason,
			ClearedRelationshipIds: append([]string{}, approval.EmergencyOverride.ClearedRelationshipIDs...),
			ApprovedAt:             approval.EmergencyOverride.ApprovedAt,
			ApprovedBy:             apiPrincipal(approval.EmergencyOverride.ApprovedBy),
		}
		out.EmergencyOverride = &override
	}
	return out
}

// apiImpact maps the frozen impact snapshot.
func apiImpact(impact domain.ImpactSnapshot) generated.ImpactSnapshot {
	out := generated.ImpactSnapshot{
		CapturedAt:         impact.CapturedAt,
		DirectlyChanged:    apiImpactedResources(impact.DirectlyChanged),
		IndirectlyAffected: apiImpactedResources(impact.IndirectlyAffected),
	}
	depthLimitReached := impact.DepthLimitReached
	out.DepthLimitReached = &depthLimitReached
	if len(impact.BlockedRelationships) > 0 {
		out.BlockedRelationships = make([]generated.ResourceRelationship, 0, len(impact.BlockedRelationships))
		for _, relationship := range impact.BlockedRelationships {
			confidence := relationship.Confidence
			out.BlockedRelationships = append(out.BlockedRelationships, generated.ResourceRelationship{
				FromResourceID:   generated.ResourceID(relationship.FromResourceID),
				ToResourceID:     generated.ResourceID(relationship.ToResourceID),
				RelationshipType: generated.RelationshipType(relationship.RelationshipType),
				Visibility:       generated.ResourceVisibility(relationship.Visibility),
				Source:           generated.RelationshipSource(relationship.Source),
				Confidence:       &confidence,
				ObservedAt:       relationship.ObservedAt,
				ConfirmedAt:      relationship.ConfirmedAt,
			})
		}
	}
	return out
}

// apiImpactedResources maps one impacted-resource list.
func apiImpactedResources(resources []domain.ImpactedResource) []generated.ImpactedResource {
	out := make([]generated.ImpactedResource, 0, len(resources))
	for _, resource := range resources {
		path := make([]generated.ResourceID, 0, len(resource.Path))
		for _, id := range resource.Path {
			path = append(path, generated.ResourceID(id))
		}
		out = append(out, generated.ImpactedResource{
			ResourceID: generated.ResourceID(resource.ResourceID),
			Kind:       generated.ResourceKind(resource.Kind),
			Confidence: generated.ImpactConfidence(resource.Confidence),
			Path:       path,
		})
	}
	return out
}

// apiPrincipal maps a principal without a display name unless one is present.
func apiPrincipal(principal domain.Principal) generated.Principal {
	out := generated.Principal{
		Kind: generated.PrincipalKind(principal.Kind),
		ID:   principal.ID,
	}
	if principal.DisplayName != "" {
		name := principal.DisplayName
		out.DisplayName = &name
	}
	return out
}
