package tasks

import (
	"context"
	"errors"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Owner one-time emergency override (Issue #43).
//
// A Critical plan is blocked while its frozen impact snapshot still contains Unverified or Stale
// relationships. The Issue #25 rule is that only an Owner may clear exactly that block, once,
// with a reason, and never in place of identity, authorization, approval or the fingerprint
// checks. The override is stored on the approval row (the frozen `Approval.emergency_override`
// field), inherits the approval's expiry, and is consumed by the single task binding it
// authorizes. There is no second authorization record: the plan and approval rows stay the one
// source of truth.
//
// The frozen OpenAPI document has no override route, so this is a service operation in the
// #18/#22 sense: the business half is complete and tested, and an adapter is a thin mapping once
// the contract owner publishes the route. Inventing a path here would fork a contract.

// GrantEmergencyOverride applies the one-time Owner override to a Critical plan.
//
// Every refusal path writes a denied `plan.override_refused` record, including the ones that
// happen before the plan is loaded. An override is a privileged exception to a Critical safety
// gate; a rejected attempt has to be as visible as a granted one.
func (s *Service) GrantEmergencyOverride(ctx context.Context, actor app.Actor, planID domain.PlanID,
	override domain.EmergencyOverride) (domain.Approval, error) {
	planID = strings.TrimSpace(planID)
	if planID == "" {
		return domain.Approval{}, validationError("plan_id", "a plan id is required")
	}
	// The plan may not be loaded yet; the refusal record still names the requested identity.
	minimalPlan := domain.Plan{ID: planID}
	refuseBeforeLoad := func(reason, code string, detail map[string]any) (domain.Approval, error) {
		return domain.Approval{}, s.refuseOverride(ctx, actor, minimalPlan, reason, code, detail)
	}
	if !actor.Can(domain.PermissionPlansApprove) {
		return refuseBeforeLoad("permission_not_granted", app.AuthCodePermissionDenied, nil)
	}
	if actor.Role != domain.RoleOwner {
		return refuseBeforeLoad("role_not_owner", app.AuthCodePermissionDenied, nil)
	}
	if !actor.Principal.IsHuman() {
		return refuseBeforeLoad("human_principal_required", app.AuthCodePermissionDenied, nil)
	}
	now := s.Now()
	if err := requireFreshStepUp(actor, now); err != nil {
		return refuseBeforeLoad("step_up_required", app.AuthCodeStepUpRequired, nil)
	}

	storedPlan, err := s.store.Plans().GetPlan(ctx, planID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return refuseBeforeLoad("plan_not_found", app.AuthCodeNotFound, nil)
		}
		return domain.Approval{}, mapPlanStoreError(err)
	}
	if !s.actorHasScopesFor(ctx, actor, storedPlan.Targets) {
		return refuseBeforeLoad("scope_not_granted", app.AuthCodePermissionDenied, nil)
	}
	plan, err := planFromStorage(storedPlan)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	if plan.Risk != contract.RiskLevelCritical {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "override_requires_critical_plan",
			app.AuthCodeValidationFailed, nil)
	}
	if storedPlan.SupersededBy != nil && *storedPlan.SupersededBy != "" {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "plan_superseded",
			app.AuthCodePlanNotExecutable, map[string]any{"superseded_by": *storedPlan.SupersededBy})
	}
	if plan.Status() != contract.PlanStatusApproved {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "plan_not_approved",
			app.AuthCodePlanNotExecutable, map[string]any{"plan_status": string(plan.Status())})
	}
	if storedPlan.TaskID != nil {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "plan_already_bound",
			app.AuthCodePlanNotExecutable, nil)
	}
	if !now.Before(storedPlan.ExpiresAt) {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "approval_window_closed",
			app.AuthCodeApprovalExpired, map[string]any{"plan_expires_at": formatTimestamp(storedPlan.ExpiresAt)})
	}
	if storedPlan.ApprovalID == nil {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "approval_missing",
			app.AuthCodePreconditionFailed, nil)
	}
	storedApproval, err := s.store.Plans().GetApproval(ctx, *storedPlan.ApprovalID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	if storedApproval.Status != contract.ApprovalStatusGranted {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "approval_not_granted",
			app.AuthCodePreconditionFailed, map[string]any{"approval_status": string(storedApproval.Status)})
	}
	if !now.Before(storedApproval.ExpiresAt) {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "approval_window_closed",
			app.AuthCodeApprovalExpired, map[string]any{"approval_expires_at": formatTimestamp(storedApproval.ExpiresAt)})
	}
	if storedApproval.EmergencyOverride != nil {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "override_already_granted",
			app.AuthCodeStateTransitionRejected, nil)
	}
	blocking := plan.Impact.BlockingRelationships()
	if len(blocking) == 0 {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "no_blocking_relationships",
			app.AuthCodeValidationFailed, nil)
	}

	// The caller supplies the binding it saw; the service never widens it. The identity of the
	// approver, the grant instant and the normalized cleared list are server-side values.
	if override.PlanID != "" && override.PlanID != plan.ID {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "plan_id_mismatch",
			app.AuthCodePlanFingerprintMismatch, nil)
	}
	if override.PlanFingerprint != "" && override.PlanFingerprint != plan.Fingerprint {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "plan_fingerprint_mismatch",
			app.AuthCodePlanFingerprintMismatch, nil)
	}
	cleared, err := domain.NormalizeClearedRelationshipIDs(override.ClearedRelationshipIDs)
	if err != nil {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "cleared_relationship_ids_invalid",
			app.AuthCodeValidationFailed, map[string]any{"reason": err.Error()})
	}
	override.PlanID = plan.ID
	override.PlanFingerprint = plan.Fingerprint
	override.ClearedRelationshipIDs = cleared
	override.Reason = strings.TrimSpace(override.Reason)
	override.ApprovedAt = now
	override.ApprovedBy = actor.Principal
	if err := override.Validate(&plan, domain.MinOverrideReasonLength); err != nil {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "override_invalid",
			app.AuthCodeValidationFailed, map[string]any{"reason": err.Error()})
	}
	if len(override.Reason) > domain.MaxOverrideReasonLength {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "override_reason_too_long",
			app.AuthCodeValidationFailed, nil)
	}
	// The override is limited to the exact uncertain block the plan froze. A subset would
	// authorize execution with an unverified edge still in the graph; a superset would widen what
	// the Owner reviewed.
	if !domain.OverrideClearsExactly(override.ClearedRelationshipIDs, plan.Impact) {
		return domain.Approval{}, s.refuseOverride(ctx, actor, plan, "override_scope_mismatch",
			app.AuthCodeValidationFailed, map[string]any{
				"cleared_relationship_count":  len(cleared),
				"blocking_relationship_count": len(blocking),
				"blocking_relationship_ids":   domain.BlockingRelationshipIDs(plan.Impact),
			})
	}

	approval, err := approvalFromStorage(storedApproval)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	approval.EmergencyOverride = &override
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if updateErr := repos.Plans().SetApprovalStatus(ctx, approval, contract.ApprovalStatusGranted, now); updateErr != nil {
			return updateErr
		}
		return s.recordPlanAudit(ctx, repos, actor, domain.AuditActionPlanOverrideGranted, plan, &approval.ID,
			map[string]any{
				"approval_id":                approval.ID,
				"cleared_relationship_ids":   cleared,
				"cleared_relationship_count": len(cleared),
				"override_expires_at":        formatTimestamp(storedApproval.ExpiresAt),
				"step_up_method":             string(actor.StepUpMethod),
				"step_up_at":                 formatTimestamp(actor.StepUpAt),
				"reason_length":              len(override.Reason),
			})
	})
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	stored, err := s.store.Plans().GetApproval(ctx, approval.ID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	value, err := approvalFromStorage(stored)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	return value, nil
}

// refuseOverride records the refused grant and returns the stable problem.
func (s *Service) refuseOverride(ctx context.Context, actor app.Actor, plan domain.Plan,
	reason, code string, detail map[string]any) error {
	payload := map[string]any{"reason_code": reason}
	for key, value := range detail {
		payload[key] = value
	}
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.recordPlanAuditOutcome(ctx, repos, actor, domain.AuditActionPlanOverrideRefused,
			contract.AuditOutcomeDenied, plan, plan.ApprovalID, payload)
	})
	if err != nil {
		s.logger.Warn("emergency override refusal audit failed", "reason", reason, "error", err.Error())
	}
	if code == "" {
		code = app.AuthCodePreconditionFailed
	}
	return app.NewAuthError(code, "emergency override refused: "+reason)
}

// requireApprovalStepUp checks that the approval's recorded MFA presentation is still inside the
// execution window.
//
// The step-up is the approval's own evidence, bound to the same plan fingerprint: a new plan has a
// new approval, so it can never inherit an older step-up. Renewing it is an explicit act — posting
// the approval decision again with a fresh factor — and it is audited as `approval.step_up`
// instead of silently extending the old evidence.
func (s *Service) requireApprovalStepUp(ctx context.Context, actor app.Actor, plan domain.Plan,
	stored persistence.StoredApproval, now domain.Timestamp) error {
	if !domain.RequiresExecutionStepUp(plan.Risk) {
		return nil
	}
	if stored.StepUp == nil {
		return s.refusePlanExecution(ctx, actor, plan, "step_up_missing",
			app.AuthCodeStepUpRequired, map[string]any{"risk": string(plan.Risk)})
	}
	expiresAt := stored.StepUp.SatisfiedAt.Add(domain.StepUpWindow)
	if !now.Before(expiresAt) {
		return s.refusePlanExecution(ctx, actor, plan, "step_up_expired",
			app.AuthCodeStepUpRequired, map[string]any{
				"step_up_at":         formatTimestamp(stored.StepUp.SatisfiedAt),
				"step_up_expires_at": formatTimestamp(expiresAt),
			})
	}
	return nil
}

// requireEmergencyOverride refuses a Critical plan whose frozen snapshot still blocks relationships
// until a live override clears exactly that block.
func (s *Service) requireEmergencyOverride(ctx context.Context, actor app.Actor, plan domain.Plan,
	stored *persistence.StoredApproval, now domain.Timestamp) error {
	if plan.Risk != contract.RiskLevelCritical {
		return nil
	}
	blocking := plan.Impact.BlockingRelationships()
	if len(blocking) == 0 {
		return nil
	}
	expected := domain.BlockingRelationshipIDs(plan.Impact)
	if stored == nil || stored.EmergencyOverride == nil {
		return s.refusePlanExecution(ctx, actor, plan, "blocked_relationships_unconfirmed",
			app.AuthCodePreconditionFailed, map[string]any{
				"blocking_relationship_count": len(blocking),
				"blocking_relationship_ids":   expected,
			})
	}
	override := *stored.EmergencyOverride
	if override.PlanID != plan.ID || override.PlanFingerprint != plan.Fingerprint {
		return s.refusePlanExecution(ctx, actor, plan, "override_binding_drift",
			app.AuthCodePreconditionFailed, nil)
	}
	if !override.ApprovedBy.IsHuman() {
		return s.refusePlanExecution(ctx, actor, plan, "override_principal_invalid",
			app.AuthCodePreconditionFailed, nil)
	}
	if !now.Before(stored.ExpiresAt) {
		return s.refusePlanExecution(ctx, actor, plan, "override_expired",
			app.AuthCodeApprovalExpired, map[string]any{
				"override_expires_at": formatTimestamp(stored.ExpiresAt),
			})
	}
	if !domain.OverrideClearsExactly(override.ClearedRelationshipIDs, plan.Impact) {
		return s.refusePlanExecution(ctx, actor, plan, "override_scope_mismatch",
			app.AuthCodePreconditionFailed, map[string]any{
				"blocking_relationship_ids": expected,
			})
	}
	return nil
}

// recordOverrideConsumption appends the `plan.override_consumed` event inside the task-creation
// transaction, so the one-time use is committed with the binding it authorized.
func (s *Service) recordOverrideConsumption(ctx context.Context, repos persistence.Repositories,
	actor app.Actor, task domain.Task, storedApproval persistence.StoredApproval) error {
	if storedApproval.EmergencyOverride == nil {
		return nil
	}
	cleared := storedApproval.EmergencyOverride.ClearedRelationshipIDs
	detail := map[string]any{
		"plan_fingerprint":           task.PlanFingerprint,
		"approval_id":                storedApproval.ID,
		"cleared_relationship_ids":   cleared,
		"cleared_relationship_count": len(cleared),
		"override_expires_at":        formatTimestamp(storedApproval.ExpiresAt),
	}
	if task.PlanID != nil {
		detail["plan_id"] = *task.PlanID
	}
	return s.recordAudit(ctx, repos, actor, domain.AuditActionPlanOverrideUsed, task, nil, detail)
}

// renewExecutionStepUp records a fresh, fingerprint-bound MFA presentation for an already granted
// approval.
//
// It does not change the decision, the approval window or the plan: those still authorize the
// same work. It only restarts the short execution window, which is exactly what "re-verify MFA
// before execution" means for a deploy/admin operation. Every renewal is audited with its method
// and validity, so an operator can see how long an approval stayed executable and who kept it so.
func (s *Service) renewExecutionStepUp(ctx context.Context, actor app.Actor,
	storedPlan persistence.StoredPlan, plan domain.Plan, approval domain.Approval,
	now domain.Timestamp) (domain.Approval, error) {
	if storedPlan.SupersededBy != nil && *storedPlan.SupersededBy != "" {
		return domain.Approval{}, s.refusePlanExecution(ctx, actor, plan, "plan_superseded",
			app.AuthCodePlanNotExecutable, map[string]any{"superseded_by": *storedPlan.SupersededBy})
	}
	if plan.Status() != contract.PlanStatusApproved {
		return domain.Approval{}, s.refusePlanExecution(ctx, actor, plan, "plan_not_executable",
			app.AuthCodePlanNotExecutable, map[string]any{"plan_status": string(plan.Status())})
	}
	if storedPlan.TaskID != nil {
		return domain.Approval{}, s.refusePlanExecution(ctx, actor, plan, "plan_already_bound",
			app.AuthCodePlanNotExecutable, nil)
	}
	if !now.Before(storedPlan.ExpiresAt) || !now.Before(approval.ExpiresAt) {
		return domain.Approval{}, s.refusePlanExecution(ctx, actor, plan, "approval_window_closed",
			app.AuthCodeApprovalExpired, nil)
	}
	validUntil := now.Add(domain.StepUpWindow)
	approval.StepUp = &domain.StepUpEvidence{
		Method:      actor.StepUpMethod,
		SatisfiedAt: now,
		ValidUntil:  &validUntil,
	}
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if updateErr := repos.Plans().SetApprovalStatus(ctx, approval, contract.ApprovalStatusGranted, now); updateErr != nil {
			return updateErr
		}
		return s.recordPlanAudit(ctx, repos, actor, domain.AuditActionApprovalStepUp, plan, &approval.ID,
			map[string]any{
				"approval_id":         approval.ID,
				"plan_fingerprint":    plan.Fingerprint,
				"step_up_method":      string(actor.StepUpMethod),
				"step_up_at":          formatTimestamp(now),
				"step_up_valid_until": formatTimestamp(validUntil),
			})
	})
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	stored, err := s.store.Plans().GetApproval(ctx, approval.ID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	return approvalFromStorage(stored)
}
