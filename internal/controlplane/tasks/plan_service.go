package tasks

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Dry Run plans and approvals (Issue #25).
//
// The workflow is plan-first, matching the Task Engine's submission rule:
//
//	create (Dry Run, fingerprint, risk) -> [approval] -> submit -> task
//
// A plan is created `proposed`. Medium, high and critical plans need a human decision with fresh
// MFA; a low plan is approved by policy (`approval_not_required`). Only an approved, unexpired and
// unbound plan can become a task, and the task carries the same fingerprint.
//
// # Why the approval binds a fingerprint, not a plan id
//
// A plan id says which row a reviewer opened; the fingerprint says what they saw. The approval row
// stores the fingerprint it was granted for, the decision request may carry the client's expected
// fingerprint, and submission compares the caller's fingerprint with the stored plan. A changed
// target, parameter, operation, risk or impact snapshot therefore produces a different
// fingerprint and the old approval cannot be reused. The plan row is also content-immutable at the
// schema level, so the comparison cannot race a mutation.
//
// # Unknown outcomes
//
// ReconcileUnknown and GrantEmergencyOverride live in reconcile.go and override.go (#43). They are
// decisions with their own authorization, evidence and audit rules, so they are not folded into the
// approval decision.

const (
	// planSweepBatch bounds one expiry pass.
	planSweepBatch = 100
	// maxApprovalReason bounds the operator note stored on a decision and in audit.
	maxApprovalReason = 512
	// maxIdempotencyKey and minIdempotencyKey mirror the task submission bound.
	minIdempotencyKey = 8
	maxIdempotencyKey = 128
)

// CreatePlan runs a side-effect-free Dry Run and stores an immutable, fingerprinted plan.
func (s *Service) CreatePlan(ctx context.Context, actor app.Actor, input app.PlanInput) (app.IdempotentResult[domain.Plan], error) {
	if !actor.Can(domain.PermissionPlansCreate) {
		return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot create plans")
	}
	taskType, err := validatePlanTaskType(input.TaskType)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	key := strings.TrimSpace(input.IdempotencyKey)
	if key != "" && (len(key) < minIdempotencyKey || len(key) > maxIdempotencyKey) {
		return app.IdempotentResult[domain.Plan]{}, validationError("Idempotency-Key",
			"the idempotency key must be between 8 and 128 characters")
	}
	targets, err := validatePlanTargets(input.Targets)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	if !s.actorHasScopesFor(ctx, actor, targets) {
		return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the plan targets a resource outside the caller's scope")
	}
	if err := s.validateControlledPlanInputs(taskType, targets, input.Steps, input.Parameters); err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	if err := validatePackagePlanInput(taskType, targets, input.Steps, input.Parameters); err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	if err := s.validatePackagePlanResources(ctx, taskType, targets); err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	steps, operations, err := buildPlanSteps(input.Steps, input.Parameters)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	if err := s.validateControlledPlan(ctx, taskType, targets, steps); err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}

	now := s.Now()
	// The impact snapshot is frozen at Dry Run time. When the caller supplies a planner-owned
	// snapshot (Issue #24's package plan), it is content-bound as-is; otherwise the #41 Resource
	// Graph analysis is used. A nil analyzer or a target set with no graph seed records the
	// explicit empty snapshot rather than a guessed impact.
	impact, provenance, err := s.freezePlanImpact(ctx, actor, targets, input.Impact, now)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	visible, err := canViewPlan(ctx, s.store, actor, targets, impact)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	if !visible {
		return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodePermissionDenied, "the plan impact is outside the caller's scope")
	}
	assessment, err := domain.AssessRisk(operations, targets, impact)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, validationError("steps", err.Error())
	}
	window, err := domain.ApprovalWindow(assessment.Risk)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, validationError("risk", err.Error())
	}

	planID, err := s.newID()
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, fmt.Errorf("generate plan id: %w", err)
	}
	plan, err := domain.NewPlan(planID, taskType, contract.RiskLevelLow, "sha256:pending", actor.Principal, now)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, validationError("plan", err.Error())
	}
	plan.Risk = assessment.Risk
	plan.Targets = targets
	plan.TargetKey = domain.PlanTargetsDigest(targets)
	plan.Steps = steps
	plan.Impact = impact
	plan.ImpactProvenance = provenance
	plan.RequiresApproval = assessment.RequiresApproval
	plan.DryRunOnly = false
	plan.ExpiresAt = now.Add(window.Duration())
	if err := plan.Validate(MaxTaskSteps); err != nil {
		return app.IdempotentResult[domain.Plan]{}, validationError("plan", err.Error())
	}
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, validationError("plan", err.Error())
	}
	plan.Fingerprint = fingerprint

	// A retried create with the same caller key must return the original plan, not a second one.
	// The fingerprint check is what makes a reused key with different content a conflict rather
	// than a silent "replay" of work the caller did not ask for.
	if key != "" {
		existing, findErr := s.store.Plans().FindPlanByIdempotencyKey(ctx, actor.Principal.Kind, actor.Principal.ID, key)
		switch {
		case findErr == nil:
			if existing.Fingerprint != plan.Fingerprint {
				return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodeIdempotencyConflict,
					"the idempotency key was already used for a different plan")
			}
			value, mapErr := planFromStorage(existing)
			if mapErr != nil {
				return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(mapErr)
			}
			return app.IdempotentResult[domain.Plan]{Value: value, Replayed: true}, nil
		case !errors.Is(findErr, persistence.ErrNotFound):
			return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(findErr)
		}
	}

	var approval *domain.Approval
	if assessment.RequiresApproval {
		approvalID, idErr := s.newID()
		if idErr != nil {
			return app.IdempotentResult[domain.Plan]{}, fmt.Errorf("generate approval id: %w", idErr)
		}
		approval, err = domain.NewApproval(approvalID, plan, actor.Principal, now)
		if err != nil {
			return app.IdempotentResult[domain.Plan]{}, validationError("approval", err.Error())
		}
		plan.ApprovalID = &approval.ID
	} else {
		if err := plan.ApplyTrigger("approval_not_required", now); err != nil {
			return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(err)
		}
	}

	var supersededIDs []domain.PlanID
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if createErr := repos.Plans().CreatePlan(ctx, *plan, key); createErr != nil {
			return createErr
		}
		// A newer plan for the same task type and target set is a new version. The previous
		// unbound plan is invalidated in this transaction, never left executable beside it.
		var supersedeErr error
		supersededIDs, supersedeErr = repos.Plans().SupersedePlans(ctx, plan.TaskType,
			plan.TargetKey, plan.ID, now)
		if supersedeErr != nil {
			return supersedeErr
		}
		if approval != nil {
			if createErr := repos.Plans().CreateApproval(ctx, *approval); createErr != nil {
				return createErr
			}
		}
		detail := map[string]any{
			"status":                     string(plan.Status()),
			"requires_approval":          plan.RequiresApproval,
			"operation_class":            string(assessment.OperationClass),
			"risk_reasons":               riskReasonStrings(assessment.Reasons),
			"operations":                 planOperationNames(plan.Steps),
			"step_count":                 len(plan.Steps),
			"target_count":               len(plan.Targets),
			"impact_source":              string(plan.ImpactProvenance.Source),
			"impact_graph_version":       plan.ImpactProvenance.GraphVersion,
			"impact_captured_at":         formatTimestamp(plan.Impact.CapturedAt),
			"impact_direct_count":        len(plan.Impact.DirectlyChanged),
			"impact_indirect_count":      len(plan.Impact.IndirectlyAffected),
			"impact_blocked_count":       len(plan.Impact.BlockedRelationships),
			"impact_depth_limit_reached": plan.Impact.DepthLimitReached,
			"impact_seed_count":          len(plan.ImpactProvenance.Seeds),
			"target_key":                 plan.TargetKey,
			"superseded_plan_ids":        planIDStrings(supersededIDs),
		}
		if packageDetail := packagePlanAuditDetail(input); packageDetail != nil {
			detail["package_upgrade"] = packageDetail
		}
		if approval != nil {
			detail["approval_id"] = approval.ID
			detail["approval_expires_at"] = formatTimestamp(approval.ExpiresAt)
		}
		if auditErr := s.recordPlanAudit(ctx, repos, actor, domain.AuditActionPlanCreated, *plan, plan.ApprovalID, detail); auditErr != nil {
			return auditErr
		}
		for _, supersededID := range supersededIDs {
			stored, err := repos.Plans().GetPlan(ctx, supersededID)
			if err != nil {
				return err
			}
			previous, err := planFromStorage(stored)
			if err != nil {
				return err
			}
			if err := s.revokeChangedApproval(ctx, repos, actor, previous, "plan_superseded", now); err != nil {
				return err
			}
			if auditErr := s.recordPlanSuperseded(ctx, repos, actor, supersededID, *plan, now); auditErr != nil {
				return auditErr
			}
		}
		if approval != nil {
			return s.recordPlanAudit(ctx, repos, actor, domain.AuditActionApprovalRequested, *plan, &approval.ID, map[string]any{
				"approval_id":         approval.ID,
				"approval_expires_at": formatTimestamp(approval.ExpiresAt),
			})
		}
		return nil
	})
	if err != nil {
		if key != "" && errors.Is(err, persistence.ErrConflict) {
			existing, findErr := s.store.Plans().FindPlanByIdempotencyKey(ctx, actor.Principal.Kind, actor.Principal.ID, key)
			if findErr == nil {
				if existing.Fingerprint != plan.Fingerprint {
					return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodeIdempotencyConflict,
						"the idempotency key was already used for a different plan")
				}
				value, mapErr := planFromStorage(existing)
				if mapErr != nil {
					return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(mapErr)
				}
				return app.IdempotentResult[domain.Plan]{Value: value, Replayed: true}, nil
			}
		}
		return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(err)
	}
	stored, err := s.store.Plans().GetPlan(ctx, plan.ID)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(err)
	}
	value, err := planFromStorage(stored)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, mapPlanStoreError(err)
	}
	return app.IdempotentResult[domain.Plan]{Value: value}, nil
}

// GetPlan returns one plan after per-plan scope authorization.
func (s *Service) GetPlan(ctx context.Context, actor app.Actor, id domain.PlanID) (domain.Plan, error) {
	if !actor.Can(domain.PermissionPlansRead) {
		return domain.Plan{}, app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot read plans")
	}
	if strings.TrimSpace(id) == "" {
		return domain.Plan{}, validationError("plan_id", "a plan id is required")
	}
	stored, err := s.store.Plans().GetPlan(ctx, id)
	if err != nil {
		return domain.Plan{}, mapPlanStoreError(err)
	}
	plan, err := planFromStorage(stored)
	if err != nil {
		return domain.Plan{}, mapPlanStoreError(err)
	}
	visible, err := canViewPlan(ctx, s.store, actor, plan.Targets, plan.Impact)
	if err != nil {
		return domain.Plan{}, err
	}
	if !visible {
		return domain.Plan{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the plan targets a resource outside the caller's scope")
	}
	return plan, nil
}

// DecideApproval records one approve/reject decision.
//
// The decision is bound to the plan fingerprint; the approver needs plans.approve, a human
// principal, scope over every target and fresh MFA evidence. A self-approval is allowed only when
// the requester also holds plans.approve (the Owner/Admin presets) and is recorded in audit.
func (s *Service) DecideApproval(ctx context.Context, actor app.Actor, planID domain.PlanID, decision domain.DecisionRequest) (domain.Approval, error) {
	if !actor.Can(domain.PermissionPlansApprove) {
		return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot approve plans")
	}
	if !actor.Principal.IsHuman() {
		return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"only a human principal may approve a plan")
	}
	now := s.Now()
	if err := requireFreshStepUp(actor, now); err != nil {
		return domain.Approval{}, err
	}
	reason := strings.TrimSpace(decision.Reason)
	if len(reason) > maxApprovalReason {
		return domain.Approval{}, validationError("reason", "the decision reason must be at most 512 characters")
	}
	if strings.TrimSpace(planID) == "" {
		return domain.Approval{}, validationError("plan_id", "a plan id is required")
	}

	storedPlan, err := s.store.Plans().GetPlan(ctx, planID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	visible, err := canViewPlan(ctx, s.store, actor, storedPlan.Targets, storedPlan.Impact)
	if err != nil {
		return domain.Approval{}, err
	}
	if !visible {
		return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the plan targets a resource outside the caller's scope")
	}
	if storedPlan.ApprovalID == nil {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeNotFound,
			"the plan has no pending approval")
	}
	storedApproval, err := s.store.Plans().GetApproval(ctx, *storedPlan.ApprovalID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	plan, err := planFromStorage(storedPlan)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	approval, err := approvalFromStorage(storedApproval)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}

	// The approval row's fingerprint and the plan row's fingerprint must agree. A mismatch means
	// the decision would authorize different content than the reviewer saw.
	if storedApproval.PlanFingerprint != plan.Fingerprint {
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "plan_fingerprint_mismatch")
		return domain.Approval{}, app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
			"the approval is bound to a different plan fingerprint")
	}
	if decision.ExpectedFingerprint != "" && decision.ExpectedFingerprint != plan.Fingerprint {
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "plan_fingerprint_mismatch")
		return domain.Approval{}, app.NewAuthError(app.AuthCodePlanFingerprintMismatch,
			"the client expected a different plan fingerprint")
	}

	if storedApproval.Status == contract.ApprovalStatusGranted || storedApproval.Status == contract.ApprovalStatusRejected {
		if approval.DecidedBy == nil || approval.DecidedBy.ID == "" ||
			approval.DecidedBy.Kind != actor.Principal.Kind || approval.DecidedBy.ID != actor.Principal.ID {
			s.recordFailedDecision(ctx, actor, plan, &approval.ID, "different_decider")
			return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied,
				"only the original decider may repeat a decision")
		}
	}
	// Supersession also revokes a grant. Preserve the execution refusal and
	// its audit reason when a reviewer tries to renew the old version.
	if decision.Approve && storedPlan.SupersededBy != nil && *storedPlan.SupersededBy != "" {
		return domain.Approval{}, s.refusePlanExecution(ctx, actor, plan, "plan_superseded",
			app.AuthCodePlanNotExecutable, map[string]any{"superseded_by": *storedPlan.SupersededBy})
	}

	switch storedApproval.Status {
	case contract.ApprovalStatusGranted:
		if decision.Approve {
			// Re-approving a granted plan is how a deploy/admin execution re-verifies MFA
			// without rewriting the decision: the request already proved a fresh factor, so it
			// renews the fingerprint-bound step-up evidence and audits `approval.step_up`.
			if !domain.RequiresExecutionStepUp(plan.Risk) {
				return approval, nil
			}
			return s.renewExecutionStepUp(ctx, actor, storedPlan, plan, approval, now)
		}
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "already_approved")
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the plan was already approved")
	case contract.ApprovalStatusRejected:
		if !decision.Approve {
			return approval, nil
		}
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "already_rejected")
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the plan was already rejected")
	case contract.ApprovalStatusExpired:
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "approval_expired")
		return domain.Approval{}, app.NewAuthError(app.AuthCodeApprovalExpired, "the approval window has closed")
	case contract.ApprovalStatusRevoked:
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "approval_revoked")
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the approval was revoked")
	case contract.ApprovalStatusPending:
	default:
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "undecidable_approval_state")
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the approval is not in a decidable state")
	}
	if !now.Before(storedApproval.ExpiresAt) {
		if expireErr := s.expireApproval(ctx, storedPlan, storedApproval, now); expireErr != nil &&
			!errors.Is(expireErr, persistence.ErrConflict) {
			return domain.Approval{}, mapPlanStoreError(expireErr)
		}
		return domain.Approval{}, app.NewAuthError(app.AuthCodeApprovalExpired, "the approval window has closed")
	}
	if plan.Status() != contract.PlanStatusProposed {
		s.recordFailedDecision(ctx, actor, plan, &approval.ID, "plan_not_awaiting_decision")
		return domain.Approval{}, app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the plan is not awaiting an approval decision")
	}

	decision.At = now
	decision.Reason = reason
	decision.StepUpMethod = actor.StepUpMethod
	decision.StepUpAt = actor.StepUpAt
	if err := approval.Decide(decision, &plan, actor.Principal); err != nil {
		switch {
		case errors.Is(err, domain.ErrPlanFingerprintMismatch):
			return domain.Approval{}, app.NewAuthError(app.AuthCodePlanFingerprintMismatch, err.Error())
		case errors.Is(err, domain.ErrApprovalWindowClosed):
			return domain.Approval{}, app.NewAuthError(app.AuthCodeApprovalExpired, err.Error())
		case errors.Is(err, domain.ErrApprovalStepUpRequired):
			return domain.Approval{}, app.NewAuthError(app.AuthCodeStepUpRequired, err.Error())
		default:
			s.recordFailedDecision(ctx, actor, plan, &approval.ID, "decision_rejected")
			return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected, err.Error())
		}
	}

	trigger := "approval_rejected"
	action := domain.AuditActionApprovalRejected
	if decision.Approve {
		trigger = "approval_granted"
		action = domain.AuditActionApprovalGranted
	}
	if err := plan.ApplyTrigger(trigger, now); err != nil {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected, err.Error())
	}

	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		writeAt := s.Now()
		if err := requireFreshStepUp(actor, writeAt); err != nil {
			return err
		}
		if !writeAt.Before(approval.ExpiresAt) || !writeAt.Before(plan.ExpiresAt) {
			return app.NewAuthError(app.AuthCodeApprovalExpired, "the approval window has closed")
		}
		if updateErr := repos.Plans().SetApprovalStatus(ctx, approval, contract.ApprovalStatusPending, now); updateErr != nil {
			return updateErr
		}
		if updateErr := repos.Plans().SetPlanStatus(ctx, planID, storedPlan.Status, plan.Status()); updateErr != nil {
			return updateErr
		}
		if advanceErr := s.advanceTaskForApproval(ctx, repos, planID, decision.Approve, now); advanceErr != nil {
			return advanceErr
		}
		detail := map[string]any{
			"approval_id":     approval.ID,
			"decision":        map[bool]string{true: "approve", false: "reject"}[decision.Approve],
			"self_approved":   approval.SelfApproved,
			"step_up_method":  string(actor.StepUpMethod),
			"step_up_at":      formatTimestamp(actor.StepUpAt),
			"decision_reason": approval.DecisionReason,
			"approval_status": string(approval.Status()),
			"plan_status":     string(plan.Status()),
		}
		return s.recordPlanAudit(ctx, repos, actor, action, plan, &approval.ID, detail)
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

// RevokeApproval withdraws a granted approval before the plan is bound to an execution.
//
// The contract has no separate revocation endpoint, so this is the service operation an adapter
// or a permission-revocation hook calls. A bound plan must be cancelled through the task surface:
// revoking the approval after an Agent may already hold the task would leave two authorities
// disagreeing about whether the work is authorized.
func (s *Service) RevokeApproval(ctx context.Context, actor app.Actor, planID domain.PlanID, reason string) (domain.Approval, error) {
	if !actor.Can(domain.PermissionPlansApprove) {
		return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied, "the account cannot revoke approvals")
	}
	if !actor.Principal.IsHuman() {
		return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied, "only a human principal may revoke an approval")
	}
	reason = strings.TrimSpace(reason)
	if reason == "" || len(reason) > maxApprovalReason {
		return domain.Approval{}, validationError("reason", "a revocation reason of 1-512 characters is required")
	}
	now := s.Now()
	storedPlan, err := s.store.Plans().GetPlan(ctx, planID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	visible, err := canViewPlan(ctx, s.store, actor, storedPlan.Targets, storedPlan.Impact)
	if err != nil {
		return domain.Approval{}, err
	}
	if !visible {
		return domain.Approval{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the plan targets a resource outside the caller's scope")
	}
	if storedPlan.TaskID != nil {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"the plan is already bound to a task; cancel the task instead")
	}
	if storedPlan.ApprovalID == nil {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeNotFound, "the plan has no approval to revoke")
	}
	storedApproval, err := s.store.Plans().GetApproval(ctx, *storedPlan.ApprovalID)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	if storedApproval.Status != contract.ApprovalStatusGranted {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected,
			"only a granted approval can be revoked; reject a pending one instead")
	}
	plan, err := planFromStorage(storedPlan)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	approval, err := approvalFromStorage(storedApproval)
	if err != nil {
		return domain.Approval{}, mapPlanStoreError(err)
	}
	if err := approval.ApplyTrigger("permission_revoked", now); err != nil {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected, err.Error())
	}
	if err := plan.ApplyTrigger("permission_revoked", now); err != nil {
		return domain.Approval{}, app.NewAuthError(app.AuthCodeStateTransitionRejected, err.Error())
	}
	err = s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if updateErr := repos.Plans().SetApprovalStatus(ctx, approval, contract.ApprovalStatusGranted, now); updateErr != nil {
			return updateErr
		}
		if updateErr := repos.Plans().SetPlanStatus(ctx, planID, storedPlan.Status, plan.Status()); updateErr != nil {
			return updateErr
		}
		detail := map[string]any{
			"approval_id":     approval.ID,
			"reason":          reason,
			"approval_status": string(approval.Status()),
			"plan_status":     string(plan.Status()),
		}
		if auditErr := s.recordPlanAudit(ctx, repos, actor, domain.AuditActionApprovalRevoked, plan, &approval.ID, detail); auditErr != nil {
			return auditErr
		}
		return s.recordPlanAudit(ctx, repos, actor, domain.AuditActionPlanInvalidated, plan, &approval.ID, map[string]any{
			"reason":      reason,
			"plan_status": string(plan.Status()),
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

// ExpireDuePlans expires pending approvals and unbound plans whose window closed.
//
// It is called by the same sweeper that expires leases and task TTLs. Every write is a
// compare-and-set, so two overlapping sweeps cannot expire a row twice; the loser's conflict is
// ignored because the row is already in the intended terminal state.
func (s *Service) ExpireDuePlans(ctx context.Context, now domain.Timestamp) (int, error) {
	expired := 0
	problems := make([]error, 0, 2)

	approvals, err := s.store.Plans().DueApprovals(ctx, now, planSweepBatch)
	if err != nil {
		problems = append(problems, fmt.Errorf("list due approvals: %w", err))
	} else {
		for _, storedApproval := range approvals {
			storedPlan, err := s.store.Plans().GetPlan(ctx, storedApproval.PlanID)
			if err != nil {
				if errors.Is(err, persistence.ErrNotFound) {
					continue
				}
				problems = append(problems, fmt.Errorf("load plan %s: %w", storedApproval.PlanID, err))
				continue
			}
			if err := s.expireApproval(ctx, storedPlan, storedApproval, now); err != nil {
				if errors.Is(err, persistence.ErrConflict) {
					continue
				}
				problems = append(problems, fmt.Errorf("expire approval %s: %w", storedApproval.ID, err))
				continue
			}
			expired++
		}
	}

	plans, err := s.store.Plans().DuePlans(ctx, now, planSweepBatch)
	if err != nil {
		problems = append(problems, fmt.Errorf("list due plans: %w", err))
	} else {
		for _, storedPlan := range plans {
			// A bound plan is represented by its task from that point on; the task TTL sweep owns
			// the deadline so the two sweeps cannot move the same work twice.
			if storedPlan.TaskID != nil {
				continue
			}
			if err := s.expirePlan(ctx, storedPlan, now); err != nil {
				if errors.Is(err, persistence.ErrConflict) {
					continue
				}
				problems = append(problems, fmt.Errorf("expire plan %s: %w", storedPlan.ID, err))
				continue
			}
			expired++
		}
	}
	return expired, errors.Join(problems...)
}

// expireApproval moves one pending approval and its proposed plan to expired.
func (s *Service) expireApproval(ctx context.Context, storedPlan persistence.StoredPlan, storedApproval persistence.StoredApproval, now domain.Timestamp) error {
	if storedApproval.Status != contract.ApprovalStatusPending {
		return nil
	}
	plan, err := planFromStorage(storedPlan)
	if err != nil {
		return err
	}
	approval, err := approvalFromStorage(storedApproval)
	if err != nil {
		return err
	}
	if err := approval.ApplyTrigger("approval_expired", now); err != nil {
		return err
	}
	planExpired := false
	if plan.Status() == contract.PlanStatusProposed {
		if err := plan.ApplyTrigger("approval_expired", now); err != nil {
			return err
		}
		planExpired = true
	}
	system := planSystemActor()
	return s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if updateErr := repos.Plans().SetApprovalStatus(ctx, approval, contract.ApprovalStatusPending, now); updateErr != nil {
			return updateErr
		}
		if planExpired {
			if updateErr := repos.Plans().SetPlanStatus(ctx, plan.ID, storedPlan.Status, plan.Status()); updateErr != nil {
				return updateErr
			}
		}
		if auditErr := s.recordPlanAudit(ctx, repos, system, domain.AuditActionApprovalExpired, plan, &approval.ID,
			map[string]any{"approval_status": string(approval.Status())}); auditErr != nil {
			return auditErr
		}
		if planExpired {
			return s.recordPlanAudit(ctx, repos, system, domain.AuditActionPlanExpired, plan, &approval.ID,
				map[string]any{"plan_status": string(plan.Status())})
		}
		return nil
	})
}

// expirePlan moves one unbound proposed/approved plan to expired.
func (s *Service) expirePlan(ctx context.Context, storedPlan persistence.StoredPlan, now domain.Timestamp) error {
	plan, err := planFromStorage(storedPlan)
	if err != nil {
		return err
	}
	switch plan.Status() {
	case contract.PlanStatusProposed, contract.PlanStatusApproved:
	default:
		return nil
	}
	if err := plan.ApplyTrigger("approval_expired", now); err != nil {
		return err
	}
	system := planSystemActor()
	return s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if updateErr := repos.Plans().SetPlanStatus(ctx, plan.ID, storedPlan.Status, plan.Status()); updateErr != nil {
			return updateErr
		}
		return s.recordPlanAudit(ctx, repos, system, domain.AuditActionPlanExpired, plan, plan.ApprovalID,
			map[string]any{"plan_status": string(plan.Status())})
	})
}

// advanceTaskForApproval drives a task that reached the plan-first flow's awaiting state.
//
// The plan-first route creates the task only after approval, so this is normally a no-op. It
// exists because the contract supports a task-first flow (#43) and an approval must never leave a
// task waiting when the decision is already recorded.
func (s *Service) advanceTaskForApproval(ctx context.Context, repos persistence.Repositories, planID domain.PlanID, approve bool, now domain.Timestamp) error {
	task, err := repos.Tasks().FindTaskByPlan(ctx, planID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return nil
		}
		return err
	}
	if task.Status() != contract.TaskStatusAwaitingApproval {
		return nil
	}
	trigger := "approval_rejected"
	if approve {
		trigger = "approval_granted"
	}
	previous := task.Status()
	if err := task.ApplyTrigger(trigger, now); err != nil {
		return err
	}
	if err := repos.Tasks().SetTaskState(ctx, task, previous); err != nil {
		return err
	}
	return s.recordTransition(ctx, repos, &task, previous, trigger, "approval_decision")
}

// recordPlanAudit appends one successful plan/approval audit event inside the caller's transaction.
func (s *Service) recordPlanAudit(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, plan domain.Plan, approvalID *domain.ApprovalID, detail map[string]any) error {
	return s.recordPlanAuditOutcome(ctx, repos, actor, action, contract.AuditOutcomeSuccess, plan, approvalID, detail)
}

// recordPlanAuditOutcome appends one plan/approval audit event with an explicit outcome.
func (s *Service) recordPlanAuditOutcome(ctx context.Context, repos persistence.Repositories, actor app.Actor, action string, outcome contract.AuditOutcome, plan domain.Plan, approvalID *domain.ApprovalID, detail map[string]any) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate plan audit id: %w", err)
	}
	now := s.Now()
	auditActor := domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	payload := map[string]any{
		"plan_id":           plan.ID,
		"plan_status":       string(plan.Status()),
		"risk":              string(plan.Risk),
		"plan_fingerprint":  plan.Fingerprint,
		"requires_approval": plan.RequiresApproval,
	}
	for key, value := range detail {
		payload[key] = value
	}
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      action,
		Outcome:     outcome,
		Actor:       auditActor,
		Target:      append([]domain.ResourceScope(nil), plan.Targets...),
		PlanID:      &plan.ID,
		RequestID:   actor.RequestID,
		Transport:   transportOrInternal(actor.Transport),
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: payload,
	}
	if plan.TaskID != nil {
		event.TaskID = plan.TaskID
	}
	if approvalID != nil {
		value := *approvalID
		event.Detail["approval_id"] = value
	}
	_, err = s.auditTx.RecordTx(ctx, repos, event)
	return err
}

// recordPlanSuperseded appends one plan.superseded event for the older plan version.
func (s *Service) recordPlanSuperseded(ctx context.Context, repos persistence.Repositories, actor app.Actor,
	oldPlanID domain.PlanID, newPlan domain.Plan, now domain.Timestamp) error {
	eventID, err := s.newID()
	if err != nil {
		return fmt.Errorf("generate supersession audit id: %w", err)
	}
	auditActor := domain.AuditActor{
		Principal:     actor.Principal,
		PrincipalKind: actor.Principal.Kind,
		OwningUserID:  actor.OwningUserID,
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent {
		agentID := actor.Principal.ID
		auditActor.AgentID = &agentID
	}
	old := oldPlanID
	event := domain.AuditEvent{
		ID:          eventID,
		OccurredAt:  now,
		RecordedAt:  now,
		Action:      domain.AuditActionPlanSuperseded,
		Outcome:     contract.AuditOutcomeSuccess,
		Actor:       auditActor,
		Target:      append([]domain.ResourceScope(nil), newPlan.Targets...),
		PlanID:      &old,
		RequestID:   actor.RequestID,
		Transport:   transportOrInternal(actor.Transport),
		Sensitivity: contract.SensitivitySensitive,
		Redaction: domain.RedactionRecord{
			Profile:            contract.RedactionProfileStandard,
			RulesApplied:       []contract.RedactionRule{},
			RedactedFields:     []string{},
			RedactedFieldCount: 0,
		},
		Detail: map[string]any{
			"superseded_by":        newPlan.ID,
			"new_plan_fingerprint": newPlan.Fingerprint,
			"task_type":            newPlan.TaskType,
			"target_key":           newPlan.TargetKey,
		},
	}
	_, err = s.auditTx.RecordTx(ctx, repos, event)
	return err
}

// planIDStrings renders plan identifiers for an audit detail array.
func planIDStrings(ids []domain.PlanID) []string {
	return append([]string(nil), ids...)
}

// recordFailedDecision records a refused decision attempt. It is best-effort: the refusal is
// returned even if the audit write fails, because turning a denial into a 500 would tell the
// caller less and would not make the attempt safer. The failure is logged instead.
func (s *Service) recordFailedDecision(ctx context.Context, actor app.Actor, plan domain.Plan, approvalID *domain.ApprovalID, reason string) {
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		return s.recordPlanAuditOutcome(ctx, repos, actor, domain.AuditActionApprovalFailed,
			contract.AuditOutcomeDenied, plan, approvalID, map[string]any{
				"reason_code": reason,
			})
	})
	if err != nil {
		s.logger.Warn("approval failure audit failed", "reason", reason, "error", err.Error())
	}
}

// planFromStorage maps a stored projection onto the domain plan.
func planFromStorage(stored persistence.StoredPlan) (domain.Plan, error) {
	plan, err := domain.HydratePlan(stored.ID, stored.Status, stored.TaskType, stored.Risk, stored.Fingerprint)
	if err != nil {
		return domain.Plan{}, err
	}
	plan.Targets = stored.Targets
	plan.RequiresApproval = stored.RequiresApproval
	plan.DryRunOnly = stored.DryRunOnly
	plan.CreatedBy = stored.CreatedBy
	plan.CreatedAt = stored.CreatedAt
	plan.ExpiresAt = stored.ExpiresAt
	plan.ApprovalID = stored.ApprovalID
	plan.TaskID = stored.TaskID
	plan.TargetKey = stored.TargetKey
	plan.SupersededBy = stored.SupersededBy
	plan.SupersededAt = stored.SupersededAt
	plan.Impact = stored.Impact
	plan.ImpactProvenance = stored.ImpactProvenance
	steps := make([]domain.PlanStep, 0, len(stored.Steps))
	for _, step := range stored.Steps {
		steps = append(steps, domain.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      step.DependsOn,
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
			ParameterNames: step.Parameters,
			Reversible:     step.Reversible,
		})
	}
	plan.Steps = steps
	return *plan, nil
}

// approvalFromStorage maps a stored projection onto the domain approval.
func approvalFromStorage(stored persistence.StoredApproval) (domain.Approval, error) {
	approval, err := domain.HydrateApproval(stored.ID, stored.Status, stored.PlanID, stored.PlanFingerprint)
	if err != nil {
		return domain.Approval{}, err
	}
	approval.Risk = stored.Risk
	approval.RequestedBy = stored.RequestedBy
	approval.RequestedAt = stored.RequestedAt
	approval.ExpiresAt = stored.ExpiresAt
	approval.DecidedBy = stored.DecidedBy
	approval.DecidedAt = stored.DecidedAt
	approval.DecisionReason = stored.DecisionReason
	approval.SelfApproved = stored.SelfApproved
	approval.EmergencyOverride = stored.EmergencyOverride
	if stored.StepUp != nil {
		stepUp := *stored.StepUp
		validUntil := stepUp.SatisfiedAt.Add(domain.StepUpWindow)
		stepUp.ValidUntil = &validUntil
		approval.StepUp = &stepUp
	}
	return *approval, nil
}

// validatePlanImpact validates a caller-supplied frozen impact snapshot.
//
// The contract bounds are enforced here because the snapshot is part of the approval binding:
// an oversized or malformed snapshot would either be rejected by the storage layer after a plan
// id was allocated, or worse, be fingerprinted as content no contract could represent.
func validatePlanImpact(input domain.ImpactSnapshot, now domain.Timestamp) (domain.ImpactSnapshot, error) {
	if len(input.DirectlyChanged) > 2000 {
		return domain.ImpactSnapshot{}, validationError("impact.directly_changed",
			"the directly changed list exceeds the contract limit of 2000")
	}
	if len(input.IndirectlyAffected) > 5000 {
		return domain.ImpactSnapshot{}, validationError("impact.indirectly_affected",
			"the indirectly affected list exceeds the contract limit of 5000")
	}
	if len(input.BlockedRelationships) > 500 {
		return domain.ImpactSnapshot{}, validationError("impact.blocked_relationships",
			"the blocked relationship list exceeds the contract limit of 500")
	}
	impact := domain.ImpactSnapshot{
		CapturedAt:           input.CapturedAt,
		DirectlyChanged:      append([]domain.ImpactedResource{}, input.DirectlyChanged...),
		IndirectlyAffected:   append([]domain.ImpactedResource{}, input.IndirectlyAffected...),
		DepthLimitReached:    input.DepthLimitReached,
		BlockedRelationships: append([]domain.ResourceRelationship{}, input.BlockedRelationships...),
	}
	if impact.CapturedAt.IsZero() {
		impact.CapturedAt = now
	}
	for index, resource := range impact.DirectlyChanged {
		if err := validateImpactedResource(resource); err != nil {
			return domain.ImpactSnapshot{}, validationError(fmt.Sprintf("impact.directly_changed[%d]", index), err.Error())
		}
	}
	for index, resource := range impact.IndirectlyAffected {
		if err := validateImpactedResource(resource); err != nil {
			return domain.ImpactSnapshot{}, validationError(fmt.Sprintf("impact.indirectly_affected[%d]", index), err.Error())
		}
	}
	return impact, nil
}

// validateImpactedResource checks one snapshot entry.
func validateImpactedResource(resource domain.ImpactedResource) error {
	if strings.TrimSpace(resource.ResourceID) == "" {
		return fmt.Errorf("a resource id is required")
	}
	if _, err := contract.ParseResourceKind(string(resource.Kind)); err != nil {
		return err
	}
	if _, err := contract.ParseImpactConfidence(string(resource.Confidence)); err != nil {
		return err
	}
	if len(resource.Path) > 10 {
		return fmt.Errorf("the impact path exceeds the contract limit of 10")
	}
	for _, step := range resource.Path {
		if strings.TrimSpace(step) == "" {
			return fmt.Errorf("an impact path entry is empty")
		}
	}
	return nil
}

// validateControlledPlanInputs validates the raw parameter values before they are hashed away.
//
// A plan is approved by fingerprint, and the fingerprint contains only the parameter hash. If the
// service checked the parameter *name* and not its value, a caller could approve a plan whose
// hash names one resource while the target list names another. The value must therefore equal the
// target at the same position, and the catalogue schema must accept it.
func (s *Service) validateControlledPlanInputs(taskType string, targets []domain.ResourceScope, steps []app.PlanStepInput, defaults map[string]any) error {
	controlledTask := domain.IsControlledOperation(taskType)
	controlledStep := false
	for _, step := range steps {
		if domain.IsControlledOperation(step.Operation) {
			controlledStep = true
			break
		}
	}
	if !controlledTask && !controlledStep {
		return nil
	}
	if !controlledTask {
		return validationError("task_type", "a controlled step requires a controlled plan task type")
	}
	if len(steps) == 0 {
		return nil
	}
	nodeTargets := 0
	resourceTargets := make([]domain.ResourceScope, 0, len(steps))
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			nodeTargets++
		case contract.ScopeTypeResource:
			resourceTargets = append(resourceTargets, target)
		case contract.ScopeTypeNodeGroup, contract.ScopeTypeInstance:
			return validationError("targets", "a controlled plan must name one concrete node")
		default:
			return validationError("targets", "a controlled plan contains an undeclared target scope")
		}
	}
	if nodeTargets != 1 || len(resourceTargets) != len(steps) {
		return validationError("steps", "a controlled plan needs one node and one resource target per step")
	}
	for index, step := range steps {
		field := fmt.Sprintf("steps[%d].parameters", index)
		if step.Operation != taskType {
			return validationError(field, "every controlled step must use the plan task type")
		}
		parameters := domain.MergeParameters(defaults, step.Parameters)
		if err := domain.ValidateOperationParameters(taskType, parameters); err != nil {
			return validationError(field, err.Error())
		}
		raw, _ := parameters[domain.OperationParameterResourceID]
		value, ok := raw.(string)
		if !ok {
			return validationError(field+".resource_id", "the resource binding must be a string")
		}
		if value != resourceTargets[index].ID {
			return validationError(field+".resource_id",
				"the resource binding does not match the target at the same position")
		}
	}
	return nil
}

// validateControlledPlan applies the Issue #21 catalogue to a plan that names a controlled
// validateControlledPlan applies the Issue #21 catalogue to a plan that names a controlled
// operation. A generic plan (package.update, a future #26 operation) is untouched.
//
// The shape check is storage-free; the target check resolves every resource to its node and kind
// so a malformed REST plan is refused at creation instead of failing only when an Agent claims it.
func (s *Service) validateControlledPlan(ctx context.Context, taskType string, targets []domain.ResourceScope, steps []domain.PlanStep) error {
	if !domain.IsControlledOperation(taskType) {
		// A plan that mixes a controlled step into an uncontrolled task type is caught by the
		// shape helper even when the task type itself is not in the catalogue.
		if err := domain.ValidateControlledPlanShape(taskType, targets, steps); err != nil {
			return validationError("steps", err.Error())
		}
		return nil
	}
	if err := domain.ValidateControlledPlanShape(taskType, targets, steps); err != nil {
		return validationError("steps", err.Error())
	}
	operation, _ := domain.ControlledOperationFor(taskType)
	var nodeID domain.NodeID
	resourceTargets := make([]domain.ResourceScope, 0, len(steps))
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			nodeID = target.ID
		case contract.ScopeTypeResource:
			resourceTargets = append(resourceTargets, target)
		default:
			return validationError("targets", "a controlled plan contains an undeclared target scope")
		}
	}
	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return mapPlanStoreError(err)
	}
	switch node.Status() {
	case contract.NodeStatusActive, contract.NodeStatusDegraded, contract.NodeStatusUnreachable:
	case contract.NodeStatusPending:
		return app.NewAuthError(app.AuthCodePlanNotExecutable, "the controlled-plan node has not enrolled an Agent")
	default:
		return app.NewAuthError(app.AuthCodePlanNotExecutable, "the controlled-plan node is not plannable")
	}
	for _, target := range resourceTargets {
		resource, err := s.store.Telemetry().GetResource(ctx, target.ID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return app.NewAuthError(app.AuthCodeNotFound, "a controlled-plan target was not observed")
			}
			return mapPlanStoreError(err)
		}
		if resource.Kind != operation.TargetKind {
			return validationError("targets", fmt.Sprintf("%s targets a %s resource, not a %s",
				operation.Name, resource.Kind, operation.TargetKind))
		}
		if resource.NodeID == nil || *resource.NodeID != nodeID {
			return validationError("targets", "a controlled-plan target belongs to a different node")
		}
		if reason := domain.ControlledTargetBlockReason(resource); reason != "" {
			code := app.AuthCodePermissionDenied
			if reason == "compose_service_not_managed" {
				code = app.AuthCodePlanNotExecutable
			}
			return app.NewAuthError(code, "a controlled-plan target is blocked by policy: "+reason)
		}
	}
	return nil
}

// validatePlanTaskType applies the contract bound and rejects an empty type.
func validatePlanTaskType(raw string) (string, error) {
	taskType := strings.TrimSpace(raw)
	if taskType == "" {
		return "", validationError("task_type", "a task type is required")
	}
	if len(taskType) > 128 {
		return "", validationError("task_type", "the task type must be at most 128 characters")
	}
	return taskType, nil
}

// validatePlanTargets validates and de-duplicates the target set.
func validatePlanTargets(inputs []domain.ResourceScope) ([]domain.ResourceScope, error) {
	if len(inputs) == 0 {
		return nil, validationError("targets", "the plan must target at least one resource")
	}
	if len(inputs) > MaxTargets {
		return nil, validationError("targets", "the plan must target at most 500 resources")
	}
	targets := make([]domain.ResourceScope, 0, len(inputs))
	seen := make(map[domain.ResourceScope]struct{}, len(inputs))
	for _, input := range inputs {
		target, err := domain.NewResourceScope(input.Type, input.ID)
		if err != nil {
			return nil, validationError("targets", err.Error())
		}
		if _, duplicate := seen[target]; duplicate {
			continue
		}
		seen[target] = struct{}{}
		targets = append(targets, target)
	}
	return targets, nil
}

// buildPlanSteps validates every requested step and computes its parameter binding.
func buildPlanSteps(inputs []app.PlanStepInput, defaults map[string]any) ([]domain.PlanStep, []string, error) {
	if len(inputs) == 0 {
		return nil, nil, validationError("steps", "the plan must contain at least one step")
	}
	if len(inputs) > MaxTaskSteps {
		return nil, nil, validationError("steps", "the plan must contain at most 100 steps")
	}
	steps := make([]domain.PlanStep, 0, len(inputs))
	operations := make([]string, 0, len(inputs))
	for index, input := range inputs {
		field := fmt.Sprintf("steps[%d]", index)
		stepID := strings.TrimSpace(input.StepID)
		if stepID == "" {
			return nil, nil, validationError(field+".step_id", "a step id is required")
		}
		operation := strings.TrimSpace(input.Operation)
		if operation == "" {
			return nil, nil, validationError(field+".operation", "an operation is required")
		}
		_, reversible, err := domain.ClassifyOperation(operation)
		if err != nil {
			return nil, nil, validationError(field+".operation", err.Error())
		}
		policy := input.FailurePolicy
		if policy == "" {
			policy = contract.TaskStepFailurePolicyStopDependents
		}
		if _, err := contract.ParseTaskStepFailurePolicy(string(policy)); err != nil {
			return nil, nil, validationError(field+".failure_policy", err.Error())
		}
		parameters := domain.MergeParameters(defaults, input.Parameters)
		parameterHash, err := domain.HashParameters(parameters)
		if err != nil {
			return nil, nil, validationError(field+".parameters", err.Error())
		}
		names := make([]string, 0, len(parameters))
		for name := range parameters {
			names = append(names, name)
		}
		sort.Strings(names)
		steps = append(steps, domain.PlanStep{
			StepID:         stepID,
			Operation:      operation,
			DependsOn:      append([]string(nil), input.DependsOn...),
			FailurePolicy:  policy,
			ParametersHash: parameterHash,
			ParameterNames: names,
			Reversible:     reversible,
		})
		operations = append(operations, operation)
	}
	return steps, operations, nil
}

// planOperationNames returns the distinct operations of a plan in declaration order.
//
// The names are validated machine values, so they are safe audit detail; parameter values are not
// part of the list.
func planOperationNames(steps []domain.PlanStep) []string {
	seen := make(map[string]struct{}, len(steps))
	names := make([]string, 0, len(steps))
	for _, step := range steps {
		if _, duplicate := seen[step.Operation]; duplicate {
			continue
		}
		seen[step.Operation] = struct{}{}
		names = append(names, step.Operation)
	}
	return names
}

// riskReasonStrings renders risk reasons for audit detail.
func riskReasonStrings(reasons []domain.RiskReason) []string {
	out := make([]string, 0, len(reasons))
	for _, reason := range reasons {
		out = append(out, string(reason))
	}
	return out
}

// planSystemActor is the attribution for a scheduler-driven expiry.
func planSystemActor() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindService, ID: "plan_engine"},
		Transport: domain.TransportScheduler,
	}
}

// mapPlanStoreError translates storage errors into plan-specific stable problem codes.
func mapPlanStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the plan was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the plan changed while the request was applied; retry")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the plan record is not storable")
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the database is busy; retry the request after the writer releases the lock")
	default:
		return err
	}
}
