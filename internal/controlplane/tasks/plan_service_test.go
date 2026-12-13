package tasks_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Plan and approval acceptance tests (Issue #25). They use the same real SQLite store and audit
// chain as the Task Engine tests: every assertion about a decision is also an assertion about the
// row that was committed and the audit event that was chained with it.

const approverUserID = "99999999-9999-4999-8999-999999999999"

// planCreator is an Operator: it may create a plan but not approve one.
func planCreator() app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: testUserID, DisplayName: "Plan Operator"},
		Role:      domain.RoleOperator,
		Scopes:    []domain.ResourceScope{domain.InstanceScope()},
		Transport: domain.TransportREST,
	}
}

// planApprover is an Owner with fresh MFA evidence.
func planApprover(at time.Time) app.Actor {
	return app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindUser, ID: approverUserID, DisplayName: "Plan Owner"},
		Role:         domain.RoleOwner,
		Scopes:       []domain.ResourceScope{domain.InstanceScope()},
		StepUpMethod: contract.StepUpMethodTOTP,
		StepUpAt:     at,
		Transport:    domain.TransportREST,
	}
}

// highRiskPlanInput is a high-risk package update targeting one node.
func highRiskPlanInput(key string) app.PlanInput {
	return app.PlanInput{
		TaskType: "package.update",
		Targets:  []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
		Steps: []app.PlanStepInput{{
			StepID:     "update",
			Operation:  "package.update",
			DependsOn:  []string{},
			Parameters: map[string]any{"package": "nginx"},
		}},
		Parameters:     map[string]any{"mode": "graceful"},
		IdempotencyKey: key,
	}
}

func TestPlanRiskGradingAndApprovalRequirement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)

	cases := []struct {
		name        string
		taskType    string
		operation   string
		wantRisk    domain.RiskLevel
		wantApprove bool
	}{
		{"read", "systemd.status", "systemd.status", contract.RiskLevelLow, false},
		{"operate", "systemd.restart", "systemd.restart", contract.RiskLevelMedium, true},
		{"deploy", "package.update", "package.update", contract.RiskLevelHigh, true},
		{"admin", "host.reboot", "host.reboot", contract.RiskLevelCritical, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := h.engine.CreatePlan(ctx, planCreator(), app.PlanInput{
				TaskType: tc.taskType,
				Targets:  []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
				Steps:    []app.PlanStepInput{{StepID: "step", Operation: tc.operation}},
			})
			if err != nil {
				t.Fatalf("CreatePlan: %v", err)
			}
			plan := result.Value
			if plan.Risk != tc.wantRisk {
				t.Fatalf("risk = %q, want %q", plan.Risk, tc.wantRisk)
			}
			if plan.RequiresApproval != tc.wantApprove {
				t.Fatalf("requires approval = %v, want %v", plan.RequiresApproval, tc.wantApprove)
			}
			if tc.wantApprove {
				if plan.Status() != contract.PlanStatusProposed {
					t.Fatalf("a plan needing approval must stay proposed, got %q", plan.Status())
				}
				if plan.ApprovalID == nil {
					t.Fatalf("a plan needing approval must carry its approval id")
				}
			} else {
				if plan.Status() != contract.PlanStatusApproved {
					t.Fatalf("a low-risk plan should be approved by policy, got %q", plan.Status())
				}
				if plan.ApprovalID != nil {
					t.Fatalf("a low-risk plan must not create an approval")
				}
				// A low-risk plan is executable immediately.
				submitted, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "low-risk-submit")
				if err != nil {
					t.Fatalf("submit low-risk plan: %v", err)
				}
				if submitted.Value.PlanID == nil || *submitted.Value.PlanID != plan.ID {
					t.Fatalf("task is not bound to the plan")
				}
			}
		})
	}
}

// TestPlanRiskEscalationUsesTargetScope proves a group target raises the level without changing
// the operation.
func TestPlanRiskEscalationUsesTargetScope(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	result, err := h.engine.CreatePlan(ctx, planCreator(), app.PlanInput{
		TaskType: "systemd.restart",
		Targets:  []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: testNodeGroup}},
		Steps:    []app.PlanStepInput{{StepID: "restart", Operation: "systemd.restart"}},
	})
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if result.Value.Risk != contract.RiskLevelHigh {
		t.Fatalf("a group restart should be high, got %q", result.Value.Risk)
	}
}

// TestPlanCreateIsIdempotentAndFingerprintBound checks retry safety and that a reused key with
// different content is a conflict rather than a silent replay.
func TestPlanCreateIsIdempotentAndFingerprintBound(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	input := highRiskPlanInput("plan-create-key-one")

	first, err := h.engine.CreatePlan(ctx, planCreator(), input)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	if first.Replayed {
		t.Fatalf("the first create must not be a replay")
	}
	second, err := h.engine.CreatePlan(ctx, planCreator(), input)
	if err != nil {
		t.Fatalf("retry create: %v", err)
	}
	if !second.Replayed || second.Value.ID != first.Value.ID {
		t.Fatalf("a retried create must return the original plan")
	}

	changed := input
	changed.Parameters = map[string]any{"mode": "immediate"}
	_, err = h.engine.CreatePlan(ctx, planCreator(), changed)
	if err == nil {
		t.Fatalf("a reused key with changed content must be refused")
	}
	var authErr *app.AuthError
	if !errors.As(err, &authErr) || authErr.Code != app.AuthCodeIdempotencyConflict {
		t.Fatalf("error = %v, want idempotency_conflict", err)
	}
}

// TestApprovalRequiresAuthorityScopeAndFreshMFA covers the negative decision matrix.
func TestApprovalRequiresAuthorityScopeAndFreshMFA(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("approval-negative-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	plan := created.Value

	// An Operator may not approve.
	if _, err := h.engine.DecideApproval(ctx, planCreator(), plan.ID, domain.DecisionRequest{Approve: true}); err == nil {
		t.Fatalf("an Operator without plans.approve must not approve")
	}

	// An Owner without fresh MFA in this request is refused before any state change.
	noStepUp := planApprover(testNow)
	noStepUp.StepUpAt = time.Time{}
	_, err = h.engine.DecideApproval(ctx, noStepUp, plan.ID, domain.DecisionRequest{Approve: true})
	if !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("error = %v, want step_up_required", err)
	}

	// A stale step-up is not fresh evidence.
	stale := planApprover(testNow.Add(-10 * time.Minute))
	if _, err := h.engine.DecideApproval(ctx, stale, plan.ID, domain.DecisionRequest{Approve: true}); !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("stale MFA error = %v, want step_up_required", err)
	}

	// The client's expected fingerprint is checked against the plan.
	mismatch := domain.DecisionRequest{Approve: true, ExpectedFingerprint: "sha256:not-the-plan"}
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, mismatch); !isAuthCode(err, app.AuthCodePlanFingerprintMismatch) {
		t.Fatalf("fingerprint mismatch error = %v, want plan_fingerprint_mismatch", err)
	}

	// An approver outside the plan's scope is refused.
	narrow := planApprover(testNow)
	narrow.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
	if _, err := h.engine.DecideApproval(ctx, narrow, plan.ID, domain.DecisionRequest{Approve: true}); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("scope error = %v, want permission_denied", err)
	}
}

// TestApprovalGrantsOnceAndIsAudited covers the happy path, idempotent replay and the audit trail.
func TestApprovalGrantsOnceAndIsAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("approval-grant-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	plan := created.Value
	approver := planApprover(testNow)

	approval, err := h.engine.DecideApproval(ctx, approver, plan.ID, domain.DecisionRequest{
		Approve:             true,
		ExpectedFingerprint: plan.Fingerprint,
		Reason:              "restart window approved",
	})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approval.Status() != contract.ApprovalStatusGranted {
		t.Fatalf("approval status = %q, want granted", approval.Status())
	}
	if approval.DecidedBy == nil || approval.DecidedBy.ID != approverUserID {
		t.Fatalf("approval did not record its decider")
	}
	if approval.StepUp == nil || approval.StepUp.Method != contract.StepUpMethodTOTP {
		t.Fatalf("approval did not record the step-up evidence")
	}
	if approval.PlanFingerprint != plan.Fingerprint {
		t.Fatalf("approval is not bound to the plan fingerprint")
	}
	stored, err := h.engine.GetPlan(ctx, approver, plan.ID)
	if err != nil {
		t.Fatalf("GetPlan: %v", err)
	}
	if stored.Status() != contract.PlanStatusApproved {
		t.Fatalf("plan status = %q, want approved", stored.Status())
	}

	// Replaying the same decision returns the stored approval without a second transition.
	replay, err := h.engine.DecideApproval(ctx, approver, plan.ID, domain.DecisionRequest{Approve: true})
	if err != nil {
		t.Fatalf("duplicate decision: %v", err)
	}
	if replay.Status() != contract.ApprovalStatusGranted {
		t.Fatalf("duplicate decision changed the approval: %q", replay.Status())
	}
	// The opposite decision is a conflict, not a silent overwrite.
	if _, err := h.engine.DecideApproval(ctx, approver, plan.ID, domain.DecisionRequest{Approve: false}); err == nil {
		t.Fatalf("rejecting an approved plan must be refused")
	}

	actions := auditActionsForPlan(t, h, plan.ID)
	for _, want := range []string{
		domain.AuditActionPlanCreated,
		domain.AuditActionApprovalRequested,
		domain.AuditActionApprovalGranted,
		domain.AuditActionApprovalFailed,
	} {
		if !containsAction(actions, want) {
			t.Fatalf("audit actions %v do not contain %q", actions, want)
		}
	}

	// The approved plan can become exactly one task bound to the same fingerprint.
	task, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "approval-submit-key")
	if err != nil {
		t.Fatalf("submit approved plan: %v", err)
	}
	if task.Value.PlanFingerprint != plan.Fingerprint {
		t.Fatalf("task fingerprint = %q, want %q", task.Value.PlanFingerprint, plan.Fingerprint)
	}
	if task.Value.ApprovalID == nil || *task.Value.ApprovalID != approval.ID {
		t.Fatalf("task did not carry the approval id")
	}
}

// TestSelfApprovalWithoutAuthorityIsRefused proves a requester who cannot approve cannot approve
// their own plan either: self-approval is a permission, not an alternative to one.
func TestSelfApprovalWithoutAuthorityIsRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	creator := planCreator()
	created, err := h.engine.CreatePlan(ctx, creator, highRiskPlanInput("self-approval-denied-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, err := h.engine.DecideApproval(ctx, creator, created.Value.ID, domain.DecisionRequest{
		Approve: true,
	}); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("self-approval without authority error = %v, want permission_denied", err)
	}
	stored, err := h.engine.GetPlan(ctx, planApprover(testNow), created.Value.ID)
	if err != nil {
		t.Fatalf("GetPlan: %v", err)
	}
	if stored.Status() != contract.PlanStatusProposed {
		t.Fatalf("a refused self-approval changed the plan to %q", stored.Status())
	}
}

// TestSelfApprovalIsRecorded proves a permitted requester can approve their own plan only with
// fresh MFA, and that the audit records the self-approval flag.
func TestSelfApprovalIsRecorded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	owner := planApprover(testNow)
	created, err := h.engine.CreatePlan(ctx, owner, highRiskPlanInput("self-approval-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	approval, err := h.engine.DecideApproval(ctx, owner, created.Value.ID, domain.DecisionRequest{Approve: true})
	if err != nil {
		t.Fatalf("self approve: %v", err)
	}
	if !approval.SelfApproved {
		t.Fatalf("a self-approval must be recorded as such")
	}
	events := auditEventsForPlan(t, h, created.Value.ID)
	found := false
	for _, event := range events {
		if event.Action == domain.AuditActionApprovalGranted {
			if value, ok := event.Detail["self_approved"].(bool); ok && value {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("the self-approval flag was not recorded in audit")
	}
}

// TestParameterChangeInvalidatesTheDecision proves the approval is bound to content, not a plan id.
func TestParameterChangeInvalidatesTheDecision(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	firstInput := highRiskPlanInput("parameter-change-first")
	first, err := h.engine.CreatePlan(ctx, planCreator(), firstInput)
	if err != nil {
		t.Fatalf("first plan: %v", err)
	}
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), first.Value.ID, domain.DecisionRequest{Approve: true}); err != nil {
		t.Fatalf("approve first plan: %v", err)
	}

	changedInput := highRiskPlanInput("parameter-change-second")
	changedInput.Parameters = map[string]any{"mode": "immediate"}
	second, err := h.engine.CreatePlan(ctx, planCreator(), changedInput)
	if err != nil {
		t.Fatalf("second plan: %v", err)
	}
	if second.Value.Fingerprint == first.Value.Fingerprint {
		t.Fatalf("a parameter change must change the fingerprint")
	}
	// The first plan's fingerprint cannot decide the second plan.
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), second.Value.ID, domain.DecisionRequest{
		Approve:             true,
		ExpectedFingerprint: first.Value.Fingerprint,
	}); !isAuthCode(err, app.AuthCodePlanFingerprintMismatch) {
		t.Fatalf("error = %v, want plan_fingerprint_mismatch", err)
	}
	// Nor can it submit the second plan.
	if _, err := h.engine.SubmitTask(ctx, planCreator(), second.Value.ID, first.Value.Fingerprint, "parameter-change-submit"); !isAuthCode(err, app.AuthCodePlanFingerprintMismatch) {
		t.Fatalf("submit error = %v, want plan_fingerprint_mismatch", err)
	}
	if !containsAction(auditActionsForPlan(t, h, second.Value.ID), domain.AuditActionApprovalFailed) {
		t.Fatalf("the mismatched decision was not audited as a failure")
	}
}

// TestRejectionEndsThePlan proves a rejected plan cannot be submitted and is audited.
func TestRejectionEndsThePlan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("rejection-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	approval, err := h.engine.DecideApproval(ctx, planApprover(testNow), created.Value.ID, domain.DecisionRequest{
		Approve: false,
		Reason:  "maintenance window is not confirmed",
	})
	if err != nil {
		t.Fatalf("reject: %v", err)
	}
	if approval.Status() != contract.ApprovalStatusRejected {
		t.Fatalf("approval status = %q, want rejected", approval.Status())
	}
	stored, err := h.engine.GetPlan(ctx, planApprover(testNow), created.Value.ID)
	if err != nil {
		t.Fatalf("GetPlan: %v", err)
	}
	if stored.Status() != contract.PlanStatusRejected {
		t.Fatalf("plan status = %q, want rejected", stored.Status())
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), created.Value.ID, created.Value.Fingerprint, "rejection-submit-key"); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("submit error = %v, want plan_not_executable", err)
	}
	if !containsAction(auditActionsForPlan(t, h, created.Value.ID), domain.AuditActionApprovalRejected) {
		t.Fatalf("rejection was not audited")
	}
}

// TestApprovalExpiryAndSweep proves an expired window is refused and the sweeper closes it.
func TestApprovalExpiryAndSweep(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("expiry-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	h.clock.Advance(31 * time.Minute)
	if _, err := h.engine.DecideApproval(ctx, planApprover(h.clock.Now()), created.Value.ID, domain.DecisionRequest{Approve: true}); !isAuthCode(err, app.AuthCodeApprovalExpired) {
		t.Fatalf("error = %v, want approval_expired", err)
	}
	stored, err := h.engine.GetPlan(ctx, planApprover(h.clock.Now()), created.Value.ID)
	if err != nil {
		t.Fatalf("GetPlan: %v", err)
	}
	if stored.Status() != contract.PlanStatusExpired {
		t.Fatalf("plan status = %q, want expired", stored.Status())
	}
	actions := auditActionsForPlan(t, h, created.Value.ID)
	if !containsAction(actions, domain.AuditActionApprovalExpired) || !containsAction(actions, domain.AuditActionPlanExpired) {
		t.Fatalf("expiry was not audited: %v", actions)
	}

	// A second plan is closed by the sweep rather than by a decision attempt.
	swept, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("expiry-sweep-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	h.clock.Advance(31 * time.Minute)
	expired, err := h.engine.ExpireDuePlans(ctx, h.clock.Now())
	if err != nil {
		t.Fatalf("ExpireDuePlans: %v", err)
	}
	if expired < 1 {
		t.Fatalf("the sweep expired %d rows, want at least one", expired)
	}
	storedSwept, err := h.engine.GetPlan(ctx, planApprover(h.clock.Now()), swept.Value.ID)
	if err != nil {
		t.Fatalf("GetPlan swept plan: %v", err)
	}
	if storedSwept.Status() != contract.PlanStatusExpired {
		t.Fatalf("swept plan status = %q, want expired", storedSwept.Status())
	}
}

// TestRevocationInvalidatesThePlan proves a granted approval can be withdrawn before binding and
// that a pending approval must be rejected instead.
func TestRevocationInvalidatesThePlan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("revocation-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, err := h.engine.RevokeApproval(ctx, planApprover(testNow), created.Value.ID, "withdraw"); !isAuthCode(err, app.AuthCodeStateTransitionRejected) {
		t.Fatalf("revoking a pending approval error = %v, want state_transition_rejected", err)
	}
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), created.Value.ID, domain.DecisionRequest{Approve: true}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	approval, err := h.engine.RevokeApproval(ctx, planApprover(testNow), created.Value.ID, "scope withdrawn")
	if err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if approval.Status() != contract.ApprovalStatusRevoked {
		t.Fatalf("approval status = %q, want revoked", approval.Status())
	}
	stored, err := h.engine.GetPlan(ctx, planApprover(testNow), created.Value.ID)
	if err != nil {
		t.Fatalf("GetPlan: %v", err)
	}
	if stored.Status() != contract.PlanStatusInvalidated {
		t.Fatalf("plan status = %q, want invalidated", stored.Status())
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), created.Value.ID, created.Value.Fingerprint, "revocation-submit"); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("submit error = %v, want plan_not_executable", err)
	}
	actions := auditActionsForPlan(t, h, created.Value.ID)
	if !containsAction(actions, domain.AuditActionApprovalRevoked) || !containsAction(actions, domain.AuditActionPlanInvalidated) {
		t.Fatalf("revocation was not audited: %v", actions)
	}
}

// TestPlanScopeAndUnknownOperationAreRefused proves the create path is fail-closed.
func TestPlanScopeAndUnknownOperationAreRefused(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	narrow := planCreator()
	narrow.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	outside := highRiskPlanInput("scope-outside-key")
	outside.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}}
	if _, err := h.engine.CreatePlan(ctx, narrow, outside); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("scope error = %v, want permission_denied", err)
	}

	unknown := highRiskPlanInput("unknown-operation-key")
	unknown.Steps = []app.PlanStepInput{{StepID: "mystery", Operation: "systemd.teleport"}}
	if _, err := h.engine.CreatePlan(ctx, planCreator(), unknown); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("unknown operation error = %v, want validation_failed", err)
	}
}

// TestPlanAndApprovalArePersisted proves the decision is read from storage, not held in memory.
func TestPlanAndApprovalArePersisted(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("reopen-key"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), created.Value.ID, domain.DecisionRequest{Approve: true}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	plan, err := h.engine.GetPlan(ctx, planApprover(testNow), created.Value.ID)
	if err != nil {
		t.Fatalf("GetPlan: %v", err)
	}
	if plan.Status() != contract.PlanStatusApproved || plan.ApprovalID == nil {
		t.Fatalf("reopened plan = %q, approval %v", plan.Status(), plan.ApprovalID)
	}
	approval, err := h.store.Plans().GetApprovalForPlan(ctx, plan.ID)
	if err != nil {
		t.Fatalf("GetApprovalForPlan: %v", err)
	}
	if approval.Status != contract.ApprovalStatusGranted {
		t.Fatalf("stored approval status = %q, want granted", approval.Status)
	}
}

// isAuthCode reports whether err carries the stable application code.
func isAuthCode(err error, code string) bool {
	var authErr *app.AuthError
	return errors.As(err, &authErr) && authErr.Code == code
}

// auditActionsForPlan returns the audit actions recorded for one plan.
func auditActionsForPlan(t *testing.T, h *harness, planID domain.PlanID) []string {
	t.Helper()
	result, err := h.store.Audit().ListAuditEvents(context.Background(), persistence.AuditEventFilter{}, persistence.Page{Limit: 500})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	actions := make([]string, 0, 8)
	for _, event := range result.Items {
		if event.PlanID != nil && *event.PlanID == planID {
			actions = append(actions, event.Action)
		}
	}
	return actions
}

// auditEventsForPlan returns the audit events recorded for one plan.
func auditEventsForPlan(t *testing.T, h *harness, planID domain.PlanID) []domain.AuditEvent {
	t.Helper()
	result, err := h.store.Audit().ListAuditEvents(context.Background(), persistence.AuditEventFilter{}, persistence.Page{Limit: 500})
	if err != nil {
		t.Fatalf("list audit events: %v", err)
	}
	events := make([]domain.AuditEvent, 0, 8)
	for _, event := range result.Items {
		if event.PlanID != nil && *event.PlanID == planID {
			events = append(events, event)
		}
	}
	return events
}

func containsAction(actions []string, want string) bool {
	for _, action := range actions {
		if action == want {
			return true
		}
	}
	return false
}
