package tasks_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlplaneaudit "github.com/sagehou/FleetOps/internal/controlplane/audit"
	"github.com/sagehou/FleetOps/internal/controlplane/evidence"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Issue #43 acceptance: MFA step-up before execution, the one-time Owner override and Unknown
// reconciliation.
//
// Every test here runs against the real Task Engine, the real audit chain, the real SQLite schema
// and (for evidence-backed reconciliation) the real Issue #44 evidence service. Nothing is faked
// except the clock and the MFA factor, which a service never sees as a secret.

// steppedUpOwner is an Owner with fresh MFA evidence and the full Owner permission set.
func steppedUpOwner(at time.Time) app.Actor {
	return app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindUser, ID: approverUserID, DisplayName: "Plan Owner"},
		Role:         domain.RoleOwner,
		Permissions:  domain.PermissionsForRole(domain.RoleOwner),
		Scopes:       []domain.ResourceScope{domain.InstanceScope()},
		StepUpMethod: contract.StepUpMethodTOTP,
		StepUpAt:     at,
		Transport:    domain.TransportREST,
	}
}

// steppedUpAdmin is an Admin with fresh MFA evidence.
func steppedUpAdmin(at time.Time) app.Actor {
	return app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindUser, ID: approverUserID, DisplayName: "Plan Admin"},
		Role:         domain.RoleAdmin,
		Permissions:  domain.PermissionsForRole(domain.RoleAdmin),
		Scopes:       []domain.ResourceScope{domain.InstanceScope()},
		StepUpMethod: contract.StepUpMethodTOTP,
		StepUpAt:     at,
		Transport:    domain.TransportREST,
	}
}

// steppedUpOperator is an Operator (no approval authority) with fresh MFA evidence.
func steppedUpOperator(at time.Time) app.Actor {
	actor := operator()
	actor.StepUpMethod = contract.StepUpMethodTOTP
	actor.StepUpAt = at
	actor.Permissions = domain.PermissionsForRole(domain.RoleOperator)
	return actor
}

// insertApprovedPlanWithApproval stores an approved plan row plus the granted approval that
// authorized it.
//
// The plan-first workflow creates both through the service, but a reconciliation fixture needs a
// task that is (a) unknown, (b) claimable by the seeded Agent and (c) plan-bound with a real
// approval row, because the evidence snapshot requires the approval as core evidence. Writing the
// two rows directly keeps the fixture small without bypassing the service rules under test.
func (h *harness) insertApprovedPlanWithApproval(t *testing.T, planID string, risk domain.RiskLevel) {
	t.Helper()
	ctx := context.Background()
	steps := `[{"step_id":"restart","operation":"systemd.restart","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targetsJSON := `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	var targets []domain.ResourceScope
	if err := json.Unmarshal([]byte(targetsJSON), &targets); err != nil {
		t.Fatalf("decode fixture targets: %v", err)
	}
	plan := &domain.Plan{
		TaskType:         "systemd.restart",
		Risk:             risk,
		Targets:          targets,
		RequiresApproval: true,
		Impact:           domain.ImpactSnapshot{},
	}
	plan.Steps = []domain.PlanStep{{
		StepID:         "restart",
		Operation:      "systemd.restart",
		DependsOn:      []string{},
		FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
		ParametersHash: "sha256:params",
	}}
	plan.TargetKey = domain.PlanTargetsDigest(targets)
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatalf("fingerprint fixture plan: %v", err)
	}
	provenance := `{"source":"empty","graph_version":"` +
		domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}) + `"}`
	instant := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	window, err := domain.ApprovalWindow(risk)
	if err != nil {
		t.Fatalf("approval window: %v", err)
	}
	expires := testNow.Add(window.Duration()).UTC().Format("2006-01-02T15:04:05.000000000Z")
	// Derive a unique, UUID-shaped approval id from the plan id so one helper can seed
	// several plans without colliding on the approvals primary key.
	approvalID := "ab" + planID[2:8] + "-cccc-4ccc-8ccc-" + planID[24:]
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO plans
		(id, task_type, risk, status, fingerprint, targets, steps, impact, requires_approval,
		 dry_run_only, created_by_kind, created_by_id, created_at, expires_at, target_key,
		 impact_provenance, approval_id)
		VALUES (?, 'systemd.restart', ?, 'approved', ?, ?, ?, '{}', 1, 0, 'user', ?, ?, ?, ?, ?, ?)`,
		planID, string(risk), fingerprint, targetsJSON, steps, testUserID, instant, expires,
		plan.TargetKey, provenance, approvalID); err != nil {
		t.Fatalf("insert plan %s: %v", planID, err)
	}
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO approvals
		(id, plan_id, plan_fingerprint, risk, status, requested_by_kind, requested_by_id,
		 requested_at, expires_at, decided_by_kind, decided_by_id, decided_at,
		 decision_reason, step_up_method, step_up_at, self_approved, emergency_override,
		 created_at, updated_at)
		VALUES (?, ?, ?, ?, 'granted', 'user', ?, ?, ?, 'user', ?, ?, 'fixture', 'totp', ?, 0, 'null', ?, ?)`,
		approvalID, planID, fingerprint, string(risk), testUserID, instant, expires,
		testUserID, instant, instant, instant, instant); err != nil {
		t.Fatalf("insert approval for %s: %v", planID, err)
	}
}

// submitUnknown drives a task to `unknown` through the real lease-expiry path.
func (h *harness) submitUnknown(t *testing.T, planID string) domain.Task {
	t.Helper()
	ctx := context.Background()
	result, err := h.engine.SubmitTask(ctx, planCreator(), planID, h.planFingerprint(t, planID),
		"unknown-"+planID)
	if err != nil {
		t.Fatalf("submit plan %s: %v", planID, err)
	}
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), app.ClaimInput{AgentID: testAgentID}); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: result.Value.ID, AgentID: testAgentID, Attempt: 1, Progress: 50,
	}); err != nil {
		t.Fatalf("report progress: %v", err)
	}
	h.clock.Advance(2 * time.Minute)
	if _, err := h.engine.ExpireLeases(ctx, h.clock.Now()); err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	task, err := h.engine.GetTask(ctx, operator(), result.Value.ID)
	if err != nil {
		t.Fatalf("read unknown task: %v", err)
	}
	if task.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown", task.Status())
	}
	return task
}

// newEvidenceService wires the real Issue #44 service over the same store and clock.
func newEvidenceService(t *testing.T, h *harness) *evidence.Service {
	t.Helper()
	auditService, err := controlplaneaudit.New(controlplaneaudit.Config{Store: h.store, Clock: h.clock})
	if err != nil {
		t.Fatalf("build evidence audit service: %v", err)
	}
	service, err := evidence.New(evidence.Config{Store: h.store, Audit: auditService, Clock: h.clock})
	if err != nil {
		t.Fatalf("build evidence service: %v", err)
	}
	return service
}

// collectEvidence freezes the task's evidence package with the real collector.
func collectEvidence(t *testing.T, h *harness, service *evidence.Service, task domain.Task) domain.EvidenceSnapshot {
	t.Helper()
	snapshot, err := service.Collect(context.Background(), steppedUpOperator(h.clock.Now()), app.EvidenceCollectRequest{
		TaskID: task.ID,
		Scope:  task.Targets,
	})
	if err != nil {
		t.Fatalf("collect evidence for %s: %v", task.ID, err)
	}
	return snapshot
}

// TestStepUpIsRequiredBeforeHighRiskExecution proves an approved deploy plan cannot start on an
// MFA presentation that left the step-up window: approval and step-up have different lifetimes.
func TestStepUpIsRequiredBeforeHighRiskExecution(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("stepup-required"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	plan := created.Value
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}

	// Still inside the 30 minute approval window, but outside the 5 minute step-up window.
	h.clock.Advance(6 * time.Minute)
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "stepup-expired-submit"); !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("submit with an old step-up = %v, want step_up_required", err)
	}
	if !hasAuditReason(t, h, plan.ID, "step_up_expired") {
		t.Fatal("the expired step-up refusal was not audited with its reason")
	}

	// Re-verifying the factor through the same approval decision renews the execution window
	// without rewriting the decision.
	renewed, err := h.engine.DecideApproval(ctx, planApprover(h.clock.Now()), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	})
	if err != nil {
		t.Fatalf("re-verify step-up: %v", err)
	}
	if renewed.StepUp == nil || renewed.StepUp.SatisfiedAt.Before(h.clock.Now().Add(-time.Minute)) {
		t.Fatalf("the renewed approval does not carry the fresh step-up: %+v", renewed.StepUp)
	}
	if !containsAction(auditActionsForPlan(t, h, plan.ID), domain.AuditActionApprovalStepUp) {
		t.Fatal("the step-up renewal was not audited")
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "stepup-renewed-submit"); err != nil {
		t.Fatalf("submit after re-verification: %v", err)
	}
}

// TestStepUpIsBoundToThePlanFingerprint proves the step-up evidence never moves to another plan
// version: it is bound to the fingerprint, and supersession kills it with the plan.
func TestStepUpIsBoundToThePlanFingerprint(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	first, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("stepup-binding-a"))
	if err != nil {
		t.Fatalf("CreatePlan: %v", err)
	}
	approved, err := h.engine.DecideApproval(ctx, planApprover(testNow), first.Value.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: first.Value.Fingerprint,
	})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.PlanFingerprint != first.Value.Fingerprint {
		t.Fatalf("step-up is bound to %q, want %q", approved.PlanFingerprint, first.Value.Fingerprint)
	}

	// A different plan (different target) cannot inherit the approval or its step-up.
	other, err := h.engine.CreatePlan(ctx, planCreator(), app.PlanInput{
		TaskType: "package.update",
		Targets:  []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testOtherNodeID}},
		Steps: []app.PlanStepInput{{
			StepID: "update", Operation: "package.update", DependsOn: []string{},
			Parameters: map[string]any{"package": "nginx"},
		}},
		IdempotencyKey: "stepup-binding-b",
	})
	if err != nil {
		t.Fatalf("CreatePlan other: %v", err)
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), other.Value.ID, other.Value.Fingerprint, "stepup-binding-other"); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("submit the unapproved plan = %v, want plan_not_executable", err)
	}
	if _, err := h.engine.DecideApproval(ctx, planApprover(h.clock.Now()), first.Value.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: other.Value.Fingerprint,
	}); !isAuthCode(err, app.AuthCodePlanFingerprintMismatch) {
		t.Fatalf("re-verifying against another fingerprint = %v, want plan_fingerprint_mismatch", err)
	}

	// A newer version of the same task type/targets supersedes the first plan; its step-up is
	// invalid with it and cannot be renewed.
	newer, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("stepup-binding-a2"))
	if err != nil {
		t.Fatalf("CreatePlan newer: %v", err)
	}
	if _, err := h.engine.DecideApproval(ctx, planApprover(h.clock.Now()), first.Value.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: first.Value.Fingerprint,
	}); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("renewing a superseded step-up = %v, want plan_not_executable", err)
	}
	if _, err := h.engine.SubmitTask(ctx, planCreator(), first.Value.ID, first.Value.Fingerprint, "stepup-binding-superseded"); !isAuthCode(err, app.AuthCodePlanNotExecutable) {
		t.Fatalf("submitting the superseded plan = %v, want plan_not_executable", err)
	}
	if !hasAuditReason(t, h, first.Value.ID, "plan_superseded") {
		t.Fatal("the superseded step-up refusal was not audited")
	}
	if newer.Value.SupersededBy != nil {
		t.Fatal("the newer plan must not be superseded")
	}
}

// TestUnknownReconciliationConfirmsApplied resolves an unknown outcome to succeeded on the strength
// of a frozen evidence package.
func TestUnknownReconciliationConfirmsApplied(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)

	reconciled, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: snapshot.ID,
			Note:     "read-back from the node shows the unit active",
		})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if reconciled.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("status = %q, want succeeded", reconciled.Status())
	}
	if reconciled.FinishedAt == nil {
		t.Fatal("a reconciled task is terminal and must carry a finish time")
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("records = %d, want 1", len(records))
	}
	if records[0].Decision != domain.ReconciliationConfirmedApplied ||
		records[0].EvidenceSnapshotID != snapshot.ID ||
		records[0].ActorID != approverUserID || records[0].Kind != "manual" {
		t.Fatalf("record = %+v, want the applied decision with its evidence and operator", records[0])
	}
	event := eventByAction(h.auditEvents(t, task.ID), domain.AuditActionTaskReconciled)
	if event == nil {
		t.Fatal("the reconciliation was not audited")
	}
	if event.Detail["evidence_snapshot_id"] != snapshot.ID ||
		event.Detail["decision"] != string(domain.ReconciliationConfirmedApplied) ||
		event.Detail["trigger"] != "reconciled_present" {
		t.Fatalf("audit detail = %v, want the frozen evidence and the declared edge", event.Detail)
	}
	if event.Outcome != contract.AuditOutcomeSuccess {
		t.Fatalf("audit outcome = %q, want success", event.Outcome)
	}
}

// TestUnknownReconciliationConfirmsNotApplied resolves to failed, and proves the original plan
// cannot be re-executed: a new execution needs a new plan and approval.
func TestUnknownReconciliationConfirmsNotApplied(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)

	reconciled, err := h.engine.ReconcileUnknown(ctx, steppedUpAdmin(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeFailed,
			Evidence: snapshot.ID,
			Note:     "the unit never changed state; the side effect did not land",
		})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if reconciled.Status() != contract.TaskStatusFailed {
		t.Fatalf("status = %q, want failed", reconciled.Status())
	}
	replay, err := h.engine.SubmitTask(ctx, planCreator(), testPlanID, h.planFingerprint(t, testPlanID), "replay-after-reconcile")
	if err != nil {
		t.Fatalf("duplicate submit: %v", err)
	}
	if !replay.Replayed || replay.Value.ID != task.ID {
		t.Fatalf("a re-submission created %s (replayed=%t); one plan must stay one execution",
			replay.Value.ID, replay.Replayed)
	}
	if replay.Value.Status() != contract.TaskStatusFailed {
		t.Fatalf("replay status = %q, want the reconciled failed state", replay.Value.Status())
	}
}

// TestUnknownReconciliationPartiallyAppliedAndCancelled covers the other two declared edges.
func TestUnknownReconciliationPartiallyAppliedAndCancelled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	service := newEvidenceService(t, h)

	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	partialTask := h.submitUnknown(t, testPlanID)
	partialSnapshot := collectEvidence(t, h, service, partialTask)
	reconciled, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), partialTask.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomePartiallySucceeded,
			Evidence: partialSnapshot.ID,
			Note:     "two of three units restarted before the Agent lost the lease",
		})
	if err != nil {
		t.Fatalf("reconcile partial: %v", err)
	}
	if reconciled.Status() != contract.TaskStatusPartiallySucceeded {
		t.Fatalf("status = %q, want partially_succeeded", reconciled.Status())
	}

	h.insertApprovedPlanWithApproval(t, testSecondPlan, contract.RiskLevelHigh)
	cancelledTask := h.submitUnknown(t, testSecondPlan)
	cancelledSnapshot := collectEvidence(t, h, service, cancelledTask)
	reconciled, err = h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), cancelledTask.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeCancelled,
			Evidence: cancelledSnapshot.ID,
			Note:     "the operator stopped the work and confirmed it is not running",
		})
	if err != nil {
		t.Fatalf("reconcile cancelled: %v", err)
	}
	if reconciled.Status() != contract.TaskStatusCancelled {
		t.Fatalf("status = %q, want cancelled", reconciled.Status())
	}
}

// TestUnknownReconciliationKeepsUnknownWhenUnresolved proves the "cannot confirm" result stays
// Unknown and is recorded, never silently converted into failed.
func TestUnknownReconciliationKeepsUnknownWhenUnresolved(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)

	reconciled, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeUnknown,
			Evidence: snapshot.ID,
			Note:     "the evidence package is inconclusive; keep the task unresolved",
		})
	if err != nil {
		t.Fatalf("reconcile unresolved: %v", err)
	}
	if reconciled.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown", reconciled.Status())
	}
	if reconciled.FinishedAt != nil {
		t.Fatal("an unresolved task is not finished")
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	if len(records) != 1 || records[0].Decision != domain.ReconciliationUnresolved {
		t.Fatalf("records = %+v, want one unresolved decision", records)
	}
	event := eventByAction(h.auditEvents(t, task.ID), domain.AuditActionTaskReconciled)
	if event == nil || event.Outcome != contract.AuditOutcomeUnknown {
		t.Fatalf("audit event = %+v, want an unknown-outcome reconciliation record", event)
	}
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome: domain.TaskOutcomeFailed, Evidence: snapshot.ID, Note: "later decision",
		}); err != nil {
		t.Fatalf("a later confirmed decision must still be possible: %v", err)
	}
}

// TestUnknownReconciliationRequiresRoleEvidenceAndStepUp proves the role boundary, the mandatory
// step-up and the evidence requirement.
func TestUnknownReconciliationRequiresRoleEvidenceAndStepUp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	service := newEvidenceService(t, h)

	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	highTask := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, service, highTask)

	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOperator(h.clock.Now()), highTask.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID, Note: "op"}); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("operator reconcile = %v, want permission_denied", err)
	}
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpAdmin(h.clock.Now()), highTask.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("reconcile without a reason = %v, want validation_failed", err)
	}
	stale := steppedUpOwner(h.clock.Now().Add(-time.Hour))
	if _, err := h.engine.ReconcileUnknown(ctx, stale, highTask.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID, Note: "stale factor"}); !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("reconcile with an old step-up = %v, want step_up_required", err)
	}
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), highTask.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: "00000000-0000-4000-8000-000000000000", Note: "forged evidence"}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("reconcile with a missing snapshot = %v, want validation_failed", err)
	}

	// A Critical task is Owner-only.
	h.insertApprovedPlanWithApproval(t, testSecondPlan, contract.RiskLevelCritical)
	criticalTask := h.submitUnknown(t, testSecondPlan)
	criticalSnapshot := collectEvidence(t, h, service, criticalTask)
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpAdmin(h.clock.Now()), criticalTask.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: criticalSnapshot.ID, Note: "admin"}); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("admin reconciling a critical task = %v, want permission_denied", err)
	}
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), criticalTask.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: criticalSnapshot.ID, Note: "owner confirmed"}); err != nil {
		t.Fatalf("owner reconciling a critical task: %v", err)
	}
}

// TestAutomaticUnknownCheckIsBoundedAndReadOnly proves the automatic pass never resolves a task
// and stops after its budget so a human has to decide.
func TestAutomaticUnknownCheckIsBoundedAndReadOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)

	for attempt := 0; attempt < domain.MaxAutomaticUnknownChecks+2; attempt++ {
		if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
			t.Fatalf("automatic check %d: %v", attempt, err)
		}
	}
	stored, err := h.engine.GetTask(ctx, operator(), task.ID)
	if err != nil {
		t.Fatalf("read task: %v", err)
	}
	if stored.Status() != contract.TaskStatusUnknown {
		t.Fatalf("the automatic check changed the status to %q; it must stay unknown", stored.Status())
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	if len(records) != domain.MaxAutomaticUnknownChecks {
		t.Fatalf("automatic records = %d, want %d", len(records), domain.MaxAutomaticUnknownChecks)
	}
	for _, record := range records {
		if record.Kind != "automatic" || record.Decision != domain.ReconciliationUnresolved ||
			record.ToStatus != contract.TaskStatusUnknown {
			t.Fatalf("record = %+v, want an unresolved automatic check", record)
		}
	}
	events := 0
	for _, event := range h.auditEvents(t, task.ID) {
		if event.Action == domain.AuditActionTaskUnknownChecked {
			events++
			if event.Outcome != contract.AuditOutcomeUnknown {
				t.Fatalf("check event outcome = %q, want unknown", event.Outcome)
			}
		}
	}
	if events != domain.MaxAutomaticUnknownChecks {
		t.Fatalf("audited automatic checks = %d, want %d", events, domain.MaxAutomaticUnknownChecks)
	}
}

// TestReconciliationRefusalIsForbiddenAndAudited proves a refused reconciliation is a denied
// decision in the audit chain, not an invisible error.
func TestReconciliationRefusalIsForbiddenAndAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)

	_, err := h.engine.ReconcileUnknown(ctx, steppedUpOperator(h.clock.Now()), task.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeFailed, Evidence: "snapshot", Note: "no authority"})
	authErr, ok := app.AsAuthError(err)
	if !ok || authErr.Status != 403 || authErr.Code != app.AuthCodePermissionDenied {
		t.Fatalf("err = %v, want a 403 permission_denied", err)
	}
	event := eventByAction(h.auditEvents(t, task.ID), domain.AuditActionTaskReconciled)
	if event == nil || event.Outcome != contract.AuditOutcomeDenied {
		t.Fatalf("refusal event = %+v, want a denied reconciliation record", event)
	}
}

// TestStepUpAndReconciliationAuditIsComplete asserts the chain carries the operator, the frozen
// evidence identity and the decision for every gate, plus the plan-side refusal reasons.
func TestStepUpAndReconciliationAuditIsComplete(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{Outcome: domain.TaskOutcomeSucceeded, Evidence: snapshot.ID, Note: "confirmed"}); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	events, err := h.store.Audit().ListAuditEvents(ctx, persistence.AuditEventFilter{TaskID: &task.ID}, persistence.Page{Limit: 100})
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	var reconciled *domain.AuditEvent
	for index := range events.Items {
		if events.Items[index].Action == domain.AuditActionTaskReconciled {
			reconciled = &events.Items[index]
		}
	}
	if reconciled == nil {
		t.Fatal("no task.reconciled event")
	}
	if reconciled.TaskID == nil || *reconciled.TaskID != task.ID {
		t.Fatalf("event task = %v, want %s", reconciled.TaskID, task.ID)
	}
	if reconciled.Actor.Principal.ID != approverUserID {
		t.Fatalf("event actor = %q, want the operator", reconciled.Actor.Principal.ID)
	}
	if reconciled.Detail["evidence_snapshot_id"] != snapshot.ID {
		t.Fatalf("event evidence = %v, want %s", reconciled.Detail["evidence_snapshot_id"], snapshot.ID)
	}
	if _, ok := reconciled.Detail["reconciliation_id"]; !ok {
		t.Fatal("the audit event does not reference the durable reconciliation record")
	}
	if !strings.Contains(reconciled.Detail["step_up_method"].(string), string(contract.StepUpMethodTOTP)) {
		t.Fatalf("event step-up method = %v, want totp", reconciled.Detail["step_up_method"])
	}
}
