package tasks_test

import (
	"context"
	"fmt"
	"reflect"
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
	steps := `[{"step_id":"restart","operation":"` + domain.OperationSystemdRestart + `","depends_on":[],"failure_policy":"stop_dependents","parameters_hash":"sha256:params"}]`
	targetsJSON := `[{"scope_type":"node","scope_id":"` + testNodeID + `"}]`
	targets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}}
	plan := &domain.Plan{
		TaskType:         domain.OperationSystemdRestart,
		Risk:             risk,
		Targets:          targets,
		RequiresApproval: true,
		Impact:           domain.ImpactSnapshot{},
	}
	plan.Steps = []domain.PlanStep{{
		StepID:         "restart",
		Operation:      domain.OperationSystemdRestart,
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
		VALUES (?, 'systemd.unit.restart', ?, 'approved', ?, ?, ?, '{}', 1, 0, 'user', ?, ?, ?, ?, ?, ?)`,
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
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim()); err != nil {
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
		// First decisions cite evidence frozen at the task's unresolved state; correction
		// windows are collected explicitly by the tests that need a later cutoff.
		CutoffAt: reconciliationCutoff(task),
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
	other, err := h.engine.CreatePlan(ctx, planCreator(),
		packagePlanInput("stepup-binding-b", "1.1", "redis"))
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
	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)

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
			record.ToStatus != contract.TaskStatusUnknown || record.Correction {
			t.Fatalf("record = %+v, want an unresolved automatic check", record)
		}
		// The automatic pass really read the frozen package: the ledger and the audit event
		// both name the snapshot, its cutoff and the attempt it documents.
		if record.EvidenceSnapshotID != snapshot.ID || record.Attempt != 1 {
			t.Fatalf("automatic record = %+v, want snapshot %s attempt 1", record, snapshot.ID)
		}
	}
	events := 0
	for _, event := range h.auditEvents(t, task.ID) {
		if event.Action == domain.AuditActionTaskUnknownChecked {
			events++
			if event.Outcome != contract.AuditOutcomeUnknown {
				t.Fatalf("check event outcome = %q, want unknown", event.Outcome)
			}
			if event.Detail["evidence_snapshot_id"] != snapshot.ID ||
				event.Detail["evidence_state"] != "intact" ||
				fmt.Sprint(event.Detail["evidence_attempt"]) != "1" ||
				event.Detail["evidence_cutoff"] != formatAuditInstant(snapshot.CutoffAt) {
				t.Fatalf("check event detail = %v, want the frozen evidence it read", event.Detail)
			}
		}
	}
	if events != domain.MaxAutomaticUnknownChecks {
		t.Fatalf("audited automatic checks = %d, want %d", events, domain.MaxAutomaticUnknownChecks)
	}
}

// TestAutomaticUnknownCheckReadsTheFrozenEvidence proves the check distinguishes "no package yet"
// from "a package exists": the first pass records the absence, the second reads the frozen digest
// and still keeps the task unknown.
func TestAutomaticUnknownCheckReadsTheFrozenEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)

	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatalf("first automatic check: %v", err)
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	if len(records) != 1 || records[0].EvidenceSnapshotID != "" ||
		records[0].Reason != "automatic_evidence_missing" {
		t.Fatalf("records = %+v, want one explicit missing-evidence check", records)
	}

	snapshot := collectEvidence(t, h, newEvidenceService(t, h), task)
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatalf("second automatic check: %v", err)
	}
	records, err = h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want 2", len(records))
	}
	second := records[1]
	if second.EvidenceSnapshotID != snapshot.ID || second.Attempt != 1 ||
		second.Reason != "automatic_evidence_inconclusive" {
		t.Fatalf("second record = %+v, want the snapshot it re-read", second)
	}
	event := lastAuditEventWithAction(h.auditEvents(t, task.ID), domain.AuditActionTaskUnknownChecked)
	if event == nil || event.Detail["evidence_snapshot_id"] != snapshot.ID ||
		fmt.Sprint(event.Detail["evidence_item_count"]) == "0" {
		t.Fatalf("audit event = %+v, want the frozen evidence identity and item count", event)
	}
	stored, err := h.engine.GetTask(ctx, operator(), task.ID)
	if err != nil {
		t.Fatalf("read task: %v", err)
	}
	if stored.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, the automatic check must keep the task unknown", stored.Status())
	}
}

// TestUnknownReconciliationRequiresTheSnapshotAttempt refuses evidence frozen before the attempt
// that produced the unknown outcome.
func TestUnknownReconciliationRequiresTheSnapshotAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	service := newEvidenceService(t, h)

	submitted, err := h.engine.SubmitTask(ctx, planCreator(), testPlanID,
		h.planFingerprint(t, testPlanID), "attempt-scope")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	// The run has not been claimed yet, so this package documents attempt 0.
	beforeClaim := collectEvidence(t, h, service, submitted.Value)

	task := h.submitUnknown(t, testPlanID)
	_, err = h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: beforeClaim.ID,
			Note:     "read the wrong attempt",
		})
	if !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("reconcile with a pre-claim snapshot = %v, want validation_failed", err)
	}
	if !hasReconciliationReason(t, h, task.ID, "evidence_snapshot_attempt_mismatch") {
		t.Fatal("the attempt mismatch was not audited")
	}

	current := collectEvidence(t, h, service, task)
	reconciled, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: current.ID,
			Note:     "the claimed attempt's package confirms the side effect",
		})
	if err != nil {
		t.Fatalf("reconcile with the attempt's own snapshot: %v", err)
	}
	if reconciled.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("status = %q, want succeeded", reconciled.Status())
	}
}

// TestUnknownReconciliationRefusesARunningTaskSnapshot proves a package frozen while the task was
// still running cannot be used to confirm the unknown outcome: it describes a different moment,
// not the unresolved run.
func TestUnknownReconciliationRefusesARunningTaskSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	service := newEvidenceService(t, h)

	submitted, err := h.engine.SubmitTask(ctx, planCreator(), testPlanID,
		h.planFingerprint(t, testPlanID), "running-snapshot")
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if _, err := h.engine.ClaimTask(ctx, agentActor(testAgentID), systemdClaim()); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if _, err := h.engine.ReportTaskProgress(ctx, agentActor(testAgentID), app.TaskProgress{
		TaskID: submitted.Value.ID, AgentID: testAgentID, Attempt: 1, Progress: 50,
	}); err != nil {
		t.Fatalf("report progress: %v", err)
	}
	runningSnapshot := collectEvidence(t, h, service, submitted.Value)
	if runningSnapshot.ID == "" {
		t.Fatal("the running-task snapshot was not collected")
	}
	h.clock.Advance(2 * time.Minute)
	if _, err := h.engine.ExpireLeases(ctx, h.clock.Now()); err != nil {
		t.Fatalf("expire leases: %v", err)
	}
	task, err := h.engine.GetTask(ctx, operator(), submitted.Value.ID)
	if err != nil {
		t.Fatalf("read unknown task: %v", err)
	}
	if task.Status() != contract.TaskStatusUnknown {
		t.Fatalf("status = %q, want unknown", task.Status())
	}

	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: runningSnapshot.ID,
			Note:     "the running snapshot says the step looked fine",
		}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("reconcile with a running snapshot = %v, want validation_failed", err)
	}
	if !hasReconciliationReason(t, h, task.ID, "evidence_snapshot_status_mismatch") {
		t.Fatal("the frozen-status refusal was not audited")
	}
	// The automatic pass applies the same rule: it reads the newest snapshot, finds a running
	// task record and records an inadmissible check instead of claiming it confirms anything.
	if _, err := h.engine.SweepUnknownOutcomes(ctx, h.clock.Now()); err != nil {
		t.Fatalf("automatic check: %v", err)
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	last := records[len(records)-1]
	if last.Kind != "automatic" || last.EvidenceSnapshotID != runningSnapshot.ID ||
		last.Reason != "evidence_snapshot_status_mismatch" {
		t.Fatalf("automatic record = %+v, want the running snapshot marked inadmissible", last)
	}

	fresh := collectEvidence(t, h, service, task)
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: fresh.ID,
			Note:     "the unknown-state package confirms the side effect",
		}); err != nil {
		t.Fatalf("reconcile with the unknown-state snapshot: %v", err)
	}
}

// TestUnknownReconciliationCorrectionIsAppended proves a correction is appended without
// rewriting the task or the original ledger row, and may cite a newer frozen evidence window
// collected after the prior snapshot's cutoff or re-cite the previous decision's snapshot.
// Re-citing an older, superseded window is refused.
func TestUnknownReconciliationCorrectionIsAppended(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	h.insertApprovedPlanWithApproval(t, testPlanID, contract.RiskLevelHigh)
	task := h.submitUnknown(t, testPlanID)
	service := newEvidenceService(t, h)
	originalSnapshot := collectEvidence(t, h, service, task)

	original, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: originalSnapshot.ID,
			Note:     "the read-back showed the unit active",
		})
	if err != nil {
		t.Fatalf("first decision: %v", err)
	}
	if original.Status() != contract.TaskStatusSucceeded || original.FinishedAt == nil {
		t.Fatalf("first decision status = %q finished=%v, want a frozen success", original.Status(), original.FinishedAt)
	}
	originalRecord := mustOnlyManualRecord(t, h, task.ID)

	// A newer frozen window collected after the task finished may support a correction while
	// preserving the old snapshot, original record and frozen task state.
	h.clock.Advance(time.Minute)
	lateSnapshot, err := service.Collect(ctx, steppedUpOperator(h.clock.Now()), app.EvidenceCollectRequest{
		TaskID: task.ID,
		Scope:  task.Targets,
	})
	if err != nil {
		t.Fatalf("collect the post-finish snapshot: %v", err)
	}
	storedBefore, err := h.store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("read frozen task before correction: %v", err)
	}
	corrected, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeFailed,
			Evidence: lateSnapshot.ID,
			Note:     "new field observation showed the unit never restarted",
		})
	if err != nil {
		t.Fatalf("append correction with newer window: %v", err)
	}
	if corrected.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("a correction must not rewrite the frozen task state, got %q", corrected.Status())
	}
	storedAfter, err := h.store.Tasks().GetTask(ctx, task.ID)
	if err != nil {
		t.Fatalf("read frozen task after correction: %v", err)
	}
	if storedAfter.Status() != storedBefore.Status() || !sameTimestampPtr(storedAfter.FinishedAt, storedBefore.FinishedAt) ||
		!storedAfter.UpdatedAt.Equal(storedBefore.UpdatedAt) || !sameTaskResult(storedAfter.Result, storedBefore.Result) {
		t.Fatalf("correction rewrote the frozen task: before=%+v after=%+v", storedBefore, storedAfter)
	}
	records, err := h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	if len(records) != 2 {
		t.Fatalf("records = %d, want the original plus one correction", len(records))
	}
	if !sameReconciliation(records[0], originalRecord) {
		t.Fatalf("the original row changed: %+v -> %+v", originalRecord, records[0])
	}
	correction := records[1]
	if !correction.Correction || correction.Supersedes != originalRecord.ID ||
		correction.Decision != domain.ReconciliationConfirmedNotApplied ||
		correction.FromStatus != contract.TaskStatusSucceeded ||
		correction.ToStatus != contract.TaskStatusSucceeded ||
		correction.Attempt != originalRecord.Attempt ||
		correction.EvidenceSnapshotID != lateSnapshot.ID {
		t.Fatalf("correction = %+v, want an appended correction citing %s", correction, lateSnapshot.ID)
	}
	event := lastAuditEventWithAction(h.auditEvents(t, task.ID), domain.AuditActionTaskReconciled)
	if event == nil || event.Detail["correction"] != true ||
		event.Detail["supersedes"] != originalRecord.ID ||
		event.Detail["applied_to_task"] != false ||
		event.Detail["evidence_snapshot_id"] != lateSnapshot.ID {
		t.Fatalf("correction audit = %+v, want the superseded row, new snapshot and frozen state", event)
	}

	// Re-citing the previous decision's snapshot is allowed and supersedes that row.
	h.clock.Advance(time.Second)
	reaffirmed, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: lateSnapshot.ID,
			Note:     "reviewed the same newer window again",
		})
	if err != nil || reaffirmed.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("re-cite previous snapshot = %+v err=%v", reaffirmed, err)
	}
	records, err = h.store.Tasks().ListReconciliations(ctx, task.ID)
	if err != nil || len(records) != 3 {
		t.Fatalf("records after re-cite = %d err=%v, want 3", len(records), err)
	}
	if !sameReconciliation(records[0], originalRecord) || !records[2].Correction ||
		records[2].Supersedes != records[1].ID || records[2].EvidenceSnapshotID != lateSnapshot.ID {
		t.Fatalf("re-cite record = %+v, want supersedes %s citing %s", records[2], records[1].ID, lateSnapshot.ID)
	}

	// An older superseded window cannot replace the newer correction window.
	h.clock.Advance(time.Second)
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeSucceeded,
			Evidence: originalSnapshot.ID,
			Note:     "reverting to the older snapshot is not a newer observation",
		}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("correction citing an older window = %v, want validation_failed", err)
	}
	if !hasReconciliationReason(t, h, task.ID, "evidence_snapshot_cutoff_not_extended") {
		t.Fatal("the older-window refusal was not audited")
	}

	// A prior confirmation whose snapshot cannot be loaded is refused before any append.
	missingPrevious := "00000000-0000-4000-8000-000000000099"
	instant := h.clock.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO task_reconciliations
		(id, task_id, sequence, kind, decision, from_status, to_status, attempt,
		 evidence_snapshot_id, reason, actor_kind, actor_id, actor_role, step_up_method,
		 step_up_at, correction, supersedes, idempotency_key, created_at)
		VALUES (?, ?, 4, 'manual', 'confirmed_applied', 'unknown', 'succeeded', 1,
		 ?, 'synthetic missing snapshot', 'user', ?, 'owner', 'totp',
		 ?, 0, '', '', ?)`,
		missingPrevious, task.ID, "missing-snapshot", testUserID, instant, instant); err != nil {
		t.Fatalf("seed synthetic prior record: %v", err)
	}
	if _, err := h.engine.ReconcileUnknown(ctx, steppedUpOwner(h.clock.Now()), task.ID,
		app.ReconciliationResolution{
			Outcome:  domain.TaskOutcomeFailed,
			Evidence: lateSnapshot.ID,
			Note:     "cannot verify the prior snapshot",
		}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("correction with missing prior snapshot = %v, want validation_failed", err)
	}
	if !hasReconciliationReason(t, h, task.ID, "evidence_snapshot_previous_missing") {
		t.Fatal("the missing-prior-snapshot refusal was not audited")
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

// reconciliationCutoff is the last recorded state instant a snapshot may cover.
func reconciliationCutoff(task domain.Task) time.Time {
	if task.FinishedAt != nil {
		return *task.FinishedAt
	}
	return task.UpdatedAt
}

// formatAuditInstant matches the audit detail's machine rendering of an instant.
func formatAuditInstant(value time.Time) string { return value.UTC().Format(time.RFC3339Nano) }

// lastAuditEventWithAction returns the newest event with one action.
func lastAuditEventWithAction(events []domain.AuditEvent, action string) *domain.AuditEvent {
	var found *domain.AuditEvent
	for index := range events {
		if events[index].Action == action {
			found = &events[index]
		}
	}
	return found
}

// hasReconciliationReason reports whether the task has a denied reconciliation event with the
// stable reason code.
func hasReconciliationReason(t *testing.T, h *harness, taskID domain.TaskID, reason string) bool {
	t.Helper()
	for _, event := range h.auditEvents(t, taskID) {
		if event.Action == domain.AuditActionTaskReconciled &&
			event.Outcome == contract.AuditOutcomeDenied &&
			event.Detail["reason_code"] == reason {
			return true
		}
	}
	return false
}

// mustOnlyManualRecord returns the single confirmed manual decision of a task.
func mustOnlyManualRecord(t *testing.T, h *harness, taskID domain.TaskID) persistence.TaskReconciliation {
	t.Helper()
	records, err := h.store.Tasks().ListReconciliations(context.Background(), taskID)
	if err != nil {
		t.Fatalf("list reconciliations: %v", err)
	}
	var found []persistence.TaskReconciliation
	for _, record := range records {
		if record.Kind == "manual" && !record.Correction {
			found = append(found, record)
		}
	}
	if len(found) != 1 {
		t.Fatalf("manual records = %d, want exactly one confirmed decision", len(found))
	}
	return found[0]
}

// sameReconciliation compares two ledger rows by value, dereferencing the optional step-up
// evidence so a re-read row is not reported as changed merely because its pointers differ.
func sameReconciliation(left, right persistence.TaskReconciliation) bool {
	if left.ID != right.ID || left.TaskID != right.TaskID || left.Sequence != right.Sequence ||
		left.Kind != right.Kind || left.Decision != right.Decision ||
		left.FromStatus != right.FromStatus || left.ToStatus != right.ToStatus ||
		left.Attempt != right.Attempt || left.EvidenceSnapshotID != right.EvidenceSnapshotID ||
		left.Reason != right.Reason || left.ActorKind != right.ActorKind ||
		left.ActorID != right.ActorID || left.ActorRole != right.ActorRole ||
		left.Correction != right.Correction || left.Supersedes != right.Supersedes ||
		!left.CreatedAt.Equal(right.CreatedAt) {
		return false
	}
	if (left.StepUpMethod == nil) != (right.StepUpMethod == nil) ||
		(left.StepUpAt == nil) != (right.StepUpAt == nil) {
		return false
	}
	if left.StepUpMethod != nil && *left.StepUpMethod != *right.StepUpMethod {
		return false
	}
	if left.StepUpAt != nil && !left.StepUpAt.Equal(*right.StepUpAt) {
		return false
	}
	return true
}

func sameTimestampPtr(left, right *domain.Timestamp) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return left.Equal(*right)
}

func sameTaskResult(left, right *domain.TaskResult) bool {
	return reflect.DeepEqual(left, right)
}
