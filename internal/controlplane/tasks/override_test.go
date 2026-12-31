package tasks_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

// Issue #43 acceptance: the one-time Owner emergency override that unblocks exactly the uncertain
// relationship set a Critical plan froze.
//
// The plan is built through the real CreatePlan over the real Resource Graph, so the blocked set
// is the #41 analysis result rather than a hand-written snapshot.

var criticalPackageNames = []string{
	"critical-package-a", "critical-package-b", "critical-package-c",
	"critical-package-d", "critical-package-e",
}

// criticalPackagePlan creates a Critical package.upgrade plan whose five package targets plus the
// node raise the deploy risk to Critical. When blocked is true one package target has an
// Unverified relationship to the fixture container, so the frozen snapshot carries a blocked edge.
func criticalPackagePlan(t *testing.T, h *harness, key string, blocked bool) domain.Plan {
	t.Helper()
	ctx := context.Background()
	observed := testNow.UTC().Format("2006-01-02T15:04:05.000000000Z")
	for _, name := range criticalPackageNames {
		id := corepackages.PackageResourceID(domain.NodeID(testNodeID), name, "amd64")
		if _, err := h.store.Database().Writer().ExecContext(ctx, `INSERT INTO resources
			(id, kind, node_id, display_name, visibility, provenance_source,
			 provenance_observed_at, updated_at)
			VALUES (?, 'package', ?, ?, 'active', 'agent_discovery', ?, ?)`,
			id, testNodeID, name, observed, observed); err != nil {
			t.Fatalf("seed critical package %s: %v", name, err)
		}
	}
	if blocked {
		targetID := corepackages.PackageResourceID(
			domain.NodeID(testNodeID), criticalPackageNames[0], "amd64")
		if _, err := h.store.ResourceGraph().ApplyRelationships(ctx, []domain.RelationshipObservation{{
			FromResourceID: targetID,
			ToResourceID:   dryRunContainer,
			Type:           contract.RelationshipTypeContains,
			Source:         contract.RelationshipSourceAgentDiscovery,
			Visibility:     contract.ResourceVisibilityUnverified,
			ObservedAt:     h.clock.Now(),
		}}, h.clock.Now()); err != nil {
			t.Fatalf("record unverified dependency: %v", err)
		}
	}
	created, err := h.engine.CreatePlan(ctx, planCreator(),
		packagePlanInput(key, testNodeID, "1.1", criticalPackageNames...))
	if err != nil {
		t.Fatalf("create critical package plan: %v", err)
	}
	plan := created.Value
	if plan.Risk != contract.RiskLevelCritical {
		t.Fatalf("risk = %q, want critical", plan.Risk)
	}
	if blocked && len(plan.Impact.BlockingRelationships()) == 0 {
		t.Fatalf("impact = %+v, want at least one blocked relationship", plan.Impact)
	}
	if !blocked && len(plan.Impact.BlockingRelationships()) != 0 {
		t.Fatalf("impact = %+v, want no blocked relationships", plan.Impact)
	}
	return plan
}

// blockedCriticalPlan creates a Critical plan whose frozen snapshot contains one Unverified edge.
func blockedCriticalPlan(t *testing.T, h *harness, key string) domain.Plan {
	t.Helper()
	return criticalPackagePlan(t, h, "blocked-critical-"+key, true)
}

// TestEmergencyOverrideIsRequiredForBlockedCriticalPlan is the gate and the happy path: no
// override means no execution, an exact Owner override means one execution.
func TestEmergencyOverrideIsRequiredForBlockedCriticalPlan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := blockedCriticalPlan(t, h, "gate")
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}

	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "blocked-submit"); !isAuthCode(err, app.AuthCodePreconditionFailed) {
		t.Fatalf("submit without override = %v, want precondition_failed", err)
	}
	if !hasAuditReason(t, h, plan.ID, "blocked_relationships_unconfirmed") {
		t.Fatal("the blocked submission was not audited")
	}

	blockedIDs := domain.BlockingRelationshipIDs(plan.Impact)
	if len(blockedIDs) == 0 {
		t.Fatal("the plan has no blocked relationship ids")
	}
	reason := "owner reviewed the unverified edge and confirmed the reboot is required"

	// Only an Owner may grant it, and only with a fresh factor.
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpAdmin(testNow), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: reason, ClearedRelationshipIDs: blockedIDs,
	}); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("admin override = %v, want permission_denied", err)
	}
	staleOwner := steppedUpOwner(testNow.Add(-time.Hour))
	if _, err := h.engine.GrantEmergencyOverride(ctx, staleOwner, plan.ID, domain.EmergencyOverride{
		ClearedRelationshipIDs: blockedIDs, Reason: reason,
	}); !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("override with an old factor = %v, want step_up_required", err)
	}
	// A subset (or a superset) would widen or narrow what the Owner reviewed.
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(testNow), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: reason, ClearedRelationshipIDs: append(blockedIDs, "00000000-0000-4000-8000-000000000000"),
	}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("override with an extra relationship = %v, want validation_failed", err)
	}

	approval, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(testNow), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: reason, ClearedRelationshipIDs: blockedIDs,
	})
	if err != nil {
		t.Fatalf("grant override: %v", err)
	}
	if approval.EmergencyOverride == nil {
		t.Fatal("the granted approval does not carry the override")
	}
	if approval.EmergencyOverride.ApprovedBy.ID != approverUserID {
		t.Fatalf("override approver = %q, want the Owner", approval.EmergencyOverride.ApprovedBy.ID)
	}
	if !containsAction(auditActionsForPlan(t, h, plan.ID), domain.AuditActionPlanOverrideGranted) {
		t.Fatal("the override grant was not audited")
	}
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(testNow), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: reason, ClearedRelationshipIDs: blockedIDs,
	}); !isAuthCode(err, app.AuthCodeStateTransitionRejected) {
		t.Fatalf("a second override = %v, want state_transition_rejected", err)
	}

	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "override-submit"); err != nil {
		t.Fatalf("submit with override: %v", err)
	}
	actions := auditActionsForPlan(t, h, plan.ID)
	if !containsAction(actions, domain.AuditActionPlanOverrideUsed) {
		t.Fatalf("the one-time consumption was not audited: %v", actions)
	}
}

// TestEmergencyOverrideExpiresWithTheApproval proves the override inherits the approval's expiry:
// once the window closes, neither the override nor the plan can execute.
func TestEmergencyOverrideExpiresWithTheApproval(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := blockedCriticalPlan(t, h, "expiry")
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	blockedIDs := domain.BlockingRelationshipIDs(plan.Impact)
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(testNow), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: "owner accepted the unverified edge for this reboot", ClearedRelationshipIDs: blockedIDs,
	}); err != nil {
		t.Fatalf("grant override: %v", err)
	}

	// The Critical approval window is 15 minutes; the override has no longer life.
	h.clock.Advance(16 * time.Minute)
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "expired-override-submit"); !isAuthCode(err, app.AuthCodeApprovalExpired) {
		t.Fatalf("submit after expiry = %v, want approval_expired", err)
	}
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(h.clock.Now()), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: "late owner override", ClearedRelationshipIDs: blockedIDs,
	}); err == nil {
		t.Fatal("granting an override after the approval window closed must be refused")
	}
	if !containsAction(auditActionsForPlan(t, h, plan.ID), domain.AuditActionPlanOverrideRefused) {
		t.Fatal("the refused late override was not audited")
	}
}

// TestEmergencyOverrideRejectsANonBlockedPlan keeps the override tight: a plan with no uncertain
// relationship has nothing to clear.
func TestEmergencyOverrideRejectsANonBlockedPlan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := criticalPackagePlan(t, h, "unblocked-critical", false)
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(testNow), plan.ID, domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: "owner override with nothing to clear", ClearedRelationshipIDs: []string{"00000000-0000-4000-8000-000000000000"},
	}); !isAuthCode(err, app.AuthCodeValidationFailed) {
		t.Fatalf("override on an unblocked plan = %v, want validation_failed", err)
	}
	// The plan is not blocked, so it needs no override to execute.
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "unblocked-submit"); err != nil {
		t.Fatalf("submit an unblocked critical plan: %v", err)
	}
}

// TestEmergencyOverrideRefusalsAreAudited proves every gate of the privileged override leaves a
// denied record, including the ones that fail before the plan is loaded.
func TestEmergencyOverrideRefusalsAreAudited(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := blockedCriticalPlan(t, h, "refusals")
	if _, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
	}); err != nil {
		t.Fatalf("approve: %v", err)
	}
	blockedIDs := domain.BlockingRelationshipIDs(plan.Impact)
	request := domain.EmergencyOverride{
		PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
		Reason: "owner reviewed the unverified edge", ClearedRelationshipIDs: blockedIDs,
	}

	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpAdmin(testNow), plan.ID, request); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("admin override = %v, want permission_denied", err)
	}
	if !hasOverrideReason(t, h, plan.ID, "role_not_owner") {
		t.Fatal("the non-Owner refusal was not audited")
	}
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOperator(testNow), plan.ID, request); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("operator override = %v, want permission_denied", err)
	}
	if !hasOverrideReason(t, h, plan.ID, "permission_not_granted") {
		t.Fatal("the missing-permission refusal was not audited")
	}
	stale := steppedUpOwner(testNow.Add(-time.Hour))
	if _, err := h.engine.GrantEmergencyOverride(ctx, stale, plan.ID, request); !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("override with an old factor = %v, want step_up_required", err)
	}
	if !hasOverrideReason(t, h, plan.ID, "step_up_required") {
		t.Fatal("the step-up refusal was not audited")
	}

	h.clock.Advance(16 * time.Minute)
	if _, err := h.engine.GrantEmergencyOverride(ctx, steppedUpOwner(h.clock.Now()), plan.ID, request); !isAuthCode(err, app.AuthCodeApprovalExpired) {
		t.Fatalf("override after expiry = %v, want approval_expired", err)
	}
	if !hasOverrideReason(t, h, plan.ID, "approval_window_closed") {
		t.Fatal("the expiry refusal was not audited")
	}
}

// hasOverrideReason reports whether the plan has a denied override event with the stable reason.
func hasOverrideReason(t *testing.T, h *harness, planID domain.PlanID, reason string) bool {
	t.Helper()
	for _, event := range auditEventsForPlan(t, h, planID) {
		if event.Action == domain.AuditActionPlanOverrideRefused &&
			event.Outcome == contract.AuditOutcomeDenied &&
			event.Detail["reason_code"] == reason {
			return true
		}
	}
	return false
}
