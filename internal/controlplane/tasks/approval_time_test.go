package tasks_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func TestStepUpRenewalUsesVerifiedTimeOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newDryRunHarness(t)
	plan := blockedCriticalPlan(t, h, "step-up-clock")
	h.clock.Advance(time.Minute)
	decision := domain.DecisionRequest{
		Approve: true, ExpectedFingerprint: plan.Fingerprint,
		StepUpMethod: contract.StepUpMethodWebauthn, StepUpAt: testNow.Add(time.Hour),
	}
	first, err := h.engine.DecideApproval(ctx, planApprover(testNow), plan.ID, decision)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if first.StepUp == nil || !first.StepUp.SatisfiedAt.Equal(testNow) || first.StepUp.Method != contract.StepUpMethodTOTP ||
		first.DecidedAt == nil || !first.DecidedAt.Equal(h.clock.Now()) {
		t.Fatalf("approval did not use authenticated actor and service clock: %+v", first)
	}

	h.clock.Advance(3 * time.Minute)
	verified := h.clock.Now().Add(-time.Minute)
	actor := planApprover(verified)
	other := actor
	other.Principal.ID = testUserID
	if _, err := h.engine.DecideApproval(ctx, other, plan.ID, decision); !isAuthCode(err, app.AuthCodePermissionDenied) {
		t.Fatalf("different approver: %v", err)
	}

	// Serialize only in the production writer. Every retry presents exactly the same evidence.
	const retries = 4
	start := make(chan struct{})
	type result struct {
		approval domain.Approval
		err      error
	}
	results := make(chan result, retries)
	for i := 0; i < retries; i++ {
		go func() {
			<-start
			renewed, renewErr := h.engine.DecideApproval(ctx, actor, plan.ID, decision)
			results <- result{renewed, renewErr}
		}()
	}
	overrideDone := make(chan error, 1)
	go func() {
		<-start
		_, grantErr := h.engine.GrantEmergencyOverride(ctx, actor, plan.ID, domain.EmergencyOverride{
			PlanID: plan.ID, PlanFingerprint: plan.Fingerprint,
			Reason:                 "owner reviewed the uncertain relationship",
			ClearedRelationshipIDs: domain.BlockingRelationshipIDs(plan.Impact),
		})
		overrideDone <- grantErr
	}()
	close(start)
	until := verified.Add(5 * time.Minute)
	for i := 0; i < retries; i++ {
		got := <-results
		if got.err != nil {
			t.Errorf("renew: %v", got.err)
			continue
		}
		a := got.approval
		if a.ID != first.ID || a.PlanFingerprint != plan.Fingerprint || !a.ExpiresAt.Equal(first.ExpiresAt) ||
			a.DecidedAt == nil || !a.DecidedAt.Equal(*first.DecidedAt) || a.DecidedBy == nil || a.DecidedBy.ID != actor.Principal.ID ||
			a.StepUp == nil || !a.StepUp.SatisfiedAt.Equal(verified) || a.StepUp.ValidUntil == nil || !a.StepUp.ValidUntil.Equal(until) {
			t.Errorf("renewal changed decision or used the request clock: %+v", a)
		}
	}
	if err := <-overrideDone; err != nil {
		t.Fatalf("concurrent override: %v", err)
	}

	conflict := actor
	conflict.StepUpMethod = contract.StepUpMethodRecoveryCode
	unknown := planApprover(h.clock.Now())
	unknown.StepUpMethod = "unknown"
	for _, invalid := range []app.Actor{planApprover(testNow), conflict, unknown, planApprover(h.clock.Now().Add(time.Second))} {
		if _, err := h.engine.DecideApproval(ctx, invalid, plan.ID, decision); !isAuthCode(err, app.AuthCodeStepUpRequired) {
			t.Fatalf("invalid renewal with %q at %v: %v", invalid.StepUpMethod, invalid.StepUpAt, err)
		}
	}
	stored, err := h.store.Plans().GetApproval(ctx, first.ID)
	if err != nil {
		t.Fatalf("read approval: %v", err)
	}
	if stored.EmergencyOverride == nil || stored.StepUp == nil || !stored.StepUp.SatisfiedAt.Equal(verified) ||
		stored.StepUp.Method != actor.StepUpMethod {
		t.Fatalf("lost override or verification: %+v", stored)
	}

	grants, renewals := 0, 0
	for _, event := range auditEventsForPlan(t, h, plan.ID) {
		switch event.Action {
		case domain.AuditActionApprovalGranted:
			grants++
			if event.Detail["step_up_at"] != testNow.Format(time.RFC3339Nano) {
				t.Errorf("wrong initial verification time: %v", event.Detail)
			}
		case domain.AuditActionApprovalStepUp:
			renewals++
			if event.Detail["step_up_at"] != verified.Format(time.RFC3339Nano) ||
				event.Detail["step_up_valid_until"] != until.Format(time.RFC3339Nano) {
				t.Errorf("wrong renewal times: %v", event.Detail)
			}
		}
	}
	if grants != 1 || renewals != 1 {
		t.Fatalf("grants = %d, renewals = %d, want one each", grants, renewals)
	}
	h.clock.Advance(until.Sub(h.clock.Now()))
	if _, err := h.engine.SubmitTask(ctx, planCreator(), plan.ID, plan.Fingerprint, "expired-renewal"); !isAuthCode(err, app.AuthCodeStepUpRequired) {
		t.Fatalf("submit at renewal expiry: %v", err)
	}
}

func TestStepUpRejectionUsesVerifiedTime(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t)
	created, err := h.engine.CreatePlan(ctx, planCreator(), highRiskPlanInput("rejection-time"))
	if err != nil {
		t.Fatalf("create plan: %v", err)
	}
	h.clock.Advance(4 * time.Minute)
	decision := domain.DecisionRequest{Approve: false, StepUpAt: h.clock.Now()}
	approval, err := h.engine.DecideApproval(ctx, planApprover(testNow), created.Value.ID, decision)
	if err != nil {
		t.Fatalf("reject: %v", err)
	}
	if approval.Status() != contract.ApprovalStatusRejected || approval.StepUp == nil ||
		!approval.StepUp.SatisfiedAt.Equal(testNow) || approval.DecidedAt == nil || !approval.DecidedAt.Equal(h.clock.Now()) {
		t.Fatalf("incorrect rejection evidence: %+v", approval)
	}
}
