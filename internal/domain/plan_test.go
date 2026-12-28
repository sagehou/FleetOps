package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func userPrincipal(t *testing.T) domain.Principal {
	t.Helper()
	principal, err := domain.NewPrincipal(contract.PrincipalKindUser, "user-1")
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	return principal
}

// TestApprovalWindowIsContractData checks that approval lifetimes come from the contract, so an
// adapter cannot widen a window for a high-risk operation.
func TestApprovalWindowIsContractData(t *testing.T) {
	expected := map[domain.RiskLevel]domain.Seconds{
		contract.RiskLevelLow:      86400,
		contract.RiskLevelMedium:   7200,
		contract.RiskLevelHigh:     1800,
		contract.RiskLevelCritical: 900,
	}
	for risk, want := range expected {
		got, err := domain.ApprovalWindow(risk)
		if err != nil {
			t.Fatalf("ApprovalWindow(%q): %v", risk, err)
		}
		if got != want {
			t.Fatalf("ApprovalWindow(%q) = %d, want %d", risk, got, want)
		}
	}
	if _, err := domain.ApprovalWindow("catastrophic"); err == nil {
		t.Fatalf("an undeclared risk level must be rejected")
	}
}

// TestApprovalRequiresFreshStepUp enforces that an approval without MFA evidence is refused.
func TestApprovalRequiresFreshStepUp(t *testing.T) {
	plan := newPlan(t, contract.RiskLevelHigh)
	approval, err := domain.NewApproval("approval-1", plan, userPrincipal(t), fixedNow)
	if err != nil {
		t.Fatalf("NewApproval: %v", err)
	}
	decider := userPrincipal(t)

	noStepUp := domain.DecisionRequest{Approve: true, At: fixedNow}
	if err := approval.Decide(noStepUp, plan, decider); err == nil {
		t.Fatalf("approval without step-up must fail")
	}

	withStepUp := domain.DecisionRequest{Approve: true, StepUpMethod: contract.StepUpMethodWebauthn, At: fixedNow}
	for _, at := range []time.Time{{}, fixedNow.Add(time.Nanosecond), fixedNow.Add(-5 * time.Minute)} {
		withStepUp.StepUpAt = at
		if err := approval.Decide(withStepUp, plan, decider); !errors.Is(err, domain.ErrApprovalStepUpRequired) {
			t.Fatalf("verification at %v: got %v, want step-up refusal", at, err)
		}
	}
	withStepUp.StepUpAt = fixedNow.Add(-5*time.Minute + time.Nanosecond)
	badMethod := withStepUp
	badMethod.StepUpMethod = "unknown"
	if err := approval.Decide(badMethod, plan, decider); !errors.Is(err, domain.ErrApprovalStepUpRequired) {
		t.Fatalf("unknown method: got %v, want step-up refusal", err)
	}
	if err := approval.Decide(withStepUp, plan, decider); err != nil {
		t.Fatalf("approval with step-up: %v", err)
	}
	if approval.Status() != contract.ApprovalStatusGranted {
		t.Fatalf("approval status = %q", approval.Status())
	}
	if !approval.SelfApproved {
		t.Fatalf("requester deciding their own plan should be recorded as self-approved")
	}
}

// TestApprovalRejectsFingerprintMismatch keeps the approval bound to the exact plan content.
func TestApprovalRejectsFingerprintMismatch(t *testing.T) {
	plan := newPlan(t, contract.RiskLevelMedium)
	approval, err := domain.NewApproval("approval-1", plan, userPrincipal(t), fixedNow)
	if err != nil {
		t.Fatalf("NewApproval: %v", err)
	}
	request := domain.DecisionRequest{
		Approve:             true,
		StepUpMethod:        contract.StepUpMethodTOTP,
		StepUpAt:            fixedNow,
		ExpectedFingerprint: "deadbeef",
		At:                  fixedNow,
	}
	if err := approval.Decide(request, plan, userPrincipal(t)); err == nil {
		t.Fatalf("a mismatched fingerprint must be rejected")
	}
	if approval.Status() != contract.ApprovalStatusPending {
		t.Fatalf("a rejected decision must not change the approval state, got %q", approval.Status())
	}
}

// TestApprovalExpiresByRisk checks that an expired window cannot be approved retroactively.
func TestApprovalExpiresByRisk(t *testing.T) {
	for risk, lifetime := range map[domain.RiskLevel]time.Duration{
		contract.RiskLevelLow:      24 * time.Hour,
		contract.RiskLevelMedium:   2 * time.Hour,
		contract.RiskLevelHigh:     30 * time.Minute,
		contract.RiskLevelCritical: 15 * time.Minute,
	} {
		t.Run(string(risk), func(t *testing.T) {
			plan := newPlan(t, risk)
			plan.ExpiresAt = fixedNow.Add(lifetime)
			for _, offset := range []time.Duration{-time.Nanosecond, 0} {
				approval, err := domain.NewApproval("approval-1", plan, userPrincipal(t), fixedNow)
				if err != nil {
					t.Fatalf("NewApproval: %v", err)
				}
				at := plan.ExpiresAt.Add(offset)
				err = approval.Decide(domain.DecisionRequest{
					Approve: true, StepUpMethod: contract.StepUpMethodTOTP, StepUpAt: at, At: at,
				}, plan, userPrincipal(t))
				if offset < 0 && err != nil {
					t.Fatalf("before expiry: %v", err)
				}
				if offset == 0 && !errors.Is(err, domain.ErrApprovalWindowClosed) {
					t.Fatalf("at expiry: got %v, want closed window", err)
				}
			}
		})
	}
}

// TestAgentCannotApprove proves approval authority is reserved for a human principal.
func TestAgentCannotApprove(t *testing.T) {
	plan := newPlan(t, contract.RiskLevelLow)
	approval, err := domain.NewApproval("approval-1", plan, userPrincipal(t), fixedNow)
	if err != nil {
		t.Fatalf("NewApproval: %v", err)
	}
	agent, err := domain.NewPrincipal(contract.PrincipalKindAgent, "agent-1")
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	request := domain.DecisionRequest{Approve: true, StepUpMethod: contract.StepUpMethodTOTP, StepUpAt: fixedNow, At: fixedNow}
	if err := approval.Decide(request, plan, agent); err == nil {
		t.Fatalf("an Agent principal must not approve a plan")
	}
}

// TestEmergencyOverrideIsBoundToPlan enforces the one-time, fingerprint-bound Owner override.
func TestEmergencyOverrideIsBoundToPlan(t *testing.T) {
	plan := newPlan(t, contract.RiskLevelCritical)
	override := domain.EmergencyOverride{
		PlanID:                 plan.ID,
		PlanFingerprint:        "other-fingerprint",
		Reason:                 "verified by hand against the host console",
		ClearedRelationshipIDs: []string{"rel-1"},
		ApprovedAt:             fixedNow,
		ApprovedBy:             userPrincipal(t),
	}
	if err := override.Validate(plan, 8); err == nil {
		t.Fatalf("an override bound to a different fingerprint must be rejected")
	}
	override.PlanFingerprint = plan.Fingerprint
	if err := override.Validate(plan, 8); err != nil {
		t.Fatalf("a correctly bound override should validate: %v", err)
	}
	if err := override.Validate(plan, 1000); err == nil {
		t.Fatalf("a reason shorter than the minimum must be rejected")
	}

	nonCritical := newPlan(t, contract.RiskLevelMedium)
	override.PlanID = nonCritical.ID
	override.PlanFingerprint = nonCritical.Fingerprint
	if err := override.Validate(nonCritical, 8); err == nil {
		t.Fatalf("an override must apply only to Critical plans")
	}
}

// TestPlanValidationRejectsUnsafeContent covers self-dependency, unknown dependencies, cycles
// and a missing target set, which are the plan shapes that would break the engine.
func TestPlanValidationRejectsUnsafeContent(t *testing.T) {
	valid := newPlan(t, contract.RiskLevelLow)
	valid.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}
	valid.Steps = []domain.PlanStep{
		{StepID: "prepare", Operation: "systemd.stop", FailurePolicy: contract.TaskStepFailurePolicyStopDependents},
		{StepID: "restart", Operation: "systemd.start", DependsOn: []string{"prepare"}, FailurePolicy: contract.TaskStepFailurePolicyStopDependents},
	}
	if err := valid.Validate(100); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}

	noTargets := newPlan(t, contract.RiskLevelLow)
	noTargets.Steps = valid.Steps
	if err := noTargets.Validate(100); err == nil {
		t.Fatalf("a plan without targets must be rejected")
	}

	selfDependency := newPlan(t, contract.RiskLevelLow)
	selfDependency.Targets = valid.Targets
	selfDependency.Steps = []domain.PlanStep{
		{StepID: "loop", Operation: "systemd.restart", DependsOn: []string{"loop"}, FailurePolicy: contract.TaskStepFailurePolicyStopDependents},
	}
	if err := selfDependency.Validate(100); err == nil {
		t.Fatalf("a self-dependent step must be rejected")
	}

	unknownDependency := newPlan(t, contract.RiskLevelLow)
	unknownDependency.Targets = valid.Targets
	unknownDependency.Steps = []domain.PlanStep{
		{StepID: "restart", Operation: "systemd.restart", DependsOn: []string{"ghost"}, FailurePolicy: contract.TaskStepFailurePolicyStopDependents},
	}
	if err := unknownDependency.Validate(100); err == nil {
		t.Fatalf("a dependency on an unknown step must be rejected")
	}

	cyclic := newPlan(t, contract.RiskLevelLow)
	cyclic.Targets = valid.Targets
	cyclic.Steps = []domain.PlanStep{
		{StepID: "a", Operation: "op.a", DependsOn: []string{"b"}, FailurePolicy: contract.TaskStepFailurePolicyStopDependents},
		{StepID: "b", Operation: "op.b", DependsOn: []string{"a"}, FailurePolicy: contract.TaskStepFailurePolicyStopDependents},
	}
	if err := cyclic.Validate(100); err == nil {
		t.Fatalf("a cyclic dependency must be rejected")
	}

	tooMany := newPlan(t, contract.RiskLevelLow)
	tooMany.Targets = valid.Targets
	tooMany.Steps = valid.Steps
	if err := tooMany.Validate(1); err == nil {
		t.Fatalf("a plan exceeding the step bound must be rejected")
	}
}

// TestAuditEventRequiresChainHash proves an audit record without integrity linkage is refused.
func TestAuditEventRequiresChainHash(t *testing.T) {
	event := domain.AuditEvent{
		ID:         "audit-1",
		Sequence:   1,
		OccurredAt: fixedNow,
		RecordedAt: fixedNow,
		Action:     "auth.session.created",
		Outcome:    contract.AuditOutcomeSuccess,
		Actor:      domain.AuditActor{Principal: userPrincipal(t), PrincipalKind: contract.PrincipalKindUser},
	}
	if err := event.Validate(); err == nil {
		t.Fatalf("an audit event without a chain hash must be rejected")
	}
	event.Integrity = domain.AuditIntegrity{PrevHash: "genesis", Hash: "abc123"}
	if err := event.Validate(); err != nil {
		t.Fatalf("a linked audit event should validate: %v", err)
	}
}

// TestAgentAuditEventsRecordOwningUser keeps the permission ceiling visible in audit.
func TestAgentAuditEventsRecordOwningUser(t *testing.T) {
	agentPrincipal, err := domain.NewPrincipal(contract.PrincipalKindAgent, "agent-1")
	if err != nil {
		t.Fatalf("NewPrincipal: %v", err)
	}
	event := domain.AuditEvent{
		ID:         "audit-1",
		Sequence:   7,
		OccurredAt: fixedNow,
		RecordedAt: fixedNow,
		Action:     "task.claimed",
		Outcome:    contract.AuditOutcomeSuccess,
		Actor:      domain.AuditActor{Principal: agentPrincipal, PrincipalKind: contract.PrincipalKindAgent},
		Integrity:  domain.AuditIntegrity{PrevHash: "genesis", Hash: "abc123"},
	}
	if err := event.Validate(); err == nil {
		t.Fatalf("an agent audit event without an owning user must be rejected")
	}
	owner := domain.UserID("user-1")
	event.Actor.OwningUserID = &owner
	if err := event.Validate(); err != nil {
		t.Fatalf("an attributed agent audit event should validate: %v", err)
	}
}

// TestEffectivePolicyPrecedence checks node > group > global resolution.
func TestEffectivePolicyPrecedence(t *testing.T) {
	sampling := func(normal domain.Seconds) domain.SamplingPolicy {
		return domain.SamplingPolicy{NormalSeconds: normal, AnomalySeconds: 15, SevereAnomalySeconds: 5}
	}
	upload := domain.UploadPolicy{NormalSeconds: 900, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60, CriticalEventsImmediate: true}
	global := &domain.CollectionPolicy{
		ID: "policy-global", Scope: contract.CollectionPolicyScopeGlobal, Revision: 1, RevisionID: "rev-g",
		Categories: []domain.MetricCategory{contract.MetricCategoryBasic},
		Sampling:   sampling(60), Upload: upload, Anomaly: domain.DefaultAnomalyPolicy(),
	}
	group := &domain.CollectionPolicy{
		ID: "policy-group", Scope: contract.CollectionPolicyScopeNodeGroup, ScopeID: ptr("group-1"), Revision: 2, RevisionID: "rev-1",
		Categories: []domain.MetricCategory{contract.MetricCategoryBasic, contract.MetricCategoryDocker},
		Sampling:   sampling(30), Upload: upload, Anomaly: domain.DefaultAnomalyPolicy(),
	}
	node := &domain.CollectionPolicy{
		ID: "policy-node", Scope: contract.CollectionPolicyScopeNode, ScopeID: ptr("node-1"), Revision: 3, RevisionID: "rev-2",
		Categories: []domain.MetricCategory{contract.MetricCategoryBasic},
		Sampling:   sampling(45), Upload: upload, Anomaly: domain.DefaultAnomalyPolicy(),
	}

	effective, err := domain.ResolveEffectivePolicy(global, group, node, contract.SamplingTierNormal)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	if effective.ResolvedFrom != contract.CollectionPolicyScopeNode {
		t.Fatalf("narrowest scope should win, got %q", effective.ResolvedFrom)
	}
	if effective.Sampling.NormalSeconds != 45 {
		t.Fatalf("node sampling should win, got %d", effective.Sampling.NormalSeconds)
	}
	if len(effective.Categories) != 1 || effective.Categories[0] != contract.MetricCategoryBasic {
		t.Fatalf("categories should come from the node policy, got %v", effective.Categories)
	}

	onlyGlobalGroup, err := domain.ResolveEffectivePolicy(global, group, nil, contract.SamplingTierNormal)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	if onlyGlobalGroup.Sampling.NormalSeconds != 30 {
		t.Fatalf("group sampling should win over global, got %d", onlyGlobalGroup.Sampling.NormalSeconds)
	}

	if _, err := domain.ResolveEffectivePolicy(nil, nil, nil, contract.SamplingTierNormal); err == nil {
		t.Fatalf("resolving with no policy at all must fail")
	}
	if _, err := domain.ResolveEffectivePolicy(group, nil, nil, contract.SamplingTierNormal); err == nil {
		t.Fatalf("a group policy in the global slot must be rejected")
	}
}

// TestCollectionPolicyRejectsInvertedTiers keeps anomaly sampling denser than normal sampling.
func TestCollectionPolicyRejectsInvertedTiers(t *testing.T) {
	policy := domain.CollectionPolicy{
		Name:       "inverted",
		Scope:      contract.CollectionPolicyScopeGlobal,
		Revision:   1,
		Categories: []domain.MetricCategory{contract.MetricCategoryBasic},
		Sampling:   domain.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 120, SevereAnomalySeconds: 5},
		Upload:     domain.UploadPolicy{NormalSeconds: 900, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60},
	}
	if err := policy.Validate(); err == nil {
		t.Fatalf("anomaly sampling slower than normal must be rejected")
	}
	policy.Sampling.AnomalySeconds = 15
	if err := policy.Validate(); err != nil {
		t.Fatalf("a coherent policy should validate: %v", err)
	}
}

// TestMetricBatchRejectsDuplicateSamples protects deduplication inside one at-least-once batch.
func TestMetricBatchRejectsDuplicateSamples(t *testing.T) {
	batch := domain.MetricBatch{
		BatchID: "batch-1",
		NodeID:  "node-1",
		AgentID: "agent-1",
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{
			{SampleID: "s1", SeriesKey: "system.cpu.usage_percent", Kind: contract.MetricKindGauge, Unit: contract.MetricUnitPercent, SampledAt: fixedNow},
			{SampleID: "s1", SeriesKey: "system.cpu.usage_percent", Kind: contract.MetricKindGauge, Unit: contract.MetricUnitPercent, SampledAt: fixedNow},
		},
	}
	if err := batch.Validate(5000); err == nil {
		t.Fatalf("duplicate sample ids inside one batch must be rejected")
	}
	batch.Samples = batch.Samples[:1]
	if err := batch.Validate(5000); err != nil {
		t.Fatalf("a valid batch should pass: %v", err)
	}
}

// TestMetricSampleValidatesSeriesAndState covers the sample-level invariants.
func TestMetricSampleValidatesSeriesAndState(t *testing.T) {
	good := domain.MetricSample{SampleID: "s1", SeriesKey: "docker.container.abc.state", Kind: contract.MetricKindState, StateValue: "running", Unit: contract.MetricUnitBool, SampledAt: fixedNow}
	if err := good.Validate(); err != nil {
		t.Fatalf("valid sample rejected: %v", err)
	}
	badSeries := good
	badSeries.SeriesKey = "user supplied text with spaces"
	if err := badSeries.Validate(); err == nil {
		t.Fatalf("a non-schema series key must be rejected")
	}
	missingState := good
	missingState.StateValue = ""
	if err := missingState.Validate(); err == nil {
		t.Fatalf("a state metric without state_value must be rejected")
	}
	missingID := good
	missingID.SampleID = ""
	if err := missingID.Validate(); err == nil {
		t.Fatalf("a sample without a deduplication id must be rejected")
	}
}

// TestStateTransitionErrorIsComparable keeps adapters able to map one sentinel to one error code.
func TestStateTransitionErrorIsComparable(t *testing.T) {
	node, err := domain.NewNode("node-1", "edge", fixedNow)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	err = node.ApplyTrigger("operator_enabled", fixedNow)
	if !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("expected ErrStateTransition, got %v", err)
	}
}

func newPlan(t *testing.T, risk domain.RiskLevel) *domain.Plan {
	t.Helper()
	plan, err := domain.NewPlan("plan-1", "systemd.restart", risk, "fingerprint-abc", userPrincipal(t), fixedNow)
	if err != nil {
		t.Fatalf("NewPlan: %v", err)
	}
	plan.ExpiresAt = plan.CreatedAt.Add(15 * time.Minute)
	return plan
}

func ptr[T any](value T) *T { return &value }
