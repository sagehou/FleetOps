package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// expiryOffset is the one-minute offset the expiry fixtures use.
const expiryOffset = time.Minute

// taskEngineTask builds a claimable task fixture.
func taskEngineTask(t *testing.T, status domain.TaskStatus) *domain.Task {
	t.Helper()
	task, err := domain.NewTask("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "systemd.restart",
		contract.RiskLevelHigh, domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"}, fixedNow)
	if err != nil {
		t.Fatalf("build task: %v", err)
	}
	task.PlanFingerprint = "sha256:claim-rules"
	task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}
	step, err := domain.HydrateTaskStep("restart", contract.TaskStepLifecycleInitial, "systemd.restart")
	if err != nil {
		t.Fatalf("build step: %v", err)
	}
	step.FailurePolicy = contract.TaskStepFailurePolicyStopDependents
	task.Steps = []domain.TaskStep{*step}
	// Walk the declared path rather than assigning a status. Every state the fixture does not
	// need is listed explicitly so an added state cannot silently fall through here.
	switch status {
	case contract.TaskStatusApproved:
		if err := task.ApplyTrigger("approval_not_required", fixedNow); err != nil {
			t.Fatalf("approve: %v", err)
		}
	case contract.TaskStatusClaimed:
		if err := task.ApplyTrigger("approval_not_required", fixedNow); err != nil {
			t.Fatalf("approve: %v", err)
		}
		if err := task.ApplyTrigger("agent_claimed", fixedNow); err != nil {
			t.Fatalf("claim: %v", err)
		}
	case contract.TaskStatusCancelled:
		if err := task.ApplyTrigger("cancelled_before_start", fixedNow); err != nil {
			t.Fatalf("cancel: %v", err)
		}
	case contract.TaskStatusQueued, contract.TaskStatusAwaitingApproval, contract.TaskStatusRunning,
		contract.TaskStatusCancelling, contract.TaskStatusUnknown, contract.TaskStatusPartiallySucceeded,
		contract.TaskStatusSucceeded, contract.TaskStatusFailed, contract.TaskStatusExpired:
		t.Fatalf("the claim-rule fixture does not build a %q task", status)
	}
	return task
}

// claimContext builds a matching Agent claim context.
func claimContext() domain.ClaimContext {
	return domain.ClaimContext{
		AgentID:      "agent-1",
		NodeID:       "node-1",
		Capabilities: []domain.AgentCapabilityKind{contract.AgentCapabilityKindSystemdLifecycle},
		Now:          fixedNow,
	}
}

// TestClaimRulesAcceptAWellFormedTask proves the positive case: a matching node, capability and
// fresh TTL is claimable.
func TestClaimRulesAcceptAWellFormedTask(t *testing.T) {
	t.Parallel()
	task := taskEngineTask(t, contract.TaskStatusApproved)
	if err := task.Claimable(claimContext()); err != nil {
		t.Fatalf("a well-formed task must be claimable: %v", err)
	}
}

// TestClaimRulesRefuseEachPrecondition covers every refusal with its own stable reason, which is
// what makes a claim diagnosable instead of an empty answer.
func TestClaimRulesRefuseEachPrecondition(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*domain.Task, *domain.ClaimContext)
		want   domain.ClaimRejection
	}{
		{
			name: "not approved",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) {
				*task = *taskEngineTask(t, contract.TaskStatusCancelled)
			},
			want: domain.ClaimRejectedNotApproved,
		},
		{
			name: "already leased",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) {
				*task = *taskEngineTask(t, contract.TaskStatusClaimed)
			},
			want: domain.ClaimRejectedLeased,
		},
		{
			name: "expired",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) {
				deadline := fixedNow.Add(-expiryOffset)
				task.ExpiresAt = &deadline
			},
			want: domain.ClaimRejectedExpired,
		},
		{
			name: "another node",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) {
				task.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-2"}}
			},
			want: domain.ClaimRejectedNodeMismatch,
		},
		{
			name:   "missing capability",
			mutate: func(_ *domain.Task, ctx *domain.ClaimContext) { ctx.Capabilities = nil },
			want:   domain.ClaimRejectedCapability,
		},
		{
			name: "undeclared task type",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) {
				task.Type = "unknown.operation"
			},
			want: domain.ClaimRejectedCapability,
		},
		{
			name:   "no steps",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) { task.Steps = nil },
			want:   domain.ClaimRejectedIntegrity,
		},
		{
			name:   "missing fingerprint",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) { task.PlanFingerprint = "" },
			want:   domain.ClaimRejectedIntegrity,
		},
		{
			name: "step depends on a missing step",
			mutate: func(task *domain.Task, _ *domain.ClaimContext) {
				task.Steps[0].DependsOn = []string{"ghost"}
			},
			want: domain.ClaimRejectedIntegrity,
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			task := taskEngineTask(t, contract.TaskStatusApproved)
			ctx := claimContext()
			testCase.mutate(task, &ctx)
			err := task.Claimable(ctx)
			var claimErr *domain.ClaimError
			if !errors.As(err, &claimErr) {
				t.Fatalf("err = %v, want a ClaimError", err)
			}
			if claimErr.Reason != testCase.want {
				t.Fatalf("reason = %q, want %q", claimErr.Reason, testCase.want)
			}
			if !errors.Is(err, domain.ErrClaimRejected) {
				t.Fatalf("a claim refusal must wrap ErrClaimRejected")
			}
		})
	}
}

// TestCapabilityForTaskTypeIsDeclaredForEveryOperationFamily proves the mapping is explicit rather
// than a default, so an unrecognized operation is refused instead of assumed harmless.
func TestCapabilityForTaskTypeIsDeclaredForEveryOperationFamily(t *testing.T) {
	t.Parallel()
	cases := map[string]domain.AgentCapabilityKind{
		"systemd.restart":  contract.AgentCapabilityKindSystemdLifecycle,
		"systemd.start":    contract.AgentCapabilityKindSystemdLifecycle,
		"package.upgrade":  contract.AgentCapabilityKindPackageUpgrade,
		"docker.restart":   contract.AgentCapabilityKindDockerLifecycle,
		"compose.recreate": contract.AgentCapabilityKindDockerLifecycle,
		"backup.snapshot":  contract.AgentCapabilityKindBackupOrchestration,
		"config.snapshot":  contract.AgentCapabilityKindConfigSnapshot,
		"evidence.collect": contract.AgentCapabilityKindConfigSnapshot,
	}
	for taskType, want := range cases {
		got, ok := domain.CapabilityForTaskType(taskType)
		if !ok {
			t.Fatalf("%s has no declared capability mapping", taskType)
		}
		if got != want {
			t.Fatalf("%s = %q, want %q", taskType, got, want)
		}
	}
	for _, unmapped := range []string{"", "shell.exec", "unknown"} {
		if _, ok := domain.CapabilityForTaskType(unmapped); ok {
			t.Fatalf("%q must not map to a capability; an unknown operation is never assumed harmless", unmapped)
		}
	}
}

// TestTaskCancellationEdgesAreDeclaredForEveryLiveState proves the contract change this Issue
// makes is complete: every non-terminal, non-unknown state has a legal path to a stop.
//
// The frozen table before #20 had no operator cancellation for `approved` or `claimed`, so an
// accepted task could only be cancelled by revoking a permission. This test pins the added edges
// so a future edit cannot quietly remove them again.
func TestTaskCancellationEdgesAreDeclaredForEveryLiveState(t *testing.T) {
	t.Parallel()
	cancellable := map[domain.TaskStatus]string{
		contract.TaskStatusQueued:           "cancelled_before_start",
		contract.TaskStatusAwaitingApproval: "cancelled_before_start",
		contract.TaskStatusApproved:         "cancelled_before_start",
		contract.TaskStatusClaimed:          "cancel_requested",
		contract.TaskStatusRunning:          "cancel_requested",
	}
	for status, trigger := range cancellable {
		if !contract.TaskLifecycleCanTransition(status, trigger) {
			t.Fatalf("%s cannot apply %q: an accepted task must be cancellable", status, trigger)
		}
	}
	// `cancelling` is not cancellable again; a repeat request is idempotent at the service layer.
	if contract.TaskLifecycleCanTransition(contract.TaskStatusCancelling, "cancel_requested") {
		t.Fatalf("cancelling must not accept a second cancel_requested")
	}
	// An unreachable Agent cannot confirm a stop, so the stop must still reach a terminal state.
	if !contract.TaskLifecycleCanTransition(contract.TaskStatusCancelling, "lease_expired") {
		t.Fatalf("cancelling cannot apply lease_expired: an unconfirmed stop would hang forever")
	}
	// A step may fail while the task is being stopped.
	if !contract.TaskLifecycleCanTransition(contract.TaskStatusCancelling, "failed") {
		t.Fatalf("cancelling cannot apply failed: a failing step during a stop would be unrepresentable")
	}
	// Terminal states stay terminal.
	for _, terminal := range contract.TaskLifecycleTerminal {
		for _, trigger := range contract.TaskLifecycleTriggers {
			if contract.TaskLifecycleCanTransition(terminal, trigger) {
				t.Fatalf("terminal state %q accepts trigger %q", terminal, trigger)
			}
		}
	}
}

// TestTriggerForOutcomeMatchesTheDeclaredTable proves the outcome-to-trigger mapping never names an
// undeclared edge, which is what keeps a result report on the state machine.
func TestTriggerForOutcomeMatchesTheDeclaredTable(t *testing.T) {
	t.Parallel()
	outcomes := []domain.TaskOutcome{
		domain.TaskOutcomeSucceeded,
		domain.TaskOutcomeFailed,
		domain.TaskOutcomePartiallySucceeded,
		domain.TaskOutcomeCancelled,
		domain.TaskOutcomeUnknown,
	}
	live := []domain.TaskStatus{
		contract.TaskStatusRunning,
		contract.TaskStatusCancelling,
	}
	// A `cancelled` outcome is only reachable from `cancelling`: the contract has no direct
	// `running -> cancelled` edge, so a running task reports it as a cooperative stop instead.
	if _, err := domain.TriggerForOutcome(domain.TaskOutcomeCancelled, contract.TaskStatusRunning); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("a direct cancelled outcome from running must be refused, got %v", err)
	}
	// `claimed` is deliberately excluded: a result from that state would skip `running`, so the
	// mapping refuses it and the service applies the start edge first.
	if _, err := domain.TriggerForOutcome(domain.TaskOutcomeSucceeded, contract.TaskStatusClaimed); !errors.Is(err, domain.ErrStartRequired) {
		t.Fatalf("a result from claimed must require the start edge, got %v", err)
	}
	for _, outcome := range outcomes {
		for _, from := range live {
			if outcome == domain.TaskOutcomeCancelled && from == contract.TaskStatusRunning {
				continue
			}
			trigger, err := domain.TriggerForOutcome(outcome, from)
			if err != nil {
				t.Fatalf("TriggerForOutcome(%q, %q): %v", outcome, from, err)
			}
			if !contract.TaskLifecycleCanTransition(from, trigger) {
				t.Fatalf("%s + %s => %q is not a declared transition", from, outcome, trigger)
			}
		}
	}
	if _, err := domain.TriggerForOutcome("invented", contract.TaskStatusRunning); err == nil {
		t.Fatalf("an undeclared outcome must not map to a trigger")
	}
}
