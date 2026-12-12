package domain_test

import (
	"errors"
	"testing"
	"time"

	"github.com/sagehou/fleetops/internal/domain"
	"github.com/sagehou/fleetops/internal/domain/contract"
)

// parseRFC3339 keeps the test helpers dependency-free and explicit about the wire format.
func parseRFC3339(value string) time.Time {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		panic(err)
	}
	return parsed
}

// fixedNow is a deterministic instant used by every domain test.
var fixedNow = mustTime("2026-12-12T00:00:00Z")

func mustTime(value string) domain.Timestamp {
	parsed, err := domain.NewTimestamp(parseRFC3339(value))
	if err != nil {
		panic(err)
	}
	return parsed
}

// TestNodeLifecycleRejectsArbitraryState proves a caller cannot jump to any state it likes:
// only declared triggers work, and the terminal tombstone stays terminal.
func TestNodeLifecycleRejectsArbitraryState(t *testing.T) {
	node, err := domain.NewNode("node-1", "edge-1", fixedNow)
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	if got := node.Status(); got != contract.NodeStatusPending {
		t.Fatalf("new node status = %q, want %q", got, contract.NodeStatusPending)
	}

	// A pending node reaches the tombstone only through the declared cancellation trigger;
	// the generic `retired` trigger is not declared from `pending`, so it must be rejected.
	if err := node.ApplyTrigger("retired", fixedNow); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("pending node must not accept the generic retired trigger: %v", err)
	}
	if err := node.ApplyTrigger("registration_cancelled", fixedNow); err != nil {
		t.Fatalf("cancel registration from pending: %v", err)
	}
	if !node.IsRetired() {
		t.Fatalf("node should be retired after registration was cancelled")
	}
	// A retired node must not become active again even with an otherwise valid trigger.
	if err := node.ApplyTrigger("enrollment_completed", fixedNow); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("retired node accepted a transition: %v", err)
	}
}

// TestNodeTransitionTableMatchesContract walks the generated table and checks that the domain
// object agrees with it, and that undeclared triggers are always rejected.
func TestNodeTransitionTableMatchesContract(t *testing.T) {
	for _, from := range contract.NodeStatusValues {
		for _, trigger := range contract.NodeLifecycleTriggers {
			wantAllowed := false
			wantTo := from
			for _, transition := range contract.NodeLifecycleTransitions {
				if transition.From == from && transition.Trigger == trigger {
					wantAllowed = true
					wantTo = transition.To
					break
				}
			}
			node, err := domain.HydrateNode("node-x", from, "edge")
			if err != nil {
				t.Fatalf("HydrateNode(%q): %v", from, err)
			}
			err = node.ApplyTrigger(trigger, fixedNow)
			if wantAllowed && err != nil {
				t.Fatalf("%s + %s should be allowed: %v", from, trigger, err)
			}
			if !wantAllowed && !errors.Is(err, domain.ErrStateTransition) {
				t.Fatalf("%s + %s must be rejected, got %v", from, trigger, err)
			}
			if wantAllowed && node.Status() != wantTo {
				t.Fatalf("%s + %s => %s, want %s", from, trigger, node.Status(), wantTo)
			}
			if !wantAllowed && node.Status() != from {
				t.Fatalf("rejected transition mutated state to %s", node.Status())
			}
		}
	}
}

// TestTerminalStatesAreFrozen checks the "no arbitrary state write" rule for the task
// lifecycle, which is the state machine an Agent reports into.
func TestTerminalStatesAreFrozen(t *testing.T) {
	for _, terminal := range contract.TaskLifecycleTerminal {
		task := hydrateTask(t, terminal)
		for _, trigger := range contract.TaskLifecycleTriggers {
			if err := task.ApplyTrigger(trigger, fixedNow); !errors.Is(err, domain.ErrStateTransition) {
				t.Fatalf("terminal task state %q accepted trigger %q: %v", terminal, trigger, err)
			}
			if task.Status() != terminal {
				t.Fatalf("terminal task state changed to %q", task.Status())
			}
		}
	}
}

// TestUnknownOutcomeIsNotFailure guards the rule that an uncertain result stays uncertain.
func TestUnknownOutcomeIsNotFailure(t *testing.T) {
	task := hydrateTask(t, contract.TaskStatusRunning)
	if err := task.ApplyTrigger("outcome_uncertain", fixedNow); err != nil {
		t.Fatalf("running -> unknown: %v", err)
	}
	if !task.NeedsReconciliation() {
		t.Fatalf("unknown task should require reconciliation")
	}
	if task.Status() == contract.TaskStatusFailed {
		t.Fatalf("unknown outcome must not be recorded as failed")
	}
	status, err := domain.TaskStatusForResult(domain.TaskOutcomeUnknown)
	if err != nil {
		t.Fatalf("TaskStatusForResult(unknown): %v", err)
	}
	if status != contract.TaskStatusUnknown {
		t.Fatalf("unknown outcome mapped to %q", status)
	}
}

// TestLateResultCannotOverwriteTerminalState simulates duplicate Agent delivery after a
// terminal outcome and asserts the result is rejected rather than applied.
func TestLateResultCannotOverwriteTerminalState(t *testing.T) {
	task := hydrateTask(t, contract.TaskStatusSucceeded)
	if err := task.ApplyTrigger("completed", fixedNow); !errors.Is(err, domain.ErrStateTransition) {
		t.Fatalf("duplicate completion on a succeeded task was accepted: %v", err)
	}
	if task.Status() != contract.TaskStatusSucceeded {
		t.Fatalf("task status changed to %q", task.Status())
	}
}

func hydrateTask(t *testing.T, status domain.TaskStatus) *domain.Task {
	t.Helper()
	task, err := domain.HydrateTask("task-1", status, "systemd.restart", contract.RiskLevelLow, domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"})
	if err != nil {
		t.Fatalf("HydrateTask(%q): %v", status, err)
	}
	return task
}
