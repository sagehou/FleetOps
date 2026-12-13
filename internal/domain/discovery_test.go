package domain_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestDiscoveryStateVocabularyMatchesContract keeps the lifecycle from drifting away from the
// generated vocabulary: a state the API declares must exist here and vice versa.
func TestDiscoveryStateVocabularyMatchesContract(t *testing.T) {
	t.Parallel()

	for _, state := range contract.DiscoveryStateValues {
		if !domain.IsKnownDiscoveryState(state) {
			t.Errorf("contract state %q is not recognised", state)
		}
	}
	// The alias is the same type, so a value the contract rejects cannot be produced.
	if domain.DiscoveryStateManaged != contract.DiscoveryStateManaged {
		t.Error("the domain alias must be the contract value")
	}
}

// TestDiscoveryLifecycleReachesManagedOnlyByConfirmation is the structural guarantee behind
// "managed only after human confirmation".
func TestDiscoveryLifecycleReachesManagedOnlyByConfirmation(t *testing.T) {
	t.Parallel()

	// The only way into managed is `confirmed` from discovered.
	entrances := 0
	for _, transition := range domain.DiscoveryTransitions {
		if transition.To != domain.DiscoveryStateManaged {
			continue
		}
		entrances++
		if transition.From != domain.DiscoveryStateDiscovered || transition.Trigger != "confirmed" {
			t.Errorf("unexpected entrance to managed: %+v", transition)
		}
		if !transition.OperatorAction {
			t.Error("becoming managed must require an operator")
		}
	}
	if entrances != 1 {
		t.Errorf("managed has %d entrances, want exactly one", entrances)
	}

	// No trigger lets an Agent-promotable state reach managed without confirmation.
	for _, transition := range domain.DiscoveryTransitions {
		if transition.From == domain.DiscoveryStateDiscovered && transition.To == domain.DiscoveryStateManaged {
			continue
		}
		if transition.To == domain.DiscoveryStateManaged {
			t.Errorf("%q can reach managed through %q", transition.From, transition.Trigger)
		}
	}
}

// TestDiscoveryLifecycleTransitionsAreUnambiguous keeps one trigger from having two targets.
func TestDiscoveryLifecycleTransitionsAreUnambiguous(t *testing.T) {
	t.Parallel()

	seen := make(map[string]domain.DiscoveryState, len(domain.DiscoveryTransitions))
	for _, transition := range domain.DiscoveryTransitions {
		if !domain.IsKnownDiscoveryState(transition.From) || !domain.IsKnownDiscoveryState(transition.To) {
			t.Errorf("transition %+v uses an undeclared state", transition)
		}
		if transition.Trigger == "" {
			t.Errorf("transition %+v has no trigger", transition)
		}
		if !transition.OperatorAction {
			t.Errorf("transition %+v must require an operator", transition)
		}
		key := string(transition.From) + "\x00" + transition.Trigger
		if other, duplicate := seen[key]; duplicate {
			t.Errorf("trigger %q from %q is declared for both %q and %q",
				transition.Trigger, transition.From, other, transition.To)
		}
		seen[key] = transition.To
	}
}

// TestDiscoveryLifecycleRefusesIllegalTriggers keeps an undeclared request from being ignored.
func TestDiscoveryLifecycleRefusesIllegalTriggers(t *testing.T) {
	t.Parallel()

	illegal := []struct {
		from    domain.DiscoveryState
		trigger string
	}{
		{domain.DiscoveryStateIgnored, "confirmed"},
		{domain.DiscoveryStateSystem, "confirmed"},
		{domain.DiscoveryStateManaged, "confirmed"},
		{domain.DiscoveryStateDiscovered, "reopened"},
		{domain.DiscoveryStateDiscovered, ""},
		{domain.DiscoveryState("unknown"), "confirmed"},
	}
	for _, testCase := range illegal {
		if _, err := domain.ApplyDiscoveryTrigger(testCase.from, testCase.trigger); err == nil {
			t.Errorf("%q from %q was accepted", testCase.trigger, testCase.from)
		}
		// The operator check fails closed for anything the state machine does not declare.
		if !domain.DiscoveryTransitionRequiresOperator(testCase.from, testCase.trigger) {
			t.Errorf("%q from %q must fail closed", testCase.trigger, testCase.from)
		}
	}
}

// TestOnlyDiscoveredIsAgentPromotable pins the single state an Agent may report.
func TestOnlyDiscoveredIsAgentPromotable(t *testing.T) {
	t.Parallel()

	for _, state := range contract.DiscoveryStateValues {
		want := state == contract.DiscoveryStateDiscovered
		if got := domain.IsAutoPromotableDiscoveryState(state); got != want {
			t.Errorf("IsAutoPromotable(%q) = %v, want %v", state, got, want)
		}
	}
}
