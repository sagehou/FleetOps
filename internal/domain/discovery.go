package domain

import (
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// DiscoveryDecision is the recorded human decision about one discovered Compose project (#17).
//
// It is separate from Resource because the two have different trust levels. A Resource is an
// Agent observation and may be replaced by a newer snapshot; a DiscoveryDecision belongs to a
// named operator and must survive every observation. Keeping them apart is what makes "managed
// only after human confirmation" hold even when the Agent reports the same host repeatedly.
//
// State carries the discovery lifecycle value. It is a plain string here because the lifecycle
// belongs to the discovery package; the service validates every value against the declared
// states before writing, so an undeclared value cannot reach storage.
type DiscoveryDecision struct {
	// NodeID is the node whose project this decision concerns. Compose project names are only
	// unique per host, so the node is part of the identity rather than an attribute.
	NodeID  NodeID
	Project string
	// State is one of discovered, managed, ignored or system.
	State string
	// DecidedBy is the user principal that made the decision.
	DecidedBy string
	// DecidedAt is when the decision was first recorded.
	DecidedAt Timestamp
	// UpdatedAt is when the decision was last changed.
	UpdatedAt Timestamp
	// DecidedYet distinguishes "a human decided discovered" from "nobody has looked".
	//
	// Both report StateDiscovered, and the difference is what an operator queue needs: an
	// unreviewed project is work, while a project explicitly left as discovered is a decision.
	DecidedYet bool
	// ReportedState is the state the Agent last reported for this project's resource.
	//
	// It is empty when no report has been ingested. Comparing it with State is how an operator
	// sees drift: a project confirmed as managed whose Agent still reports discovered has not
	// picked up the decision yet.
	ReportedState string
}

// DiscoveryState is the lifecycle state of a discovered Compose project.
//
// It is the contract's own enum, so a value the API rejects cannot be produced in code and a
// state added to the contract cannot be silently missing here.
//
// The lifecycle lives in the domain, not in the Agent, because two sides need the same rules:
// the Agent derives the state it reports, and the Control Plane resolves a trigger to the one
// legal target. Giving each side its own copy would let them disagree, and a divergence here
// is exactly a project becoming managed without a human deciding it.
type DiscoveryState = contract.DiscoveryState

// Discovery states, aliased from the generated contract vocabulary.
const (
	// DiscoveryStateDiscovered is the default for every new project.
	DiscoveryStateDiscovered = contract.DiscoveryStateDiscovered
	// DiscoveryStateManaged is a project a human confirmed.
	DiscoveryStateManaged = contract.DiscoveryStateManaged
	// DiscoveryStateIgnored is a project a human chose to exclude.
	DiscoveryStateIgnored = contract.DiscoveryStateIgnored
	// DiscoveryStateSystem is a platform-owned project.
	DiscoveryStateSystem = contract.DiscoveryStateSystem
)

// IsKnownDiscoveryState reports whether the value is a declared discovery state.
func IsKnownDiscoveryState(state DiscoveryState) bool {
	_, err := contract.ParseDiscoveryState(string(state))
	return err == nil
}

// DiscoveryTransition is one legal discovery-state change.
//
// Only the transitions listed here are accepted, and each has a single trigger name, so a
// caller requests an action rather than writing a target state.
type DiscoveryTransition struct {
	From    DiscoveryState
	To      DiscoveryState
	Trigger string
	// OperatorAction is true when the transition requires a human decision.
	OperatorAction bool
}

// DiscoveryTransitions is the complete discovery state machine.
//
// Every transition is an operator action. `managed` is reachable only through `confirmed`,
// which is what makes automatic adoption impossible rather than merely discouraged.
var DiscoveryTransitions = []DiscoveryTransition{
	{From: DiscoveryStateDiscovered, To: DiscoveryStateManaged, Trigger: "confirmed", OperatorAction: true},
	{From: DiscoveryStateDiscovered, To: DiscoveryStateIgnored, Trigger: "ignored", OperatorAction: true},
	{From: DiscoveryStateDiscovered, To: DiscoveryStateSystem, Trigger: "classified_system", OperatorAction: true},
	{From: DiscoveryStateManaged, To: DiscoveryStateDiscovered, Trigger: "reopened", OperatorAction: true},
	{From: DiscoveryStateManaged, To: DiscoveryStateIgnored, Trigger: "ignored", OperatorAction: true},
	{From: DiscoveryStateIgnored, To: DiscoveryStateDiscovered, Trigger: "reopened", OperatorAction: true},
	{From: DiscoveryStateSystem, To: DiscoveryStateDiscovered, Trigger: "reopened", OperatorAction: true},
}

// ApplyDiscoveryTrigger returns the single legal target state for a trigger.
//
// A trigger the current state does not declare is refused instead of being ignored: silently
// keeping the old state would let a caller believe a change happened.
func ApplyDiscoveryTrigger(from DiscoveryState, trigger string) (DiscoveryState, error) {
	if !IsKnownDiscoveryState(from) {
		return "", fmt.Errorf("discovery: undeclared state %q", from)
	}
	for _, transition := range DiscoveryTransitions {
		if transition.From == from && transition.Trigger == trigger {
			return transition.To, nil
		}
	}
	return "", fmt.Errorf("discovery: trigger %q is not legal from %q", trigger, from)
}

// DiscoveryTransitionRequiresOperator reports whether a transition needs a human decision.
//
// It fails closed: an undeclared transition is reported as requiring an operator, so a caller
// cannot use this to authorize something ApplyDiscoveryTrigger would refuse.
func DiscoveryTransitionRequiresOperator(from DiscoveryState, trigger string) bool {
	for _, transition := range DiscoveryTransitions {
		if transition.From == from && transition.Trigger == trigger {
			return transition.OperatorAction
		}
	}
	return true
}

// IsAutoPromotableDiscoveryState reports whether an Agent may reach the state by reporting it.
//
// Only `discovered` qualifies. The rule lives in one function so a caller cannot decide it
// differently and so the negative test has one place to point at.
func IsAutoPromotableDiscoveryState(state DiscoveryState) bool {
	return state == DiscoveryStateDiscovered
}
