package domain

import (
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Unknown-outcome reconciliation (Issue #43).
//
// An `unknown` task is never a failure: the side effect may or may not have landed. The contract
// declares four edges out of `unknown`, and this file is the single mapping from a human decision
// to one of them. Keeping the mapping here is what stops an adapter from writing a target status
// directly or from inventing a "retry" edge the state machine does not declare.

// ReconciliationDecision is a human decision about an unknown outcome.
//
// The first four values are the contract's declared edges; `unresolved` is the explicit "looked
// and still cannot tell" decision that keeps the task `unknown`.
type ReconciliationDecision string

// Declared reconciliation decisions.
const (
	// ReconciliationConfirmedApplied means the operator confirmed the side effect landed.
	ReconciliationConfirmedApplied ReconciliationDecision = "confirmed_applied"
	// ReconciliationConfirmedNotApplied means the operator confirmed it did not land.
	ReconciliationConfirmedNotApplied ReconciliationDecision = "confirmed_not_applied"
	// ReconciliationPartiallyApplied means some steps landed and the rest did not.
	ReconciliationPartiallyApplied ReconciliationDecision = "partially_applied"
	// ReconciliationCancelled means the operator confirmed the work stopped and closed it.
	ReconciliationCancelled ReconciliationDecision = "cancelled"
	// ReconciliationUnresolved means the operator could not confirm either way.
	ReconciliationUnresolved ReconciliationDecision = "unresolved"
)

// Reconciliation bounds. A manual decision must name a frozen evidence snapshot and a reason; both
// are bounded so the durable ledger cannot become a free-text store.
const (
	// MaxReconciliationReason bounds the operator note and the automatic check code.
	MaxReconciliationReason = 512
	// MaxReconciliationEvidence bounds the evidence reference (a #44 snapshot identity).
	MaxReconciliationEvidence = 128
	// MaxAutomaticUnknownChecks bounds how often the Control Plane re-reads stored evidence for
	// one unknown task before it stops and hands the task to a human.
	MaxAutomaticUnknownChecks = 3
)

// DecisionForOutcome maps a requested task outcome onto the reconciliation decision that produces
// it.
//
// `unknown` is not a target status: it maps to the explicit `unresolved` decision, which records
// that someone looked and could not confirm, and deliberately does not touch the state machine.
// Without this mapping the "Unresolved" result of the Issue would have no representation, and the
// only alternative would be to treat it as failed.
func DecisionForOutcome(outcome TaskOutcome) (ReconciliationDecision, error) {
	switch outcome {
	case TaskOutcomeSucceeded:
		return ReconciliationConfirmedApplied, nil
	case TaskOutcomeFailed:
		return ReconciliationConfirmedNotApplied, nil
	case TaskOutcomePartiallySucceeded:
		return ReconciliationPartiallyApplied, nil
	case TaskOutcomeCancelled:
		return ReconciliationCancelled, nil
	case TaskOutcomeUnknown:
		return ReconciliationUnresolved, nil
	default:
		return "", fmt.Errorf("undeclared reconciliation outcome %q", outcome)
	}
}

// TargetStatus returns the status a decision produces, or `unknown` for an unresolved check.
func (d ReconciliationDecision) TargetStatus() (TaskStatus, error) {
	switch d {
	case ReconciliationConfirmedApplied:
		return contract.TaskStatusSucceeded, nil
	case ReconciliationConfirmedNotApplied:
		return contract.TaskStatusFailed, nil
	case ReconciliationPartiallyApplied:
		return contract.TaskStatusPartiallySucceeded, nil
	case ReconciliationCancelled:
		return contract.TaskStatusCancelled, nil
	case ReconciliationUnresolved:
		return contract.TaskStatusUnknown, nil
	default:
		return "", fmt.Errorf("undeclared reconciliation decision %q", d)
	}
}

// Trigger returns the declared `unknown` edge a decision applies, or an empty trigger for an
// unresolved check (which must not touch the state machine).
func (d ReconciliationDecision) Trigger() (string, error) {
	switch d {
	case ReconciliationConfirmedApplied:
		return "reconciled_present", nil
	case ReconciliationConfirmedNotApplied:
		return "reconciled_absent", nil
	case ReconciliationPartiallyApplied:
		return "reconciled_partial", nil
	case ReconciliationCancelled:
		return "reconciled_and_cancelled", nil
	case ReconciliationUnresolved:
		return "", nil
	default:
		return "", fmt.Errorf("undeclared reconciliation decision %q", d)
	}
}

// IsKnownReconciliationDecision reports whether a stored or requested decision is declared.
func IsKnownReconciliationDecision(decision ReconciliationDecision) bool {
	switch decision {
	case ReconciliationConfirmedApplied, ReconciliationConfirmedNotApplied,
		ReconciliationPartiallyApplied, ReconciliationCancelled, ReconciliationUnresolved:
		return true
	default:
		return false
	}
}

// ReconciliationRecord is the domain view of one append-only reconciliation ledger row.
type ReconciliationRecord struct {
	ID                 string
	TaskID             TaskID
	Sequence           int64
	Kind               string
	Decision           ReconciliationDecision
	FromStatus         TaskStatus
	ToStatus           TaskStatus
	Attempt            int
	EvidenceSnapshotID string
	Reason             string
	ActorKind          PrincipalKind
	ActorID            string
	ActorRole          Role
	StepUpMethod       *StepUpMethod
	StepUpAt           *Timestamp
	Correction         bool
	Supersedes         string
	IdempotencyKey     string
	CreatedAt          Timestamp
}
