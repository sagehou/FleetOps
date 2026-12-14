package domain_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Issue #43 domain rules: the derived relationship identity used by the Owner override, the
// exact-block comparison, and the role boundary for Unknown reconciliation.

// TestStepUpRelationshipIDIsDeterministic proves the override names an edge reproducibly without a
// second identity table.
func TestStepUpRelationshipIDIsDeterministic(t *testing.T) {
	edge := domain.ResourceRelationship{
		FromResourceID:   "node-a",
		ToResourceID:     "container-b",
		RelationshipType: contract.RelationshipTypeDependsOn,
		Visibility:       contract.ResourceVisibilityUnverified,
	}
	first := domain.BlockingRelationshipID(edge)
	if len(first) != 36 {
		t.Fatalf("id = %q, want a UUID-shaped identifier", first)
	}
	if domain.BlockingRelationshipID(edge) != first {
		t.Fatal("the same edge produced two identifiers")
	}
	other := edge
	other.ToResourceID = "container-c"
	if domain.BlockingRelationshipID(other) == first {
		t.Fatal("two different edges produced the same identifier")
	}

	active := edge
	active.Visibility = contract.ResourceVisibilityActive
	impact := domain.ImpactSnapshot{BlockedRelationships: []domain.ResourceRelationship{edge, active, other}}
	ids := domain.BlockingRelationshipIDs(impact)
	if len(ids) != 2 {
		t.Fatalf("ids = %v, want the two uncertain edges only", ids)
	}
	if !domain.OverrideClearsExactly(ids, impact) {
		t.Fatal("the exact blocking set must be accepted")
	}
	if domain.OverrideClearsExactly(ids[:1], impact) {
		t.Fatal("a subset of the blocking set must not authorize execution")
	}
	if domain.OverrideClearsExactly(append(append([]string(nil), ids...), first), impact) {
		t.Fatal("a duplicated id must not be accepted as the exact set")
	}
	if domain.OverrideClearsExactly([]string{"00000000-0000-4000-8000-000000000000"}, impact) {
		t.Fatal("an id outside the blocked set must not be accepted")
	}
}

// TestStepUpReconciliationRoleBoundary proves Admin handles up to High and Owner handles Critical.
func TestStepUpReconciliationRoleBoundary(t *testing.T) {
	if !domain.IsKnownReconciliationRole(domain.RoleOwner, contract.RiskLevelCritical) {
		t.Fatal("the Owner must be able to reconcile a Critical task")
	}
	if !domain.IsKnownReconciliationRole(domain.RoleAdmin, contract.RiskLevelHigh) {
		t.Fatal("an Admin must be able to reconcile a High task")
	}
	if domain.IsKnownReconciliationRole(domain.RoleAdmin, contract.RiskLevelCritical) {
		t.Fatal("an Admin must not reconcile a Critical task")
	}
	if domain.IsKnownReconciliationRole(domain.RoleOperator, contract.RiskLevelLow) {
		t.Fatal("an Operator must not reconcile an unknown outcome at all")
	}
	for _, decision := range []domain.ReconciliationDecision{
		domain.ReconciliationConfirmedApplied,
		domain.ReconciliationConfirmedNotApplied,
		domain.ReconciliationPartiallyApplied,
		domain.ReconciliationCancelled,
	} {
		if _, err := decision.Trigger(); err != nil {
			t.Fatalf("decision %q has no declared trigger: %v", decision, err)
		}
		if status, err := decision.TargetStatus(); err != nil || status == contract.TaskStatusUnknown {
			t.Fatalf("decision %q status = %q, want a transition", decision, status)
		}
	}
	unresolved := domain.ReconciliationUnresolved
	if trigger, err := unresolved.Trigger(); err != nil || trigger != "" {
		t.Fatalf("unresolved trigger = %q, want no transition", trigger)
	}
	if status, err := unresolved.TargetStatus(); err != nil || status != contract.TaskStatusUnknown {
		t.Fatalf("unresolved status = %q, want unknown", status)
	}
	if domain.RequiresExecutionStepUp(contract.RiskLevelMedium) {
		t.Fatal("a medium plan must not need an execution step-up")
	}
	for _, risk := range []domain.RiskLevel{contract.RiskLevelHigh, contract.RiskLevelCritical} {
		if !domain.RequiresExecutionStepUp(risk) {
			t.Fatalf("risk %q must need an execution step-up", risk)
		}
	}
}
