package domain_test

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// graphInstant is a stable instant for the pure graph-rule tests.
func graphInstant(minute int) time.Time {
	return time.Date(2026, 12, 13, 8, minute, 0, 0, time.UTC)
}

// relationship is a small builder for the pure reconciliation tests.
func relationship(source domain.RelationshipSource, visibility domain.ResourceVisibility,
	kind domain.RelationshipType, to domain.ResourceID, observedAt time.Time) domain.Relationship {
	return domain.Relationship{
		FromResourceID: "resource-a",
		ToResourceID:   to,
		Type:           kind,
		Source:         source,
		Visibility:     visibility,
		ObservedAt:     observedAt,
		LastSeenAt:     observedAt,
		Revision:       3,
	}
}

// observation is a small builder for one asserted edge.
func observation(source domain.RelationshipSource, kind domain.RelationshipType,
	to domain.ResourceID, observedAt time.Time) domain.RelationshipObservation {
	return domain.RelationshipObservation{
		FromResourceID: "resource-a",
		ToResourceID:   to,
		Type:           kind,
		Source:         source,
		ObservedAt:     observedAt,
	}
}

// TestRelationshipTypesDirectionsAndSourcePriorityAreDeclared pins the vocabulary and the
// precedence order the Issue calls out: Admin > operation executor > Agent discovery.
func TestRelationshipTypesDirectionsAndSourcePriorityAreDeclared(t *testing.T) {
	t.Parallel()

	for _, kind := range contract.RelationshipTypeValues {
		if !domain.IsKnownRelationshipType(kind) {
			t.Errorf("declared relationship type %q is not recognized", kind)
		}
	}
	if domain.IsKnownRelationshipType("owns") {
		t.Error("an undeclared relationship type was accepted")
	}
	if !domain.IsFunctionalRelationship(domain.RelationshipTypeRunsOn) ||
		!domain.IsFunctionalRelationship(domain.RelationshipTypeManagedBy) {
		t.Error("runs_on and managed_by must be functional (one effective target)")
	}
	for _, kind := range []domain.RelationshipType{
		domain.RelationshipTypeContains,
		domain.RelationshipTypeDependsOn,
		domain.RelationshipTypeMounts,
		domain.RelationshipTypeExposes,
	} {
		if domain.IsFunctionalRelationship(kind) {
			t.Errorf("%q must allow several targets", kind)
		}
	}

	if got := domain.RelationshipSourcePriority(domain.RelationshipSourceAdmin); got <=
		domain.RelationshipSourcePriority(domain.RelationshipSourceOperationExecutor) {
		t.Errorf("admin priority %d does not outrank the operation executor", got)
	}
	if got := domain.RelationshipSourcePriority(domain.RelationshipSourceOperationExecutor); got <=
		domain.RelationshipSourcePriority(domain.RelationshipSourceAgentDiscovery) {
		t.Errorf("operation executor priority %d does not outrank Agent discovery", got)
	}
	if got := domain.RelationshipSourcePriority("undeclared"); got != 0 {
		t.Errorf("undeclared source priority = %d, want 0 (fail closed)", got)
	}
}

// TestHigherPrioritySourceReplacesALowerPriorityRelationship proves a correction is effective and
// a later, lower-priority report cannot undo it.
func TestHigherPrioritySourceReplacesALowerPriorityRelationship(t *testing.T) {
	t.Parallel()

	current := relationship(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipVisibilityUnverified, domain.RelationshipTypeRunsOn, "node-b", graphInstant(0))
	admin := observation(domain.RelationshipSourceAdmin, domain.RelationshipTypeRunsOn, "node-b", graphInstant(1))
	admin.ConfirmedBy = "user-1"
	result, err := domain.ReconcileRelationship(&current, admin, graphInstant(2))
	if err != nil {
		t.Fatalf("reconcile admin correction: %v", err)
	}
	if result.Decision != domain.RelationshipDecisionUpdate {
		t.Fatalf("decision = %q, want update", result.Decision)
	}
	if result.Relationship.Source != domain.RelationshipSourceAdmin ||
		result.Relationship.Visibility != domain.RelationshipVisibilityActive {
		t.Errorf("source/visibility = %q/%q, want admin/active",
			result.Relationship.Source, result.Relationship.Visibility)
	}
	if result.Relationship.ConfirmedAt == nil || result.Relationship.ConfirmedBy != "user-1" {
		t.Errorf("confirmation was not recorded: %+v", result.Relationship)
	}

	// A newer Agent report for a different target must not overwrite the administrator.
	challenger := observation(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipTypeRunsOn, "node-c", graphInstant(5))
	ignored, err := domain.ReconcileRelationship(&result.Relationship, challenger, graphInstant(6))
	if err != nil {
		t.Fatalf("reconcile lower priority challenger: %v", err)
	}
	if ignored.Decision != domain.RelationshipDecisionIgnore {
		t.Fatalf("decision = %q, want ignore", ignored.Decision)
	}
	if ignored.Relationship.ToResourceID != "node-b" ||
		ignored.Relationship.Source != domain.RelationshipSourceAdmin {
		t.Errorf("lower-priority claim changed the effective edge: %+v", ignored.Relationship)
	}
}

// TestSamePriorityConflictKeepsTheEffectiveEdgeAndRecordsTheCandidate proves a same-priority
// contradiction does not silently replace the current target; both sides stay available for an
// administrator.
func TestSamePriorityConflictKeepsTheEffectiveEdgeAndRecordsTheCandidate(t *testing.T) {
	t.Parallel()

	current := relationship(domain.RelationshipSourceOperationExecutor,
		domain.RelationshipVisibilityActive, domain.RelationshipTypeRunsOn, "node-b", graphInstant(0))
	challenger := observation(domain.RelationshipSourceOperationExecutor,
		domain.RelationshipTypeRunsOn, "node-c", graphInstant(3))
	result, err := domain.ReconcileRelationship(&current, challenger, graphInstant(4))
	if err != nil {
		t.Fatalf("reconcile same-priority conflict: %v", err)
	}
	if result.Decision != domain.RelationshipDecisionConflict {
		t.Fatalf("decision = %q, want conflict", result.Decision)
	}
	if result.Relationship.ToResourceID != "node-b" {
		t.Errorf("effective target = %q, want the retained node-b", result.Relationship.ToResourceID)
	}
	if result.Candidate == nil {
		t.Fatal("no candidate was produced")
	}
	candidate := result.Candidate
	if candidate.ToResourceID != "node-c" || candidate.CurrentToResourceID != "node-b" {
		t.Errorf("candidate/current = %q/%q, want node-c/node-b",
			candidate.ToResourceID, candidate.CurrentToResourceID)
	}
	if candidate.CandidateSource != domain.RelationshipSourceOperationExecutor ||
		candidate.CurrentSource != domain.RelationshipSourceOperationExecutor {
		t.Errorf("candidate did not preserve both sources: %+v", candidate)
	}
	if candidate.State != domain.RelationshipConflictOpen {
		t.Errorf("candidate state = %q, want open", candidate.State)
	}
	if !candidate.DetectedAt.Equal(graphInstant(4)) {
		t.Errorf("detected_at = %v, want %v", candidate.DetectedAt, graphInstant(4))
	}
}

// TestSamePriorityOlderObservationIsIgnored proves "last valid" is not "last packet received":
// an older same-priority report cannot rewrite a newer value.
func TestSamePriorityOlderObservationIsIgnored(t *testing.T) {
	t.Parallel()

	current := relationship(domain.RelationshipSourceOperationExecutor,
		domain.RelationshipVisibilityActive, domain.RelationshipTypeRunsOn, "node-b", graphInstant(5))
	late := observation(domain.RelationshipSourceOperationExecutor,
		domain.RelationshipTypeRunsOn, "node-c", graphInstant(1))
	result, err := domain.ReconcileRelationship(&current, late, graphInstant(6))
	if err != nil {
		t.Fatalf("reconcile late observation: %v", err)
	}
	if result.Decision != domain.RelationshipDecisionIgnore {
		t.Fatalf("decision = %q, want ignore", result.Decision)
	}
	if result.Candidate != nil {
		t.Error("a stale observation produced a conflict candidate")
	}
}

// TestRelationshipMissLifecycleFollowsTheDeclaredStateMachine drives first miss, repeated miss and
// grace expiry through the contract transitions.
func TestRelationshipMissLifecycleFollowsTheDeclaredStateMachine(t *testing.T) {
	t.Parallel()

	policy := domain.RelationshipPolicy{RepeatedMissThreshold: 2, GracePeriod: time.Hour}
	current := relationship(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipVisibilityActive, domain.RelationshipTypeContains, "resource-b", graphInstant(0))

	first, changed, err := domain.ApplyRelationshipMiss(current, graphInstant(10), policy)
	if err != nil {
		t.Fatalf("first miss: %v", err)
	}
	if !changed || first.Visibility != domain.RelationshipVisibilityUnverified || first.MissCount != 1 {
		t.Fatalf("first miss = %q miss=%d changed=%v, want unverified/1/true",
			first.Visibility, first.MissCount, changed)
	}
	if first.Revision != current.Revision+1 {
		t.Errorf("revision = %d, want %d", first.Revision, current.Revision+1)
	}

	second, changed, err := domain.ApplyRelationshipMiss(first, graphInstant(11), policy)
	if err != nil {
		t.Fatalf("second miss: %v", err)
	}
	if !changed || second.Visibility != domain.RelationshipVisibilityStale || second.MissCount != 2 {
		t.Fatalf("second miss = %q miss=%d changed=%v, want stale/2/true",
			second.Visibility, second.MissCount, changed)
	}

	withinGrace, _, err := domain.ApplyRelationshipMiss(second, graphInstant(30), policy)
	if err != nil {
		t.Fatalf("within-grace miss: %v", err)
	}
	if withinGrace.Visibility != domain.RelationshipVisibilityStale {
		t.Errorf("visibility within grace = %q, want stale", withinGrace.Visibility)
	}

	expired, changed, err := domain.ApplyRelationshipMiss(withinGrace, graphInstant(125), policy)
	if err != nil {
		t.Fatalf("grace-expiry miss: %v", err)
	}
	if !changed || expired.Visibility != domain.RelationshipVisibilityRemoved {
		t.Fatalf("grace expiry = %q changed=%v, want removed/true", expired.Visibility, changed)
	}
}

// TestAdminConfirmedAndExplicitRelationshipsAreNotAutoCleaned proves absence is evidence only
// against an Agent observation. A human decision and an operation declaration survive any number
// of missing snapshots.
func TestAdminConfirmedAndExplicitRelationshipsAreNotAutoCleaned(t *testing.T) {
	t.Parallel()

	for _, source := range []domain.RelationshipSource{
		domain.RelationshipSourceAdmin,
		domain.RelationshipSourceOperationExecutor,
	} {
		current := relationship(source, domain.RelationshipVisibilityActive,
			domain.RelationshipTypeContains, "resource-b", graphInstant(0))
		next, changed, err := domain.ApplyRelationshipMiss(current, graphInstant(240),
			domain.RelationshipPolicy{GracePeriod: time.Minute})
		if err != nil {
			t.Fatalf("%s miss: %v", source, err)
		}
		if changed || next.Visibility != domain.RelationshipVisibilityActive || next.MissCount != 0 {
			t.Errorf("%s was aged: %+v changed=%v", source, next, changed)
		}
	}
}

// TestRediscoveredStaleRelationshipReturnsToTheActiveGraph proves the declared `rediscovered`
// edge is used instead of inventing a new state.
func TestRediscoveredStaleRelationshipReturnsToTheActiveGraph(t *testing.T) {
	t.Parallel()

	current := relationship(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipVisibilityStale, domain.RelationshipTypeContains, "resource-b", graphInstant(0))
	current.MissCount = 4
	again := observation(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipTypeContains, "resource-b", graphInstant(10))
	result, err := domain.ReconcileRelationship(&current, again, graphInstant(11))
	if err != nil {
		t.Fatalf("reconcile rediscovery: %v", err)
	}
	if result.Decision != domain.RelationshipDecisionUpdate {
		t.Fatalf("decision = %q, want update", result.Decision)
	}
	if result.Relationship.Visibility != domain.RelationshipVisibilityActive {
		t.Errorf("visibility = %q, want active", result.Relationship.Visibility)
	}
	if result.Relationship.MissCount != 0 {
		t.Errorf("miss count = %d, want 0", result.Relationship.MissCount)
	}
}

// TestRemovedRelationshipIsTerminal proves a rediscovered removed edge does not resurrect itself;
// the historical row stays and an explicit correction is required.
func TestRemovedRelationshipIsTerminal(t *testing.T) {
	t.Parallel()

	current := relationship(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipVisibilityRemoved, domain.RelationshipTypeContains, "resource-b", graphInstant(0))
	again := observation(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipTypeContains, "resource-b", graphInstant(10))
	result, err := domain.ReconcileRelationship(&current, again, graphInstant(11))
	if err != nil {
		t.Fatalf("reconcile removed edge: %v", err)
	}
	if result.Decision != domain.RelationshipDecisionIgnore ||
		result.Relationship.Visibility != domain.RelationshipVisibilityRemoved {
		t.Errorf("removed edge was resurrected: %+v", result)
	}
}

// TestRelationshipObservationRejectsUndeclaredOrImpossibleValues proves validation fails closed
// before anything reaches storage.
func TestRelationshipObservationRejectsUndeclaredOrImpossibleValues(t *testing.T) {
	t.Parallel()

	valid := observation(domain.RelationshipSourceAgentDiscovery,
		domain.RelationshipTypeContains, "resource-b", graphInstant(0))
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid observation rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*domain.RelationshipObservation)
	}{
		{"self edge", func(o *domain.RelationshipObservation) { o.ToResourceID = o.FromResourceID }},
		{"missing endpoint", func(o *domain.RelationshipObservation) { o.ToResourceID = "" }},
		{"unknown type", func(o *domain.RelationshipObservation) { o.Type = "owns" }},
		{"unknown source", func(o *domain.RelationshipObservation) { o.Source = "guess" }},
		{"unknown visibility", func(o *domain.RelationshipObservation) { o.Visibility = "archived" }},
		{"confidence above one", func(o *domain.RelationshipObservation) { o.Confidence = 1.1 }},
		{"zero observed_at", func(o *domain.RelationshipObservation) { o.ObservedAt = time.Time{} }},
		{"agent confirmation", func(o *domain.RelationshipObservation) { o.ConfirmedBy = "user-1" }},
		{"admin without confirmer", func(o *domain.RelationshipObservation) {
			o.Source = domain.RelationshipSourceAdmin
		}},
	}
	for _, testCase := range cases {
		observation := valid
		testCase.mutate(&observation)
		if err := observation.Validate(); err == nil {
			t.Errorf("%s was accepted", testCase.name)
		}
	}
}

// TestTombstoneStatesAreDeclaredAndValidated covers the baseline's three tombstone states and the
// minimum a reader needs to explain one.
func TestTombstoneStatesAreDeclaredAndValidated(t *testing.T) {
	t.Parallel()

	for _, state := range domain.TombstoneStates {
		tombstone := domain.ResourceTombstone{
			ResourceID:   "resource-a",
			State:        state,
			Reason:       "not_observed",
			TombstonedAt: graphInstant(0),
		}
		if err := tombstone.Validate(); err != nil {
			t.Errorf("declared tombstone state %q rejected: %v", state, err)
		}
	}
	if domain.IsKnownTombstoneState("deleted") {
		t.Error("an undeclared tombstone state was accepted")
	}
	if err := (domain.ResourceTombstone{ResourceID: "resource-a", State: "deleted",
		Reason: "x", TombstonedAt: graphInstant(0)}).Validate(); err == nil {
		t.Error("undeclared tombstone state passed validation")
	}
	if err := (domain.ResourceTombstone{ResourceID: "resource-a", State: domain.TombstoneRemoved,
		TombstonedAt: graphInstant(0)}).Validate(); err == nil {
		t.Error("tombstone without a reason passed validation")
	}
}
