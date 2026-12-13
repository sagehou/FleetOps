package domain

import (
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// This file owns the Resource Graph rules that do not need storage: typed directed
// relationships, source precedence, conflict detection, the relationship presence lifecycle and
// resource tombstones.
//
// The rules live in the domain rather than in ingestion or in a transport because three callers
// must agree on them: the Agent derives relationships, the Control Plane reconciles what it
// receives and the operator surface adjudicates conflicts. A second copy would let an Agent
// overwrite an administrator's correction or let a stale observation age an edge that is still
// present.

// Relationship type values, aliased so callers do not import the generated vocabulary
// directly. The type itself is declared in plan.go, where the plan impact snapshot needs it.
const (
	RelationshipTypeContains  = contract.RelationshipTypeContains
	RelationshipTypeRunsOn    = contract.RelationshipTypeRunsOn
	RelationshipTypeDependsOn = contract.RelationshipTypeDependsOn
	RelationshipTypeMounts    = contract.RelationshipTypeMounts
	RelationshipTypeExposes   = contract.RelationshipTypeExposes
	RelationshipTypeManagedBy = contract.RelationshipTypeManagedBy
)

// RelationshipTypeValues lists every legal relationship type once.
var RelationshipTypeValues = contract.RelationshipTypeValues

// Relationship sources, ordered by precedence in RelationshipSourcePriority.
const (
	RelationshipSourceAdmin             = contract.RelationshipSourceAdmin
	RelationshipSourceOperationExecutor = contract.RelationshipSourceOperationExecutor
	RelationshipSourceAgentDiscovery    = contract.RelationshipSourceAgentDiscovery
)

// Relationship source priorities. Admin outranks an operation executor, which outranks Agent
// discovery. A source the build does not know has no priority and can never overwrite anything.
const (
	relationshipPriorityUnknown = 0
	relationshipPriorityAgent   = 1
	relationshipPriorityExecute = 2
	relationshipPriorityAdmin   = 3
)

// Relationship visibility values, aliased for callers that only reason about the graph.
const (
	RelationshipVisibilityActive     = contract.ResourceVisibilityActive
	RelationshipVisibilityUnverified = contract.ResourceVisibilityUnverified
	RelationshipVisibilityStale      = contract.ResourceVisibilityStale
	RelationshipVisibilityRemoved    = contract.ResourceVisibilityRemoved
)

// RelationshipSourcePriority returns the declared precedence of a source.
//
// It fails closed: an undeclared source has priority zero, so it cannot replace an existing
// relationship from a known source.
func RelationshipSourcePriority(source RelationshipSource) int {
	switch source {
	case RelationshipSourceAdmin:
		return relationshipPriorityAdmin
	case RelationshipSourceOperationExecutor:
		return relationshipPriorityExecute
	case RelationshipSourceAgentDiscovery:
		return relationshipPriorityAgent
	default:
		return relationshipPriorityUnknown
	}
}

// IsKnownRelationshipSource reports whether the value is a declared source.
func IsKnownRelationshipSource(source RelationshipSource) bool {
	_, err := contract.ParseRelationshipSource(string(source))
	return err == nil
}

// IsKnownRelationshipType reports whether the value is a declared relationship type.
func IsKnownRelationshipType(kind RelationshipType) bool {
	_, err := contract.ParseRelationshipType(string(kind))
	return err == nil
}

// IsKnownRelationshipVisibility reports whether the value is a declared visibility state.
func IsKnownRelationshipVisibility(state ResourceVisibility) bool {
	_, err := contract.ParseResourceVisibility(string(state))
	return err == nil
}

// IsAutoDiscoveredRelationship reports whether the source is Agent discovery.
//
// Only Agent discovery is aged by a missing observation. An explicit operation declaration and
// an administrator correction are not observations that happen to repeat; treating their
// absence as a deletion would erase a human decision.
func IsAutoDiscoveredRelationship(source RelationshipSource) bool {
	return source == RelationshipSourceAgentDiscovery
}

// IsFunctionalRelationship reports whether a source may declare at most one effective target
// per (from, type).
//
// `runs_on` and `managed_by` describe a placement/ownership relation that has one answer. The
// other kinds are deliberately multi-valued: one node contains many resources, one container
// mounts many volumes and exposes many ports. A different target is a conflict only for a
// functional kind; for the others it is a second, valid edge.
func IsFunctionalRelationship(kind RelationshipType) bool {
	switch kind {
	case RelationshipTypeRunsOn, RelationshipTypeManagedBy:
		return true
	default:
		return false
	}
}

// RelationshipObservation is one assertion about one directed edge before reconciliation.
//
// ObservedAt is the source's observation instant and is preserved as provenance. It orders two
// same-priority assertions; it never decides whether an older source may overwrite a higher
// priority source. `LastSeenAt` and the aging clock use the Control Plane's receive instant so an
// Agent cannot keep an edge alive by reporting a future time.
type RelationshipObservation struct {
	FromResourceID ResourceID
	ToResourceID   ResourceID
	Type           RelationshipType
	Source         RelationshipSource
	Visibility     ResourceVisibility
	Confidence     float64
	ObservedAt     Timestamp
	// ConfirmedAt and ConfirmedBy are set only for an administrator confirmation. A non-admin
	// source carrying them is refused by Validate rather than silently trusted.
	ConfirmedAt *Timestamp
	ConfirmedBy string
}

// Relationship is one stored typed directed edge.
type Relationship struct {
	FromResourceID ResourceID
	ToResourceID   ResourceID
	Type           RelationshipType
	Source         RelationshipSource
	Visibility     ResourceVisibility
	Confidence     float64
	// ObservedAt is the source-time provenance of the current value.
	ObservedAt Timestamp
	// LastSeenAt is when the Control Plane last accepted a report of this edge. It is the
	// aging baseline, not the source clock.
	LastSeenAt Timestamp
	// ConfirmedAt and ConfirmedBy are set when an administrator confirmed the edge. They are
	// the reason an admin-sourced relationship is never auto-cleaned.
	ConfirmedAt *Timestamp
	ConfirmedBy string
	// Revision increments whenever an accepted change alters the effective value.
	Revision  int64
	MissCount int
	UpdatedAt Timestamp
}

// Key identifies one directed edge. The target is part of the identity because a non-functional
// relationship may legitimately have several targets.
func (r Relationship) Key() RelationshipKey {
	return RelationshipKey{From: r.FromResourceID, To: r.ToResourceID, Type: r.Type}
}

// RelationshipKey is the identity of one typed directed edge.
type RelationshipKey struct {
	From ResourceID
	To   ResourceID
	Type RelationshipType
}

// Validate checks one observation before it can reach storage.
func (o RelationshipObservation) Validate() error {
	if o.FromResourceID == "" || o.ToResourceID == "" {
		return fmt.Errorf("relationship endpoints are required")
	}
	if o.FromResourceID == o.ToResourceID {
		return fmt.Errorf("relationship from and to must differ")
	}
	if !IsKnownRelationshipType(o.Type) {
		return fmt.Errorf("undeclared relationship type %q", o.Type)
	}
	if !IsKnownRelationshipSource(o.Source) {
		return fmt.Errorf("undeclared relationship source %q", o.Source)
	}
	if o.Visibility != "" && !IsKnownRelationshipVisibility(o.Visibility) {
		return fmt.Errorf("undeclared relationship visibility %q", o.Visibility)
	}
	if o.Confidence < 0 || o.Confidence > 1 {
		return fmt.Errorf("relationship confidence %v is outside [0, 1]", o.Confidence)
	}
	if o.ObservedAt.IsZero() {
		return fmt.Errorf("relationship observed_at is required")
	}
	if o.Source != RelationshipSourceAdmin &&
		(o.ConfirmedAt != nil || strings.TrimSpace(o.ConfirmedBy) != "") {
		return fmt.Errorf("only an admin relationship may carry a confirmation")
	}
	if o.Source == RelationshipSourceAdmin && strings.TrimSpace(o.ConfirmedBy) == "" {
		return fmt.Errorf("an admin relationship must record who confirmed it")
	}
	if len(o.ConfirmedBy) > 256 {
		return fmt.Errorf("relationship confirmer exceeds 256 characters")
	}
	return nil
}

// EffectiveVisibility resolves the visibility an accepted observation carries.
//
// Storage uses it when it has to build a candidate without going through ReconcileRelationship:
// an Agent observation is never a confirmation, and an explicit source defaults to active.
func (o RelationshipObservation) EffectiveVisibility() ResourceVisibility {
	return o.effectiveVisibility()
}

// effectiveVisibility resolves the visibility an accepted observation carries.
//
// An Agent observation is never a confirmation: an Agent that reports `active` or a confirmation
// is normalized to `unverified`. The repairable states (stale/removed) are lifecycle outcomes,
// not something a source asserts.
func (o RelationshipObservation) effectiveVisibility() ResourceVisibility {
	switch o.Source {
	case RelationshipSourceAdmin, RelationshipSourceOperationExecutor:
		if o.Visibility == "" {
			return RelationshipVisibilityActive
		}
		return o.Visibility
	default:
		return RelationshipVisibilityUnverified
	}
}

// RelationshipDecision is the outcome of reconciling one observation against the stored edge.
type RelationshipDecision string

// Reconciliation outcomes.
const (
	// RelationshipDecisionInsert means there was no stored edge.
	RelationshipDecisionInsert RelationshipDecision = "insert"
	// RelationshipDecisionUpdate means the observation became the effective edge.
	RelationshipDecisionUpdate RelationshipDecision = "update"
	// RelationshipDecisionIgnore means a stale or lower-priority observation changed nothing.
	RelationshipDecisionIgnore RelationshipDecision = "ignore"
	// RelationshipDecisionConflict means a same-priority assertion contradicts the effective
	// edge for a functional relationship; the current edge stays effective and a candidate is
	// recorded for an administrator.
	RelationshipDecisionConflict RelationshipDecision = "conflict"
)

// FunctionalTargetDecision is the outcome of a claim that names a different target for a
// functional relationship than the effective one.
type FunctionalTargetDecision string

// Decisions for a different functional target.
const (
	// FunctionalTargetIgnore means the claim is older or from a lower-priority source.
	FunctionalTargetIgnore FunctionalTargetDecision = "ignore"
	// FunctionalTargetConflict means the same priority disagrees and an administrator must decide.
	FunctionalTargetConflict FunctionalTargetDecision = "conflict"
	// FunctionalTargetReplace means the claim becomes the effective target immediately.
	FunctionalTargetReplace FunctionalTargetDecision = "replace"
)

// DecideFunctionalTarget classifies an observation whose target differs from the effective
// target of a functional (runs_on/managed_by) relationship.
//
// The rule lives here, not in storage, so the same precedence and conflict semantics are
// testable without a database. A removed current target is history: a fresh claim may create a
// new effective edge. The storage layer still applies the source-priority rule to a historical
// row for the exact proposed target.
func DecideFunctionalTarget(current Relationship, incoming RelationshipObservation,
	now Timestamp) (FunctionalTargetDecision, *RelationshipConflict, error) {
	if err := incoming.Validate(); err != nil {
		return "", nil, err
	}
	if now.IsZero() {
		return "", nil, fmt.Errorf("reconciliation instant is required")
	}
	if !IsFunctionalRelationship(current.Type) {
		return "", nil, fmt.Errorf("relationship type %q is not functional", current.Type)
	}
	if current.FromResourceID != incoming.FromResourceID || current.Type != incoming.Type {
		return "", nil, fmt.Errorf("observation is not about the stored functional relationship")
	}
	if current.ToResourceID == incoming.ToResourceID {
		return "", nil, fmt.Errorf("observation does not name a different target")
	}
	if current.Visibility == RelationshipVisibilityRemoved {
		return FunctionalTargetReplace, nil, nil
	}
	incomingPriority := RelationshipSourcePriority(incoming.Source)
	currentPriority := RelationshipSourcePriority(current.Source)
	switch {
	case incomingPriority < currentPriority:
		return FunctionalTargetIgnore, nil, nil
	case incomingPriority == currentPriority && incoming.ObservedAt.Before(current.ObservedAt):
		return FunctionalTargetIgnore, nil, nil
	case incomingPriority == currentPriority && incoming.Source != RelationshipSourceAdmin:
		candidate := &RelationshipConflict{
			FromResourceID:      current.FromResourceID,
			ToResourceID:        incoming.ToResourceID,
			Type:                current.Type,
			CandidateSource:     incoming.Source,
			CandidateVisibility: incoming.EffectiveVisibility(),
			CandidateObservedAt: incoming.ObservedAt.UTC(),
			CurrentToResourceID: current.ToResourceID,
			CurrentSource:       current.Source,
			CurrentObservedAt:   current.ObservedAt.UTC(),
			State:               RelationshipConflictOpen,
			DetectedAt:          now.UTC(),
		}
		return FunctionalTargetConflict, candidate, nil
	default:
		return FunctionalTargetReplace, nil, nil
	}
}

// RelationshipReconcileResult is the pure result of one reconciliation.
type RelationshipReconcileResult struct {
	Decision     RelationshipDecision
	Relationship Relationship
	// Candidate is set only for RelationshipDecisionConflict. Its ID is assigned by storage.
	Candidate *RelationshipConflict
}

// RelationshipConflictState is the lifecycle of an unresolved candidate.
type RelationshipConflictState string

// Candidate states. Only `open` waits for an administrator.
const (
	RelationshipConflictOpen       RelationshipConflictState = "open"
	RelationshipConflictConfirmed  RelationshipConflictState = "confirmed"
	RelationshipConflictRejected   RelationshipConflictState = "rejected"
	RelationshipConflictSuperseded RelationshipConflictState = "superseded"
)

// IsKnownRelationshipConflictState reports whether the value is a declared candidate state.
func IsKnownRelationshipConflictState(state RelationshipConflictState) bool {
	switch state {
	case RelationshipConflictOpen, RelationshipConflictConfirmed,
		RelationshipConflictRejected, RelationshipConflictSuperseded:
		return true
	default:
		return false
	}
}

// RelationshipConflict is a same-priority claim that contradicts the effective edge.
//
// It keeps both sides: the candidate that was proposed and the effective edge that was retained.
// An administrator confirms or rejects it; only then does the effective edge change. The row is
// the auditable evidence, because it names both sources and both observation instants instead of
// overwriting one with the other.
type RelationshipConflict struct {
	ID             string
	FromResourceID ResourceID
	ToResourceID   ResourceID
	Type           RelationshipType
	// Candidate is the proposed edge.
	CandidateSource     RelationshipSource
	CandidateVisibility ResourceVisibility
	CandidateObservedAt Timestamp
	// Current is the effective edge that was retained.
	CurrentToResourceID ResourceID
	CurrentSource       RelationshipSource
	CurrentObservedAt   Timestamp
	State               RelationshipConflictState
	DetectedAt          Timestamp
	ResolvedBy          string
	ResolvedAt          *Timestamp
	AuditEventID        string
}

// RelationshipPolicy bounds the presence lifecycle.
type RelationshipPolicy struct {
	// RepeatedMissThreshold is how many complete snapshots may omit an edge before it becomes
	// stale. The first miss already moves an active edge to unverified.
	RepeatedMissThreshold int
	// GracePeriod is how long a stale edge stays in the graph before it is removed. History is
	// retained either way.
	GracePeriod time.Duration
}

// Default relationship presence bounds.
const (
	DefaultRelationshipRepeatedMissThreshold = 2
	DefaultRelationshipGracePeriod           = 24 * time.Hour
)

// Normalized returns the policy with documented defaults filled in and negative values refused.
func (p RelationshipPolicy) Normalized() (RelationshipPolicy, error) {
	if p.RepeatedMissThreshold == 0 {
		p.RepeatedMissThreshold = DefaultRelationshipRepeatedMissThreshold
	}
	if p.GracePeriod == 0 {
		p.GracePeriod = DefaultRelationshipGracePeriod
	}
	if p.RepeatedMissThreshold < 1 || p.RepeatedMissThreshold > 100 {
		return RelationshipPolicy{}, fmt.Errorf("relationship repeated-miss threshold must be 1..100")
	}
	if p.GracePeriod < time.Minute || p.GracePeriod > 365*24*time.Hour {
		return RelationshipPolicy{}, fmt.Errorf("relationship grace period must be 1m..8760h")
	}
	return p, nil
}

// ReconcileRelationship applies one observation to the stored effective edge.
//
// The function is pure so precedence and conflict rules are testable without a database:
//
//   - a lower-priority source never overwrites a higher-priority edge;
//   - a higher-priority source replaces the effective edge;
//   - the same source priority reasserting the same target keeps the last effective value and
//     refreshes it only for a newer observation;
//   - the same source priority proposing a different target for a functional relationship keeps
//     the current edge and records a candidate. A non-functional relationship passes a different
//     target as a separate key and never reaches this conflict branch.
//
// A removed auto-discovered edge is terminal in the contract's state machine: rediscovery does
// not resurrect it. An explicit administrator or operation-executor correction may restore the
// value, and the repository records the removed state in history before it does.
func ReconcileRelationship(current *Relationship, incoming RelationshipObservation,
	now Timestamp) (RelationshipReconcileResult, error) {
	if err := incoming.Validate(); err != nil {
		return RelationshipReconcileResult{}, err
	}
	if now.IsZero() {
		return RelationshipReconcileResult{}, fmt.Errorf("reconciliation instant is required")
	}

	if current == nil {
		edge := Relationship{
			FromResourceID: incoming.FromResourceID,
			ToResourceID:   incoming.ToResourceID,
			Type:           incoming.Type,
			Source:         incoming.Source,
			Visibility:     incoming.effectiveVisibility(),
			Confidence:     incoming.Confidence,
			ObservedAt:     incoming.ObservedAt.UTC(),
			LastSeenAt:     now.UTC(),
			Revision:       1,
			UpdatedAt:      now.UTC(),
		}
		if incoming.Source == RelationshipSourceAdmin {
			edge.ConfirmedAt = confirmationInstant(incoming)
			edge.ConfirmedBy = strings.TrimSpace(incoming.ConfirmedBy)
		}
		return RelationshipReconcileResult{Decision: RelationshipDecisionInsert, Relationship: edge}, nil
	}

	stored := *current
	if stored.FromResourceID != incoming.FromResourceID ||
		stored.ToResourceID != incoming.ToResourceID || stored.Type != incoming.Type {
		return RelationshipReconcileResult{}, fmt.Errorf("observation does not match the stored relationship key")
	}
	incomingPriority := RelationshipSourcePriority(incoming.Source)
	storedPriority := RelationshipSourcePriority(stored.Source)
	switch {
	case incomingPriority < storedPriority:
		return RelationshipReconcileResult{Decision: RelationshipDecisionIgnore, Relationship: stored}, nil
	case incomingPriority == storedPriority && incoming.ObservedAt.Before(stored.ObservedAt):
		// A late, older report cannot overwrite a newer value from the same source class.
		return RelationshipReconcileResult{Decision: RelationshipDecisionIgnore, Relationship: stored}, nil
	case stored.Visibility == RelationshipVisibilityRemoved &&
		incoming.Source == RelationshipSourceAgentDiscovery:
		// `removed` is terminal for an auto-discovered edge. Only an explicit operation
		// declaration or an administrator correction may restore the value; history is kept.
		return RelationshipReconcileResult{Decision: RelationshipDecisionIgnore, Relationship: stored}, nil
	case incomingPriority == storedPriority &&
		incoming.ToResourceID != stored.ToResourceID &&
		stored.Visibility != RelationshipVisibilityRemoved &&
		IsFunctionalRelationship(stored.Type):
		candidate := RelationshipConflict{
			FromResourceID:      stored.FromResourceID,
			ToResourceID:        incoming.ToResourceID,
			Type:                stored.Type,
			CandidateSource:     incoming.Source,
			CandidateVisibility: incoming.effectiveVisibility(),
			CandidateObservedAt: incoming.ObservedAt.UTC(),
			CurrentToResourceID: stored.ToResourceID,
			CurrentSource:       stored.Source,
			CurrentObservedAt:   stored.ObservedAt.UTC(),
			State:               RelationshipConflictOpen,
			DetectedAt:          now.UTC(),
		}
		return RelationshipReconcileResult{
			Decision:     RelationshipDecisionConflict,
			Relationship: stored,
			Candidate:    &candidate,
		}, nil
	}

	next := stored
	next.Source = incoming.Source
	next.Confidence = incoming.Confidence
	next.ObservedAt = incoming.ObservedAt.UTC()
	next.LastSeenAt = now.UTC()
	next.MissCount = 0
	next.UpdatedAt = now.UTC()
	switch {
	case incoming.Source == RelationshipSourceAdmin:
		next.Visibility = incoming.effectiveVisibility()
		next.ConfirmedAt = confirmationInstant(incoming)
		next.ConfirmedBy = strings.TrimSpace(incoming.ConfirmedBy)
	case incoming.Source == RelationshipSourceOperationExecutor:
		next.Visibility = incoming.effectiveVisibility()
	case stored.Visibility == RelationshipVisibilityStale:
		// A stale agent-discovered edge that is observed again returns to the active graph
		// through the contract's declared `rediscovered` trigger.
		if target, transitionErr := contract.ResourceVisibilityLifecycleNext(
			stored.Visibility, "rediscovered"); transitionErr == nil {
			next.Visibility = target
		}
	default:
		// Re-observing an unverified or active edge keeps its presence state. An Agent
		// observation can never promote a fresh edge, and it must not demote an edge that the
		// lifecycle already returned to the active graph.
		next.Visibility = stored.Visibility
	}
	next.Revision = stored.Revision + 1
	return RelationshipReconcileResult{Decision: RelationshipDecisionUpdate, Relationship: next}, nil
}

// confirmationInstant returns the confirmation time, defaulting to the observation time.
func confirmationInstant(incoming RelationshipObservation) *Timestamp {
	if incoming.ConfirmedAt != nil && !incoming.ConfirmedAt.IsZero() {
		instant := incoming.ConfirmedAt.UTC()
		return &instant
	}
	instant := incoming.ObservedAt.UTC()
	return &instant
}

// ApplyRelationshipMiss advances one missing auto-discovered relationship.
//
// It follows the contract state machine exactly:
//
//   - active to unverified on `missed`
//   - unverified to stale on `repeated_miss`
//   - stale to removed on `grace_period_elapsed`
//
// A stale edge that is observed again is handled by ReconcileRelationship (`rediscovered`).
// The function is called only for a complete snapshot from an online Agent; offline and partial
// snapshots never call it, which is what keeps a collector failure from deleting an edge.
func ApplyRelationshipMiss(current Relationship, now Timestamp,
	policy RelationshipPolicy) (Relationship, bool, error) {
	if !IsAutoDiscoveredRelationship(current.Source) {
		// An explicit operation declaration and an administrator confirmation are not
		// observations; absence is not evidence against them.
		return current, false, nil
	}
	if current.Visibility == RelationshipVisibilityRemoved {
		return current, false, nil
	}
	normalizedPolicy, err := policy.Normalized()
	if err != nil {
		return Relationship{}, false, err
	}
	if now.IsZero() {
		return Relationship{}, false, fmt.Errorf("missing-observation instant is required")
	}

	next := current
	next.MissCount = current.MissCount + 1
	next.UpdatedAt = now.UTC()

	switch current.Visibility {
	case RelationshipVisibilityActive:
		if target, transitionErr := contract.ResourceVisibilityLifecycleNext(
			current.Visibility, "missed"); transitionErr == nil {
			next.Visibility = target
			next.Revision = current.Revision + 1
		}
	case RelationshipVisibilityUnverified:
		if next.MissCount >= normalizedPolicy.RepeatedMissThreshold {
			if target, transitionErr := contract.ResourceVisibilityLifecycleNext(
				current.Visibility, "repeated_miss"); transitionErr == nil {
				next.Visibility = target
				next.Revision = current.Revision + 1
			}
		}
	case RelationshipVisibilityStale:
		if !current.LastSeenAt.IsZero() && now.Sub(current.LastSeenAt) >= normalizedPolicy.GracePeriod {
			if target, transitionErr := contract.ResourceVisibilityLifecycleNext(
				current.Visibility, "grace_period_elapsed"); transitionErr == nil {
				next.Visibility = target
				next.Revision = current.Revision + 1
			}
		}
	case RelationshipVisibilityRemoved:
		// The early return above handles the terminal state; this case keeps the switch
		// exhaustive so a state added to the contract cannot silently fall through.
	}
	changed := next.Visibility != current.Visibility || next.MissCount != current.MissCount
	return next, changed, nil
}

// TombstoneState is the reason a stable Resource identity is no longer active.
//
// The three values are the project baseline's tombstone vocabulary. Discovery produces
// `removed` when a complete snapshot no longer contains an auto-discovered resource. `archived`
// and `terminated` are declared for the Task and Evidence lifecycles that own those resources;
// this package stores them but never invents one.
type TombstoneState string

// Declared tombstone states.
const (
	TombstoneRemoved    TombstoneState = "removed"
	TombstoneArchived   TombstoneState = "archived"
	TombstoneTerminated TombstoneState = "terminated"
)

// TombstoneStates lists every legal tombstone state once.
var TombstoneStates = []TombstoneState{TombstoneRemoved, TombstoneArchived, TombstoneTerminated}

// IsKnownTombstoneState reports whether the value is a declared tombstone state.
func IsKnownTombstoneState(state TombstoneState) bool {
	switch state {
	case TombstoneRemoved, TombstoneArchived, TombstoneTerminated:
		return true
	default:
		return false
	}
}

// ResourceTombstone records that a stable Resource identity left the active graph.
//
// The resource row is never deleted and its ID is never reused for a different object. Reading
// the old ID returns this tombstone; there is no redirect to a replacement identity, which is
// what makes a container rebuild observable instead of silently renaming history.
type ResourceTombstone struct {
	ResourceID   ResourceID
	State        TombstoneState
	Reason       string
	TombstonedAt Timestamp
}

// Validate rejects a tombstone a reader could not explain.
func (t ResourceTombstone) Validate() error {
	if t.ResourceID == "" {
		return fmt.Errorf("tombstone resource id is required")
	}
	if !IsKnownTombstoneState(t.State) {
		return fmt.Errorf("undeclared tombstone state %q", t.State)
	}
	if strings.TrimSpace(t.Reason) == "" {
		return fmt.Errorf("tombstone reason is required")
	}
	if len(t.Reason) > 128 {
		return fmt.Errorf("tombstone reason exceeds 128 characters")
	}
	if t.TombstonedAt.IsZero() {
		return fmt.Errorf("tombstone instant is required")
	}
	return nil
}

// Resource Graph audit actions. They are dotted lowercase identifiers like every other audit
// action; the values are stable machine identifiers and never localized.
const (
	// AuditActionRelationshipRecorded is an explicit administrator correction that created or
	// confirmed an edge without resolving a conflict.
	AuditActionRelationshipRecorded = "resource.relationship.recorded"
	// AuditActionRelationshipConflictConfirmed records an administrator accepting a challenger.
	AuditActionRelationshipConflictConfirmed = "resource.relationship.conflict_confirmed"
	// AuditActionRelationshipConflictRejected records an administrator retaining the current edge.
	AuditActionRelationshipConflictRejected = "resource.relationship.conflict_rejected"
)
