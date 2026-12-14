package domain

import (
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Resource Graph dependency traversal and impact analysis (Issue #41).
//
// This file owns the rules that do not need storage: how a typed edge propagates a change, how a
// resource visibility becomes an impact confidence, the traversal direction vocabulary and the
// hard bounds a caller cannot widen. Storage and the application service use these rules rather
// than re-deriving them, and #42/#43 can consume the same frozen ImpactSnapshot without a second
// interpretation of "affected".
//
// The direction vocabulary is deliberately relative to a change, not to an arrow in the database:
//
//   - downstream follows the direction in which a change propagates. A node contains a container,
//     so changing the node affects the container; a container runs_on a node, so changing the node
//     affects the container through the reverse of the stored `runs_on` arrow.
//   - upstream follows the opposite direction: the dependencies and owners a resource relies on.
//
// Keeping the rule typed is what stops a generic "follow every arrow" traversal from claiming a
// node is affected when one of its containers is restarted, or missing that a container is
// affected when the node it runs on changes.

// Impact confidence values, aliased for callers that only reason about impact.
//
// They are the generated contract values, not a second vocabulary: an alias keeps
// `domain.ImpactConfidenceActive` readable at a call site while the generated schema stays the only
// definition, exactly as the relationship visibility values do in resource_graph.go.
const (
	ImpactConfidenceActive     = contract.ImpactConfidenceActive
	ImpactConfidenceUnverified = contract.ImpactConfidenceUnverified
	ImpactConfidenceStale      = contract.ImpactConfidenceStale
)

// ImpactDirection is the direction of a dependency traversal.
type ImpactDirection string

// Declared traversal directions.
const (
	// ImpactDirectionUpstream answers "what does this resource rely on": the node that hosts a
	// container, the volume a container mounts, or the target of a depends_on edge.
	ImpactDirectionUpstream ImpactDirection = "upstream"
	// ImpactDirectionDownstream answers "what relies on or is affected by this resource": the
	// containers a node contains and the dependents of a changed dependency.
	ImpactDirectionDownstream ImpactDirection = "downstream"
	// ImpactDirectionBidirectional is the union of both directions and is the default for a
	// direct relationship summary.
	ImpactDirectionBidirectional ImpactDirection = "bidirectional"
)

// ParseImpactDirection validates the untrusted request value.
func ParseImpactDirection(raw string) (ImpactDirection, error) {
	value := ImpactDirection(strings.ToLower(strings.TrimSpace(raw)))
	switch value {
	case "", ImpactDirectionBidirectional:
		return ImpactDirectionBidirectional, nil
	case ImpactDirectionUpstream:
		return ImpactDirectionUpstream, nil
	case ImpactDirectionDownstream:
		return ImpactDirectionDownstream, nil
	default:
		return "", fmt.Errorf("undeclared traversal direction %q", raw)
	}
}

// Valid reports whether the direction is a declared value.
func (d ImpactDirection) Valid() bool {
	switch d {
	case ImpactDirectionUpstream, ImpactDirectionDownstream, ImpactDirectionBidirectional:
		return true
	default:
		return false
	}
}

// FollowsDownstream reports whether the traversal follows the change propagation direction.
func (d ImpactDirection) FollowsDownstream() bool {
	return d == ImpactDirectionDownstream || d == ImpactDirectionBidirectional
}

// FollowsUpstream reports whether the traversal follows the dependency direction.
func (d ImpactDirection) FollowsUpstream() bool {
	return d == ImpactDirectionUpstream || d == ImpactDirectionBidirectional
}

// Traversal and snapshot bounds. They are rules, not deployment settings: a caller that could ask
// for an unbounded traversal would turn one query into an expensive walk of the whole fleet, and a
// snapshot larger than the frozen contract could not be fingerprinted by Issue #25 at all.
const (
	// DefaultImpactDepth is the documented default traversal depth.
	DefaultImpactDepth = 3
	// MaxImpactDepth is the hard depth ceiling. A caller cannot widen it.
	MaxImpactDepth = 10
	// MaxImpactNodes bounds one traversal, including the seed resources.
	MaxImpactNodes = 5000
	// MaxImpactEdges bounds one storage expansion of a traversal layer.
	MaxImpactEdges = 20000
	// MaxImpactDirectTargets mirrors the contract limit for directly changed resources.
	MaxImpactDirectTargets = 2000
	// MaxImpactIndirectTargets mirrors the contract limit for indirectly affected resources.
	MaxImpactIndirectTargets = 5000
	// MaxImpactBlockedRelationships mirrors the contract limit for uncertain relationships in a
	// frozen impact snapshot.
	MaxImpactBlockedRelationships = 500
	// DefaultImpactLimit is the default page size for a dependency query.
	DefaultImpactLimit = 50
	// MaxImpactLimit is the hard page size for a dependency query.
	MaxImpactLimit = 200
)

// NormalizeImpactDepth applies the default and refuses a depth above the hard ceiling.
func NormalizeImpactDepth(depth int) (int, error) {
	if depth < 0 {
		return 0, fmt.Errorf("traversal depth must not be negative")
	}
	if depth == 0 {
		return DefaultImpactDepth, nil
	}
	if depth > MaxImpactDepth {
		return 0, fmt.Errorf("traversal depth %d exceeds the maximum of %d", depth, MaxImpactDepth)
	}
	return depth, nil
}

// RelationshipImpactReversed reports whether a change propagates from the edge target to its
// source rather than from source to target.
//
// `contains` is the only edge whose owner is the source: a node owns a container, so a change to
// the node reaches the container but a change to the container does not reach the node. The other
// relationship kinds are dependency or ownership relations where the source relies on the target:
// a container runs on a node, mounts a volume, is managed by a manager or depends on a service.
// A change to that target therefore affects the source.
func RelationshipImpactReversed(kind RelationshipType) bool {
	switch kind {
	case RelationshipTypeContains:
		return false
	case RelationshipTypeRunsOn, RelationshipTypeDependsOn, RelationshipTypeMounts,
		RelationshipTypeExposes, RelationshipTypeManagedBy:
		return true
	default:
		// An undeclared relationship kind is not traversed. Returning a direction for it would
		// let a newer collector silently change impact semantics before this build knows the kind.
		return false
	}
}

// ImpactEndpoints returns the endpoints of an edge in change-propagation order: the resource whose
// change starts the propagation and the resource it affects. For an edge that does not propagate
// in the reverse direction the pair is the stored direction.
func ImpactEndpoints(edge Relationship) (changed, affected ResourceID) {
	if RelationshipImpactReversed(edge.Type) {
		return edge.ToResourceID, edge.FromResourceID
	}
	return edge.FromResourceID, edge.ToResourceID
}

// ImpactConfidenceForVisibility maps a resource visibility to the frozen impact confidence. The
// second result is false for `removed`, which is history and never part of a live impact
// snapshot.
func ImpactConfidenceForVisibility(visibility ResourceVisibility) (ImpactConfidence, bool) {
	switch visibility {
	case RelationshipVisibilityActive:
		return ImpactConfidenceActive, true
	case RelationshipVisibilityUnverified:
		return ImpactConfidenceUnverified, true
	case RelationshipVisibilityStale:
		return ImpactConfidenceStale, true
	case RelationshipVisibilityRemoved:
		return "", false
	default:
		return "", false
	}
}

// WeakerImpactConfidence returns the less certain of two confidences.
//
// Impact analysis is conservative on purpose: a resource reached by an active path and also by an
// unverified or stale path is still a potential impact, because the weaker path is exactly the
// uncertainty an operator must review before a change.
func WeakerImpactConfidence(left, right ImpactConfidence) ImpactConfidence {
	if impactConfidenceRank(left) <= impactConfidenceRank(right) {
		return left
	}
	return right
}

// impactConfidenceRank orders the frozen confidence values from most to least certain.
func impactConfidenceRank(confidence ImpactConfidence) int {
	switch confidence {
	case ImpactConfidenceActive:
		return 2
	case ImpactConfidenceUnverified:
		return 1
	case ImpactConfidenceStale:
		return 0
	default:
		return -1
	}
}

// ImpactSnapshotDigest returns the canonical content digest of a frozen impact snapshot.
//
// CapturedAt is provenance and is deliberately excluded, exactly as it is in PlanFingerprint. Two
// analyses of the same graph therefore produce the same digest even when they were captured at
// different instants, and a material change to the resource set, paths, confidence or uncertain
// relationships changes it. This is the property Issue #42 relies on when it binds an approval to
// a plan fingerprint.
func ImpactSnapshotDigest(snapshot ImpactSnapshot) string {
	var builder strings.Builder
	writeImpact(&builder, snapshot)
	return sha256Digest([]byte(builder.String()))
}
