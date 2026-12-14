package app

import "github.com/sagehou/FleetOps/internal/domain"

// Dependency and impact application surface (Issue #41).
//
// These types are the transport-neutral contract between the Resource Graph service and an
// adapter. They contain no localized text and no storage detail: a REST, CLI, Web or MCP adapter
// maps them onto its own vocabulary, and the service keeps authorization, bounds and provenance
// decisions.

// GraphResource is one resource as a graph query may expose it.
//
// It carries only fields the caller is already authorized to see: the stable identity, kind,
// owning node, display metadata and current visibility. Ownership group IDs stay internal because
// they are an authorization input, not a display fact.
type GraphResource struct {
	ID          domain.ResourceID
	Kind        domain.ResourceKind
	NodeID      *domain.NodeID
	DisplayName string
	Visibility  domain.ResourceVisibility
}

// GraphEdge is one effective typed relationship with its provenance.
//
// Conflicted is true when an open same-priority candidate disputes this effective edge. The
// candidate target is deliberately absent: the retained edge is the contract's effective value and
// the conflict queue is the authorization-checked surface that shows both sides to an
// administrator. OpenConflictIDs are stable identifiers so a reviewer can open the queue entry
// without the query itself revealing a possibly invisible target.
type GraphEdge struct {
	From            domain.ResourceID
	To              domain.ResourceID
	Type            domain.RelationshipType
	Source          domain.RelationshipSource
	Visibility      domain.ResourceVisibility
	Confidence      float64
	ObservedAt      domain.Timestamp
	ConfirmedAt     *domain.Timestamp
	Conflicted      bool
	OpenConflictIDs []string
}

// DependencyPathStep is one traversed edge on the path from the query root.
//
// Forward is true when the step followed the stored edge direction. It is false when the step
// followed the edge backwards, which is how an upstream query from a container reaches the node it
// runs on even though the stored arrow points from the container to the node.
type DependencyPathStep struct {
	Edge    GraphEdge
	Forward bool
}

// DependencyNode is one resource reached by a dependency query.
type DependencyNode struct {
	Resource GraphResource
	// Depth is the number of relationship hops from the query root.
	Depth int
	// Path is the deterministic shortest path from the root, excluding the root itself.
	Path []DependencyPathStep
}

// DependencyQuery is one read-only multi-hop relationship query.
type DependencyQuery struct {
	ResourceID domain.ResourceID
	// Direction defaults to bidirectional, the direct relationship summary.
	Direction domain.ImpactDirection
	// Depth defaults to 3 and is refused above the hard maximum of 10.
	Depth int
	// Types restricts the relationship kinds; empty means every declared kind.
	Types []domain.RelationshipType
	// Historical exposes removed edges and tombstoned resources. It is the only mode in which a
	// removed relationship is returned.
	Historical bool
	// Limit is the page size; zero uses the documented default and a value above the maximum is
	// clamped.
	Limit int
	// Cursor is an opaque continuation token returned by a previous call.
	Cursor string
}

// DependencyResult is one page plus the completeness facts of the traversal behind it.
type DependencyResult struct {
	Root      GraphResource
	Direction domain.ImpactDirection
	Depth     int
	Items     []DependencyNode
	Page      Page
	// DepthLimitReached means a traversable edge left the requested depth. It is a fact about the
	// graph, not a page boundary: a later page still carries the same flag.
	DepthLimitReached bool
	// CycleDetected means the reached subgraph contains a directed cycle in change-propagation
	// order. The result is still complete and every resource appears at most once.
	CycleDetected bool
	// Truncated means a hard traversal bound was hit and omitted part of the reachable graph.
	// A caller that needs an execution decision must not treat a truncated result as complete.
	Truncated bool
}

// ImpactRequest selects the directly changed resources for an impact analysis.
type ImpactRequest struct {
	// Targets are the resources the caller intends to change. Duplicates are collapsed and the
	// order is normalized by the service.
	Targets []domain.ResourceID
	// Depth defaults to 3 and is refused above the hard maximum of 10.
	Depth int
	// Types restricts the relationship kinds followed by the analysis.
	Types []domain.RelationshipType
}

// ImpactAnalysis is the caller-facing result of one impact analysis.
//
// Snapshot is the frozen, plan-ready value: it is assignable to PlanInput.Impact without
// translation and is part of the #25 plan fingerprint. Certain and Potential split the same
// resources into the two decisions the product model requires: an active path is certain impact,
// while an unverified or stale path is potential impact. Edges carry the complete provenance and
// conflict annotation used to explain the result.
type ImpactAnalysis struct {
	Snapshot  domain.ImpactSnapshot
	Certain   []domain.ResourceID
	Potential []domain.ResourceID
	Edges     []GraphEdge
	// CycleDetected means the affected subgraph contains a directed cycle. The analysis still
	// reports each resource once.
	CycleDetected bool
	// DepthLimitReached means the affected graph continues beyond the requested depth. It is
	// copied into Snapshot.DepthLimitReached and raises the #25 risk level.
	DepthLimitReached bool
}
