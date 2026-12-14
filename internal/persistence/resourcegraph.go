package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ResourceGraphRepository stores the typed Resource Graph, its conflict candidates and the
// tombstones that keep a retired identity addressable.
//
// It is separate from TelemetryRepository because the graph answers "what is related to what and
// why", while telemetry answers "what did the Agent observe in this batch". Ingestion writes
// both in one transaction (the inventory path owns the snapshot), but everything that reads or
// adjudicates the graph goes through this interface.
//
// Provenance is part of the row, not a side table: every effective edge records the source, the
// source observation instant, the Control Plane's last-seen instant and a revision. A conflict
// keeps both the retained effective edge and the challenger, so resolving it does not require
// reconstructing history from logs.
type ResourceGraphRepository interface {
	// ApplyRelationships reconciles observations against the effective edges. It never silently
	// overwrites a higher-priority edge. A same-priority contradiction for a functional relation
	// is reported as a conflict candidate rather than applied.
	ApplyRelationships(ctx context.Context, observations []domain.RelationshipObservation,
		now domain.Timestamp) (RelationshipApplyResult, error)

	// ListRelationships returns one cursor page. Scope predicates are applied in the query before
	// the page is cut, and an edge is visible only when both endpoints are in scope.
	ListRelationships(ctx context.Context, filter RelationshipFilter,
		page Page) (RelationshipPage, error)

	// IncidentRelationships returns effective edges with at least one endpoint in the frontier.
	// It is the storage primitive for a bounded multi-hop traversal: the caller expands one layer at
	// a time and applies the typed direction rule itself. The method is not a caller-facing read;
	// the application service filters every endpoint for authorization before returning anything.
	IncidentRelationships(ctx context.Context,
		filter RelationshipIncidentFilter) (RelationshipNeighborhood, error)

	// GraphResources returns the identity, kind, owning node, current visibility and display name
	// of the requested resources. Missing identities are omitted; the caller decides whether that
	// is a refusal or corruption.
	GraphResources(ctx context.Context, resourceIDs []domain.ResourceID) ([]GraphResource, error)

	// ListOpenConflicts returns open same-priority candidates for the given source resources. It is
	// used to annotate a traversed edge as disputed. Callers must never expose CandidateTo: the
	// retained effective edge is the contract's answer and the conflict queue is the authorized
	// surface for both sides.
	ListOpenConflicts(ctx context.Context, fromResourceIDs []domain.ResourceID,
		limit int) ([]domain.RelationshipConflict, bool, error)

	// ListConflicts returns one cursor page of conflict candidates.
	ListConflicts(ctx context.Context, filter RelationshipConflictFilter,
		page Page) (RelationshipConflictPage, error)

	// GetConflict returns one candidate by id. The service uses it to authorize a resolution
	// against every endpoint before changing the graph.
	GetConflict(ctx context.Context, conflictID string) (domain.RelationshipConflict, error)

	// ResourceOwners returns the node and node group that own each requested resource. A resource
	// with no node (an instance-scoped identity) reports a nil NodeID. The service uses this to
	// authorize a write against the same scope rules as a read.
	ResourceOwners(ctx context.Context, resourceIDs []domain.ResourceID) ([]ResourceOwner, error)

	// ResolveConflict confirms or rejects one open candidate. Confirming replaces the effective
	// target and records the administrator as the source; rejecting keeps the retained edge. The
	// state change and the candidate update happen in one transaction; the caller appends the
	// audit event to the same transaction.
	ResolveConflict(ctx context.Context, conflictID string, approve bool, resolvedBy string,
		now domain.Timestamp, auditEventID string) (domain.RelationshipConflict, error)

	// GetRelationship returns one stored edge by its typed direction.
	GetRelationship(ctx context.Context, key domain.RelationshipKey) (domain.Relationship, error)

	// TombstoneResource marks one resource as removed, archived or terminated and records the
	// reason. The resource row and its stable ID are retained; no successor is linked.
	TombstoneResource(ctx context.Context, tombstone domain.ResourceTombstone) (bool, error)

	// Tombstone returns the tombstone for one resource, or ErrNotFound when it is still active
	// or was never observed.
	Tombstone(ctx context.Context, resourceID domain.ResourceID) (domain.ResourceTombstone, error)
}

// RelationshipApplyResult reports what one reconciliation batch changed.
type RelationshipApplyResult struct {
	// Relationships are the effective edges after the batch.
	Relationships []domain.Relationship
	// Conflicts are the candidates opened or refreshed by the batch.
	Conflicts []domain.RelationshipConflict
}

// RelationshipFilter narrows a graph read.
type RelationshipFilter struct {
	Types        []domain.RelationshipType
	Sources      []domain.RelationshipSource
	Visibilities []domain.ResourceVisibility
	// FromResourceID and ToResourceID narrow one endpoint.
	FromResourceID *domain.ResourceID
	ToResourceID   *domain.ResourceID
	// NodeID keeps edges where either endpoint belongs to the node.
	NodeID *domain.NodeID
	// IncludeRemoved includes historical (removed) edges. The default is false.
	IncludeRemoved bool

	// Scope is the authorization boundary. An empty scoped filter returns no rows rather than
	// every row: the service builds these fields from a resolved actor, never from request input.
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// RelationshipPage is one page of effective edges.
type RelationshipPage struct {
	Items      []domain.Relationship
	NextCursor string
	HasMore    bool
}

// RelationshipIncidentFilter selects the edges incident to one traversal frontier.
type RelationshipIncidentFilter struct {
	// Frontier is the set of resource identities expanded in this layer.
	Frontier []domain.ResourceID
	// Types restricts the relationship kinds; empty means every declared kind.
	Types []domain.RelationshipType
	// IncludeRemoved includes historical edges and edges whose endpoint was tombstoned.
	IncludeRemoved bool
	// Limit bounds the number of returned edges. Zero uses MaxImpactEdges and a larger value is
	// clamped to it.
	Limit int
}

// RelationshipNeighborhood is one bounded expansion of a traversal layer.
type RelationshipNeighborhood struct {
	Items []domain.Relationship
	// Truncated is true when more edges matched than the limit. A caller that needs a complete
	// impact snapshot must fail closed instead of treating the partial layer as complete.
	Truncated bool
}

// GraphResource is the graph-facing projection of one stable Resource identity.
type GraphResource struct {
	ResourceID  domain.ResourceID
	Kind        domain.ResourceKind
	NodeID      *domain.NodeID
	NodeGroupID *domain.NodeGroupID
	DisplayName string
	Visibility  domain.ResourceVisibility
}

// RelationshipConflictFilter narrows the administrator's conflict queue.
type RelationshipConflictFilter struct {
	States []domain.RelationshipConflictState
	NodeID *domain.NodeID
	// Scoped/Unrestricted/AllowedNode* have the same fail-closed meaning as RelationshipFilter.
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// RelationshipConflictPage is one page of conflict candidates.
type RelationshipConflictPage struct {
	Items      []domain.RelationshipConflict
	NextCursor string
	HasMore    bool
}

// ResourceOwner is the node scope behind one stable Resource identity.
type ResourceOwner struct {
	ResourceID  domain.ResourceID
	NodeID      *domain.NodeID
	NodeGroupID *domain.NodeGroupID
}
