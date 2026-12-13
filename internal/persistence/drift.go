package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// DriftRepository stores the current projected configuration-drift state.
//
// The event table remains the history: this repository is the read-optimised projection written
// in the same transaction as the drift event that created it. Keeping the projection separate
// means "what is drifted right now" is one indexed query instead of parsing every event payload.
type DriftRepository interface {
	// ListDrifts returns one cursor page of drift records, ordered by
	// (node_id, resource_kind, resource_key).
	ListDrifts(ctx context.Context, filter DriftFilter, page Page) (DriftPage, error)
	// SummarizeDrifts returns counts grouped by kind, state and classification.
	SummarizeDrifts(ctx context.Context, filter DriftFilter) ([]domain.DriftSummary, error)
	// GetDrift returns one current record, or ErrNotFound.
	GetDrift(ctx context.Context, nodeID domain.NodeID, kind string, resourceKey string) (domain.DriftRecord, error)
}

// DriftFilter is the declared drift query filter.
//
// AllowedNodeIDs and AllowedNodeGroupIDs are the caller's scope and are applied in the SQL query
// before a page is cut. A scoped filter with no grant matches nothing rather than everything.
type DriftFilter struct {
	NodeID              *domain.NodeID
	Kinds               []string
	States              []domain.DriftState
	Classifications     []string
	ResourceKey         string
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}

// DriftPage is one cursor page of drift records.
type DriftPage struct {
	Items      []domain.DriftRecord
	NextCursor string
	HasMore    bool
}
