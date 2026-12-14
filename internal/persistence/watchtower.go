package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// WatchtowerRepository is the current-state projection of Watchtower observations (#23).
//
// The events table remains the history. This repository answers the operator's questions —
// "is Watchtower running, when did it last scan, and which containers did it update?" — without
// parsing every event payload. The projection is written in the same transaction as the event
// that produced it, so a stored event always has its current row and a replayed event cannot
// create a second correlation or a second audit record.
type WatchtowerRepository interface {
	// GetStatus returns one node's current Watchtower availability.
	//
	// A node that never reported returns ErrNotFound. That is deliberately different from a
	// reported `not_installed`, which is a completed observation.
	GetStatus(ctx context.Context, nodeID domain.NodeID) (domain.WatchtowerStatus, error)

	// ListInstances returns the current instance inventory of one node, ordered by name and
	// container id. An unavailable observation does not delete rows; only a newer `available`
	// observation replaces the set.
	ListInstances(ctx context.Context, nodeID domain.NodeID) ([]domain.WatchtowerInstance, error)

	// ListUpdates returns one cursor page of correlated updates on one node, newest first.
	ListUpdates(ctx context.Context, nodeID domain.NodeID, filter WatchtowerUpdateFilter,
		page Page) (WatchtowerUpdatePage, error)

	// GetUpdate returns one correlation by its deterministic update id.
	GetUpdate(ctx context.Context, nodeID domain.NodeID, updateID string) (domain.WatchtowerUpdate, error)
}

// WatchtowerUpdateFilter is the declared update query filter.
type WatchtowerUpdateFilter struct {
	// Outcome is one of domain.WatchtowerOutcomeSucceeded or ...Failed. Empty means both.
	Outcome string
	// ContainerResourceID restricts the page to one resource. Empty means every container.
	ContainerResourceID string
}

// WatchtowerUpdatePage is one cursor page of correlations.
type WatchtowerUpdatePage struct {
	Items      []domain.WatchtowerUpdate
	NextCursor string
	HasMore    bool
}
