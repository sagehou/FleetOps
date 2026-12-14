package persistence

import (
	"context"

	agentcompose "github.com/sagehou/FleetOps/internal/agent/composeconfig"
	"github.com/sagehou/FleetOps/internal/domain"
)

// ComposeConfigRepository is the additive surface owned by Issue #55.
//
// The Control Plane stores the safe projection of a Compose snapshot: names, hashes, the
// normalized service fingerprints and the restore plan. It never stores a Compose file body.
// Snapshots are immutable; the restore plan is immutable once written, and an approval is an
// audit event rather than an update to the plan row.
type ComposeConfigRepository interface {
	// GetComposeSnapshot returns one safe snapshot or ErrNotFound.
	GetComposeSnapshot(ctx context.Context, nodeID domain.NodeID, project, digest string) (agentcompose.Snapshot, error)
	// ListComposeSnapshots returns the newest first history under the caller's scope.
	ListComposeSnapshots(ctx context.Context, filter ComposeConfigFilter) ([]agentcompose.SnapshotMeta, error)
	// SaveComposeRestorePlan stores one immutable dry-run plan. A repeated plan id returns the
	// stored plan rather than replacing it.
	SaveComposeRestorePlan(ctx context.Context, plan agentcompose.RestorePlan) error
	// GetComposeRestorePlan returns one plan or ErrNotFound.
	GetComposeRestorePlan(ctx context.Context, planID string) (agentcompose.RestorePlan, error)
}

// ComposeConfigFilter is the declared, scope-applied snapshot filter.
//
// The allowed node and group lists are the caller's grant. They are applied in SQL before a page
// is cut, so an inaccessible snapshot cannot consume a page slot or reveal a cursor boundary.
type ComposeConfigFilter struct {
	NodeID              domain.NodeID
	Project             string
	Limit               int
	Scoped              bool
	Unrestricted        bool
	AllowedNodeIDs      []domain.NodeID
	AllowedNodeGroupIDs []domain.NodeGroupID
}
