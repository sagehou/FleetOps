package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// PackageRepository stores the current package-update projection (#24).
//
// The events table remains the append-only history. This row is the read-optimised current state
// a plan is generated from, written in the same transaction as the accepted
// `package.updates_detected` event so a stored event always has a projection and a replay cannot
// create a second state.
type PackageRepository interface {
	// GetPackageUpdateState returns the current projection for one node.
	//
	// A node with no accepted package event returns ErrNotFound. That is different from a stored
	// non-available state, which says the Agent ran and could not read the host.
	GetPackageUpdateState(ctx context.Context, nodeID domain.NodeID) (domain.PackageUpdateState, error)
	// SavePackageUpdateState stores one projection. It is used by the event ingestion path and by
	// tests; callers must validate the state first.
	SavePackageUpdateState(ctx context.Context, state domain.PackageUpdateState) error
}
