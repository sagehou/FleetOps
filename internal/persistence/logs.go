package persistence

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/domain"
)

// LogRepository stores the registered file sources a node may read (Issue #19).
//
// Only file sources live here. Docker containers and journal units have an observed identity
// and are addressed directly; a file has none, so registering it is the only way to say which
// paths are readable. The repository stores configuration, never log content: an excerpt is
// an interactive read and is deliberately absent from SQLite.
type LogRepository interface {
	// CreateLogSource inserts one registration. A duplicate (node, kind, target) returns the
	// existing row with ErrConflict so the service can replay an idempotent request without a
	// second registration.
	CreateLogSource(ctx context.Context, source domain.LogSource) (domain.LogSource, error)

	// ListLogSources returns one node's registrations, ordered by display name and id.
	ListLogSources(ctx context.Context, nodeID domain.NodeID) ([]domain.LogSource, error)

	// GetLogSource returns one registration scoped to its node, or ErrNotFound.
	GetLogSource(ctx context.Context, nodeID domain.NodeID, id string) (domain.LogSource, error)

	// FindLogSourceByTarget returns the registration for a target path on one node, or
	// ErrNotFound. It is the lookup an idempotent create uses.
	FindLogSourceByTarget(ctx context.Context, nodeID domain.NodeID, target string) (domain.LogSource, error)

	// DeleteLogSource removes one registration scoped to its node. A missing row is
	// ErrNotFound; a delete never removes another node's registration.
	DeleteLogSource(ctx context.Context, nodeID domain.NodeID, id string) error
}

// ErrLogSourceConflict reports a registration that already exists for the same node and path.
var ErrLogSourceConflict = errors.New("log source registration conflicts with an existing one")
