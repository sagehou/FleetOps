package persistence

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/domain"
)

// DiscoveryRepository stores the human decisions about discovered Compose projects.
//
// It is a separate repository from TelemetryRepository because the two answer different
// questions with different ownership: telemetry stores what an Agent observed and may be
// replaced by a newer observation, while this one stores what a human decided and must
// survive every observation. Mixing them would put an operator's decision on a row that
// ingestion rewrites.
type DiscoveryRepository interface {
	// ProjectState returns the recorded decision for one project, or StateDiscovered when
	// nothing was decided yet. Absence is not an error: `discovered` is the default.
	ProjectState(ctx context.Context, nodeID domain.NodeID, project string) (ProjectDecision, error)

	// RecordDecision stores one decision, replacing a previous one for the same project.
	//
	// The write is a single transaction and the row is keyed by (node, project), so a
	// confirmation is idempotent: repeating it updates the decision instant instead of
	// creating a second decision.
	RecordDecision(ctx context.Context, decision ProjectDecision) (ProjectDecision, error)

	// ListDecisions returns one node's decisions, ordered by project name.
	//
	// Only decided projects appear. A project with no row is discovered, which is the
	// default rather than a stored value, so listing every discovered project would require
	// a cross-product with the resource table; the caller combines this list with the
	// observed resources instead.
	ListDecisions(ctx context.Context, nodeID domain.NodeID) ([]ProjectDecision, error)
}

// ProjectDecision is one recorded discovery decision.
//
// State is the discovery lifecycle value from internal/agent/discovery. It is a plain string
// here so the persistence package does not depend on an Agent package; the service validates
// it against the declared states before writing.
type ProjectDecision struct {
	NodeID    domain.NodeID
	Project   string
	State     string
	DecidedBy string
	DecidedAt domain.Timestamp
	UpdatedAt domain.Timestamp
}

// ErrDecisionConflict reports a decision that conflicts with the stored one.
var ErrDecisionConflict = errors.New("discovery decision conflicts with existing state")
