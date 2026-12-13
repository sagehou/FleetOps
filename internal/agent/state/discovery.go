package state

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/domain"
)

// DiscoveryStates is the node's durable copy of the discovery decisions the Control Plane
// returned.
//
// # Why the Agent keeps a copy at all
//
// The Control Plane is the only authority on whether a project is managed: an Agent that
// decided that for itself could adopt a workload nobody confirmed. The Agent therefore never
// derives a state — it stores the decision it was told and reports it back, which is what makes
// a human confirmation observable on the node instead of staying in the server database.
//
// The store implements discovery.ProjectStates so the collector can read it directly, and
// Replace so the inventory acknowledgement can update it. It is safe for concurrent use: the
// collection loop reads while the upload loop writes the latest acknowledgement.
type DiscoveryStates struct {
	db *DB

	mu sync.RWMutex
	// states is the in-memory view, loaded once at construction and replaced on every
	// acknowledgement. A read is on the collection path, so it must not touch SQLite.
	states discovery.MapStates
}

// NewDiscoveryStates loads the stored decisions and returns a store.
//
// A database read failure is returned rather than ignored: reporting every project as
// discovered because the local table could not be read would silently discard a human
// decision.
func NewDiscoveryStates(ctx context.Context, db *DB) (*DiscoveryStates, error) {
	if db == nil {
		return nil, errors.New("state: database is required")
	}
	store := &DiscoveryStates{db: db, states: discovery.MapStates{}}
	if err := store.load(ctx); err != nil {
		return nil, err
	}
	return store, nil
}

// State implements discovery.ProjectStates.
func (d *DiscoveryStates) State(ref discovery.ProjectRef) discovery.State {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.states.State(ref)
}

// Replace stores the decisions delivered with one acknowledgement.
//
// The write is one transaction and the in-memory view is only updated after it commits, so a
// concurrent collection never observes a state the durable store does not have. A project absent from the
// payload keeps the state it already had: the Control Plane sends every decided project, and
// "not mentioned" means "not decided" rather than "forget it".
func (d *DiscoveryStates) Replace(ctx context.Context, nodeID domain.NodeID,
	decisions []domain.ProjectDiscoveryState) error {
	if nodeID == "" {
		return errors.New("state: node id is required")
	}
	if len(decisions) == 0 {
		// No decisions reported: keep what is stored. An Agent that cleared its cache here
		// would report `discovered` for a project a human had already confirmed.
		return nil
	}

	accepted := make([]domain.ProjectDiscoveryState, 0, len(decisions))
	for _, decision := range decisions {
		if !discovery.IsKnownState(decision.State) {
			// An undeclared state is not stored: the Agent must not invent one.
			continue
		}
		accepted = append(accepted, decision)
	}
	if len(accepted) == 0 {
		return nil
	}

	now := time.Now().UTC()
	tx, err := d.db.SQL().BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin discovery state transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	statement, err := tx.PrepareContext(ctx, `
INSERT INTO agent_discovery_project (node_id, project, state, updated_at)
VALUES (?, ?, ?, ?)
ON CONFLICT (node_id, project) DO UPDATE SET
    state = excluded.state,
    updated_at = excluded.updated_at`)
	if err != nil {
		return fmt.Errorf("prepare discovery state upsert: %w", err)
	}
	defer func() { _ = statement.Close() }()
	for _, decision := range accepted {
		if _, err := statement.ExecContext(ctx, nodeID, decision.Project,
			string(decision.State), now.Format(time.RFC3339Nano)); err != nil {
			return fmt.Errorf("store discovery state for %q: %w", decision.Project, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit discovery states: %w", err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	for _, decision := range accepted {
		d.states.Set(discovery.ProjectRef{NodeID: nodeID, Project: decision.Project}, decision.State)
	}
	return nil
}

// load reads every stored decision into the in-memory view.
func (d *DiscoveryStates) load(ctx context.Context) error {
	rows, err := d.db.SQL().QueryContext(ctx,
		`SELECT node_id, project, state FROM agent_discovery_project`)
	if err != nil {
		return fmt.Errorf("read discovery states: %w", err)
	}
	defer func() { _ = rows.Close() }()

	states := discovery.MapStates{}
	for rows.Next() {
		var (
			nodeID  string
			project string
			state   string
		)
		if err := rows.Scan(&nodeID, &project, &state); err != nil {
			return fmt.Errorf("scan discovery state: %w", err)
		}
		if !discovery.IsKnownState(discovery.State(state)) {
			// A stored value outside the state machine is ignored rather than trusted, so a
			// corrupted row cannot make a project look managed.
			continue
		}
		// domain.NodeID is an alias for string, so no conversion is needed here.
		states[discovery.ProjectRef{NodeID: nodeID, Project: project}] = discovery.State(state)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate discovery states: %w", err)
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.states = states
	return nil
}
