package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// discoveryRepo implements the discovery decision store owned by Issue #17.
//
// The table is deliberately separate from `resources`: an observed resource may be replaced by
// a newer snapshot, while a human decision must survive every observation. Keeping them apart
// is what makes "managed only after human confirmation" hold under a re-collection storm.
type discoveryRepo struct {
	r *repos
}

var _ persistence.DiscoveryRepository = (*discoveryRepo)(nil)

// ProjectState returns the recorded decision, or the discovered default.
func (d *discoveryRepo) ProjectState(ctx context.Context, nodeID domain.NodeID, project string) (persistence.ProjectDecision, error) {
	if nodeID == "" || project == "" {
		return persistence.ProjectDecision{}, fmt.Errorf("%w: node id and project are required",
			persistence.ErrInvalidRecord)
	}
	const query = `
SELECT node_id, project_name, state, decided_by, decided_at, updated_at
  FROM discovery_decisions
 WHERE node_id = ? AND project_name = ?`
	decision, err := scanDecision(d.r.read().QueryRowContext(ctx, query, nodeID, project))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			// No row means discovered. Returning the default instead of ErrNotFound keeps the
			// caller from having to distinguish "never decided" from "decided discovered".
			return persistence.ProjectDecision{
				NodeID:  nodeID,
				Project: project,
				State:   discoveryStateDiscovered,
			}, nil
		}
		return persistence.ProjectDecision{}, fmt.Errorf("read discovery decision: %w", err)
	}
	return decision, nil
}

// RecordDecision stores one decision, replacing a previous one for the same project.
func (d *discoveryRepo) RecordDecision(ctx context.Context, decision persistence.ProjectDecision) (persistence.ProjectDecision, error) {
	if decision.NodeID == "" || decision.Project == "" || decision.State == "" {
		return persistence.ProjectDecision{}, fmt.Errorf("%w: node id, project and state are required",
			persistence.ErrInvalidRecord)
	}
	if decision.DecidedBy == "" {
		return persistence.ProjectDecision{}, fmt.Errorf("%w: a decision must record who made it",
			persistence.ErrInvalidRecord)
	}
	if decision.DecidedAt.IsZero() || decision.UpdatedAt.IsZero() {
		return persistence.ProjectDecision{}, fmt.Errorf("%w: decision instants are required",
			persistence.ErrInvalidRecord)
	}
	if len(decision.Project) > 128 {
		return persistence.ProjectDecision{}, fmt.Errorf("%w: project name exceeds 128 characters",
			persistence.ErrInvalidRecord)
	}

	stored := decision
	err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		// The node must exist: a decision about a project on an unknown node would be
		// unattributable, and the foreign key would reject it anyway. Checking here produces a
		// not-found rather than a driver constraint error.
		var exists int
		if err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM nodes WHERE id = ?`, decision.NodeID).Scan(&exists); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return persistence.ErrNotFound
			}
			return fmt.Errorf("read node: %w", err)
		}

		// decided_at is preserved across an update: it records when the human first decided
		// this project's state, and a repeated confirmation of the same state must not reset
		// the audit-relevant instant.
		if _, err := tx.ExecContext(ctx, `
INSERT INTO discovery_decisions (
    node_id, project_name, state, decided_by, decided_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id, project_name) DO UPDATE SET
    state = excluded.state,
    decided_by = excluded.decided_by,
    updated_at = excluded.updated_at
 WHERE discovery_decisions.state <> excluded.state
    OR discovery_decisions.decided_by <> excluded.decided_by`,
			decision.NodeID, decision.Project, decision.State, decision.DecidedBy,
			formatTime(decision.DecidedAt), formatTime(decision.UpdatedAt)); err != nil {
			return fmt.Errorf("record discovery decision: %w", err)
		}

		// Read back so the caller reports the stored instants, not the requested ones. A
		// no-op update leaves decided_at at its original value, and the caller must see that.
		read, err := scanDecision(tx.QueryRowContext(ctx, `
SELECT node_id, project_name, state, decided_by, decided_at, updated_at
  FROM discovery_decisions
 WHERE node_id = ? AND project_name = ?`, decision.NodeID, decision.Project))
		if err != nil {
			return fmt.Errorf("read back discovery decision: %w", err)
		}
		stored = read
		return nil
	})
	if err != nil {
		return persistence.ProjectDecision{}, err
	}
	return stored, nil
}

// ListDecisions returns one node's decided projects, ordered by project name.
func (d *discoveryRepo) ListDecisions(ctx context.Context, nodeID domain.NodeID) ([]persistence.ProjectDecision, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT node_id, project_name, state, decided_by, decided_at, updated_at
  FROM discovery_decisions
 WHERE node_id = ?
 ORDER BY project_name ASC`
	rows, err := d.r.read().QueryContext(ctx, query, nodeID)
	if err != nil {
		return nil, fmt.Errorf("list discovery decisions: %w", err)
	}
	defer func() { _ = rows.Close() }()

	decisions := make([]persistence.ProjectDecision, 0, 16)
	for rows.Next() {
		decision, scanErr := scanDecision(rows)
		if scanErr != nil {
			return nil, fmt.Errorf("scan discovery decision: %w", scanErr)
		}
		decisions = append(decisions, decision)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate discovery decisions: %w", err)
	}
	return decisions, nil
}

// CollectorStatuses returns one node's reported collector availability.
func (d *discoveryRepo) CollectorStatuses(ctx context.Context, nodeID domain.NodeID) ([]domain.CollectorStatus, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT collector, state, server_version, api_version, os_type, architecture, observed_at
  FROM collector_status
 WHERE node_id = ?
 ORDER BY collector ASC`
	rows, err := d.r.read().QueryContext(ctx, query, nodeID)
	if err != nil {
		return nil, fmt.Errorf("list collector status: %w", err)
	}
	defer func() { _ = rows.Close() }()

	statuses := make([]domain.CollectorStatus, 0, 8)
	for rows.Next() {
		var (
			status     domain.CollectorStatus
			observedAt string
		)
		if err := rows.Scan(&status.Collector, &status.State, &status.ServerVersion,
			&status.APIVersion, &status.OSType, &status.Architecture, &observedAt); err != nil {
			return nil, fmt.Errorf("scan collector status: %w", err)
		}
		observed, err := parseTime(observedAt)
		if err != nil {
			return nil, fmt.Errorf("parse collector observed_at: %w", err)
		}
		status.ObservedAt = observed
		statuses = append(statuses, status)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate collector status: %w", err)
	}
	return statuses, nil
}

// ReportedResources returns the reported resources of one kind with their states.
func (d *discoveryRepo) ReportedResources(ctx context.Context, nodeID domain.NodeID,
	kind domain.ResourceKind) ([]persistence.ReportedResource, error) {
	if nodeID == "" {
		return nil, fmt.Errorf("%w: node id is required", persistence.ErrInvalidRecord)
	}
	const query = `
SELECT id, display_name, discovery_state
  FROM resources
 WHERE node_id = ? AND kind = ?
 ORDER BY id ASC`
	rows, err := d.r.read().QueryContext(ctx, query, nodeID, string(kind))
	if err != nil {
		return nil, fmt.Errorf("read reported resources: %w", err)
	}
	defer func() { _ = rows.Close() }()

	resources := make([]persistence.ReportedResource, 0, 16)
	for rows.Next() {
		var (
			resource persistence.ReportedResource
			state    string
		)
		if err := rows.Scan(&resource.ID, &resource.DisplayName, &state); err != nil {
			return nil, fmt.Errorf("scan reported resource: %w", err)
		}
		resource.DiscoveryState = domain.DiscoveryState(state)
		resources = append(resources, resource)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate reported resources: %w", err)
	}
	return resources, nil
}

// discoveryStateDiscovered mirrors the discovery package's default state.
//
// It is duplicated as a constant rather than imported so persistence does not depend on an
// Agent package. The service validates every value against the declared states before writing,
// so this constant is only the read-side default.
const discoveryStateDiscovered = "discovered"

// scanDecision reads one decision row.
func scanDecision(row rowScanner) (persistence.ProjectDecision, error) {
	var (
		decision             persistence.ProjectDecision
		decidedAt, updatedAt string
	)
	if err := row.Scan(&decision.NodeID, &decision.Project, &decision.State,
		&decision.DecidedBy, &decidedAt, &updatedAt); err != nil {
		return persistence.ProjectDecision{}, err
	}
	decided, err := parseTime(decidedAt)
	if err != nil {
		return persistence.ProjectDecision{}, fmt.Errorf("parse decided_at: %w", err)
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return persistence.ProjectDecision{}, fmt.Errorf("parse updated_at: %w", err)
	}
	decision.DecidedAt = decided
	decision.UpdatedAt = updated
	return decision, nil
}
