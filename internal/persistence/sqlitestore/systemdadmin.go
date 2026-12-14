package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// systemdAdminRepo implements the Issue #54 persistence surface.
type systemdAdminRepo struct {
	r *repos
}

var _ persistence.SystemdAdminRepository = (*systemdAdminRepo)(nil)

// UnitManagement returns the stored decision, or the discovered default.
func (s *systemdAdminRepo) UnitManagement(ctx context.Context, nodeID domain.NodeID, resourceID domain.ResourceID) (persistence.SystemdUnitManagement, error) {
	if strings.TrimSpace(nodeID) == "" || strings.TrimSpace(resourceID) == "" {
		return persistence.SystemdUnitManagement{}, fmt.Errorf("%w: node and resource ids are required",
			persistence.ErrInvalidRecord)
	}
	const query = `
SELECT node_id, resource_id, unit_name, state, updated_by_kind, updated_by_id, updated_at
  FROM systemd_unit_management
 WHERE node_id = ? AND resource_id = ?`
	record, err := scanSystemdUnitManagement(s.r.read().QueryRowContext(ctx, query, nodeID, resourceID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.SystemdUnitManagement{
				NodeID:     nodeID,
				ResourceID: resourceID,
				State:      domain.DiscoveryStateDiscovered,
			}, nil
		}
		return persistence.SystemdUnitManagement{}, fmt.Errorf("read systemd unit management: %w", err)
	}
	return record, nil
}

// SetUnitManagement stores one decision.
func (s *systemdAdminRepo) SetUnitManagement(ctx context.Context, record persistence.SystemdUnitManagement) (persistence.SystemdUnitManagement, error) {
	if record.NodeID == "" || record.ResourceID == "" || record.UnitName == "" {
		return persistence.SystemdUnitManagement{}, fmt.Errorf("%w: the management decision needs node, resource and unit",
			persistence.ErrInvalidRecord)
	}
	if _, err := contract.ParseDiscoveryState(string(record.State)); err != nil {
		return persistence.SystemdUnitManagement{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if record.UpdatedBy.Kind != contract.PrincipalKindUser && record.UpdatedBy.Kind != contract.PrincipalKindService {
		return persistence.SystemdUnitManagement{}, fmt.Errorf("%w: a decision must name a user or service principal",
			persistence.ErrInvalidRecord)
	}
	if strings.TrimSpace(record.UpdatedBy.ID) == "" || record.UpdatedAt.IsZero() {
		return persistence.SystemdUnitManagement{}, fmt.Errorf("%w: a decision needs an actor and instant",
			persistence.ErrInvalidRecord)
	}
	stored := record
	err := s.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		// The resource must be observed on this node. A management row for an arbitrary id would
		// be an unanchored decision that no later read can explain.
		var found int
		if err := tx.QueryRowContext(ctx,
			`SELECT 1 FROM resources WHERE id = ? AND node_id = ?`, record.ResourceID, record.NodeID).Scan(&found); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return persistence.ErrNotFound
			}
			return fmt.Errorf("read the managed resource: %w", err)
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO systemd_unit_management (
    node_id, resource_id, unit_name, state, updated_by_kind, updated_by_id, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT (node_id, resource_id) DO UPDATE SET
    unit_name = excluded.unit_name,
    state = excluded.state,
    updated_by_kind = excluded.updated_by_kind,
    updated_by_id = excluded.updated_by_id,
    updated_at = excluded.updated_at`,
			record.NodeID, record.ResourceID, record.UnitName, string(record.State),
			string(record.UpdatedBy.Kind), record.UpdatedBy.ID, formatTime(record.UpdatedAt)); err != nil {
			return fmt.Errorf("record systemd unit management: %w", err)
		}
		return nil
	})
	if err != nil {
		return persistence.SystemdUnitManagement{}, err
	}
	stored.UpdatedAt = record.UpdatedAt
	return stored, nil
}

// CreateDropinRevision stores one immutable revision body.
func (s *systemdAdminRepo) CreateDropinRevision(ctx context.Context, revision persistence.SystemdDropinRevision) (persistence.SystemdDropinRevision, error) {
	if err := validateDropinRevision(revision); err != nil {
		return persistence.SystemdDropinRevision{}, err
	}
	err := s.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO systemd_dropin_revisions (
    id, node_id, resource_id, unit_name, dropin_name, content, content_digest,
    before_digest, before_content, status, created_by_kind, created_by_id, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			revision.ID, revision.NodeID, revision.ResourceID, revision.UnitName, revision.DropinName,
			revision.Content, revision.ContentDigest, revision.BeforeDigest, nullableOptionalString(revision.BeforeContent),
			revision.Status, string(revision.CreatedBy.Kind), revision.CreatedBy.ID,
			formatTime(revision.CreatedAt), formatTime(revision.UpdatedAt))
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return persistence.ErrConflict
			}
			return fmt.Errorf("store systemd drop-in revision: %w", err)
		}
		return nil
	})
	if err != nil {
		return persistence.SystemdDropinRevision{}, err
	}
	return revision, nil
}

// BindDropinRevisionToPlan attaches one revision to one plan.
func (s *systemdAdminRepo) BindDropinRevisionToPlan(ctx context.Context, revisionID string, planID domain.PlanID, updatedAt domain.Timestamp) error {
	if strings.TrimSpace(revisionID) == "" || strings.TrimSpace(planID) == "" {
		return fmt.Errorf("%w: revision and plan ids are required", persistence.ErrInvalidRecord)
	}
	return s.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE systemd_dropin_revisions
   SET plan_id = ?, updated_at = ?
 WHERE id = ? AND (plan_id IS NULL OR plan_id = ?)`,
			planID, formatTime(updatedAt), revisionID, planID)
		if err != nil {
			if strings.Contains(err.Error(), "UNIQUE constraint failed") {
				return persistence.ErrConflict
			}
			return fmt.Errorf("bind systemd drop-in revision: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// DropinRevision returns one revision by id.
func (s *systemdAdminRepo) DropinRevision(ctx context.Context, revisionID string) (persistence.SystemdDropinRevision, error) {
	record, err := scanDropinRevision(s.r.read().QueryRowContext(ctx, `
SELECT id, plan_id, task_id, node_id, resource_id, unit_name, dropin_name, content, content_digest,
       before_digest, before_content, status, created_by_kind, created_by_id, created_at, updated_at
  FROM systemd_dropin_revisions WHERE id = ?`, revisionID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.SystemdDropinRevision{}, persistence.ErrNotFound
		}
		return persistence.SystemdDropinRevision{}, fmt.Errorf("read systemd drop-in revision: %w", err)
	}
	return record, nil
}

// DropinRevisionForPlan returns the revision bound to a plan.
func (s *systemdAdminRepo) DropinRevisionForPlan(ctx context.Context, planID domain.PlanID) (persistence.SystemdDropinRevision, error) {
	record, err := scanDropinRevision(s.r.read().QueryRowContext(ctx, `
SELECT id, plan_id, task_id, node_id, resource_id, unit_name, dropin_name, content, content_digest,
       before_digest, before_content, status, created_by_kind, created_by_id, created_at, updated_at
  FROM systemd_dropin_revisions WHERE plan_id = ?`, planID))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return persistence.SystemdDropinRevision{}, persistence.ErrNotFound
		}
		return persistence.SystemdDropinRevision{}, fmt.Errorf("read systemd drop-in revision for plan: %w", err)
	}
	return record, nil
}

// SetDropinRevisionResult records the execution result without changing the content.
func (s *systemdAdminRepo) SetDropinRevisionResult(ctx context.Context, revisionID string, taskID domain.TaskID, status string, updatedAt domain.Timestamp) error {
	if strings.TrimSpace(status) == "" {
		return fmt.Errorf("%w: a drop-in result status is required", persistence.ErrInvalidRecord)
	}
	switch status {
	case "planned", "applied", "rolled_back", "failed":
	default:
		return fmt.Errorf("%w: undeclared systemd drop-in status %q", persistence.ErrInvalidRecord, status)
	}
	return s.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE systemd_dropin_revisions
   SET task_id = COALESCE(NULLIF(?, ''), task_id), status = ?, updated_at = ?
 WHERE id = ?`, taskID, status, formatTime(updatedAt), revisionID)
		if err != nil {
			return fmt.Errorf("record systemd drop-in result: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// ListDropinRevisions returns one unit's revisions, newest first.
func (s *systemdAdminRepo) ListDropinRevisions(ctx context.Context, nodeID domain.NodeID, resourceID domain.ResourceID) ([]persistence.SystemdDropinRevision, error) {
	rows, err := s.r.read().QueryContext(ctx, `
SELECT id, plan_id, task_id, node_id, resource_id, unit_name, dropin_name, content, content_digest,
       before_digest, before_content, status, created_by_kind, created_by_id, created_at, updated_at
  FROM systemd_dropin_revisions
 WHERE node_id = ? AND resource_id = ?
 ORDER BY created_at DESC, id DESC`, nodeID, resourceID)
	if err != nil {
		return nil, fmt.Errorf("list systemd drop-in revisions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]persistence.SystemdDropinRevision, 0, 4)
	for rows.Next() {
		record, scanErr := scanDropinRevision(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list systemd drop-in revisions: %w", err)
	}
	return records, nil
}

// validateDropinRevision applies the model and schema bounds before a write.
func validateDropinRevision(revision persistence.SystemdDropinRevision) error {
	if strings.TrimSpace(revision.ID) == "" || revision.NodeID == "" || revision.ResourceID == "" {
		return fmt.Errorf("%w: a drop-in revision needs an id, node and resource", persistence.ErrInvalidRecord)
	}
	if err := domain.ValidateDropinName(revision.DropinName); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if len(revision.Content) == 0 || len(revision.Content) > domain.MaxDropinContentBytes {
		return fmt.Errorf("%w: drop-in content must be between 1 and %d bytes",
			persistence.ErrInvalidRecord, domain.MaxDropinContentBytes)
	}
	if err := domain.ValidateSHA256Digest(revision.ContentDigest); err != nil {
		return fmt.Errorf("%w: content digest: %w", persistence.ErrInvalidRecord, err)
	}
	if revision.BeforeDigest != "" && revision.BeforeDigest != "absent" && revision.BeforeDigest != "unknown" {
		if err := domain.ValidateSHA256Digest(revision.BeforeDigest); err != nil {
			return fmt.Errorf("%w: before digest: %w", persistence.ErrInvalidRecord, err)
		}
	}
	if revision.CreatedBy.Kind != contract.PrincipalKindUser && revision.CreatedBy.Kind != contract.PrincipalKindService {
		return fmt.Errorf("%w: a revision must name a user or service principal", persistence.ErrInvalidRecord)
	}
	if revision.CreatedAt.IsZero() || revision.UpdatedAt.IsZero() {
		return fmt.Errorf("%w: revision instants are required", persistence.ErrInvalidRecord)
	}
	return nil
}

// scanSystemdUnitManagement reads one management row.
func scanSystemdUnitManagement(row *sql.Row) (persistence.SystemdUnitManagement, error) {
	var (
		record                       persistence.SystemdUnitManagement
		nodeID, resourceID, unitName string
		state, kind, principal       string
		updatedAt                    string
	)
	if err := row.Scan(&nodeID, &resourceID, &unitName, &state, &kind, &principal, &updatedAt); err != nil {
		return persistence.SystemdUnitManagement{}, err
	}
	instant, err := parseTime(updatedAt)
	if err != nil {
		return persistence.SystemdUnitManagement{}, fmt.Errorf("%w: management updated_at: %w", persistence.ErrCorrupt, err)
	}
	record.NodeID = nodeID
	record.ResourceID = resourceID
	record.UnitName = unitName
	record.State = domain.DiscoveryState(state)
	record.UpdatedBy = domain.Principal{Kind: contract.PrincipalKind(kind), ID: principal}
	record.UpdatedAt = instant
	return record, nil
}

// scanner is the shared surface of *sql.Row and *sql.Rows.
type revisionScanner interface {
	Scan(dest ...any) error
}

// scanDropinRevision reads one revision row.
func scanDropinRevision(row revisionScanner) (persistence.SystemdDropinRevision, error) {
	var (
		record                                persistence.SystemdDropinRevision
		planID, taskID, beforeContent         sql.NullString
		nodeID, resourceID, unitName, name    string
		content, digest, beforeDigest, status string
		kind, principal, createdAt, updatedAt string
	)
	if err := row.Scan(&record.ID, &planID, &taskID, &nodeID, &resourceID, &unitName, &name,
		&content, &digest, &beforeDigest, &beforeContent, &status, &kind, &principal,
		&createdAt, &updatedAt); err != nil {
		return persistence.SystemdDropinRevision{}, err
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return persistence.SystemdDropinRevision{}, fmt.Errorf("%w: revision created_at: %w", persistence.ErrCorrupt, err)
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return persistence.SystemdDropinRevision{}, fmt.Errorf("%w: revision updated_at: %w", persistence.ErrCorrupt, err)
	}
	record.NodeID = nodeID
	record.ResourceID = resourceID
	record.UnitName = unitName
	record.DropinName = name
	record.Content = content
	record.ContentDigest = digest
	record.BeforeDigest = beforeDigest
	if beforeContent.Valid {
		value := beforeContent.String
		record.BeforeContent = &value
	}
	record.Status = status
	record.CreatedBy = domain.Principal{Kind: contract.PrincipalKind(kind), ID: principal}
	record.CreatedAt = created
	record.UpdatedAt = updated
	if planID.Valid {
		value := planID.String
		record.PlanID = &value
	}
	if taskID.Valid {
		value := taskID.String
		record.TaskID = &value
	}
	return record, nil
}

// nullableString writes an optional text column.
func nullableOptionalString(value *string) any {
	if value == nil {
		return nil
	}
	return *value
}
