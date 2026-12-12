package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// enrollmentRepo stores one-time bootstrap records.
//
// Only the SHA-256 hash of the bootstrap token is stored. The plaintext exists in the creation
// response and nowhere else, so a database leak cannot be turned into an enrollment replay.
type enrollmentRepo struct {
	r *repos
}

var _ persistence.EnrollmentRepository = (*enrollmentRepo)(nil)

const enrollmentColumns = `id, node_id, status, token_hash, expires_at, consumed_at,
	consumed_by_agent_id, created_by_user_id, created_at`

// enrollmentRow is the scanned enrollment tuple.
type enrollmentRow struct {
	id              string
	nodeID          string
	status          string
	tokenHash       string
	expiresAt       string
	consumedAt      sql.NullString
	consumedByAgent sql.NullString
	createdByUser   string
	createdAt       string
}

// scanEnrollment reads one row.
func scanEnrollment(row *sql.Row) (domain.Enrollment, error) {
	var scanned enrollmentRow
	if err := row.Scan(&scanned.id, &scanned.nodeID, &scanned.status, &scanned.tokenHash,
		&scanned.expiresAt, &scanned.consumedAt, &scanned.consumedByAgent, &scanned.createdByUser,
		&scanned.createdAt); err != nil {
		return domain.Enrollment{}, err
	}
	return hydrateEnrollment(scanned)
}

// hydrateEnrollment rebuilds an enrollment through the domain hydrator.
func hydrateEnrollment(scanned enrollmentRow) (domain.Enrollment, error) {
	enrollment, err := domain.HydrateEnrollment(scanned.id, domain.EnrollmentStatus(scanned.status), scanned.nodeID)
	if err != nil {
		return domain.Enrollment{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	expires, err := parseTime(scanned.expiresAt)
	if err != nil {
		return domain.Enrollment{}, err
	}
	created, err := parseTime(scanned.createdAt)
	if err != nil {
		return domain.Enrollment{}, err
	}
	consumed, err := parseTimePtr(scanned.consumedAt)
	if err != nil {
		return domain.Enrollment{}, err
	}
	enrollment.ExpiresAt = expires
	enrollment.CreatedAt = created
	enrollment.ConsumedAt = consumed
	if scanned.consumedByAgent.Valid {
		agentID := scanned.consumedByAgent.String
		enrollment.ConsumedByAgentID = &agentID
	}
	enrollment.CreatedBy = domain.Principal{Kind: contract.PrincipalKindUser, ID: scanned.createdByUser}
	return *enrollment, nil
}

// CreateEnrollment inserts a new bootstrap record.
func (e *enrollmentRepo) CreateEnrollment(ctx context.Context, enrollment domain.Enrollment, tokenHash string) error {
	if enrollment.ID == "" || enrollment.NodeID == "" {
		return fmt.Errorf("%w: enrollment id and node id are required", persistence.ErrInvalidRecord)
	}
	if !contract.EnrollmentLifecycleIsKnown(enrollment.Status()) {
		return fmt.Errorf("%w: undeclared enrollment status %q", persistence.ErrInvalidRecord, enrollment.Status())
	}
	if !isSHA256Hex(tokenHash) {
		return fmt.Errorf("%w: enrollment token must be stored as a lowercase hex SHA-256", persistence.ErrInvalidRecord)
	}
	if enrollment.CreatedBy.Kind != contract.PrincipalKindUser || enrollment.CreatedBy.ID == "" {
		return fmt.Errorf("%w: an enrollment must record the human user that issued it", persistence.ErrInvalidRecord)
	}
	return e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `INSERT INTO enrollments ` + enrollmentInsertColumns() + ` VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
		_, err := tx.ExecContext(ctx, statement, enrollment.ID, enrollment.NodeID, string(enrollment.Status()),
			tokenHash, formatTime(enrollment.ExpiresAt), formatTimePtr(enrollment.ConsumedAt),
			nullableStringPtr(enrollment.ConsumedByAgentID), enrollment.CreatedBy.ID,
			formatTime(enrollment.CreatedAt))
		return err
	})
}

// enrollmentInsertColumns lists the insert target columns for enrollments.
func enrollmentInsertColumns() string {
	return `(id, node_id, status, token_hash, expires_at, consumed_at, consumed_by_agent_id,
		created_by_user_id, created_at)`
}

// isSHA256Hex reports whether a value is the lowercase hex form of a SHA-256 digest.
func isSHA256Hex(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		switch {
		case char >= '0' && char <= '9':
		case char >= 'a' && char <= 'f':
		default:
			return false
		}
	}
	return true
}

// GetEnrollment returns one record.
func (e *enrollmentRepo) GetEnrollment(ctx context.Context, id domain.EnrollmentID) (domain.Enrollment, error) {
	if id == "" {
		return domain.Enrollment{}, fmt.Errorf("%w: enrollment id is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + enrollmentColumns + " FROM enrollments WHERE id = ?"
	enrollment, err := scanEnrollment(e.r.read().QueryRowContext(ctx, query, id))
	if err != nil {
		return domain.Enrollment{}, mapError(err)
	}
	return enrollment, nil
}

// FindEnrollmentByTokenHash resolves the hash presented by an Agent.
func (e *enrollmentRepo) FindEnrollmentByTokenHash(ctx context.Context, tokenHash string) (domain.Enrollment, error) {
	if !isSHA256Hex(tokenHash) {
		// A malformed hash cannot match any row; returning ErrNotFound rather than a validation error
		// keeps the response indistinguishable from an unknown token, which is what prevents an
		// attacker from probing the hash format.
		return domain.Enrollment{}, fmt.Errorf("%w: enrollment for the presented token", persistence.ErrNotFound)
	}
	query := "SELECT " + enrollmentColumns + " FROM enrollments WHERE token_hash = ?"
	enrollment, err := scanEnrollment(e.r.read().QueryRowContext(ctx, query, tokenHash))
	if err != nil {
		return domain.Enrollment{}, mapError(err)
	}
	return enrollment, nil
}

// ConsumeEnrollment atomically moves an issued record to consumed.
//
// The UPDATE is the check: it matches only a row that is still 'issued', so two concurrent
// enrollment attempts cannot both succeed. An expired, revoked or already-consumed token fails with
// ErrConflict and is left untouched, which is what makes a bootstrap token single-use under
// duplicate delivery.
func (e *enrollmentRepo) ConsumeEnrollment(ctx context.Context, id domain.EnrollmentID, agentID domain.AgentIdentityID, now domain.Timestamp) (domain.Enrollment, error) {
	if id == "" || agentID == "" {
		return domain.Enrollment{}, fmt.Errorf("%w: enrollment id and agent id are required", persistence.ErrInvalidRecord)
	}
	if now.IsZero() {
		now = e.r.store.clock.Now()
	}
	var consumed domain.Enrollment
	err := e.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `UPDATE enrollments SET status = 'consumed', consumed_at = ?, consumed_by_agent_id = ?
			WHERE id = ? AND status = 'issued' AND expires_at > ?`
		result, err := tx.ExecContext(ctx, statement, formatTime(now), agentID, id, formatTime(now))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			// Distinguish the reasons for an operator-facing message while keeping one error class:
			// the caller maps ErrConflict to 409 regardless.
			var status string
			var expiresAt string
			readErr := tx.QueryRowContext(ctx, "SELECT status, expires_at FROM enrollments WHERE id = ?", id).
				Scan(&status, &expiresAt)
			if readErr != nil {
				if errors.Is(readErr, sql.ErrNoRows) {
					return fmt.Errorf("%w: enrollment %s", persistence.ErrNotFound, id)
				}
				return readErr
			}
			return fmt.Errorf("%w: enrollment %s is %s and cannot be consumed", persistence.ErrConflict, id, status)
		}
		query := "SELECT " + enrollmentColumns + " FROM enrollments WHERE id = ?"
		row := tx.QueryRowContext(ctx, query, id)
		var scanned enrollmentRow
		if err := row.Scan(&scanned.id, &scanned.nodeID, &scanned.status, &scanned.tokenHash,
			&scanned.expiresAt, &scanned.consumedAt, &scanned.consumedByAgent, &scanned.createdByUser,
			&scanned.createdAt); err != nil {
			return err
		}
		hydrated, hydrateErr := hydrateEnrollment(scanned)
		if hydrateErr != nil {
			return hydrateErr
		}
		consumed = hydrated
		return nil
	})
	if err != nil {
		return domain.Enrollment{}, mapError(err)
	}
	return consumed, nil
}
