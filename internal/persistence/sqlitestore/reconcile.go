package sqlitestore

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// reconciliationRepo implements the append-only reconciliation ledger (#43) on the task
// repository, because the ledger belongs to the task aggregate: one task has one history and the
// storage transaction that closes the task also appends its decision.
//
// The table's triggers reject UPDATE and DELETE, so a correction is a new row, never a rewrite.

// UnknownTasks filters before LIMIT. Exhausted tasks remain unknown indefinitely
// and would otherwise occupy the first batch on every sweep.
func (t *taskRepo) UnknownTasks(ctx context.Context, limit int) ([]domain.Task, error) {
	rows, err := t.r.read().QueryContext(ctx, `SELECT `+taskColumns+`
		  FROM tasks t
		 WHERE t.status = 'unknown'
		   AND (SELECT COUNT(*) FROM task_reconciliations r
		         WHERE r.kind = 'automatic' AND r.task_id = t.id) < ?
		 ORDER BY t.updated_at, t.id
		 LIMIT ?`, domain.MaxAutomaticUnknownChecks, clampTaskLimit(limit))
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	tasks := make([]domain.Task, 0, 16)
	for rows.Next() {
		task, scanErr := scanTaskRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return tasks, nil
}

// NextReconciliationSequence returns the next per-task sequence.
//
// The caller runs this inside the same write transaction as the insert, so the sequence and the
// state change commit together. The UNIQUE (task_id, sequence) constraint is the backstop: two
// concurrent appends cannot both win.
func (t *taskRepo) NextReconciliationSequence(ctx context.Context, taskID domain.TaskID) (int64, error) {
	var next int64
	if err := t.r.read().QueryRowContext(ctx,
		`SELECT COALESCE(MAX(sequence), 0) + 1 FROM task_reconciliations WHERE task_id = ?`,
		taskID).Scan(&next); err != nil {
		return 0, mapError(err)
	}
	return next, nil
}

// CreateReconciliation appends one record.
func (t *taskRepo) CreateReconciliation(ctx context.Context, record persistence.TaskReconciliation) error {
	if record.ID == "" || record.TaskID == "" {
		return fmt.Errorf("%w: reconciliation id and task id are required", persistence.ErrInvalidRecord)
	}
	if record.Kind != "automatic" && record.Kind != "manual" {
		return fmt.Errorf("%w: undeclared reconciliation kind %q", persistence.ErrInvalidRecord, record.Kind)
	}
	if !domain.IsKnownReconciliationDecision(record.Decision) {
		return fmt.Errorf("%w: undeclared reconciliation decision %q", persistence.ErrInvalidRecord, record.Decision)
	}
	if !contract.TaskLifecycleIsKnown(record.FromStatus) || !contract.TaskLifecycleIsKnown(record.ToStatus) {
		return fmt.Errorf("%w: reconciliation names an undeclared task status", persistence.ErrInvalidRecord)
	}
	if len(record.IdempotencyKey) > 128 {
		return fmt.Errorf("%w: reconciliation idempotency key is longer than 128 bytes", persistence.ErrInvalidRecord)
	}
	var stepUpMethod, stepUpAt any
	if record.StepUpMethod != nil {
		stepUpMethod = string(*record.StepUpMethod)
	}
	if record.StepUpAt != nil {
		stepUpAt = formatTime(*record.StepUpAt)
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO task_reconciliations
			(id, task_id, sequence, kind, decision, from_status, to_status, attempt,
			 evidence_snapshot_id, reason, actor_kind, actor_id, actor_role, step_up_method,
			 step_up_at, correction, supersedes, idempotency_key, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.ID, record.TaskID, record.Sequence, record.Kind, string(record.Decision),
			string(record.FromStatus), string(record.ToStatus), record.Attempt,
			record.EvidenceSnapshotID, record.Reason, string(record.ActorKind), record.ActorID,
			string(record.ActorRole), stepUpMethod, stepUpAt, boolToInt(record.Correction),
			record.Supersedes, record.IdempotencyKey, formatTime(record.CreatedAt))
		return err
	})
}

// CountReconciliations counts one task's records of a kind.
func (t *taskRepo) CountReconciliations(ctx context.Context, taskID domain.TaskID, kind string) (int, error) {
	var count int
	if err := t.r.read().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM task_reconciliations WHERE task_id = ? AND kind = ?`,
		taskID, kind).Scan(&count); err != nil {
		return 0, mapError(err)
	}
	return count, nil
}

// ListReconciliations returns one task's records in decision order.
func (t *taskRepo) ListReconciliations(ctx context.Context, taskID domain.TaskID) ([]persistence.TaskReconciliation, error) {
	rows, err := t.r.read().QueryContext(ctx, `SELECT
			id, task_id, sequence, kind, decision, from_status, to_status, attempt,
			evidence_snapshot_id, reason, actor_kind, actor_id, actor_role, step_up_method,
			step_up_at, correction, supersedes, idempotency_key, created_at
		  FROM task_reconciliations
		 WHERE task_id = ?
		 ORDER BY sequence`, taskID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	records := make([]persistence.TaskReconciliation, 0, 4)
	for rows.Next() {
		var (
			record       persistence.TaskReconciliation
			decision     string
			fromStatus   string
			toStatus     string
			actorKind    string
			actorRole    string
			stepUpMethod sql.NullString
			stepUpAt     sql.NullString
			correction   int
			createdAt    string
		)
		if err := rows.Scan(&record.ID, &record.TaskID, &record.Sequence, &record.Kind, &decision,
			&fromStatus, &toStatus, &record.Attempt, &record.EvidenceSnapshotID, &record.Reason,
			&actorKind, &record.ActorID, &actorRole, &stepUpMethod, &stepUpAt, &correction,
			&record.Supersedes, &record.IdempotencyKey, &createdAt); err != nil {
			return nil, mapError(err)
		}
		record.Correction = correction == 1
		record.Decision = domain.ReconciliationDecision(decision)
		record.FromStatus = domain.TaskStatus(fromStatus)
		record.ToStatus = domain.TaskStatus(toStatus)
		record.ActorKind = domain.PrincipalKind(actorKind)
		record.ActorRole = domain.Role(actorRole)
		if stepUpMethod.Valid {
			method := domain.StepUpMethod(stepUpMethod.String)
			record.StepUpMethod = &method
		}
		if stepUpAt.Valid {
			when, parseErr := parseTime(stepUpAt.String)
			if parseErr != nil {
				return nil, parseErr
			}
			record.StepUpAt = &when
		}
		when, parseErr := parseTime(createdAt)
		if parseErr != nil {
			return nil, parseErr
		}
		record.CreatedAt = when
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return records, nil
}
