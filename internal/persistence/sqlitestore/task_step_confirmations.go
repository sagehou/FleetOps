package sqlitestore

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// GetTaskStepConfirmation returns one durable write permit by its composite key.
func (t *taskRepo) GetTaskStepConfirmation(ctx context.Context, taskID domain.TaskID,
	attempt int, stepID string, subOperation int) (persistence.TaskStepConfirmation, error) {
	if taskID == "" || stepID == "" || attempt < 1 || subOperation < 0 {
		return persistence.TaskStepConfirmation{}, fmt.Errorf("%w: a write confirmation key is incomplete", persistence.ErrInvalidRecord)
	}
	row := t.r.read().QueryRowContext(ctx, `SELECT task_id, attempt, step_id, sub_operation,
			agent_id, operation, parameters_hash, plan_fingerprint, plan_binding_digest,
			resource_ids, confirmation_id, binding_digest, audit_id, issued_at, expires_at
		  FROM task_step_confirmations
		 WHERE task_id = ? AND attempt = ? AND step_id = ? AND sub_operation = ?`,
		taskID, attempt, stepID, subOperation)
	var (
		record              persistence.TaskStepConfirmation
		resourceJSON        string
		issuedAt, expiresAt string
	)
	if err := row.Scan(&record.TaskID, &record.Attempt, &record.StepID, &record.SubOperation,
		&record.AgentID, &record.Operation, &record.ParametersHash, &record.PlanFingerprint,
		&record.PlanBindingDigest, &resourceJSON, &record.ConfirmationID, &record.BindingDigest,
		&record.AuditID, &issuedAt, &expiresAt); err != nil {
		return persistence.TaskStepConfirmation{}, mapError(err)
	}
	if err := json.Unmarshal([]byte(resourceJSON), &record.ResourceIDs); err != nil {
		return persistence.TaskStepConfirmation{}, fmt.Errorf("%w: stored write confirmation resources: %w", persistence.ErrCorrupt, err)
	}
	issued, err := parseTime(issuedAt)
	if err != nil {
		return persistence.TaskStepConfirmation{}, err
	}
	expires, err := parseTime(expiresAt)
	if err != nil {
		return persistence.TaskStepConfirmation{}, err
	}
	record.IssuedAt = issued
	record.ExpiresAt = expires
	return record, nil
}

// CreateTaskStepConfirmation inserts one immutable write permit.
func (t *taskRepo) CreateTaskStepConfirmation(ctx context.Context, confirmation persistence.TaskStepConfirmation) error {
	if confirmation.TaskID == "" || confirmation.StepID == "" || confirmation.Attempt < 1 ||
		confirmation.SubOperation < 0 || confirmation.AgentID == "" || confirmation.Operation == "" ||
		confirmation.ParametersHash == "" || confirmation.PlanFingerprint == "" ||
		confirmation.PlanBindingDigest == "" || len(confirmation.ResourceIDs) == 0 ||
		confirmation.ConfirmationID == "" || confirmation.BindingDigest == "" ||
		confirmation.AuditID == "" || confirmation.IssuedAt.IsZero() || confirmation.ExpiresAt.IsZero() ||
		!confirmation.ExpiresAt.After(confirmation.IssuedAt) {
		return fmt.Errorf("%w: incomplete write confirmation record", persistence.ErrInvalidRecord)
	}
	resourceIDsJSON, err := json.Marshal(confirmation.ResourceIDs)
	if err != nil {
		return fmt.Errorf("%w: encode write confirmation resources: %w", persistence.ErrInvalidRecord, err)
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, insertErr := tx.ExecContext(ctx, `INSERT INTO task_step_confirmations
			(task_id, attempt, step_id, sub_operation, agent_id, operation, parameters_hash,
			 plan_fingerprint, plan_binding_digest, resource_ids, confirmation_id, binding_digest,
			 audit_id, issued_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			confirmation.TaskID, confirmation.Attempt, confirmation.StepID, confirmation.SubOperation,
			confirmation.AgentID, confirmation.Operation, confirmation.ParametersHash,
			confirmation.PlanFingerprint, confirmation.PlanBindingDigest, string(resourceIDsJSON),
			confirmation.ConfirmationID, confirmation.BindingDigest, confirmation.AuditID,
			formatTime(confirmation.IssuedAt), formatTime(confirmation.ExpiresAt))
		if insertErr != nil {
			return mapError(sqliteconn.Classify(insertErr))
		}
		return nil
	})
}
