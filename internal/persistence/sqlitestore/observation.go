package sqlitestore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

const observationColumns = `id, task_id, attempt, node_id, agent_id, plan_fingerprint, operation,
	validator, target_resource_ids, status, requested_at, valid_until, dispatched_at, completed_at,
	result_status, findings, observed_at, error_code, result_digest, created_at, updated_at`

func (t *taskRepo) CreateUnknownObservation(ctx context.Context, observation domain.UnknownObservation) error {
	if observation.ID == "" || observation.TaskID == "" || observation.AgentID == "" || observation.NodeID == "" {
		return fmt.Errorf("%w: observation identity fields are required", persistence.ErrInvalidRecord)
	}
	if !domain.KnownObservationValidator(observation.Validator) {
		return fmt.Errorf("%w: undeclared observation validator %q", persistence.ErrInvalidRecord, observation.Validator)
	}
	if len(observation.TargetResourceIDs) == 0 || len(observation.TargetResourceIDs) > domain.MaxObservationTargets {
		return fmt.Errorf("%w: observation target list is out of range", persistence.ErrInvalidRecord)
	}
	targets, err := json.Marshal(observation.TargetResourceIDs)
	if err != nil {
		return fmt.Errorf("%w: observation targets are not encodable", persistence.ErrInvalidRecord)
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO unknown_observations
			(id, task_id, attempt, node_id, agent_id, plan_fingerprint, operation, validator,
			 target_resource_ids, status, requested_at, valid_until, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
			observation.ID, observation.TaskID, observation.Attempt, observation.NodeID,
			observation.AgentID, observation.PlanFingerprint, observation.Operation, observation.Validator,
			string(targets), formatTime(observation.RequestedAt), formatTime(observation.ValidUntil),
			formatTime(observation.CreatedAt), formatTime(observation.UpdatedAt))
		return err
	})
}

func (t *taskRepo) ClaimUnknownObservations(ctx context.Context, agentID domain.AgentIdentityID,
	nodeID domain.NodeID, now domain.Timestamp, limit int) ([]domain.UnknownObservation, error) {
	if limit <= 0 || limit > 4 {
		limit = 1
	}
	claimed := make([]domain.UnknownObservation, 0, limit)
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		rows, err := tx.QueryContext(ctx, `SELECT `+observationColumns+`
			FROM unknown_observations
			WHERE agent_id = ? AND node_id = ? AND status = 'pending' AND valid_until > ?
			ORDER BY requested_at, id LIMIT ?`, agentID, nodeID, formatTime(now), limit)
		if err != nil {
			return err
		}
		observations := make([]domain.UnknownObservation, 0, limit)
		for rows.Next() {
			observation, scanErr := scanObservationRow(rows)
			if scanErr != nil {
				_ = rows.Close()
				return scanErr
			}
			observations = append(observations, observation)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for index := range observations {
			observation := observations[index]
			result, err := tx.ExecContext(ctx, `UPDATE unknown_observations
				SET status = 'dispatched', dispatched_at = ?, updated_at = ?
				WHERE id = ? AND status = 'pending' AND valid_until > ?`,
				formatTime(now), formatTime(now), observation.ID, formatTime(now))
			if err != nil {
				return err
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if affected != 1 {
				continue
			}
			observation.Status = domain.ObservationStatusDispatched
			dispatched := now
			observation.DispatchedAt = &dispatched
			observation.UpdatedAt = now
			claimed = append(claimed, observation)
		}
		return nil
	})
	if err != nil {
		return nil, mapError(err)
	}
	return claimed, nil
}

func (t *taskRepo) ListUnknownObservations(ctx context.Context, taskID domain.TaskID) ([]domain.UnknownObservation, error) {
	rows, err := t.r.read().QueryContext(ctx, `SELECT `+observationColumns+`
		FROM unknown_observations WHERE task_id = ? ORDER BY created_at, id`, taskID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	observations := make([]domain.UnknownObservation, 0, 4)
	for rows.Next() {
		observation, scanErr := scanObservationRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		observations = append(observations, observation)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return observations, nil
}

func (t *taskRepo) GetUnknownObservation(ctx context.Context, id string) (domain.UnknownObservation, error) {
	row := t.r.read().QueryRowContext(ctx, `SELECT `+observationColumns+`
		FROM unknown_observations WHERE id = ?`, id)
	observation, err := scanObservationRow(row)
	if err != nil {
		return domain.UnknownObservation{}, mapError(err)
	}
	return observation, nil
}

func (t *taskRepo) CompleteUnknownObservation(ctx context.Context, observation domain.UnknownObservation) error {
	findings, err := json.Marshal(observation.Findings)
	if err != nil {
		return fmt.Errorf("%w: observation findings are not encodable", persistence.ErrInvalidRecord)
	}
	status := domain.ObservationStatusCompleted
	if observation.ResultStatus == domain.ObservationResultFailed {
		status = domain.ObservationStatusFailed
	}
	completedAt := observation.CompletedAt
	if completedAt == nil {
		return fmt.Errorf("%w: observation completion time is required", persistence.ErrInvalidRecord)
	}
	var observedAt any
	if observation.ObservedAt != nil {
		observedAt = formatTime(*observation.ObservedAt)
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `UPDATE unknown_observations
			SET status = ?, completed_at = ?, result_status = ?, findings = ?, observed_at = ?,
				error_code = ?, result_digest = ?, updated_at = ?
			WHERE id = ? AND status = 'dispatched'`,
			status, formatTime(*completedAt), observation.ResultStatus, string(findings), observedAt,
			observation.ErrorCode, observation.ResultDigest, formatTime(observation.UpdatedAt), observation.ID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return persistence.ErrConflict
		}
		return nil
	})
}

func (t *taskRepo) ExpireUnknownObservations(ctx context.Context, now domain.Timestamp) error {
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `UPDATE unknown_observations
			SET status = 'expired', completed_at = ?, updated_at = ?
			WHERE status IN ('pending', 'dispatched') AND valid_until <= ?`,
			formatTime(now), formatTime(now), formatTime(now))
		return err
	})
}

type observationScanner interface {
	Scan(dest ...any) error
}

func scanObservationRow(row observationScanner) (domain.UnknownObservation, error) {
	var (
		observation               domain.UnknownObservation
		targetsJSON, findingsJSON string
		status, requestedAt       string
		validUntil, createdAt     string
		updatedAt                 string
		dispatchedAt, completedAt sql.NullString
		observedAt                sql.NullString
	)
	if err := row.Scan(&observation.ID, &observation.TaskID, &observation.Attempt, &observation.NodeID,
		&observation.AgentID, &observation.PlanFingerprint, &observation.Operation, &observation.Validator,
		&targetsJSON, &status, &requestedAt, &validUntil, &dispatchedAt, &completedAt,
		&observation.ResultStatus, &findingsJSON, &observedAt, &observation.ErrorCode,
		&observation.ResultDigest, &createdAt, &updatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.UnknownObservation{}, mapError(err)
		}
		return domain.UnknownObservation{}, mapError(err)
	}
	observation.Status = status
	if err := json.Unmarshal([]byte(targetsJSON), &observation.TargetResourceIDs); err != nil {
		return domain.UnknownObservation{}, fmt.Errorf("decode observation targets: %w", err)
	}
	if err := json.Unmarshal([]byte(findingsJSON), &observation.Findings); err != nil {
		return domain.UnknownObservation{}, fmt.Errorf("decode observation findings: %w", err)
	}
	var parseErr error
	if observation.RequestedAt, parseErr = parseTime(requestedAt); parseErr != nil {
		return domain.UnknownObservation{}, parseErr
	}
	if observation.ValidUntil, parseErr = parseTime(validUntil); parseErr != nil {
		return domain.UnknownObservation{}, parseErr
	}
	if observation.CreatedAt, parseErr = parseTime(createdAt); parseErr != nil {
		return domain.UnknownObservation{}, parseErr
	}
	if observation.UpdatedAt, parseErr = parseTime(updatedAt); parseErr != nil {
		return domain.UnknownObservation{}, parseErr
	}
	if dispatchedAt.Valid {
		when, err := parseTime(dispatchedAt.String)
		if err != nil {
			return domain.UnknownObservation{}, err
		}
		observation.DispatchedAt = &when
	}
	if completedAt.Valid {
		when, err := parseTime(completedAt.String)
		if err != nil {
			return domain.UnknownObservation{}, err
		}
		observation.CompletedAt = &when
	}
	if observedAt.Valid {
		when, err := parseTime(observedAt.String)
		if err != nil {
			return domain.UnknownObservation{}, err
		}
		observation.ObservedAt = &when
	}
	return observation, nil
}

// UnknownObservationTasks lists unknown tasks eligible for the independent remote observation
// sweep: supported operation family, exact resource targets, active same-node Agent on the latest
// attempt, remote budget remaining, no active request and no terminal request inside backoff.
func (t *taskRepo) UnknownObservationTasks(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Task, error) {
	backoffCutoff := formatTime(now.Add(-domain.ObservationRetryBackoff))
	rows, err := t.r.read().QueryContext(ctx, `SELECT `+taskColumns+`
		FROM tasks t
		WHERE t.status = 'unknown'
		  AND (t.type LIKE 'systemd.%' OR t.type LIKE 'docker.%' OR t.type LIKE 'compose.%')
		  AND (SELECT COUNT(*) FROM unknown_observations o WHERE o.task_id = t.id) < ?
		  AND EXISTS (SELECT 1 FROM json_each(t.targets)
		               WHERE json_extract(value, '$.scope_type') = 'resource')
		  AND EXISTS (SELECT 1 FROM task_attempts a
		               JOIN agent_identities ai ON ai.id = a.agent_id
		              WHERE a.task_id = t.id
		                AND a.attempt = (SELECT MAX(attempt) FROM task_attempts WHERE task_id = t.id)
		                AND ai.status = 'active'
		                AND ai.node_id = (SELECT json_extract(value, '$.scope_id')
		                                    FROM json_each(t.targets)
		                                   WHERE json_extract(value, '$.scope_type') = 'node' LIMIT 1))
		  AND NOT EXISTS (SELECT 1 FROM unknown_observations o
		                   WHERE o.task_id = t.id
		                     AND o.status IN ('pending', 'dispatched')
		                     AND o.valid_until > ?)
		  AND NOT EXISTS (SELECT 1 FROM unknown_observations o
		                   WHERE o.task_id = t.id
		                     AND o.status IN ('completed', 'failed', 'expired')
		                     AND o.completed_at > ?)
		ORDER BY t.updated_at, t.id LIMIT ?`,
		domain.MaxRemoteUnknownObservations, formatTime(now), backoffCutoff, clampTaskLimit(limit))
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
