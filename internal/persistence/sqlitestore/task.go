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
	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
)

// taskRepo stores durable tasks, leases, attempts and the cancellation ledger.
//
// Two properties are load-bearing and are enforced here rather than in the service:
//
//   - The queue is the `tasks` table. A claim is an UPDATE that takes a lease under a
//     compare-and-set on `status = 'approved'` and `lease_expires_at IS NULL`, so two Agents
//     racing for the same task produce one winner and one ErrConflict. No in-memory list is
//     consulted and none exists.
//   - Every mutation names the state it observed. A row that changed underneath the caller is a
//     conflict, not a silent overwrite, which is what keeps an Agent's late report from
//     rewriting a state that another path already moved.
type taskRepo struct {
	r *repos
}

var _ persistence.TaskRepository = (*taskRepo)(nil)

// taskColumns is the column list shared by every task read. Keep it in step with scanTask.
const taskColumns = `
       t.id, t.type, t.status, t.risk, t.plan_id, t.plan_fingerprint, t.approval_id,
       t.idempotency_key, t.created_by_kind, t.created_by_id, t.targets,
       t.progress_percent, t.claimed_by_agent_id, t.lease_expires_at, t.expires_at,
       t.finished_at, t.cancellation_requested_at, t.unknown_reason,
       t.result_outcome, t.result_completed_steps, t.result_failed_steps,
       t.result_exit_summary, t.result_log_reference, t.created_at, t.updated_at`

// CreateTask inserts the task, its steps and its execution binding in one transaction.
//
// The plan binding is written in the same transaction as the task row. A task that exists
// without its plan pointing at it would make "one Plan ID, one execution" a claim the database
// does not enforce.
func (t *taskRepo) CreateTask(ctx context.Context, task domain.Task) error {
	if task.ID == "" {
		return fmt.Errorf("%w: task id is required", persistence.ErrInvalidRecord)
	}
	if !contract.TaskLifecycleIsKnown(task.Status()) {
		return fmt.Errorf("%w: undeclared task status %q", persistence.ErrInvalidRecord, task.Status())
	}
	targets, err := marshalJSON(taskTargets(task.Targets), "[]")
	if err != nil {
		return err
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO tasks
			(id, type, risk, status, plan_id, plan_fingerprint, approval_id, idempotency_key,
			 created_by_kind, created_by_id, targets, progress_percent, expires_at,
			 created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			task.ID, task.Type, string(task.Risk), string(task.Status()),
			nullableStringPtr(task.PlanID), task.PlanFingerprint, nullableStringPtr(task.ApprovalID),
			task.IdempotencyKey, string(task.CreatedBy.Kind), task.CreatedBy.ID, targets,
			task.ProgressPercent, formatTimePtr(timestampPtr(task.ExpiresAt)),
			formatTime(task.CreatedAt), formatTime(task.UpdatedAt))
		if err != nil {
			return err
		}
		// The plan's execution binding is write-once at the schema level. Setting it here keeps
		// the task row and the plan row in one transaction. The status predicate makes the
		// execution precheck atomic with the binding: a plan revoked, expired or otherwise moved
		// after the service read it cannot gain a task here. A zero-row update is a conflict and
		// rolls the task insert back with the transaction.
		if task.PlanID != nil {
			result, err := tx.ExecContext(ctx,
				`UPDATE plans SET task_id = ?
				  WHERE id = ? AND task_id IS NULL AND status = 'approved'
				    AND superseded_by IS NULL AND expires_at > ?`,
				task.ID, *task.PlanID, formatTime(task.CreatedAt))
			if err != nil {
				return err
			}
			affected, err := result.RowsAffected()
			if err != nil {
				return err
			}
			if affected != 1 {
				return fmt.Errorf("%w: plan %s is not approved, unexpired and unbound",
					persistence.ErrConflict, *task.PlanID)
			}
		}
		if task.ExpiresAt == nil {
			// A task without a deadline is never sweepable, so it would stay claimable forever.
			// Refusing at the storage boundary is what makes "every task expires" an invariant
			// rather than a convention the submission path is trusted to follow.
			return fmt.Errorf("%w: a durable task must declare expires_at", persistence.ErrInvalidRecord)
		}
		for _, step := range task.Steps {
			if step.StepID == "" || step.Operation == "" {
				return fmt.Errorf("%w: task step needs an id and an operation", persistence.ErrInvalidRecord)
			}
			if !contract.TaskStepLifecycleIsKnown(step.Status()) {
				return fmt.Errorf("%w: undeclared step status %q", persistence.ErrInvalidRecord, step.Status())
			}
			dependsOn, depErr := marshalJSON(step.DependsOn, "[]")
			if depErr != nil {
				return depErr
			}
			checkpoint, cpErr := marshalJSON(step.Checkpoint, "{}")
			if cpErr != nil {
				return cpErr
			}
			summary, sumErr := marshalJSON(step.ResultSummary, "{}")
			if sumErr != nil {
				return sumErr
			}
			parametersJSON, paramErr := marshalJSON(step.Parameters, "[]")
			if paramErr != nil {
				return paramErr
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO task_steps
				(task_id, step_id, operation, depends_on, failure_policy, status, progress,
				 started_at, finished_at, checkpoint, result_summary, parameters_hash, parameters,
				 updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				task.ID, step.StepID, step.Operation, dependsOn, string(step.FailurePolicy),
				string(step.Status()), step.Progress, formatTimePtr(step.StartedAt),
				formatTimePtr(step.FinishedAt), checkpoint, summary,
				step.ParametersHash, parametersJSON, formatTime(task.UpdatedAt)); err != nil {
				return err
			}
		}
		return nil
	})
}

// AcquirePackageUpgradeLock inserts the node-wide package-upgrade singleton.
//
// The caller runs this inside the same transaction as the task row. A conflict on the node
// primary key is translated to ErrPackageUpgradeInProgress so the service can report a
// precondition rather than a generic conflict. The release is a trigger on the task's terminal
// state, so no result/cancel/expiry path has to remember to unlock the node.
func (t *taskRepo) AcquirePackageUpgradeLock(ctx context.Context, nodeID domain.NodeID, planID domain.PlanID, taskID domain.TaskID, acquiredAt domain.Timestamp) error {
	if nodeID == "" || planID == "" || taskID == "" || acquiredAt.IsZero() {
		return fmt.Errorf("%w: a package upgrade lock needs node, plan, task and instant",
			persistence.ErrInvalidRecord)
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO package_upgrade_locks
			(node_id, plan_id, task_id, acquired_at) VALUES (?, ?, ?, ?)`,
			nodeID, planID, taskID, formatTime(acquiredAt))
		if err != nil {
			// The driver error is classified here, not by the outer transaction: a repository
			// called inside a caller-owned transaction never passes through mapError, and the
			// node primary-key conflict must become ErrPackageUpgradeInProgress on both paths.
			mapped := mapError(sqliteconn.Classify(err))
			if errors.Is(mapped, persistence.ErrConflict) {
				return persistence.ErrPackageUpgradeInProgress
			}
			return mapped
		}
		return nil
	})
}

// GetTask returns one task with its steps.
func (t *taskRepo) GetTask(ctx context.Context, id domain.TaskID) (domain.Task, error) {
	if id == "" {
		return domain.Task{}, fmt.Errorf("%w: task id is required", persistence.ErrInvalidRecord)
	}
	task, err := t.readTask(ctx, `SELECT `+taskColumns+` FROM tasks t WHERE t.id = ?`, id)
	if err != nil {
		return domain.Task{}, err
	}
	steps, err := t.readSteps(ctx, id)
	if err != nil {
		return domain.Task{}, err
	}
	task.Steps = steps
	return task, nil
}

// FindTaskByPlan returns the execution task bound to a plan.
func (t *taskRepo) FindTaskByPlan(ctx context.Context, planID domain.PlanID) (domain.Task, error) {
	if planID == "" {
		return domain.Task{}, fmt.Errorf("%w: plan id is required", persistence.ErrInvalidRecord)
	}
	return t.readTask(ctx, `SELECT `+taskColumns+` FROM tasks t WHERE t.plan_id = ?`, planID)
}

// FindTaskByIdempotencyKey returns the task created with a caller's key.
func (t *taskRepo) FindTaskByIdempotencyKey(ctx context.Context, kind domain.PrincipalKind, principalID, key string) (domain.Task, error) {
	if key == "" {
		return domain.Task{}, persistence.ErrNotFound
	}
	return t.readTask(ctx, `SELECT `+taskColumns+` FROM tasks t
		WHERE t.created_by_kind = ? AND t.created_by_id = ? AND t.idempotency_key = ?`,
		string(kind), principalID, key)
}

// readTask scans one task row.
func (t *taskRepo) readTask(ctx context.Context, query string, args ...any) (domain.Task, error) {
	row := t.r.read().QueryRowContext(ctx, query, args...)
	task, err := scanTaskRow(row)
	if err != nil {
		return domain.Task{}, mapError(err)
	}
	return task, nil
}

// readSteps loads the steps of one task ordered by step id.
func (t *taskRepo) readSteps(ctx context.Context, taskID domain.TaskID) ([]domain.TaskStep, error) {
	rows, err := t.r.read().QueryContext(ctx, `SELECT step_id, operation, depends_on, failure_policy,
			status, progress, started_at, finished_at, checkpoint, result_summary,
			parameters_hash, parameters
		  FROM task_steps WHERE task_id = ? ORDER BY step_id`, taskID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	steps := make([]domain.TaskStep, 0, 8)
	for rows.Next() {
		var (
			stepID, operation, failurePolicy, status string
			dependsOn, checkpoint, summary           string
			parametersHash, parameters               string
			progress                                 float64
			startedAt, finishedAt                    sql.NullString
		)
		if err := rows.Scan(&stepID, &operation, &dependsOn, &failurePolicy, &status, &progress,
			&startedAt, &finishedAt, &checkpoint, &summary, &parametersHash, &parameters); err != nil {
			return nil, mapError(err)
		}
		step, err := hydrateTaskStep(stepID, status, operation, dependsOn, failurePolicy,
			progress, startedAt, finishedAt, checkpoint, summary, parametersHash, parameters)
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return steps, nil
}

// ListTasks returns one scope-filtered cursor page.
func (t *taskRepo) ListTasks(ctx context.Context, filter persistence.TaskFilter, page persistence.Page) (persistence.TaskPage, error) {
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.TaskPage{}, err
	}
	descending := page.Descending
	comparison, order := orderDirection(descending)

	builder := strings.Builder{}
	builder.WriteString(`SELECT ` + taskColumns + ` FROM tasks t WHERE 1 = 1`)
	args := make([]any, 0, 16)
	if len(filter.Statuses) > 0 {
		builder.WriteString(` AND t.status IN (` + placeholders(len(filter.Statuses)) + `)`)
		for _, status := range filter.Statuses {
			if !contract.TaskLifecycleIsKnown(status) {
				return persistence.TaskPage{}, fmt.Errorf("%w: undeclared task status %q", persistence.ErrInvalidRecord, status)
			}
			args = append(args, string(status))
		}
	}
	if filter.NodeID != nil {
		// A task targets a node by ResourceScope. The JSON test is exact rather than a LIKE, so a
		// node id that is a prefix of another cannot match.
		builder.WriteString(` AND EXISTS (SELECT 1 FROM json_each(t.targets) AS target
			WHERE json_extract(target.value, '$.scope_type') = 'node'
			  AND json_extract(target.value, '$.scope_id') = ?)`)
		args = append(args, *filter.NodeID)
	}
	if filter.DisablingUserID != nil {
		// Creator and lease ownership are durable. Only a newly revoked
		// identity can strand another user's pending direct-node work.
		builder.WriteString(` AND (
			(t.created_by_kind = 'user' AND t.created_by_id = ?)
			OR (t.created_by_kind = 'agent' AND t.created_by_id IN (
				SELECT id FROM agent_identities WHERE owning_user_id = ?))
			OR t.claimed_by_agent_id IN (
				SELECT id FROM agent_identities WHERE owning_user_id = ?)
			OR (t.status IN ('queued', 'awaiting_approval', 'approved') AND EXISTS (
				SELECT 1 FROM json_each(t.targets) AS target
				WHERE json_extract(target.value, '$.scope_type') = 'node'
				  AND json_extract(target.value, '$.scope_id') IN (
					SELECT node_id FROM agent_identities
					WHERE owning_user_id = ? AND status <> 'revoked')))
		)`)
		id := *filter.DisablingUserID
		args = append(args, id, id, id, id)
	}
	if filter.AgentID != nil {
		builder.WriteString(` AND t.claimed_by_agent_id = ?`)
		args = append(args, *filter.AgentID)
	}
	if filter.LeaseActiveAt != nil {
		builder.WriteString(" AND t.status IN ('claimed', 'running', 'cancelling') AND t.lease_expires_at > ?")
		args = append(args, formatTime(*filter.LeaseActiveAt))
	}
	if filter.From != nil {
		builder.WriteString(` AND t.created_at >= ?`)
		args = append(args, formatTime(*filter.From))
	}
	if filter.To != nil {
		builder.WriteString(` AND t.created_at <= ?`)
		args = append(args, formatTime(*filter.To))
	}
	if err := applyTaskScope(&builder, &args, filter); err != nil {
		return persistence.TaskPage{}, err
	}
	if page.Cursor != "" {
		created, id, err := splitCursorKey(cursorKey)
		if err != nil || len(id) != 36 || strings.ContainsRune(id, '\x00') {
			return persistence.TaskPage{}, persistence.ErrEmptyPage
		}
		instant, err := parseTime(created)
		if err != nil || formatTime(instant) != created {
			return persistence.TaskPage{}, persistence.ErrEmptyPage
		}
		builder.WriteString(` AND (t.created_at, t.id) ` + comparison + ` (?, ?)`)
		args = append(args, created, id)
	}
	builder.WriteString(` ORDER BY t.created_at ` + order + `, t.id ` + order + ` LIMIT ?`)
	args = append(args, limit+1)

	rows, err := t.r.read().QueryContext(ctx, builder.String(), args...)
	if err != nil {
		return persistence.TaskPage{}, mapError(err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Task, 0, limit)
	for rows.Next() {
		task, scanErr := scanTaskRow(rows)
		if scanErr != nil {
			return persistence.TaskPage{}, scanErr
		}
		items = append(items, task)
	}
	if err := rows.Err(); err != nil {
		return persistence.TaskPage{}, mapError(err)
	}

	result := persistence.TaskPage{Items: items}
	if len(items) > limit {
		result.Items = items[:limit]
		result.HasMore = true
		last := items[limit-1]
		result.NextCursor = encodeCursor(joinCursorKey(formatTime(last.CreatedAt), last.ID))
	}
	return result, nil
}

// applyTaskScope mirrors authorizeTask before LIMIT. A narrow caller must cover
// every target. Missing resources, unknown kinds and NULL comparisons all deny.
func applyTaskScope(builder *strings.Builder, args *[]any, filter persistence.TaskFilter) error {
	if !filter.Scoped || filter.Unrestricted {
		return nil
	}
	if len(filter.AllowedNodeIDs) == 0 && len(filter.AllowedGroupIDs) == 0 {
		builder.WriteString(" AND 1 = 0")
		return nil
	}

	// Bind each grant set once, independent of the number of targets. Nested
	// groups have already been expanded by the authentication service.
	groups, err := marshalJSON(filter.AllowedGroupIDs, "[]")
	if err != nil {
		return err
	}
	nodes, err := marshalJSON(filter.AllowedNodeIDs, "[]")
	if err != nil {
		return err
	}
	builder.WriteString(` AND json_array_length(t.targets) > 0 AND NOT EXISTS (
		WITH granted_groups(id) AS (SELECT value FROM json_each(?)),
		     granted_nodes(id) AS (
		         SELECT value FROM json_each(?)
		         UNION SELECT id FROM nodes WHERE node_group_id IN (SELECT id FROM granted_groups)
		     )
		SELECT 1 FROM json_each(t.targets) AS target
		WHERE CASE json_extract(target.value, '$.scope_type')
			WHEN 'node' THEN json_extract(target.value, '$.scope_id') IN (SELECT id FROM granted_nodes)
			WHEN 'node_group' THEN json_extract(target.value, '$.scope_id') IN (SELECT id FROM granted_groups)
			WHEN 'resource' THEN EXISTS (
				SELECT 1 FROM resources r JOIN nodes n ON n.id = r.node_id
				WHERE r.id = json_extract(target.value, '$.scope_id')
				  AND n.id IN (SELECT id FROM granted_nodes)
			)
			ELSE 0
		END IS NOT TRUE
	)`)
	*args = append(*args, groups, nodes)
	return nil
}

// ClaimCandidates ranks targets and capability families before the poll limit.
// Keep target matching aligned with domain.Task.targetsNode and the first dotted
// segment aligned with domain.CapabilityForTaskType. EXISTS gives each task one
// slot even when multiple targets match. Only selected tasks need full rows and steps.
func (t *taskRepo) ClaimCandidates(ctx context.Context, claim domain.ClaimContext, limit int) ([]domain.Task, error) {
	limit = clampTaskLimit(limit)
	prefixes, err := marshalJSON(claim.SupportedTaskPrefixes(), "[]")
	if err != nil {
		return nil, err
	}
	rows, err := t.r.read().QueryContext(ctx, `WITH ready AS NOT MATERIALIZED (
		SELECT id, created_at, targets, type FROM tasks
		 WHERE status = 'approved' AND lease_expires_at IS NULL
		   AND (expires_at IS NULL OR expires_at > ?1)
	), targeted AS NOT MATERIALIZED (
		SELECT id, created_at, type FROM ready
		 WHERE EXISTS (
			SELECT 1 FROM json_each(ready.targets) AS target
			 WHERE CASE json_extract(target.value, '$.scope_type')
				WHEN 'instance' THEN 1
				WHEN 'node' THEN json_extract(target.value, '$.scope_id') = ?2
				WHEN 'node_group' THEN json_extract(target.value, '$.scope_id') = ?3
				ELSE 0 END
		 )
	), supported AS (
		SELECT id FROM targeted
		 WHERE substr(type, 1, instr(type || '.', '.') - 1) IN (SELECT value FROM json_each(?5))
		 ORDER BY created_at, id LIMIT ?4
	), unsupported AS (
		SELECT id FROM targeted WHERE id NOT IN (SELECT id FROM supported)
		 ORDER BY created_at, id LIMIT (?4 - (SELECT count(*) FROM supported))
	), preferred AS (
		SELECT id, 0 AS priority FROM supported
		UNION ALL SELECT id, 1 AS priority FROM unsupported
	), fallback AS (
		SELECT id FROM ready WHERE id NOT IN (SELECT id FROM preferred)
		 ORDER BY created_at, id LIMIT (?4 - (SELECT count(*) FROM preferred))
	)
	SELECT `+taskColumns+` FROM (
		SELECT id, priority FROM preferred
		UNION ALL SELECT id, 2 AS priority FROM fallback
	) picked JOIN tasks t ON t.id = picked.id
	ORDER BY picked.priority, t.created_at, t.id`,
		formatTime(claim.Now), claim.NodeID, nullableStringPtr(claim.NodeGroupID), limit, prefixes)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	tasks := make([]domain.Task, 0, limit)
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
	for index := range tasks {
		steps, stepErr := t.readSteps(ctx, tasks[index].ID)
		if stepErr != nil {
			return nil, stepErr
		}
		tasks[index].Steps = steps
	}
	return tasks, nil
}

// GrantClaim takes the lease on one candidate.
//
// The UPDATE carries the compare-and-set: it applies only while the task is still `approved` with
// no lease. A concurrent claim that already won makes this update affect zero rows, which is
// reported as ErrConflict rather than as success with a lease this caller does not hold.
func (t *taskRepo) GrantClaim(ctx context.Context, request persistence.TaskClaimRequest, taskID domain.TaskID) (persistence.TaskClaimGrant, error) {
	if request.AgentID == "" || taskID == "" {
		return persistence.TaskClaimGrant{}, fmt.Errorf("%w: task and agent are required", persistence.ErrInvalidRecord)
	}
	var grant persistence.TaskClaimGrant
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		attempt, err := nextAttemptNumber(ctx, tx, taskID)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, `UPDATE tasks
			   SET status = 'claimed', claimed_by_agent_id = ?, lease_expires_at = ?, updated_at = ?
			 WHERE id = ? AND status = 'approved' AND lease_expires_at IS NULL`,
			request.AgentID, formatTime(request.LeaseExpiresAt), formatTime(request.Now), taskID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: another claim won the task", persistence.ErrConflict)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO task_attempts
			(task_id, attempt, agent_id, claimed_at, lease_expires_at)
			VALUES (?, ?, ?, ?, ?)`,
			taskID, attempt, request.AgentID, formatTime(request.Now),
			formatTime(request.LeaseExpiresAt)); err != nil {
			return err
		}
		grant = persistence.TaskClaimGrant{
			TaskID:         taskID,
			AgentID:        request.AgentID,
			Attempt:        attempt,
			ClaimedAt:      request.Now,
			LeaseExpiresAt: request.LeaseExpiresAt,
		}
		return nil
	})
	if err != nil {
		return persistence.TaskClaimGrant{}, err
	}
	return grant, nil
}

// nextAttemptNumber returns one past the newest attempt for a task.
func nextAttemptNumber(ctx context.Context, tx dbTX, taskID domain.TaskID) (int, error) {
	var attempt sql.NullInt64
	if err := tx.QueryRowContext(ctx,
		`SELECT MAX(attempt) FROM task_attempts WHERE task_id = ?`, taskID).Scan(&attempt); err != nil {
		return 0, err
	}
	if !attempt.Valid {
		return 1, nil
	}
	return int(attempt.Int64) + 1, nil
}

// ExpiredLeases returns claimed/running/cancelling tasks whose lease lapsed.
//
// `cancelling` is included on purpose: a task whose Agent vanished while stopping is
// unconfirmable, and leaving it in `cancelling` forever would hide it from both the queue and the
// terminal-state audit.
func (t *taskRepo) ExpiredLeases(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Task, error) {
	limit = clampTaskLimit(limit)
	rows, err := t.r.read().QueryContext(ctx, `SELECT `+taskColumns+` FROM tasks t
		 WHERE t.status IN ('claimed', 'running', 'cancelling')
		   AND t.lease_expires_at IS NOT NULL
		   AND t.lease_expires_at <= ?
		 ORDER BY t.lease_expires_at ASC
		 LIMIT ?`, formatTime(now), limit)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	tasks := make([]domain.Task, 0, limit)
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

// DueTasks returns queued/awaiting_approval/approved tasks whose TTL passed.
func (t *taskRepo) DueTasks(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Task, error) {
	limit = clampTaskLimit(limit)
	rows, err := t.r.read().QueryContext(ctx, `SELECT `+taskColumns+` FROM tasks t
		 WHERE t.status IN ('queued', 'awaiting_approval', 'approved')
		   AND t.expires_at IS NOT NULL
		   AND t.expires_at <= ?
		 ORDER BY t.expires_at ASC
		 LIMIT ?`, formatTime(now), limit)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	tasks := make([]domain.Task, 0, limit)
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

// SetTaskState persists a domain-produced state change under a compare-and-set.
//
// The result columns are written together with the status so a terminal transition and its
// outcome are one row change: a crash cannot leave a task `succeeded` with no recorded result.
func (t *taskRepo) SetTaskState(ctx context.Context, task domain.Task, expected domain.TaskStatus) error {
	if !contract.TaskLifecycleIsKnown(task.Status()) {
		return fmt.Errorf("%w: undeclared task status %q", persistence.ErrInvalidRecord, task.Status())
	}
	var (
		outcome, completed, failed, exitSummary, logReference any
	)
	if task.Result != nil {
		encodedCompleted, err := marshalJSON(task.Result.CompletedSteps, "[]")
		if err != nil {
			return err
		}
		encodedFailed, err := marshalJSON(task.Result.FailedSteps, "[]")
		if err != nil {
			return err
		}
		encodedSummary, err := marshalJSON(task.Result.ExitSummary, "{}")
		if err != nil {
			return err
		}
		outcome = string(task.Result.Outcome)
		completed = encodedCompleted
		failed = encodedFailed
		exitSummary = encodedSummary
		logReference = task.Result.LogReference
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `UPDATE tasks
			   SET status = ?, updated_at = ?, finished_at = ?, unknown_reason = ?,
			       cancellation_requested_at = ?, progress_percent = ?,
			       claimed_by_agent_id = ?, lease_expires_at = ?,
			       result_outcome = COALESCE(?, result_outcome),
			       result_completed_steps = COALESCE(?, result_completed_steps),
			       result_failed_steps = COALESCE(?, result_failed_steps),
			       result_exit_summary = COALESCE(?, result_exit_summary),
			       result_log_reference = COALESCE(?, result_log_reference)
			 WHERE id = ? AND status = ?`,
			string(task.Status()), formatTime(task.UpdatedAt), formatTimePtr(timestampPtr(task.FinishedAt)),
			task.UnknownReason, formatTimePtr(timestampPtr(task.CancellationRequested)),
			task.ProgressPercent, nullableStringPtr(task.ClaimedByAgentID),
			formatTimePtr(timestampPtr(task.LeaseExpiresAt)),
			outcome, completed, failed, exitSummary, logReference,
			task.ID, string(expected))
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: task %s is not in the expected state %q", persistence.ErrConflict, task.ID, expected)
		}
		return writeSteps(ctx, tx, task, task.UpdatedAt)
	})
}

// writeSteps persists the step state a transition produced.
//
// A step with no status is skipped: a progress or result report may carry a step's checkpoint or
// summary without claiming a new state, and treating "no state reported" as "move to the empty
// state" would either corrupt the row or refuse an otherwise valid report. An undeclared non-empty
// status is still refused.
func writeSteps(ctx context.Context, tx dbTX, task domain.Task, now domain.Timestamp) error {
	for _, step := range task.Steps {
		if step.Status() == "" {
			continue
		}
		if !contract.TaskStepLifecycleIsKnown(step.Status()) {
			return fmt.Errorf("%w: undeclared step status %q", persistence.ErrInvalidRecord, step.Status())
		}
		checkpoint, err := marshalJSON(step.Checkpoint, "{}")
		if err != nil {
			return err
		}
		summary, err := marshalJSON(step.ResultSummary, "{}")
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE task_steps
			   SET status = ?, progress = ?, started_at = ?, finished_at = ?,
			       checkpoint = ?, result_summary = ?, updated_at = ?
			 WHERE task_id = ? AND step_id = ?`,
			string(step.Status()), step.Progress, formatTimePtr(step.StartedAt),
			formatTimePtr(step.FinishedAt), checkpoint, summary, formatTime(now),
			task.ID, step.StepID); err != nil {
			return err
		}
	}
	return nil
}

// RecordProgress persists progress for the current attempt.
//
// The update is conditional on the agent and attempt that hold the lease, so a superseded attempt
// cannot advance a task it no longer owns. A zero-row update is reported as ErrLeaseLost: the
// Agent must stop and re-claim instead of continuing to work against a lease it lost.
func (t *taskRepo) RecordProgress(ctx context.Context, update persistence.TaskProgressUpdate) (domain.Task, error) {
	if update.Progress < 0 || update.Progress > 100 {
		return domain.Task{}, fmt.Errorf("%w: progress must be between 0 and 100", persistence.ErrInvalidRecord)
	}
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if ok, err := currentAttempt(ctx, tx, update.TaskID, update.AgentID, update.Attempt); err != nil {
			return err
		} else if !ok {
			return persistence.ErrLeaseLost
		}
		// Progress is monotonic for display: a late report that carries a smaller number must not
		// make a task look like it moved backwards, so the stored value is the maximum.
		//
		// A report is also the only liveness signal a long step produces, so it renews the lease.
		// The new deadline is the greater of the current one and the requested renewal, capped by
		// the caller: renewing must never shorten a lease, and a chatty Agent must not be able to
		// hold a task forever.
		var renewal any
		if update.LeaseRenewal != nil {
			renewal = formatTime(*update.LeaseRenewal)
		}
		if _, err := tx.ExecContext(ctx, `UPDATE tasks
			   SET progress_percent = MAX(progress_percent, ?),
			       lease_expires_at = CASE
			           WHEN ? IS NULL THEN lease_expires_at
			           WHEN lease_expires_at IS NULL THEN ?
			           WHEN ? > lease_expires_at THEN ?
			           ELSE lease_expires_at
			       END,
			       updated_at = ?
			 WHERE id = ? AND status IN ('claimed', 'running', 'cancelling')`,
			update.Progress, renewal, renewal, renewal, renewal,
			formatTime(update.UpdatedAt), update.TaskID); err != nil {
			return err
		}
		// The attempt ledger records the lease the Control Plane actually granted, so a disputed
		// "it was still running" claim can be checked against the renewed deadline.
		if update.LeaseRenewal != nil {
			if _, err := tx.ExecContext(ctx, `UPDATE task_attempts SET lease_expires_at = ?
				 WHERE task_id = ? AND attempt = ? AND finished_at IS NULL`,
				formatTime(*update.LeaseRenewal), update.TaskID, update.Attempt); err != nil {
				return err
			}
		}
		return writeSteps(ctx, tx, domain.Task{ID: update.TaskID, Steps: update.Steps}, update.UpdatedAt)
	})
	if err != nil {
		return domain.Task{}, err
	}
	return t.GetTask(ctx, update.TaskID)
}

// RecordResult persists a terminal or unknown result.
//
// The three outcomes are distinct on purpose:
//
//   - the task is already terminal: the stored task is returned unchanged and replayed is true,
//     so a duplicate report is acknowledged without rewriting history;
//   - the attempt is stale: ErrLeaseLost, so a lost lease cannot report over its successor;
//   - the report is current: the state change, the steps and the result columns are written in one
//     transaction.
func (t *taskRepo) RecordResult(ctx context.Context, update persistence.TaskResultUpdate) (domain.Task, bool, error) {
	if !contract.TaskLifecycleIsKnown(update.Status) {
		return domain.Task{}, false, fmt.Errorf("%w: undeclared task status %q", persistence.ErrInvalidRecord, update.Status)
	}
	replayed := false
	err := t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var status string
		if err := tx.QueryRowContext(ctx, `SELECT status FROM tasks WHERE id = ?`, update.TaskID).Scan(&status); err != nil {
			return err
		}
		current := domain.TaskStatus(status)
		if contract.TaskLifecycleIsTerminal(current) {
			replayed = true
			return nil
		}
		if current == contract.TaskStatusUnknown {
			return persistence.ErrTaskAwaitingReconciliation
		}
		if ok, err := currentAttempt(ctx, tx, update.TaskID, update.AgentID, update.Attempt); err != nil {
			return err
		} else if !ok {
			return persistence.ErrLeaseLost
		}
		completed, err := marshalJSON(update.Result.CompletedSteps, "[]")
		if err != nil {
			return err
		}
		failed, err := marshalJSON(update.Result.FailedSteps, "[]")
		if err != nil {
			return err
		}
		summary, err := marshalJSON(update.Result.ExitSummary, "{}")
		if err != nil {
			return err
		}
		// The schema ties `finished_at` to the terminal set: a terminal task must have it and an
		// `unknown` one must not, because an uncertain outcome is not a finish. Writing the
		// caller's value blindly would fail the CHECK instead of recording the unknown.
		var finishedAt any
		if contract.TaskLifecycleIsTerminal(update.Status) {
			finishedAt = formatTime(update.FinishedAt)
		}
		result, err := tx.ExecContext(ctx, `UPDATE tasks
			   SET status = ?, updated_at = ?, finished_at = ?,
			       unknown_reason = ?, lease_expires_at = NULL, claimed_by_agent_id = NULL,
			       result_outcome = ?, result_completed_steps = ?, result_failed_steps = ?,
			       result_exit_summary = ?, result_log_reference = ?
			 WHERE id = ? AND status = ?`,
			string(update.Status), formatTime(update.UpdatedAt), finishedAt,
			update.UnknownReason, string(update.Result.Outcome), completed, failed, summary,
			update.Result.LogReference, update.TaskID, status)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			// Another writer moved the task between the read and the update. The caller re-reads;
			// rebuilding a terminal task from a stale report is exactly what must not happen.
			return fmt.Errorf("%w: the task changed while the result was applied", persistence.ErrConflict)
		}
		if err := writeSteps(ctx, tx, domain.Task{ID: update.TaskID, Steps: update.Steps}, update.UpdatedAt); err != nil {
			return err
		}
		if contract.TaskLifecycleIsTerminal(update.Status) {
			if _, err := tx.ExecContext(ctx, `UPDATE task_attempts SET finished_at = ?
				 WHERE task_id = ? AND attempt = ? AND finished_at IS NULL`,
				formatTime(update.FinishedAt), update.TaskID, update.Attempt); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return domain.Task{}, false, err
	}
	task, err := t.GetTask(ctx, update.TaskID)
	if err != nil {
		return domain.Task{}, false, err
	}
	return task, replayed, nil
}

// currentAttempt reports whether the agent still holds the lease for exactly this attempt.
func currentAttempt(ctx context.Context, tx dbTX, taskID domain.TaskID, agentID domain.AgentIdentityID, attempt int) (bool, error) {
	var (
		claimedBy sql.NullString
		status    string
		latest    sql.NullInt64
	)
	if err := tx.QueryRowContext(ctx,
		`SELECT claimed_by_agent_id, status FROM tasks WHERE id = ?`, taskID).
		Scan(&claimedBy, &status); err != nil {
		return false, err
	}
	if err := tx.QueryRowContext(ctx,
		`SELECT MAX(attempt) FROM task_attempts WHERE task_id = ?`, taskID).Scan(&latest); err != nil {
		return false, err
	}
	if !latest.Valid || int(latest.Int64) != attempt {
		return false, nil
	}
	if !claimedBy.Valid || claimedBy.String != agentID {
		return false, nil
	}
	switch domain.TaskStatus(status) {
	case contract.TaskStatusClaimed, contract.TaskStatusRunning, contract.TaskStatusCancelling:
		return true, nil
	default:
		return false, nil
	}
}

// RecordCancellation appends one cancellation decision.
func (t *taskRepo) RecordCancellation(ctx context.Context, record persistence.TaskCancelRecord) error {
	if record.Outcome != persistence.TaskCancellationAccepted && record.Outcome != persistence.TaskCancellationRefused {
		return fmt.Errorf("%w: undeclared cancellation outcome %q", persistence.ErrInvalidRecord, record.Outcome)
	}
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO task_cancellations
			(task_id, sequence, requested_at, requested_by_kind, requested_by_id,
			 reason_code, reason_note, outcome, refusal_code)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.TaskID, record.Sequence, formatTime(record.RequestedAt), string(record.ActorKind),
			record.ActorID, record.ReasonCode, record.ReasonNote, record.Outcome, record.RefusalCode)
		return err
	})
}

// NextCancellationSequence returns the next ledger sequence for a task.
//
// It reads inside the caller's transaction, so a sequence is allocated under the same write lock
// that inserts it and two concurrent cancellations cannot take the same number.
func (t *taskRepo) NextCancellationSequence(ctx context.Context, taskID domain.TaskID) (int64, error) {
	var sequence sql.NullInt64
	if err := t.r.read().QueryRowContext(ctx,
		`SELECT MAX(sequence) FROM task_cancellations WHERE task_id = ?`, taskID).Scan(&sequence); err != nil {
		return 0, mapError(err)
	}
	if !sequence.Valid {
		return 1, nil
	}
	return sequence.Int64 + 1, nil
}

// ListTaskAttempts returns the lease history of one task.
func (t *taskRepo) ListTaskAttempts(ctx context.Context, taskID domain.TaskID) ([]persistence.TaskAttempt, error) {
	rows, err := t.r.read().QueryContext(ctx, `SELECT task_id, attempt, agent_id, claimed_at,
			lease_expires_at, finished_at
		  FROM task_attempts WHERE task_id = ? ORDER BY attempt ASC`, taskID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	attempts := make([]persistence.TaskAttempt, 0, 4)
	for rows.Next() {
		var (
			attempt                   persistence.TaskAttempt
			claimedAt, leaseExpiresAt string
			finishedAt                sql.NullString
		)
		if err := rows.Scan(&attempt.TaskID, &attempt.Attempt, &attempt.AgentID, &claimedAt,
			&leaseExpiresAt, &finishedAt); err != nil {
			return nil, mapError(err)
		}
		claimed, parseErr := parseTime(claimedAt)
		if parseErr != nil {
			return nil, parseErr
		}
		lease, parseErr := parseTime(leaseExpiresAt)
		if parseErr != nil {
			return nil, parseErr
		}
		finished, parseErr := parseTimePtr(finishedAt)
		if parseErr != nil {
			return nil, parseErr
		}
		attempt.ClaimedAt = claimed
		attempt.LeaseExpiresAt = lease
		attempt.FinishedAt = finished
		attempts = append(attempts, attempt)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return attempts, nil
}

// TaskForAgent returns the task an Agent currently holds an unexpired lease on.
func (t *taskRepo) TaskForAgent(ctx context.Context, agentID domain.AgentIdentityID, now domain.Timestamp) (domain.Task, error) {
	task, err := t.readTask(ctx, `SELECT `+taskColumns+` FROM tasks t
		WHERE t.claimed_by_agent_id = ?
		  AND t.status IN ('claimed', 'running', 'cancelling')
		  AND t.lease_expires_at IS NOT NULL AND t.lease_expires_at > ?
		ORDER BY t.claimed_by_agent_id, t.lease_expires_at DESC LIMIT 1`, agentID, formatTime(now))
	if err != nil {
		return domain.Task{}, err
	}
	steps, err := t.readSteps(ctx, task.ID)
	if err != nil {
		return domain.Task{}, err
	}
	task.Steps = steps
	return task, nil
}

// LatestAttempt returns the newest attempt row for a task.
func (t *taskRepo) LatestAttempt(ctx context.Context, taskID domain.TaskID) (persistence.TaskAttempt, error) {
	attempts, err := t.ListTaskAttempts(ctx, taskID)
	if err != nil {
		return persistence.TaskAttempt{}, err
	}
	if len(attempts) == 0 {
		return persistence.TaskAttempt{}, persistence.ErrNotFound
	}
	return attempts[len(attempts)-1], nil
}

// GetStoredPlan reads the plan projection the execution binds to.
//
// The plan's content is immutable (the triggers enforce it), so this is a plain read with no
// locking concern. The projection includes the frozen impact snapshot and its provenance because
// submission recomputes the plan fingerprint and re-runs the recorded impact analysis.
func (t *taskRepo) GetStoredPlan(ctx context.Context, id domain.PlanID) (persistence.StoredPlan, error) {
	row := t.r.read().QueryRowContext(ctx, `SELECT `+planColumns+` FROM plans WHERE id = ?`, id)
	return scanStoredPlan(row)
}

// BindPlanTask sets plans.task_id once.
func (t *taskRepo) BindPlanTask(ctx context.Context, planID domain.PlanID, taskID domain.TaskID) error {
	return t.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE plans SET task_id = ? WHERE id = ? AND task_id IS NULL AND superseded_by IS NULL`, taskID, planID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return fmt.Errorf("%w: the plan is already bound to an execution", persistence.ErrConflict)
		}
		return nil
	})
}

// scanTaskRow reads one task row in taskColumns order.
func scanTaskRow(scanner interface{ Scan(...any) error }) (domain.Task, error) {
	var (
		id, taskType, status, risk              string
		planID, approvalID, agentID             sql.NullString
		planFingerprint, idempotencyKey         string
		createdByKind, createdByID, targetsJSON string
		progress                                float64
		leaseExpiresAt, expiresAt, finishedAt   sql.NullString
		cancellationRequested                   sql.NullString
		unknownReason                           string
		resultOutcome                           sql.NullString
		resultCompleted, resultFailed           string
		resultSummary, resultLogReference       string
		createdAt, updatedAt                    string
	)
	if err := scanner.Scan(&id, &taskType, &status, &risk, &planID, &planFingerprint, &approvalID,
		&idempotencyKey, &createdByKind, &createdByID, &targetsJSON, &progress, &agentID,
		&leaseExpiresAt, &expiresAt, &finishedAt, &cancellationRequested, &unknownReason,
		&resultOutcome, &resultCompleted, &resultFailed, &resultSummary, &resultLogReference,
		&createdAt, &updatedAt); err != nil {
		return domain.Task{}, err
	}
	if !contract.TaskLifecycleIsKnown(domain.TaskStatus(status)) {
		return domain.Task{}, fmt.Errorf("%w: undeclared task status %q", persistence.ErrCorrupt, status)
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return domain.Task{}, err
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return domain.Task{}, err
	}
	principal, err := domain.NewPrincipal(domain.PrincipalKind(createdByKind), createdByID)
	if err != nil {
		return domain.Task{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	task, err := domain.HydrateTask(id, domain.TaskStatus(status), taskType, domain.RiskLevel(risk), principal)
	if err != nil {
		return domain.Task{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	task.CreatedAt = created
	task.UpdatedAt = updated
	task.ProgressPercent = progress
	task.PlanFingerprint = planFingerprint
	task.IdempotencyKey = idempotencyKey
	task.UnknownReason = unknownReason
	scopes, err := decodeScopes(targetsJSON)
	if err != nil {
		return domain.Task{}, err
	}
	task.Targets = scopes
	if planID.Valid && planID.String != "" {
		value := planID.String
		task.PlanID = &value
	}
	if approvalID.Valid && approvalID.String != "" {
		value := approvalID.String
		task.ApprovalID = &value
	}
	if agentID.Valid && agentID.String != "" {
		value := agentID.String
		task.ClaimedByAgentID = &value
	}
	task.LeaseExpiresAt = derefTime(leaseExpiresAt, &err)
	task.ExpiresAt = derefTime(expiresAt, &err)
	task.FinishedAt = derefTime(finishedAt, &err)
	task.CancellationRequested = derefTime(cancellationRequested, &err)
	if err != nil {
		return domain.Task{}, err
	}
	if resultOutcome.Valid && resultOutcome.String != "" {
		var completed, failed []string
		if err := unmarshalJSON(resultCompleted, &completed); err != nil {
			return domain.Task{}, fmt.Errorf("%w: result steps: %w", persistence.ErrCorrupt, err)
		}
		var summary map[string]any
		if err := unmarshalJSON(resultSummary, &summary); err != nil {
			return domain.Task{}, fmt.Errorf("%w: result summary: %w", persistence.ErrCorrupt, err)
		}
		task.Result = &domain.TaskResult{
			Outcome:        domain.TaskOutcome(resultOutcome.String),
			CompletedSteps: completed,
			FailedSteps:    failed,
			ExitSummary:    summary,
			LogReference:   resultLogReference,
		}
	}
	return *task, nil
}

// hydrateTaskStep rebuilds one stored step through the domain.
func hydrateTaskStep(stepID, status, operation, dependsOn, failurePolicy string, progress float64,
	startedAt, finishedAt sql.NullString, checkpoint, summary, parametersHash, parameters string) (domain.TaskStep, error) {
	step, err := domain.HydrateTaskStep(stepID, domain.TaskStepStatus(status), operation)
	if err != nil {
		return domain.TaskStep{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if err := unmarshalJSON(dependsOn, &step.DependsOn); err != nil {
		return domain.TaskStep{}, fmt.Errorf("%w: step dependency: %w", persistence.ErrCorrupt, err)
	}
	step.FailurePolicy = domain.TaskStepFailurePolicy(failurePolicy)
	step.ParametersHash = parametersHash
	if err := unmarshalJSON(parameters, &step.Parameters); err != nil {
		return domain.TaskStep{}, fmt.Errorf("%w: step parameters: %w", persistence.ErrCorrupt, err)
	}
	step.Progress = progress
	if startedAt.Valid && startedAt.String != "" {
		started, parseErr := parseTime(startedAt.String)
		if parseErr != nil {
			return domain.TaskStep{}, parseErr
		}
		step.StartedAt = &started
	}
	if finishedAt.Valid && finishedAt.String != "" {
		finished, parseErr := parseTime(finishedAt.String)
		if parseErr != nil {
			return domain.TaskStep{}, parseErr
		}
		step.FinishedAt = &finished
	}
	if err := unmarshalJSON(checkpoint, &step.Checkpoint); err != nil {
		return domain.TaskStep{}, fmt.Errorf("%w: step checkpoint: %w", persistence.ErrCorrupt, err)
	}
	if err := unmarshalJSON(summary, &step.ResultSummary); err != nil {
		return domain.TaskStep{}, fmt.Errorf("%w: step result: %w", persistence.ErrCorrupt, err)
	}
	return *step, nil
}

// decodeScopes reads the JSON scope array shared by tasks and plans.
func decodeScopes(raw string) ([]domain.ResourceScope, error) {
	var entries []struct {
		ScopeType string `json:"scope_type"`
		ScopeID   string `json:"scope_id"`
	}
	if err := unmarshalJSON(raw, &entries); err != nil {
		return nil, fmt.Errorf("%w: scope list: %w", persistence.ErrCorrupt, err)
	}
	scopes := make([]domain.ResourceScope, 0, len(entries))
	for _, entry := range entries {
		scope, err := domain.NewResourceScope(domain.ScopeType(entry.ScopeType), entry.ScopeID)
		if err != nil {
			return nil, fmt.Errorf("%w: scope entry: %w", persistence.ErrCorrupt, err)
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

// decodePlanSteps reads the immutable plan step list.
func decodePlanSteps(raw string) ([]persistence.PlanStepRecord, error) {
	var entries []struct {
		StepID         string   `json:"step_id"`
		Operation      string   `json:"operation"`
		DependsOn      []string `json:"depends_on"`
		FailurePolicy  string   `json:"failure_policy"`
		ParametersHash string   `json:"parameters_hash"`
		Reversible     bool     `json:"reversible"`
		// Parameters is optional in the stored plan JSON: a plan written before #20 carries only
		// the hash, which the claim treats as "no declared parameter names" rather than as valid.
		Parameters []string `json:"parameters"`
	}
	if err := unmarshalJSON(raw, &entries); err != nil {
		return nil, fmt.Errorf("%w: plan steps: %w", persistence.ErrCorrupt, err)
	}
	steps := make([]persistence.PlanStepRecord, 0, len(entries))
	for _, entry := range entries {
		steps = append(steps, persistence.PlanStepRecord{
			StepID:         entry.StepID,
			Operation:      entry.Operation,
			DependsOn:      entry.DependsOn,
			FailurePolicy:  domain.TaskStepFailurePolicy(entry.FailurePolicy),
			ParametersHash: entry.ParametersHash,
			Reversible:     entry.Reversible,
			Parameters:     entry.Parameters,
		})
	}
	return steps, nil
}

// taskTargets renders a scope list into the stored JSON shape.
func taskTargets(scopes []domain.ResourceScope) []map[string]string {
	targets := make([]map[string]string, 0, len(scopes))
	for _, scope := range scopes {
		targets = append(targets, map[string]string{
			"scope_type": string(scope.Type),
			"scope_id":   scope.ID,
		})
	}
	return targets
}

// timestampPtr renders an optional instant for the NULL-able time helper.
func timestampPtr(value *domain.Timestamp) *domain.Timestamp {
	if value == nil || value.IsZero() {
		return nil
	}
	return value
}

// derefTime reads an optional stored instant, recording the first parse error in target.
func derefTime(raw sql.NullString, target *error) *domain.Timestamp {
	if *target != nil || !raw.Valid || raw.String == "" {
		return nil
	}
	parsed, err := parseTime(raw.String)
	if err != nil {
		*target = err
		return nil
	}
	return &parsed
}

// clampTaskLimit applies the task queue's scan bounds.
func clampTaskLimit(limit int) int {
	switch {
	case limit <= 0:
		return 50
	case limit > 500:
		return 500
	default:
		return limit
	}
}
