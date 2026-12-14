package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// disasterRecoveryRepo implements the Issue #51 batch, drill and workflow metadata surface.
//
// It stores no snapshot bytes. A member row is an identity and a checksum for a file the recovery
// tool wrote under its own private directory; the file remains readable even when the live database
// cannot be opened. The repository is deliberately append-oriented: a member is inserted once, and
// a batch transitions from creating to available or unavailable exactly once.
type disasterRecoveryRepo struct {
	r *repos
}

var _ persistence.DisasterRecoveryRepository = (*disasterRecoveryRepo)(nil)

const disasterRecoveryBatchColumns = `
	id, created_at, finished_at, status, error_code, detail, schema_version, node_shards,
	total_size_bytes`

// CreateBatch stores one attempt and any members it already holds.
func (d *disasterRecoveryRepo) CreateBatch(ctx context.Context, batch domain.DRBatch) error {
	if err := batch.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx, `
INSERT INTO disaster_recovery_batches (
	id, created_at, finished_at, status, error_code, detail, schema_version, node_shards,
	total_size_bytes
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			batch.ID, formatTime(batch.CreatedAt), formatTimePtr(batch.FinishedAt),
			batch.Status, batch.ErrorCode, batch.Detail, batch.SchemaVersion, batch.NodeShards,
			batch.TotalSizeBytes,
		); err != nil {
			return fmt.Errorf("create disaster-recovery batch: %w", mapError(err))
		}
		for _, member := range batch.Members {
			if err := insertDRMemberTx(ctx, tx, batch.ID, member); err != nil {
				return err
			}
		}
		return nil
	})
}

// AddBatchMember records one verified member.
func (d *disasterRecoveryRepo) AddBatchMember(ctx context.Context, batchID string,
	member domain.DRBatchMember) error {
	if strings.TrimSpace(batchID) == "" {
		return fmt.Errorf("%w: a disaster-recovery batch id is required", persistence.ErrInvalidRecord)
	}
	if err := member.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		return insertDRMemberTx(ctx, tx, batchID, member)
	})
}

func insertDRMemberTx(ctx context.Context, tx dbTX, batchID string, member domain.DRBatchMember) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO disaster_recovery_batch_members (
	batch_id, name, path, sha256, size_bytes, schema_version, node_shards
) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		batchID, member.Name, member.Path, member.SHA256, member.SizeBytes,
		member.SchemaVersion, member.NodeShards)
	if err != nil {
		return fmt.Errorf("create disaster-recovery member %q: %w", member.Name, mapError(err))
	}
	return nil
}

// FinishBatch records the terminal state and counters.
func (d *disasterRecoveryRepo) FinishBatch(ctx context.Context, batchID, status, errorCode, detail string,
	finishedAt domain.Timestamp, schemaVersion int64, nodeShards int, totalSizeBytes int64) error {
	switch status {
	case domain.DRBatchAvailable, domain.DRBatchUnavailable:
	default:
		return fmt.Errorf("%w: disaster-recovery batch status %q is not terminal",
			persistence.ErrInvalidRecord, status)
	}
	if finishedAt.IsZero() {
		return fmt.Errorf("%w: disaster-recovery batch finish instant is required",
			persistence.ErrInvalidRecord)
	}
	if status == domain.DRBatchAvailable {
		var members int
		if err := d.r.read().QueryRowContext(ctx,
			`SELECT COUNT(*) FROM disaster_recovery_batch_members WHERE batch_id = ?`, batchID).Scan(&members); err != nil {
			return fmt.Errorf("count disaster-recovery batch members: %w", mapError(err))
		}
		if members != 2 {
			return fmt.Errorf("%w: an available disaster-recovery batch needs both members, found %d",
				persistence.ErrInvalidRecord, members)
		}
	}
	var result sql.Result
	if err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		updated, err := tx.ExecContext(ctx, `
UPDATE disaster_recovery_batches
   SET finished_at = ?, status = ?, error_code = ?, detail = ?, schema_version = ?,
       node_shards = ?, total_size_bytes = ?
 WHERE id = ? AND status = 'creating'`,
			formatTime(finishedAt), status, errorCode, detail, schemaVersion, nodeShards,
			totalSizeBytes, batchID)
		if err != nil {
			return err
		}
		result = updated
		return nil
	}); err != nil {
		return fmt.Errorf("finish disaster-recovery batch: %w", mapError(err))
	}
	if affected, err := result.RowsAffected(); err == nil && affected == 0 {
		return persistence.ErrNotFound
	}
	return nil
}

// MarkBatchUnavailable downgrades a batch that claimed available after a later member read failed.
func (d *disasterRecoveryRepo) MarkBatchUnavailable(ctx context.Context, batchID, errorCode, detail string,
	finishedAt domain.Timestamp) error {
	if strings.TrimSpace(batchID) == "" || strings.TrimSpace(errorCode) == "" {
		return fmt.Errorf("%w: a batch id and error code are required", persistence.ErrInvalidRecord)
	}
	if finishedAt.IsZero() {
		return fmt.Errorf("%w: a finish instant is required", persistence.ErrInvalidRecord)
	}
	var affected int64
	if err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE disaster_recovery_batches
   SET status = 'unavailable', error_code = ?, detail = ?, finished_at = ?
 WHERE id = ? AND status = 'available'`, errorCode, detail, formatTime(finishedAt), batchID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	}); err != nil {
		return fmt.Errorf("mark disaster-recovery batch unavailable: %w", mapError(err))
	}
	if affected == 0 {
		return persistence.ErrNotFound
	}
	return nil
}

// GetBatch returns one batch with its members.
func (d *disasterRecoveryRepo) GetBatch(ctx context.Context, batchID string) (domain.DRBatch, error) {
	if strings.TrimSpace(batchID) == "" {
		return domain.DRBatch{}, fmt.Errorf("%w: a disaster-recovery batch id is required",
			persistence.ErrInvalidRecord)
	}
	batch, err := scanDRBatch(d.r.read().QueryRowContext(ctx,
		`SELECT`+disasterRecoveryBatchColumns+` FROM disaster_recovery_batches WHERE id = ?`, batchID))
	if err != nil {
		return domain.DRBatch{}, err
	}
	members, err := readDRMembers(ctx, d.r.read(), batchID)
	if err != nil {
		return domain.DRBatch{}, err
	}
	batch.Members = members
	return batch, nil
}

// ListBatches returns one newest-first cursor page.
func (d *disasterRecoveryRepo) ListBatches(ctx context.Context, page persistence.Page) (domain.DRBatchPage, error) {
	limit := page.Limit
	switch {
	case limit <= 0:
		limit = persistence.DefaultPageLimit
	case limit > persistence.MaxPageLimit:
		limit = persistence.MaxPageLimit
	}
	var (
		query strings.Builder
		args  []any
	)
	query.WriteString(`SELECT` + disasterRecoveryBatchColumns + ` FROM disaster_recovery_batches WHERE 1 = 1`)
	if cursor, err := decodeDRCursor(page.Cursor); err != nil {
		return domain.DRBatchPage{}, err
	} else if cursor != nil {
		query.WriteString(" AND (created_at < ? OR (created_at = ? AND id < ?))")
		args = append(args, formatTime(cursor.instant), formatTime(cursor.instant), cursor.id)
	}
	query.WriteString(" ORDER BY created_at DESC, id DESC LIMIT ?")
	args = append(args, limit+1)
	rows, err := d.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return domain.DRBatchPage{}, fmt.Errorf("list disaster-recovery batches: %w", mapError(err))
	}
	defer func() { _ = rows.Close() }()

	result := domain.DRBatchPage{Items: make([]domain.DRBatch, 0, limit)}
	for rows.Next() {
		batch, err := scanDRBatch(rows)
		if err != nil {
			return domain.DRBatchPage{}, err
		}
		members, err := readDRMembers(ctx, d.r.read(), batch.ID)
		if err != nil {
			return domain.DRBatchPage{}, err
		}
		batch.Members = members
		result.Items = append(result.Items, batch)
	}
	if err := rows.Err(); err != nil {
		return domain.DRBatchPage{}, fmt.Errorf("iterate disaster-recovery batches: %w", mapError(err))
	}
	if len(result.Items) > limit {
		result.Items = result.Items[:limit]
		result.HasMore = true
		last := result.Items[len(result.Items)-1]
		result.NextCursor = encodeDRCursor(last.CreatedAt, last.ID)
	}
	return result, nil
}

// DeleteBatch removes one batch and everything that references it.
func (d *disasterRecoveryRepo) DeleteBatch(ctx context.Context, batchID string) error {
	if strings.TrimSpace(batchID) == "" {
		return fmt.Errorf("%w: a disaster-recovery batch id is required", persistence.ErrInvalidRecord)
	}
	var affected int64
	if err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM disaster_recovery_batches WHERE id = ?`, batchID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	}); err != nil {
		return fmt.Errorf("delete disaster-recovery batch: %w", mapError(err))
	}
	if affected == 0 {
		return persistence.ErrNotFound
	}
	return nil
}

// CreateDrill records one running drill attempt.
func (d *disasterRecoveryRepo) CreateDrill(ctx context.Context, drill domain.DRDrill) error {
	if drill.Status != domain.DRDrillRunning {
		return fmt.Errorf("%w: a new disaster-recovery drill must be running",
			persistence.ErrInvalidRecord)
	}
	if err := drill.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO disaster_recovery_drills (
	id, batch_id, status, started_at, finished_at, duration_ms, shadow_root, error_code, detail,
	schema_version, tables, indexes, foreign_keys, node_shards, state_sha256, database_verified,
	state_verified, cleanup_removed
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			drill.ID, drill.BatchID, drill.Status, formatTime(drill.StartedAt),
			formatTimePtr(drill.FinishedAt), drill.DurationMS, drill.ShadowRoot, drill.ErrorCode,
			drill.Detail, drill.SchemaVersion, drill.Tables, drill.Indexes, drill.ForeignKeys,
			drill.NodeShards, drill.StateSHA256, boolToInt(drill.DatabaseVerified),
			boolToInt(drill.StateVerified), boolToInt(drill.CleanupRemoved),
		)
		if err != nil {
			return fmt.Errorf("create disaster-recovery drill: %w", mapError(err))
		}
		return nil
	})
}

// FinishDrill records the terminal drill state.
func (d *disasterRecoveryRepo) FinishDrill(ctx context.Context, drill domain.DRDrill) error {
	if drill.Status == domain.DRDrillRunning {
		return fmt.Errorf("%w: finishing a disaster-recovery drill needs a terminal status",
			persistence.ErrInvalidRecord)
	}
	if err := drill.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	var affected int64
	if err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE disaster_recovery_drills
   SET status = ?, finished_at = ?, duration_ms = ?, error_code = ?, detail = ?,
       schema_version = ?, tables = ?, indexes = ?, foreign_keys = ?, node_shards = ?,
       state_sha256 = ?, database_verified = ?, state_verified = ?, cleanup_removed = ?
 WHERE id = ? AND status = 'running'`,
			drill.Status, formatTimePtr(drill.FinishedAt), drill.DurationMS, drill.ErrorCode,
			drill.Detail, drill.SchemaVersion, drill.Tables, drill.Indexes, drill.ForeignKeys,
			drill.NodeShards, drill.StateSHA256, boolToInt(drill.DatabaseVerified),
			boolToInt(drill.StateVerified), boolToInt(drill.CleanupRemoved), drill.ID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	}); err != nil {
		return fmt.Errorf("finish disaster-recovery drill: %w", mapError(err))
	}
	if affected == 0 {
		return persistence.ErrNotFound
	}
	return nil
}

// LatestDrill returns the newest drill for one batch.
func (d *disasterRecoveryRepo) LatestDrill(ctx context.Context, batchID string) (domain.DRDrill, error) {
	if strings.TrimSpace(batchID) == "" {
		return domain.DRDrill{}, fmt.Errorf("%w: a disaster-recovery batch id is required",
			persistence.ErrInvalidRecord)
	}
	drill, err := scanDRDrill(d.r.read().QueryRowContext(ctx, `
SELECT id, batch_id, status, started_at, finished_at, duration_ms, shadow_root, error_code,
       detail, schema_version, tables, indexes, foreign_keys, node_shards, state_sha256,
       database_verified, state_verified, cleanup_removed
  FROM disaster_recovery_drills
 WHERE batch_id = ?
 ORDER BY started_at DESC, id DESC
 LIMIT 1`, batchID))
	if err != nil {
		return domain.DRDrill{}, err
	}
	return drill, nil
}

// CreateWorkflowRun records one running workflow attempt.
func (d *disasterRecoveryRepo) CreateWorkflowRun(ctx context.Context, run domain.DRWorkflowRun) error {
	if run.Status != domain.DRWorkflowRunning {
		return fmt.Errorf("%w: a new disaster-recovery workflow must be running",
			persistence.ErrInvalidRecord)
	}
	if err := run.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO disaster_recovery_workflows (
	id, batch_id, status, started_at, finished_at, duration_ms, error_code, detail, failed_step,
	freeze_token
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			run.ID, run.BatchID, run.Status, formatTime(run.StartedAt),
			formatTimePtr(run.FinishedAt), run.DurationMS, run.ErrorCode, run.Detail,
			run.FailedStep, run.FreezeToken,
		)
		if err != nil {
			return fmt.Errorf("create disaster-recovery workflow: %w", mapError(err))
		}
		return nil
	})
}

// AppendWorkflowStep persists one checkpoint.
func (d *disasterRecoveryRepo) AppendWorkflowStep(ctx context.Context, workflowID string,
	position int, step domain.DRWorkflowStep) error {
	if strings.TrimSpace(workflowID) == "" || position < 0 {
		return fmt.Errorf("%w: workflow id and non-negative position are required",
			persistence.ErrInvalidRecord)
	}
	if err := step.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	evidence, err := marshalJSON(step.Evidence, "{}")
	if err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO disaster_recovery_workflow_steps (
	workflow_id, position, name, status, started_at, finished_at, duration_ms, error_code,
	detail, evidence
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			workflowID, position, step.Name, step.Status, formatTime(step.StartedAt),
			formatTimePtr(step.FinishedAt), step.DurationMS, step.ErrorCode, step.Detail, evidence,
		)
		if err != nil {
			return fmt.Errorf("append disaster-recovery workflow step %q: %w", step.Name, mapError(err))
		}
		return nil
	})
}

// FinishWorkflowRun records the terminal workflow state.
func (d *disasterRecoveryRepo) FinishWorkflowRun(ctx context.Context, run domain.DRWorkflowRun) error {
	if run.Status == domain.DRWorkflowRunning {
		return fmt.Errorf("%w: finishing a disaster-recovery workflow needs a terminal status",
			persistence.ErrInvalidRecord)
	}
	if err := run.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	var affected int64
	if err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE disaster_recovery_workflows
   SET batch_id = ?, status = ?, finished_at = ?, duration_ms = ?, error_code = ?, detail = ?,
       failed_step = ?, freeze_token = ?
 WHERE id = ? AND status = 'running'`,
			run.BatchID, run.Status, formatTimePtr(run.FinishedAt), run.DurationMS,
			run.ErrorCode, run.Detail, run.FailedStep, run.FreezeToken, run.ID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	}); err != nil {
		return fmt.Errorf("finish disaster-recovery workflow: %w", mapError(err))
	}
	if affected == 0 {
		return persistence.ErrNotFound
	}
	return nil
}

// AppendWorkflowDetail appends bounded cleanup evidence to a finished workflow row.
func (d *disasterRecoveryRepo) AppendWorkflowDetail(ctx context.Context, workflowID, addition string) error {
	if strings.TrimSpace(workflowID) == "" {
		return fmt.Errorf("%w: a workflow id is required", persistence.ErrInvalidRecord)
	}
	if strings.TrimSpace(addition) == "" {
		return nil
	}
	if len(addition) > 1024 {
		addition = addition[:1024]
	}
	var affected int64
	if err := d.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE disaster_recovery_workflows
   SET detail = substr(CASE WHEN detail = '' THEN ? ELSE detail || '; ' || ? END, 1, 2048)
 WHERE id = ?`, addition, addition, workflowID)
		if err != nil {
			return err
		}
		affected, err = result.RowsAffected()
		return err
	}); err != nil {
		return fmt.Errorf("append disaster-recovery workflow detail: %w", mapError(err))
	}
	if affected == 0 {
		return persistence.ErrNotFound
	}
	return nil
}

// GetWorkflowRun returns one workflow with its checkpoints.
func (d *disasterRecoveryRepo) GetWorkflowRun(ctx context.Context,
	workflowID string) (domain.DRWorkflowRun, error) {
	if strings.TrimSpace(workflowID) == "" {
		return domain.DRWorkflowRun{}, fmt.Errorf("%w: a disaster-recovery workflow id is required",
			persistence.ErrInvalidRecord)
	}
	run, err := scanDRWorkflow(d.r.read().QueryRowContext(ctx, `
SELECT id, batch_id, status, started_at, finished_at, duration_ms, error_code, detail,
       failed_step, freeze_token
  FROM disaster_recovery_workflows WHERE id = ?`, workflowID))
	if err != nil {
		return domain.DRWorkflowRun{}, err
	}
	steps, err := readDRSteps(ctx, d.r.read(), workflowID)
	if err != nil {
		return domain.DRWorkflowRun{}, err
	}
	run.Steps = steps
	return run, nil
}

// LatestWorkflowRun returns the newest workflow attempt, including a running one.
func (d *disasterRecoveryRepo) LatestWorkflowRun(ctx context.Context) (domain.DRWorkflowRun, error) {
	run, err := scanDRWorkflow(d.r.read().QueryRowContext(ctx, `
SELECT id, batch_id, status, started_at, finished_at, duration_ms, error_code, detail,
       failed_step, freeze_token
  FROM disaster_recovery_workflows
 ORDER BY started_at DESC, id DESC
 LIMIT 1`))
	if err != nil {
		return domain.DRWorkflowRun{}, err
	}
	steps, err := readDRSteps(ctx, d.r.read(), run.ID)
	if err != nil {
		return domain.DRWorkflowRun{}, err
	}
	run.Steps = steps
	return run, nil
}

// ---------------------------------------------------------------------------
// Row readers
// ---------------------------------------------------------------------------

func scanDRBatch(row scanRow) (domain.DRBatch, error) {
	var (
		batch      domain.DRBatch
		createdAt  string
		finishedAt sql.NullString
	)
	if err := row.Scan(&batch.ID, &createdAt, &finishedAt, &batch.Status, &batch.ErrorCode,
		&batch.Detail, &batch.SchemaVersion, &batch.NodeShards, &batch.TotalSizeBytes); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.DRBatch{}, persistence.ErrNotFound
		}
		return domain.DRBatch{}, fmt.Errorf("read disaster-recovery batch: %w", mapError(err))
	}
	var err error
	if batch.CreatedAt, err = parseTime(createdAt); err != nil {
		return domain.DRBatch{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if batch.FinishedAt, err = parseTimePtr(finishedAt); err != nil {
		return domain.DRBatch{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return batch, nil
}

func readDRMembers(ctx context.Context, reader dbTX, batchID string) ([]domain.DRBatchMember, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT name, path, sha256, size_bytes, schema_version, node_shards
  FROM disaster_recovery_batch_members
 WHERE batch_id = ?
 ORDER BY CASE name WHEN 'database' THEN 0 ELSE 1 END, name`, batchID)
	if err != nil {
		return nil, fmt.Errorf("read disaster-recovery members: %w", mapError(err))
	}
	defer func() { _ = rows.Close() }()
	members := make([]domain.DRBatchMember, 0, 2)
	for rows.Next() {
		var member domain.DRBatchMember
		if err := rows.Scan(&member.Name, &member.Path, &member.SHA256, &member.SizeBytes,
			&member.SchemaVersion, &member.NodeShards); err != nil {
			return nil, fmt.Errorf("scan disaster-recovery member: %w", mapError(err))
		}
		members = append(members, member)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate disaster-recovery members: %w", mapError(err))
	}
	return members, nil
}

func scanDRDrill(row scanRow) (domain.DRDrill, error) {
	var (
		drill          domain.DRDrill
		startedAt      string
		finishedAt     sql.NullString
		databaseOK     int
		stateOK        int
		cleanupRemoved int
	)
	if err := row.Scan(&drill.ID, &drill.BatchID, &drill.Status, &startedAt, &finishedAt,
		&drill.DurationMS, &drill.ShadowRoot, &drill.ErrorCode, &drill.Detail,
		&drill.SchemaVersion, &drill.Tables, &drill.Indexes, &drill.ForeignKeys,
		&drill.NodeShards, &drill.StateSHA256, &databaseOK, &stateOK, &cleanupRemoved); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.DRDrill{}, persistence.ErrNotFound
		}
		return domain.DRDrill{}, fmt.Errorf("read disaster-recovery drill: %w", mapError(err))
	}
	drill.DatabaseVerified = databaseOK == 1
	drill.StateVerified = stateOK == 1
	drill.CleanupRemoved = cleanupRemoved == 1
	var err error
	if drill.StartedAt, err = parseTime(startedAt); err != nil {
		return domain.DRDrill{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if drill.FinishedAt, err = parseTimePtr(finishedAt); err != nil {
		return domain.DRDrill{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return drill, nil
}

func scanDRWorkflow(row scanRow) (domain.DRWorkflowRun, error) {
	var (
		run        domain.DRWorkflowRun
		startedAt  string
		finishedAt sql.NullString
	)
	if err := row.Scan(&run.ID, &run.BatchID, &run.Status, &startedAt, &finishedAt,
		&run.DurationMS, &run.ErrorCode, &run.Detail, &run.FailedStep, &run.FreezeToken); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.DRWorkflowRun{}, persistence.ErrNotFound
		}
		return domain.DRWorkflowRun{}, fmt.Errorf("read disaster-recovery workflow: %w", mapError(err))
	}
	var err error
	if run.StartedAt, err = parseTime(startedAt); err != nil {
		return domain.DRWorkflowRun{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	if run.FinishedAt, err = parseTimePtr(finishedAt); err != nil {
		return domain.DRWorkflowRun{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return run, nil
}

func readDRSteps(ctx context.Context, reader dbTX, workflowID string) ([]domain.DRWorkflowStep, error) {
	rows, err := reader.QueryContext(ctx, `
SELECT name, status, started_at, finished_at, duration_ms, error_code, detail, evidence
  FROM disaster_recovery_workflow_steps
 WHERE workflow_id = ?
 ORDER BY position ASC`, workflowID)
	if err != nil {
		return nil, fmt.Errorf("read disaster-recovery steps: %w", mapError(err))
	}
	defer func() { _ = rows.Close() }()
	steps := make([]domain.DRWorkflowStep, 0, 6)
	for rows.Next() {
		var (
			step       domain.DRWorkflowStep
			startedAt  string
			finishedAt sql.NullString
			evidence   string
		)
		if err := rows.Scan(&step.Name, &step.Status, &startedAt, &finishedAt,
			&step.DurationMS, &step.ErrorCode, &step.Detail, &evidence); err != nil {
			return nil, fmt.Errorf("scan disaster-recovery step: %w", mapError(err))
		}
		if step.StartedAt, err = parseTime(startedAt); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		if step.FinishedAt, err = parseTimePtr(finishedAt); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		if err := unmarshalJSON(evidence, &step.Evidence); err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		steps = append(steps, step)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate disaster-recovery steps: %w", mapError(err))
	}
	return steps, nil
}

// ---------------------------------------------------------------------------
// Cursor
// ---------------------------------------------------------------------------

type drCursor struct {
	instant domain.Timestamp
	id      string
}

func decodeDRCursor(cursor string) (*drCursor, error) {
	decoded, err := decodeCursor(cursor)
	if err != nil || decoded == "" {
		return nil, err
	}
	parts := strings.SplitN(decoded, "|", 2)
	if len(parts) != 2 || parts[1] == "" {
		return nil, fmt.Errorf("%w: disaster-recovery cursor is malformed", persistence.ErrEmptyPage)
	}
	instant, err := parseTime(parts[0])
	if err != nil {
		return nil, fmt.Errorf("%w: disaster-recovery cursor is malformed", persistence.ErrEmptyPage)
	}
	return &drCursor{instant: instant, id: parts[1]}, nil
}

func encodeDRCursor(instant domain.Timestamp, id string) string {
	return encodeCursor(formatTime(instant) + "|" + id)
}
