package sqlitestore

import (
	"context"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// maintenanceRepo implements the bounded retention surface owned by Issue #28.
//
// Every statement is a delete-by-key with LIMIT rather than an unbounded DELETE. That is the
// difference between a sweep that briefly holds the writer and one that blocks ingestion for the
// duration of a table scan. The cutoff makes the operation idempotent: a crash between batches
// leaves the remaining rows eligible, and the next call simply continues.
type maintenanceRepo struct {
	r *repos
}

var _ persistence.MaintenanceRepository = (*maintenanceRepo)(nil)

// DeleteRetentionBatch removes at most limit expired rows of one category.
func (m *maintenanceRepo) DeleteRetentionBatch(ctx context.Context, category persistence.RetentionCategory, cutoff, now domain.Timestamp, limit int) (int64, error) {
	if err := persistence.ValidateRetentionBatch(category, cutoff, limit); err != nil {
		return 0, err
	}
	if now.IsZero() {
		return 0, fmt.Errorf("%w: maintenance instant is required", persistence.ErrInvalidRecord)
	}
	switch category {
	case persistence.RetentionMetricSamples:
		// Samples are the high-volume class. Once they are gone the batch row is no longer
		// evidence of anything, so an old batch with no children is removed in the same call.
		// This keeps metric_batches from becoming an unbounded index of deleted payloads.
		removed, err := m.deleteByRowID(ctx,
			`DELETE FROM metric_samples WHERE rowid IN (
				SELECT rowid FROM metric_samples WHERE sampled_at < ? ORDER BY sampled_at LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return 0, fmt.Errorf("delete expired metric samples: %w", err)
		}
		batches, err := m.deleteByRowID(ctx, `
			DELETE FROM metric_batches WHERE rowid IN (
				SELECT b.rowid FROM metric_batches b
				 WHERE b.received_at < ?
				   AND NOT EXISTS (SELECT 1 FROM metric_samples s WHERE s.batch_id = b.batch_id)
				   AND NOT EXISTS (SELECT 1 FROM metric_aggregates a WHERE a.batch_id = b.batch_id)
				 ORDER BY b.received_at LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return removed, fmt.Errorf("delete emptied metric batches: %w", err)
		}
		return removed + batches, nil

	case persistence.RetentionMetricAggregates:
		removed, err := m.deleteByRowID(ctx,
			`DELETE FROM metric_aggregates WHERE rowid IN (
				SELECT rowid FROM metric_aggregates WHERE window_end < ? ORDER BY window_end LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return 0, fmt.Errorf("delete expired metric aggregates: %w", err)
		}
		return removed, nil

	case persistence.RetentionHeartbeats:
		removed, err := m.deleteByRowID(ctx,
			`DELETE FROM agent_heartbeats WHERE rowid IN (
				SELECT rowid FROM agent_heartbeats WHERE received_at < ? ORDER BY received_at LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return 0, fmt.Errorf("delete expired heartbeat ledger rows: %w", err)
		}
		return removed, nil

	case persistence.RetentionEvents:
		removed, err := m.deleteByRowID(ctx,
			`DELETE FROM events WHERE rowid IN (
				SELECT rowid FROM events WHERE occurred_at < ? ORDER BY occurred_at LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return 0, fmt.Errorf("delete expired events: %w", err)
		}
		batches, err := m.deleteByRowID(ctx, `
			DELETE FROM event_batches WHERE rowid IN (
				SELECT b.rowid FROM event_batches b
				 WHERE b.received_at < ?
				   AND NOT EXISTS (SELECT 1 FROM events e WHERE e.batch_id = b.batch_id)
				 ORDER BY b.received_at LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return removed, fmt.Errorf("delete emptied event batches: %w", err)
		}
		return removed + batches, nil

	case persistence.RetentionTaskResults:
		// Only a finished task is eligible, and only its result payload is cleared. The task
		// row, its steps and its audit records are the evidence that the work happened and are
		// never removed by a retention rule.
		removed, err := m.updateByRowID(ctx, `
			UPDATE tasks
			   SET result_outcome = NULL,
			       result_completed_steps = '[]',
			       result_failed_steps = '[]',
			       result_exit_summary = '{}',
			       result_log_reference = ''
			 WHERE rowid IN (
				SELECT rowid FROM tasks
				 WHERE finished_at IS NOT NULL
				   AND finished_at < ?
				   AND (result_outcome IS NOT NULL OR result_log_reference <> ''
				        OR result_completed_steps <> '[]' OR result_failed_steps <> '[]'
				        OR result_exit_summary <> '{}')
				 ORDER BY finished_at LIMIT ?
			 )`, cutoff, limit)
		if err != nil {
			return 0, fmt.Errorf("clear expired task results: %w", err)
		}
		return removed, nil

	case persistence.RetentionNotificationDeliveries:
		return m.deleteNotificationDeliveries(ctx, cutoff, now, limit)

	case persistence.RetentionResourceGraphHistory:
		removed, err := m.deleteByRowID(ctx,
			`DELETE FROM resource_relationship_history WHERE rowid IN (
				SELECT rowid FROM resource_relationship_history
				 WHERE recorded_at < ? ORDER BY recorded_at LIMIT ?
			)`, cutoff, limit)
		if err != nil {
			return 0, fmt.Errorf("delete expired relationship history: %w", err)
		}
		return removed, nil
	case persistence.RetentionExportMetadata, persistence.RetentionDownloadRecords,
		persistence.RetentionEvidenceArtifacts:
		return 0, fmt.Errorf("%w: retention category %q is owned by the evidence-export Issues (#46/#47/#48/#49) and is not implemented here",
			persistence.ErrInvalidRecord, category)
	default:
		return 0, fmt.Errorf("%w: unknown retention category %q", persistence.ErrInvalidRecord, category)
	}
}

// deleteByRowID runs a delete statement shaped as `... WHERE rowid IN (SELECT ... LIMIT ?)`.
func (m *maintenanceRepo) deleteByRowID(ctx context.Context, query string, cutoff domain.Timestamp, limit int) (int64, error) {
	var removed int64
	err := m.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, query, formatTime(cutoff), limit)
		if err != nil {
			return err
		}
		removed, err = result.RowsAffected()
		return err
	})
	return removed, err
}

// updateByRowID is the update-shaped counterpart used by task-result retention.
func (m *maintenanceRepo) updateByRowID(ctx context.Context, query string, cutoff domain.Timestamp, limit int) (int64, error) {
	var removed int64
	err := m.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, query, formatTime(cutoff), limit)
		if err != nil {
			return err
		}
		removed, err = result.RowsAffected()
		return err
	})
	return removed, err
}

// deleteNotificationDeliveries removes terminal queue rows and their attempt ledger.
//
// The ledger is deleted first because notifications are protected by an ON DELETE RESTRICT
// foreign key: an attempt is evidence of a delivery that happened, and it must not be possible to
// orphan it by deleting the queue row alone. Pending rows are excluded by the state predicate, so
// a message that is still being retried can never disappear under a retention rule.
func (m *maintenanceRepo) deleteNotificationDeliveries(ctx context.Context, cutoff, now domain.Timestamp, limit int) (int64, error) {
	var removed int64
	err := m.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		rows, err := tx.QueryContext(ctx, `
			SELECT id FROM notifications
			 WHERE state IN ('delivered', 'failed', 'expired')
			   AND updated_at < ?
			 ORDER BY updated_at LIMIT ?`, formatTime(cutoff), limit)
		if err != nil {
			return fmt.Errorf("select expired notifications: %w", err)
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan expired notification: %w", err)
			}
			ids = append(ids, id)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("iterate expired notifications: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close expired notification cursor: %w", err)
		}
		if len(ids) == 0 {
			return nil
		}
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(ids)), ",")
		args := make([]any, 0, len(ids))
		for _, id := range ids {
			args = append(args, id)
		}
		// The attempt ledger is append-only unless an explainable segment already names the
		// notification. Write the segment first, in the same transaction as the deletes, so the
		// trigger's exception and the rows it explains cannot disagree after a crash.
		segmentArgs := make([]any, 0, len(ids))
		for _, id := range ids {
			segmentArgs = append(segmentArgs, id)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO notification_retention_segments (notification_id, last_attempt, deleted_at, reason)
			SELECT n.id,
			       COALESCE((SELECT MAX(a.attempt) FROM notification_attempts a
			                  WHERE a.notification_id = n.id), 0),
			       ?,
			       'retention: terminal notification delivery expired'
			  FROM notifications n
			 WHERE n.id IN (`+placeholders+`)`, append([]any{formatTime(now)}, segmentArgs...)...); err != nil {
			return fmt.Errorf("record notification retention segment: %w", err)
		}
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM notification_attempts WHERE notification_id IN ("+placeholders+")", args...); err != nil {
			return fmt.Errorf("delete expired notification attempts: %w", err)
		}
		result, err := tx.ExecContext(ctx,
			"DELETE FROM notifications WHERE id IN ("+placeholders+")", args...)
		if err != nil {
			return fmt.Errorf("delete expired notifications: %w", err)
		}
		removed, err = result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count expired notifications: %w", err)
		}
		return nil
	})
	return removed, err
}
