package state

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Delivery is one durably buffered report waiting for a server acknowledgement.
//
// It exists so a report survives a restart and a network partition. The Agent
// deletes a row only after the acknowledgement is recorded: submission alone is
// never enough, because the acknowledgement is the only signal that the server
// actually holds the data.
type Delivery struct {
	ID            int64
	Kind          string
	ItemID        string
	Payload       []byte
	Priority      int
	Attempts      int
	NextAttemptAt time.Time
	CreatedAt     time.Time
}

// Delivery kinds. They are stable identifiers, stored in the database and used to
// choose the acknowledgement path. They are never localized.
const (
	// KindMetricBatch is a batched metric upload.
	KindMetricBatch = "metric_batch"
	// KindEventReport is an event report, immediate or batched.
	KindEventReport = "event_report"
	// KindInventorySnapshot is a full or partial inventory snapshot.
	KindInventorySnapshot = "inventory_snapshot"
	// KindTaskResult is a task result report.
	KindTaskResult = "task_result"
)

// Priority classes. The offline buffer is bounded, so something must be dropped
// when it is full. docs/PROJECT-BASELINE.md fixes the order: preserve anomaly raw
// data, important events and task results first. A lower number is more
// important, so eviction always starts from the highest number.
const (
	// PriorityCriticalEvent is a critical event: it shares the highest class with a
	// task result because losing either loses the only evidence of an outcome.
	PriorityCriticalEvent = 0
	// PriorityTaskResult is a task result: losing one loses the outcome of an
	// accepted operation, so it is never evicted before anything else.
	PriorityTaskResult = 0
	// PriorityAnomalyRaw is anomaly raw data, preserved ahead of ordinary batches.
	PriorityAnomalyRaw = 1
	// PriorityImportantEvent is an event that is not critical but still matters.
	PriorityImportantEvent = 2
	// PriorityMetricBatch is an ordinary metric batch, the first to go.
	PriorityMetricBatch = 3
)

// ErrBufferFull reports that a write was rejected because the bounded buffer is
// full of items at or above the incoming item's priority.
var ErrBufferFull = errors.New("agent offline buffer is full")

// ErrDuplicateDelivery reports a re-insert of an item that is already buffered.
var ErrDuplicateDelivery = errors.New("delivery is already buffered")

// Outbox is the bounded, durable offline buffer.
//
// Two properties matter and both are tested:
//
//   - Bounded. MaxBytes and MaxItems are enforced on every insert, so a long
//     partition cannot fill the disk. When the buffer is full, the oldest items of
//     the least important class are evicted, never the whole buffer.
//   - Durable. Rows are written before the caller acknowledges anything, and
//     removed only by DeleteAcknowledged after a durable server acknowledgement. A
//     permanently rejected row is retained as a rejected row instead: it was never
//     accepted, so deleting it would discard evidence and pretend an acknowledgement
//     that never happened.
type Outbox struct {
	db        *DB
	maxBytes  int64
	maxItems  int
	retention time.Duration
	now       func() time.Time
}

// OutboxOptions bound the buffer.
type OutboxOptions struct {
	// MaxBytes is the total payload budget. It is required.
	MaxBytes int64
	// MaxItems bounds the row count as well, because many tiny rows cost more than
	// their payload size.
	MaxItems int
	// Retention is the maximum age of a buffered item. It is applied on every
	// enqueue, so a partition longer than the window cannot leave stale data in
	// place indefinitely. Zero disables age-based eviction.
	Retention time.Duration
	// Now is the clock. It is injected so tests can advance time deterministically.
	Now func() time.Time
}

// NewOutbox binds a bounded outbox to an open database.
func NewOutbox(db *DB, options OutboxOptions) (*Outbox, error) {
	if options.MaxBytes <= 0 {
		return nil, errors.New("outbox max bytes must be positive")
	}
	if options.MaxItems <= 0 {
		return nil, errors.New("outbox max items must be positive")
	}
	if options.Retention < 0 {
		return nil, errors.New("outbox retention must not be negative")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &Outbox{
		db:        db,
		maxBytes:  options.MaxBytes,
		maxItems:  options.MaxItems,
		retention: options.Retention,
		now:       options.Now,
	}, nil
}

// Enqueue durably buffers one report.
//
// Order of operations:
//
//  1. Reject a duplicate item id. A retry of an already buffered item is a no-op,
//     not a second row, which is the local half of at-least-once delivery.
//  2. Enforce the size bound. An item larger than the whole budget is rejected
//     outright; a full buffer evicts lower-priority items to make room.
//  3. Insert, then delete any eviction victims in the same transaction so a crash
//     cannot leave the buffer both over budget and missing the new item.
func (o *Outbox) Enqueue(ctx context.Context, delivery Delivery) error {
	if err := requireNonEmpty("kind", delivery.Kind); err != nil {
		return err
	}
	if err := requireNonEmpty("item_id", delivery.ItemID); err != nil {
		return err
	}
	if len(delivery.Payload) == 0 {
		return errors.New("delivery payload is required")
	}
	if delivery.Priority < PriorityTaskResult || delivery.Priority > PriorityMetricBatch {
		return fmt.Errorf("unknown delivery priority %d", delivery.Priority)
	}
	if int64(len(delivery.Payload)) > o.maxBytes {
		return fmt.Errorf("%w: item is %d bytes, budget is %d bytes",
			ErrBufferFull, len(delivery.Payload), o.maxBytes)
	}

	now := delivery.CreatedAt
	if now.IsZero() {
		now = o.now().UTC()
	}
	next := delivery.NextAttemptAt
	if next.IsZero() {
		next = now
	}

	tx, err := o.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin outbox write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Age-based eviction happens first, in the same transaction as the insert, so
	// an expired row can never occupy the budget a fresh item needs.
	if o.retention > 0 {
		if _, err := tx.ExecContext(ctx,
			"DELETE FROM agent_outbox WHERE created_at < ?",
			FormatTime(now.Add(-o.retention))); err != nil {
			return fmt.Errorf("evict expired deliveries: %w", err)
		}
	}

	var existing int64
	err = tx.QueryRowContext(ctx,
		"SELECT id FROM agent_outbox WHERE kind = ? AND item_id = ?",
		delivery.Kind, delivery.ItemID).Scan(&existing)
	switch {
	case err == nil:
		return fmt.Errorf("%w: %s/%s", ErrDuplicateDelivery, delivery.Kind, delivery.ItemID)
	case !errors.Is(err, sql.ErrNoRows):
		return fmt.Errorf("check buffered delivery: %w", err)
	}

	victims, err := o.evictionPlan(ctx, tx, delivery.Priority, int64(len(delivery.Payload)))
	if err != nil {
		return err
	}

	if len(victims) > 0 {
		if err := deleteByIDs(ctx, tx, victims); err != nil {
			return err
		}
	}

	const insert = `
INSERT INTO agent_outbox (
    kind, item_id, payload, payload_bytes, priority, attempts, next_attempt_at, created_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
	if _, err := tx.ExecContext(ctx, insert,
		delivery.Kind,
		delivery.ItemID,
		delivery.Payload,
		len(delivery.Payload),
		delivery.Priority,
		delivery.Attempts,
		FormatTime(next),
		FormatTime(now),
	); err != nil {
		return fmt.Errorf("buffer delivery: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit buffered delivery: %w", err)
	}
	return nil
}

// evictionPlan returns the ids that must be removed so the incoming item fits.
//
// A lower number means more important, so the guard is one-directional: an item may
// never displace something strictly more important. Candidates satisfy
// priority >= incomingPriority and are evicted least-important first, oldest first
// within a class. Equal priority is allowed, because a bounded buffer that refuses new
// data once it holds only task results would keep stale results and drop the newest
// outcome; evicting the oldest of the same class is the ring-buffer behaviour the
// bounded cache is meant to have.
//
// When even that cannot free enough room, the insert fails with ErrBufferFull rather
// than dropping data it promised to keep.
func (o *Outbox) evictionPlan(ctx context.Context, tx *sql.Tx, incomingPriority int, incomingBytes int64) ([]int64, error) {
	totalBytes, err := sumInt(ctx, tx, "SELECT COALESCE(SUM(payload_bytes), 0) FROM agent_outbox")
	if err != nil {
		return nil, err
	}
	totalItems, err := sumInt(ctx, tx, "SELECT COUNT(*) FROM agent_outbox")
	if err != nil {
		return nil, err
	}

	needBytes := totalBytes + incomingBytes - o.maxBytes
	needItems := totalItems + 1 - int64(o.maxItems)
	if needBytes <= 0 && needItems <= 0 {
		return nil, nil
	}

	// Least important first, then oldest first within a class, so a burst of ordinary
	// batches is consumed before anything that matters.
	rows, err := tx.QueryContext(ctx, `
SELECT id, payload_bytes
  FROM agent_outbox
 WHERE priority >= ?
 ORDER BY priority DESC, created_at ASC, id ASC`,
		incomingPriority)
	if err != nil {
		return nil, fmt.Errorf("plan outbox eviction: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var victims []int64
	var freedBytes, freedItems int64
	for rows.Next() {
		var (
			id    int64
			bytes int64
		)
		if err := rows.Scan(&id, &bytes); err != nil {
			return nil, fmt.Errorf("scan eviction candidate: %w", err)
		}
		victims = append(victims, id)
		freedBytes += bytes
		freedItems++
		if freedBytes >= needBytes && freedItems >= needItems {
			break
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate eviction candidates: %w", err)
	}

	// Only an unmet requirement counts. A negative need means that dimension is already
	// satisfied, and comparing it would report a shortfall that does not exist.
	if (needBytes > 0 && freedBytes < needBytes) || (needItems > 0 && freedItems < needItems) {
		return nil, fmt.Errorf("%w: need %d more bytes and %d more items",
			ErrBufferFull, shortfall(needBytes, freedBytes), shortfall(needItems, freedItems))
	}
	return victims, nil
}

// shortfall reports how much of a requirement remains unmet, or zero.
func shortfall(needed, freed int64) int64 {
	if needed <= freed {
		return 0
	}
	return needed - freed
}

// DeleteAcknowledged removes one item after a durable server acknowledgement.
//
// The acknowledgement is recorded first, in the same transaction. If the process
// dies between the two statements the row is still gone, and the recorded ack
// lets a resend be recognised if the same item is somehow buffered again.
func (o *Outbox) DeleteAcknowledged(ctx context.Context, kind, itemID string, ackedAt time.Time) error {
	if err := requireNonEmpty("kind", kind); err != nil {
		return err
	}
	if err := requireNonEmpty("item_id", itemID); err != nil {
		return err
	}

	tx, err := o.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin acknowledgement: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `
INSERT INTO agent_ack (kind, item_id, acked_at) VALUES (?, ?, ?)
ON CONFLICT (kind, item_id) DO UPDATE SET acked_at = excluded.acked_at`,
		kind, itemID, FormatTime(ackedAt)); err != nil {
		return fmt.Errorf("record acknowledgement: %w", err)
	}
	if _, err := tx.ExecContext(ctx,
		"DELETE FROM agent_outbox WHERE kind = ? AND item_id = ?",
		kind, itemID); err != nil {
		return fmt.Errorf("delete acknowledged delivery: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit acknowledgement: %w", err)
	}
	return nil
}

// IsAcknowledged reports whether an item was already acknowledged.
func (o *Outbox) IsAcknowledged(ctx context.Context, kind, itemID string) (bool, error) {
	var exists int
	err := o.db.sql.QueryRowContext(ctx,
		"SELECT 1 FROM agent_ack WHERE kind = ? AND item_id = ?", kind, itemID).Scan(&exists)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read acknowledgement: %w", err)
	}
	return true, nil
}

// MarkRejected records that the Control Plane refused a delivery permanently.
//
// The row is deliberately not deleted and no acknowledgement is recorded: the report was
// never accepted, so deleting it would lose the evidence and recording an ack would claim a
// server confirmation that never happened. The row is excluded from NextReady, remains
// inside the bounded buffer and ages out under the same retention as any other buffered
// item. OutboxStats.Rejected counts these rows.
func (o *Outbox) MarkRejected(ctx context.Context, kind, itemID string, rejectedAt time.Time, reason string) error {
	if err := requireNonEmpty("kind", kind); err != nil {
		return err
	}
	if err := requireNonEmpty("item_id", itemID); err != nil {
		return err
	}
	if rejectedAt.IsZero() {
		rejectedAt = o.now().UTC()
	}
	// A server error string is untrusted input. Bound it so one pathological response
	// cannot grow the row without limit.
	if len(reason) > 512 {
		reason = reason[:512]
	}
	if _, err := o.db.sql.ExecContext(ctx, `
UPDATE agent_outbox
   SET rejected_at = COALESCE(rejected_at, ?),
       rejection_reason = COALESCE(rejection_reason, ?)
 WHERE kind = ? AND item_id = ?`,
		FormatTime(rejectedAt), reason, kind, itemID); err != nil {
		return fmt.Errorf("mark delivery rejected: %w", err)
	}
	return nil
}

// RecordAttempt schedules a retry after a failed delivery.
//
// Retries are bounded by the caller's budget: this method only records the
// attempt and the next permitted instant, it never schedules an unbounded loop.
func (o *Outbox) RecordAttempt(ctx context.Context, kind, itemID string, nextAttempt time.Time) error {
	if _, err := o.db.sql.ExecContext(ctx, `
UPDATE agent_outbox
   SET attempts = attempts + 1,
       next_attempt_at = ?
 WHERE kind = ? AND item_id = ?`,
		FormatTime(nextAttempt), kind, itemID); err != nil {
		return fmt.Errorf("record delivery attempt: %w", err)
	}
	return nil
}

// NextReady returns up to limit deliveries whose next attempt time has passed,
// most important first and oldest first within a class.
func (o *Outbox) NextReady(ctx context.Context, now time.Time, limit int) ([]Delivery, error) {
	if limit <= 0 {
		return nil, errors.New("outbox batch limit must be positive")
	}
	rows, err := o.db.sql.QueryContext(ctx, `
SELECT id, kind, item_id, payload, priority, attempts, next_attempt_at, created_at
  FROM agent_outbox
 WHERE next_attempt_at <= ? AND rejected_at IS NULL
 ORDER BY priority ASC, next_attempt_at ASC, id ASC
 LIMIT ?`, FormatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("read ready deliveries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var deliveries []Delivery
	for rows.Next() {
		var (
			delivery      Delivery
			nextAttemptAt string
			createdAt     string
		)
		if err := rows.Scan(
			&delivery.ID,
			&delivery.Kind,
			&delivery.ItemID,
			&delivery.Payload,
			&delivery.Priority,
			&delivery.Attempts,
			&nextAttemptAt,
			&createdAt,
		); err != nil {
			return nil, fmt.Errorf("scan ready delivery: %w", err)
		}
		if delivery.NextAttemptAt, err = ParseTime(nextAttemptAt); err != nil {
			return nil, err
		}
		if delivery.CreatedAt, err = ParseTime(createdAt); err != nil {
			return nil, err
		}
		deliveries = append(deliveries, delivery)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate ready deliveries: %w", err)
	}
	return deliveries, nil
}

// Stats reports the current buffer occupancy.
func (o *Outbox) Stats(ctx context.Context) (OutboxStats, error) {
	var stats OutboxStats
	if err := o.db.sql.QueryRowContext(ctx, `
SELECT COALESCE(SUM(payload_bytes), 0),
       COUNT(*),
       COALESCE(SUM(CASE WHEN rejected_at IS NOT NULL THEN 1 ELSE 0 END), 0)
  FROM agent_outbox`).
		Scan(&stats.Bytes, &stats.Items, &stats.Rejected); err != nil {
		return OutboxStats{}, fmt.Errorf("read outbox statistics: %w", err)
	}
	return stats, nil
}

// OutboxStats is the buffer occupancy reported to health and tests.
type OutboxStats struct {
	Bytes int64
	Items int
	// Rejected counts rows the Control Plane refused permanently. They are still
	// buffered (not acknowledged) and are removed only by retention eviction.
	Rejected int
}

// EvictExpired drops deliveries older than retention.
//
// Expiry is the third bound on the buffer, after bytes and item count: a partition
// longer than the retention window must not keep data that the Control Plane has
// already declared out of range.
func (o *Outbox) EvictExpired(ctx context.Context, now time.Time, retention time.Duration) (int64, error) {
	if retention <= 0 {
		return 0, errors.New("retention must be positive")
	}
	cutoff := now.Add(-retention)
	result, err := o.db.sql.ExecContext(ctx,
		"DELETE FROM agent_outbox WHERE created_at < ?", FormatTime(cutoff))
	if err != nil {
		return 0, fmt.Errorf("evict expired deliveries: %w", err)
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("count expired deliveries: %w", err)
	}
	return removed, nil
}

// deleteByIDs removes the eviction victims in the open transaction.
func deleteByIDs(ctx context.Context, tx *sql.Tx, ids []int64) error {
	// The ids come from this table's own primary key, so the statement is built
	// from integers and cannot carry injected SQL.
	statement := "DELETE FROM agent_outbox WHERE id IN ("
	args := make([]any, 0, len(ids))
	for index, id := range ids {
		if index > 0 {
			statement += ", "
		}
		statement += "?"
		args = append(args, id)
	}
	statement += ")"
	if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
		return fmt.Errorf("evict buffered deliveries: %w", err)
	}
	return nil
}

// sumInt runs a single-row aggregate that returns an integer.
func sumInt(ctx context.Context, tx *sql.Tx, query string) (int64, error) {
	var value int64
	if err := tx.QueryRowContext(ctx, query).Scan(&value); err != nil {
		return 0, fmt.Errorf("read outbox total: %w", err)
	}
	return value, nil
}
