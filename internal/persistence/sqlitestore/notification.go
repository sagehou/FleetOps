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

// notificationRepo implements the notification pipeline's durable state.
//
// Notification delivery is deliberately downstream of event ingestion: this repository reads the
// committed event log instead of being called inside ApplyEventReport. That is what lets a
// notification failure stay a notification failure, and it is why every write here is idempotent
// by construction.
type notificationRepo struct {
	r *repos
}

var _ persistence.NotificationRepository = (*notificationRepo)(nil)

// Bounds for the scan and delivery queries. They keep one pipeline pass cheap even when the event
// log is much larger than the queue; the service's own policy can lower them.
const (
	defaultUnseenEventsLimit = 200
	maxUnseenEventsLimit     = 1000
	defaultDueLimit          = 50
	maxDueLimit              = 500
)

// UnseenEvents returns committed, node-scoped events that no pass has observed yet.
func (n *notificationRepo) UnseenEvents(ctx context.Context, receivedAfter domain.Timestamp, limit int) ([]persistence.UnseenEvent, error) {
	if receivedAfter.IsZero() {
		return nil, fmt.Errorf("%w: event lookback boundary is required", persistence.ErrInvalidRecord)
	}
	limit = clampNotificationLimit(limit, defaultUnseenEventsLimit, maxUnseenEventsLimit)

	rows, err := n.r.read().QueryContext(ctx, `
SELECT e.event_id, e.node_id, e.resource_id, e.type, e.severity, e.occurred_at, e.received_at
  FROM events e
  LEFT JOIN notification_events ne ON ne.event_id = e.event_id
 WHERE ne.event_id IS NULL
   AND e.node_id IS NOT NULL
   AND e.received_at >= ?
 ORDER BY e.received_at ASC, e.event_id ASC
 LIMIT ?`, formatTime(receivedAfter), limit)
	if err != nil {
		return nil, fmt.Errorf("read unobserved events: %w", err)
	}
	defer func() { _ = rows.Close() }()

	events := make([]persistence.UnseenEvent, 0, limit)
	for rows.Next() {
		var (
			eventID     string
			nodeID      string
			resourceID  sql.NullString
			eventType   string
			severity    string
			occurredAt  string
			receivedAt  string
			unseenEvent persistence.UnseenEvent
		)
		if err := rows.Scan(&eventID, &nodeID, &resourceID, &eventType, &severity,
			&occurredAt, &receivedAt); err != nil {
			return nil, fmt.Errorf("scan unobserved event: %w", err)
		}
		parsedType, err := contract.ParseEventType(eventType)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		parsedSeverity, err := contract.ParseSeverity(severity)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
		}
		occurred, err := parseTime(occurredAt)
		if err != nil {
			return nil, err
		}
		received, err := parseTime(receivedAt)
		if err != nil {
			return nil, err
		}
		event := domain.Event{
			ID:         eventID,
			Type:       parsedType,
			Severity:   parsedSeverity,
			OccurredAt: occurred,
		}
		owner := domain.NodeID(nodeID)
		event.NodeID = &owner
		if resourceID.Valid && resourceID.String != "" {
			resource := domain.ResourceID(resourceID.String)
			event.ResourceID = &resource
		}
		unseenEvent.Event = event
		unseenEvent.ReceivedAt = received
		events = append(events, unseenEvent)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate unobserved events: %w", err)
	}
	return events, nil
}

// RecordIntake applies one bounded batch of routing decisions.
//
// The transaction marks each event observed and applies its candidate. An event already observed
// by a concurrent pass is skipped, which is what makes two overlapping sweeps safe without a
// global lock.
func (n *notificationRepo) RecordIntake(ctx context.Context, intake persistence.NotificationIntake) (persistence.NotificationIntakeResult, error) {
	if intake.RecordedAt.IsZero() {
		return persistence.NotificationIntakeResult{}, fmt.Errorf("%w: intake instant is required", persistence.ErrInvalidRecord)
	}
	if intake.MaxPending < 1 {
		return persistence.NotificationIntakeResult{}, fmt.Errorf("%w: pending limit must be positive", persistence.ErrInvalidRecord)
	}
	var result persistence.NotificationIntakeResult
	if len(intake.Observed) == 0 {
		return result, nil
	}

	err := n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		for index := range intake.Observed {
			observed := &intake.Observed[index]
			inserted, err := markEventObserved(ctx, tx, observed, intake.RecordedAt)
			if err != nil {
				return fmt.Errorf("observe event %s: %w", observed.Event.ID, err)
			}
			if !inserted {
				continue
			}
			result.Observed++

			candidate := observed.Candidate
			if candidate == nil {
				result.Ignored++
				continue
			}
			if err := candidate.Validate(); err != nil {
				return fmt.Errorf("%w: candidate for event %s: %w",
					persistence.ErrInvalidRecord, observed.Event.ID, err)
			}

			switch candidate.Kind {
			case domain.NotificationKindAlert:
				queued, suppressed, err := applyAlertCandidate(ctx, tx, candidate, intake.RecordedAt, intake.MaxPending)
				if err != nil {
					return err
				}
				switch {
				case suppressed:
					result.Suppressed++
				case queued:
					result.Queued++
				}
			case domain.NotificationKindRecovery:
				queued, err := applyRecoveryCandidate(ctx, tx, candidate, intake.RecordedAt, intake.MaxPending)
				if err != nil {
					return err
				}
				if queued {
					result.Queued++
				} else {
					// A recovery without an active episode must not produce a "recovered"
					// notice for a problem the operator never saw.
					result.Ignored++
				}
			default:
				return fmt.Errorf("%w: undeclared candidate kind %q",
					persistence.ErrInvalidRecord, candidate.Kind)
			}
		}
		return nil
	})
	if err != nil {
		return persistence.NotificationIntakeResult{}, err
	}
	return result, nil
}

// DueNotifications returns pending rows whose next attempt is due.
func (n *notificationRepo) DueNotifications(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Notification, error) {
	if now.IsZero() {
		return nil, fmt.Errorf("%w: delivery instant is required", persistence.ErrInvalidRecord)
	}
	limit = clampNotificationLimit(limit, defaultDueLimit, maxDueLimit)

	rows, err := n.r.read().QueryContext(ctx, `
SELECT id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id,
       locale, title, message, state, attempts, next_attempt_at, created_at, updated_at,
       delivered_at, last_error_code, last_error, terminal_reason
  FROM notifications
 WHERE state = ? AND next_attempt_at <= ?
 ORDER BY next_attempt_at ASC, created_at ASC, id ASC
 LIMIT ?`, string(domain.NotificationPending), formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("read due notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Notification, 0, limit)
	for rows.Next() {
		item, err := scanNotification(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate due notifications: %w", err)
	}
	return items, nil
}

// RecordAttempt appends one attempt and applies the state transition it implies.
func (n *notificationRepo) RecordAttempt(ctx context.Context, update persistence.NotificationAttemptUpdate) (bool, error) {
	attempt := update.Attempt
	if err := attempt.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if !update.NewState.IsKnown() {
		return false, fmt.Errorf("%w: undeclared notification state %q",
			persistence.ErrInvalidRecord, update.NewState)
	}
	switch update.NewState {
	case domain.NotificationPending:
		if update.NextAttemptAt == nil {
			return false, fmt.Errorf("%w: a pending retry requires the next attempt instant",
				persistence.ErrInvalidRecord)
		}
		if update.TerminalReason != "" {
			return false, fmt.Errorf("%w: a pending retry cannot carry a terminal reason",
				persistence.ErrInvalidRecord)
		}
	case domain.NotificationDelivered:
		if update.NextAttemptAt != nil {
			return false, fmt.Errorf("%w: a delivered notification has no next attempt",
				persistence.ErrInvalidRecord)
		}
		if update.TerminalReason != "" {
			return false, fmt.Errorf("%w: a delivered notification cannot carry a terminal reason",
				persistence.ErrInvalidRecord)
		}
	case domain.NotificationFailed, domain.NotificationExpired:
		if update.NextAttemptAt != nil {
			return false, fmt.Errorf("%w: a terminal notification has no next attempt",
				persistence.ErrInvalidRecord)
		}
		if update.TerminalReason == "" {
			return false, fmt.Errorf("%w: a terminal notification requires a terminal reason",
				persistence.ErrInvalidRecord)
		}
	default:
		return false, fmt.Errorf("%w: undeclared notification state %q",
			persistence.ErrInvalidRecord, update.NewState)
	}

	var recorded bool
	err := n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		var (
			stateRaw string
			attempts int
		)
		err := tx.QueryRowContext(ctx,
			`SELECT state, attempts FROM notifications WHERE id = ?`,
			attempt.NotificationID).Scan(&stateRaw, &attempts)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return persistence.ErrNotFound
		case err != nil:
			return fmt.Errorf("read notification %s: %w", attempt.NotificationID, err)
		}
		// A completed or already-advanced row is a replayed or concurrent attempt, not a
		// failure. The sender was called once, so the ledger must not invent a second row.
		if stateRaw != string(domain.NotificationPending) || attempts != attempt.Attempt-1 {
			return nil
		}

		if _, err := tx.ExecContext(ctx, `
INSERT INTO notification_attempts (
    notification_id, attempt, attempted_at, outcome, status_code, error_code, latency_ms
) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			attempt.NotificationID, attempt.Attempt, formatTime(attempt.AttemptedAt),
			string(attempt.Outcome), attempt.StatusCode, attempt.ErrorCode,
			attempt.LatencyMS); err != nil {
			return fmt.Errorf("record notification attempt %s:%d: %w",
				attempt.NotificationID, attempt.Attempt, err)
		}

		var nextAttempt any
		if update.NextAttemptAt != nil {
			nextAttempt = formatTime(*update.NextAttemptAt)
		}
		var deliveredAt any
		if update.NewState == domain.NotificationDelivered {
			deliveredAt = formatTime(attempt.AttemptedAt)
		}
		result, err := tx.ExecContext(ctx, `
UPDATE notifications
   SET state = ?, attempts = ?, next_attempt_at = ?, delivered_at = ?,
       last_error_code = ?, last_error = ?, terminal_reason = ?, updated_at = ?
 WHERE id = ? AND state = ? AND attempts = ?`,
			string(update.NewState), attempt.Attempt, nextAttempt, deliveredAt,
			attempt.ErrorCode, update.LastError, update.TerminalReason,
			formatTime(attempt.AttemptedAt), attempt.NotificationID,
			string(domain.NotificationPending), attempt.Attempt-1)
		if err != nil {
			return fmt.Errorf("advance notification %s: %w", attempt.NotificationID, err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count notification update %s: %w", attempt.NotificationID, err)
		}
		if affected == 0 {
			return fmt.Errorf("%w: notification %s changed during its attempt",
				persistence.ErrConflict, attempt.NotificationID)
		}
		recorded = true
		return nil
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// ExpirePending marks overdue pending notifications as expired.
func (n *notificationRepo) ExpirePending(ctx context.Context, now domain.Timestamp, createdBefore domain.Timestamp) (int, error) {
	if now.IsZero() || createdBefore.IsZero() {
		return 0, fmt.Errorf("%w: expiry instants are required", persistence.ErrInvalidRecord)
	}
	var expired int
	err := n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE notifications
   SET state = ?, terminal_reason = ?, next_attempt_at = NULL, updated_at = ?
 WHERE state = ? AND created_at < ?`,
			string(domain.NotificationExpired), domain.NotificationReasonTTLExpired,
			formatTime(now), string(domain.NotificationPending), formatTime(createdBefore))
		if err != nil {
			return fmt.Errorf("expire pending notifications: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count expired notifications: %w", err)
		}
		expired = int(affected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return expired, nil
}

// PruneSeenEvents removes observation markers older than the cutoff.
func (n *notificationRepo) PruneSeenEvents(ctx context.Context, olderThan domain.Timestamp) (int, error) {
	if olderThan.IsZero() {
		return 0, fmt.Errorf("%w: retention boundary is required", persistence.ErrInvalidRecord)
	}
	var pruned int
	err := n.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`DELETE FROM notification_events WHERE seen_at < ?`, formatTime(olderThan))
		if err != nil {
			return fmt.Errorf("prune observed events: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("count pruned observations: %w", err)
		}
		pruned = int(affected)
		return nil
	})
	if err != nil {
		return 0, err
	}
	return pruned, nil
}

// ListNotifications returns one keyset page of notifications.
func (n *notificationRepo) ListNotifications(ctx context.Context, filter domain.NotificationFilter, page persistence.Page) (persistence.NotificationPage, error) {
	if err := validateNotificationFilter(filter); err != nil {
		return persistence.NotificationPage{}, err
	}
	limit := clampLimit(page.Limit)
	cursorKey, err := decodeCursor(page.Cursor)
	if err != nil {
		return persistence.NotificationPage{}, err
	}
	comparison, order := orderDirection(page.Descending)

	query := strings.Builder{}
	query.WriteString(`
SELECT id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id,
       locale, title, message, state, attempts, next_attempt_at, created_at, updated_at,
       delivered_at, last_error_code, last_error, terminal_reason
  FROM notifications
 WHERE 1 = 1`)
	args := make([]any, 0, 8)
	if len(filter.States) > 0 {
		query.WriteString(" AND state IN (")
		for index, state := range filter.States {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(state))
		}
		query.WriteString(")")
	}
	if len(filter.Kinds) > 0 {
		query.WriteString(" AND kind IN (")
		for index, kind := range filter.Kinds {
			if index > 0 {
				query.WriteString(", ")
			}
			query.WriteString("?")
			args = append(args, string(kind))
		}
		query.WriteString(")")
	}
	if filter.NodeID != nil {
		query.WriteString(" AND node_id = ?")
		args = append(args, *filter.NodeID)
	}
	if cursorKey != "" {
		createdAt, id, ok := strings.Cut(cursorKey, "\x00")
		if !ok {
			return persistence.NotificationPage{}, persistence.ErrEmptyPage
		}
		fmt.Fprintf(&query, " AND (created_at %s ? OR (created_at = ? AND id %s ?))",
			comparison, comparison)
		args = append(args, createdAt, createdAt, id)
	}
	fmt.Fprintf(&query, " ORDER BY created_at %s, id %s LIMIT ?", order, order)
	args = append(args, limit+1)

	rows, err := n.r.read().QueryContext(ctx, query.String(), args...)
	if err != nil {
		return persistence.NotificationPage{}, fmt.Errorf("list notifications: %w", err)
	}
	defer func() { _ = rows.Close() }()

	items := make([]domain.Notification, 0, limit)
	for rows.Next() {
		item, err := scanNotification(rows)
		if err != nil {
			return persistence.NotificationPage{}, err
		}
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return persistence.NotificationPage{}, fmt.Errorf("iterate notifications: %w", err)
	}

	result := persistence.NotificationPage{}
	if len(items) > limit {
		items = items[:limit]
		result.HasMore = true
		last := items[len(items)-1]
		result.NextCursor = encodeCursor(formatTime(last.CreatedAt) + "\x00" + last.ID)
	}
	result.Items = items
	return result, nil
}

// Status reports queue health.
func (n *notificationRepo) Status(ctx context.Context) (domain.NotificationStatus, error) {
	var status domain.NotificationStatus
	rows, err := n.r.read().QueryContext(ctx,
		`SELECT state, COUNT(*) FROM notifications GROUP BY state`)
	if err != nil {
		return domain.NotificationStatus{}, fmt.Errorf("count notifications: %w", err)
	}
	for rows.Next() {
		var (
			stateRaw string
			count    int64
		)
		if err := rows.Scan(&stateRaw, &count); err != nil {
			_ = rows.Close()
			return domain.NotificationStatus{}, fmt.Errorf("scan notification count: %w", err)
		}
		switch domain.NotificationState(stateRaw) {
		case domain.NotificationPending:
			status.Pending = count
		case domain.NotificationDelivered:
			status.Delivered = count
		case domain.NotificationFailed:
			status.Failed = count
		case domain.NotificationExpired:
			status.Expired = count
		default:
			_ = rows.Close()
			return domain.NotificationStatus{}, fmt.Errorf("%w: undeclared notification state %q",
				persistence.ErrCorrupt, stateRaw)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return domain.NotificationStatus{}, fmt.Errorf("iterate notification counts: %w", err)
	}
	if err := rows.Close(); err != nil {
		return domain.NotificationStatus{}, fmt.Errorf("close notification counts: %w", err)
	}

	var oldest sql.NullString
	if err := n.r.read().QueryRowContext(ctx,
		`SELECT MIN(created_at) FROM notifications WHERE state = ?`,
		string(domain.NotificationPending)).Scan(&oldest); err != nil {
		return domain.NotificationStatus{}, fmt.Errorf("read oldest pending notification: %w", err)
	}
	oldestPending, err := parseTimePtr(oldest)
	if err != nil {
		return domain.NotificationStatus{}, err
	}
	status.OldestPending = oldestPending

	var lastFailure sql.NullString
	if err := n.r.read().QueryRowContext(ctx, `
SELECT MAX(attempted_at) FROM notification_attempts
 WHERE outcome IN (?, ?)`,
		string(domain.NotificationAttemptRetryableFailure),
		string(domain.NotificationAttemptPermanentFailure)).Scan(&lastFailure); err != nil {
		return domain.NotificationStatus{}, fmt.Errorf("read last notification failure: %w", err)
	}
	lastFailureAt, err := parseTimePtr(lastFailure)
	if err != nil {
		return domain.NotificationStatus{}, err
	}
	status.LastFailureAt = lastFailureAt
	return status, nil
}

// ListAttempts returns the append-only attempt ledger of one notification.
func (n *notificationRepo) ListAttempts(ctx context.Context, notificationID string) ([]domain.NotificationAttempt, error) {
	if notificationID == "" {
		return nil, fmt.Errorf("%w: notification id is required", persistence.ErrInvalidRecord)
	}
	rows, err := n.r.read().QueryContext(ctx, `
SELECT notification_id, attempt, attempted_at, outcome, status_code, error_code, latency_ms
  FROM notification_attempts
 WHERE notification_id = ?
 ORDER BY attempt ASC`, notificationID)
	if err != nil {
		return nil, fmt.Errorf("read notification attempts: %w", err)
	}
	defer func() { _ = rows.Close() }()

	attempts := make([]domain.NotificationAttempt, 0, 4)
	for rows.Next() {
		var (
			attempt     domain.NotificationAttempt
			attemptedAt string
			outcomeRaw  string
		)
		if err := rows.Scan(&attempt.NotificationID, &attempt.Attempt, &attemptedAt,
			&outcomeRaw, &attempt.StatusCode, &attempt.ErrorCode, &attempt.LatencyMS); err != nil {
			return nil, fmt.Errorf("scan notification attempt: %w", err)
		}
		attempt.Outcome = domain.NotificationAttemptOutcome(outcomeRaw)
		if !attempt.Outcome.IsKnown() {
			return nil, fmt.Errorf("%w: undeclared attempt outcome %q", persistence.ErrCorrupt, outcomeRaw)
		}
		parsed, err := parseTime(attemptedAt)
		if err != nil {
			return nil, err
		}
		attempt.AttemptedAt = parsed
		attempts = append(attempts, attempt)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate notification attempts: %w", err)
	}
	return attempts, nil
}

// markEventObserved records the observation marker for one event.
func markEventObserved(ctx context.Context, tx dbTX, observed *persistence.ObservedEvent, seenAt domain.Timestamp) (bool, error) {
	if observed.Event.ID == "" {
		return false, fmt.Errorf("%w: observed event id is required", persistence.ErrInvalidRecord)
	}
	if observed.ReceivedAt.IsZero() {
		return false, fmt.Errorf("%w: observed event receive instant is required", persistence.ErrInvalidRecord)
	}
	result, err := tx.ExecContext(ctx, `
INSERT INTO notification_events (event_id, received_at, seen_at)
VALUES (?, ?, ?)
ON CONFLICT (event_id) DO NOTHING`,
		observed.Event.ID, formatTime(observed.ReceivedAt), formatTime(seenAt))
	if err != nil {
		return false, fmt.Errorf("mark event observed: %w", err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count observed event: %w", err)
	}
	return affected > 0, nil
}

// applyAlertCandidate opens, extends or reopens the episode for one alert event.
func applyAlertCandidate(ctx context.Context, tx dbTX, candidate *domain.NotificationCandidate, now domain.Timestamp, maxPending int) (queued, suppressed bool, err error) {
	var (
		stateRaw string
		severity string
	)
	err = tx.QueryRowContext(ctx, `
SELECT state, severity FROM notification_alerts WHERE dedup_key = ?`,
		candidate.DedupKey).Scan(&stateRaw, &severity)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if err := insertAlertEpisode(ctx, tx, candidate, now); err != nil {
			return false, false, err
		}
		if err := enqueueNotification(ctx, tx, candidate, now, maxPending); err != nil {
			return false, false, err
		}
		return true, false, nil
	case err != nil:
		return false, false, fmt.Errorf("read alert episode %s: %w", candidate.DedupKey, err)
	}

	state := domain.NotificationAlertState(stateRaw)
	if !state.IsKnown() {
		return false, false, fmt.Errorf("%w: undeclared alert state %q", persistence.ErrCorrupt, stateRaw)
	}
	storedSeverity, err := contract.ParseSeverity(severity)
	if err != nil {
		return false, false, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	merged := domain.MaxSeverity(storedSeverity, candidate.Severity)

	switch state {
	case domain.NotificationAlertActive:
		if _, err := tx.ExecContext(ctx, `
UPDATE notification_alerts
   SET last_event_id = ?, last_seen_at = ?, severity = ?, occurrence_count = occurrence_count + 1
 WHERE dedup_key = ?`,
			candidate.EventID, formatTime(now), string(merged), candidate.DedupKey); err != nil {
			return false, false, fmt.Errorf("aggregate alert episode %s: %w", candidate.DedupKey, err)
		}
		live, err := liveEpisodeNotification(ctx, tx, candidate.DedupKey)
		if err != nil {
			return false, false, err
		}
		if live {
			return false, true, nil
		}
		// Every earlier message for this episode is failed or expired. A repeat is the
		// operator's next signal about a problem that still exists, so it re-queues instead of
		// being aggregated into a delivery nobody received.
		if err := enqueueNotification(ctx, tx, candidate, now, maxPending); err != nil {
			return false, false, err
		}
		return true, false, nil
	case domain.NotificationAlertRecovered:
		if _, err := tx.ExecContext(ctx, `
UPDATE notification_alerts
   SET state = ?, severity = ?, first_event_id = ?, last_event_id = ?,
       first_seen_at = ?, last_seen_at = ?, recovered_at = NULL, occurrence_count = 1
 WHERE dedup_key = ?`,
			string(domain.NotificationAlertActive), string(candidate.Severity),
			candidate.EventID, candidate.EventID, formatTime(now), formatTime(now),
			candidate.DedupKey); err != nil {
			return false, false, fmt.Errorf("restart alert episode %s: %w", candidate.DedupKey, err)
		}
		if err := enqueueNotification(ctx, tx, candidate, now, maxPending); err != nil {
			return false, false, err
		}
		return true, false, nil
	default:
		return false, false, fmt.Errorf("%w: undeclared alert state %q", persistence.ErrCorrupt, stateRaw)
	}
}

// insertAlertEpisode stores a new active episode.
func insertAlertEpisode(ctx context.Context, tx dbTX, candidate *domain.NotificationCandidate, now domain.Timestamp) error {
	_, err := tx.ExecContext(ctx, `
INSERT INTO notification_alerts (
    dedup_key, node_id, resource_id, event_type, state, severity,
    first_event_id, last_event_id, first_seen_at, last_seen_at, recovered_at, occurrence_count
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, 1)`,
		candidate.DedupKey, candidate.NodeID, candidate.ResourceID,
		string(candidate.AlertType), string(domain.NotificationAlertActive),
		string(candidate.Severity), candidate.EventID, candidate.EventID,
		formatTime(now), formatTime(now))
	if err != nil {
		return fmt.Errorf("open alert episode %s: %w", candidate.DedupKey, err)
	}
	return nil
}

// liveEpisodeNotification reports whether the episode already has a pending or delivered
// notification. A failed or expired one does not count: a repeat must be able to alert again.
func liveEpisodeNotification(ctx context.Context, tx dbTX, dedupKey string) (bool, error) {
	var count int
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*) FROM notifications
 WHERE dedup_key = ? AND state IN (?, ?)`,
		dedupKey, string(domain.NotificationPending), string(domain.NotificationDelivered)).Scan(&count); err != nil {
		return false, fmt.Errorf("count live notifications for %s: %w", dedupKey, err)
	}
	return count > 0, nil
}

// applyRecoveryCandidate closes an active episode and queues the recovery notice.
func applyRecoveryCandidate(ctx context.Context, tx dbTX, candidate *domain.NotificationCandidate, now domain.Timestamp, maxPending int) (bool, error) {
	var stateRaw string
	err := tx.QueryRowContext(ctx,
		`SELECT state FROM notification_alerts WHERE dedup_key = ?`,
		candidate.DedupKey).Scan(&stateRaw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, fmt.Errorf("read recovery episode %s: %w", candidate.DedupKey, err)
	}
	if domain.NotificationAlertState(stateRaw) != domain.NotificationAlertActive {
		return false, nil
	}

	result, err := tx.ExecContext(ctx, `
UPDATE notification_alerts
   SET state = ?, recovered_at = ?, last_event_id = ?, last_seen_at = ?
 WHERE dedup_key = ? AND state = ?`,
		string(domain.NotificationAlertRecovered), formatTime(now),
		candidate.EventID, formatTime(now), candidate.DedupKey,
		string(domain.NotificationAlertActive))
	if err != nil {
		return false, fmt.Errorf("close alert episode %s: %w", candidate.DedupKey, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("count closed episode %s: %w", candidate.DedupKey, err)
	}
	if affected == 0 {
		// A concurrent pass closed the episode first; the recovery was already announced.
		return false, nil
	}
	if err := enqueueNotification(ctx, tx, candidate, now, maxPending); err != nil {
		return false, err
	}
	return true, nil
}

// enqueueNotification inserts one queue row, expiring the oldest pending row when the queue is at
// its bound.
//
// Expiring the oldest row rather than rejecting the new one keeps a fresh, actionable alert
// deliverable during a long outage while making the drop visible as an expired row. The alert
// episode stays active, so repeats continue to be aggregated instead of becoming a burst of new
// messages.
func enqueueNotification(ctx context.Context, tx dbTX, candidate *domain.NotificationCandidate, now domain.Timestamp, maxPending int) error {
	pending := 0
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notifications WHERE state = ?`,
		string(domain.NotificationPending)).Scan(&pending); err != nil {
		return fmt.Errorf("count pending notifications: %w", err)
	}
	for pending >= maxPending {
		var oldestID string
		err := tx.QueryRowContext(ctx, `
SELECT id FROM notifications
 WHERE state = ?
 ORDER BY created_at ASC, id ASC
 LIMIT 1`, string(domain.NotificationPending)).Scan(&oldestID)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			pending = 0
		case err != nil:
			return fmt.Errorf("read oldest pending notification: %w", err)
		default:
			if _, err := tx.ExecContext(ctx, `
UPDATE notifications
   SET state = ?, terminal_reason = ?, next_attempt_at = NULL, updated_at = ?
 WHERE id = ? AND state = ?`,
				string(domain.NotificationExpired), domain.NotificationReasonQueueFull,
				formatTime(now), oldestID, string(domain.NotificationPending)); err != nil {
				return fmt.Errorf("expire oldest pending notification %s: %w", oldestID, err)
			}
			pending--
		}
	}

	_, err := tx.ExecContext(ctx, `
INSERT INTO notifications (
    id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id,
    locale, title, message, state, attempts, next_attempt_at, created_at, updated_at,
    delivered_at, last_error_code, last_error, terminal_reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, NULL, '', '', '')`,
		candidate.NotificationID, candidate.DedupKey, string(candidate.Kind), candidate.NodeID,
		candidate.ResourceID, string(candidate.EventType), string(candidate.Severity),
		candidate.EventID, candidate.Locale, candidate.Title, candidate.Message,
		string(domain.NotificationPending), formatTime(now), formatTime(now), formatTime(now))
	if err != nil {
		return fmt.Errorf("queue notification %s: %w", candidate.NotificationID, err)
	}
	return nil
}

// scanNotification reads one queue row and validates its stored enums.
func scanNotification(row interface{ Scan(dest ...any) error }) (domain.Notification, error) {
	var (
		item           domain.Notification
		kindRaw        string
		eventTypeRaw   string
		severityRaw    string
		stateRaw       string
		nextAttemptAt  sql.NullString
		createdAt      string
		updatedAt      string
		deliveredAt    sql.NullString
		terminalReason string
		lastErrorCode  string
		lastError      string
		attempts       int
	)
	if err := row.Scan(&item.ID, &item.DedupKey, &kindRaw, &item.NodeID, &item.ResourceID,
		&eventTypeRaw, &severityRaw, &item.EventID, &item.Locale, &item.Title, &item.Message,
		&stateRaw, &attempts, &nextAttemptAt, &createdAt, &updatedAt, &deliveredAt,
		&lastErrorCode, &lastError, &terminalReason); err != nil {
		return domain.Notification{}, fmt.Errorf("scan notification: %w", err)
	}

	item.Kind = domain.NotificationKind(kindRaw)
	if !item.Kind.IsKnown() {
		return domain.Notification{}, fmt.Errorf("%w: undeclared notification kind %q",
			persistence.ErrCorrupt, kindRaw)
	}
	parsedType, err := contract.ParseEventType(eventTypeRaw)
	if err != nil {
		return domain.Notification{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	item.EventType = parsedType
	parsedSeverity, err := contract.ParseSeverity(severityRaw)
	if err != nil {
		return domain.Notification{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	item.Severity = parsedSeverity
	item.State = domain.NotificationState(stateRaw)
	if !item.State.IsKnown() {
		return domain.Notification{}, fmt.Errorf("%w: undeclared notification state %q",
			persistence.ErrCorrupt, stateRaw)
	}
	item.Attempts = attempts
	item.LastErrorCode = lastErrorCode
	item.LastError = lastError
	item.TerminalReason = terminalReason
	if item.CreatedAt, err = parseTime(createdAt); err != nil {
		return domain.Notification{}, err
	}
	if item.UpdatedAt, err = parseTime(updatedAt); err != nil {
		return domain.Notification{}, err
	}
	if item.NextAttemptAt, err = parseTimePtr(nextAttemptAt); err != nil {
		return domain.Notification{}, err
	}
	if item.DeliveredAt, err = parseTimePtr(deliveredAt); err != nil {
		return domain.Notification{}, err
	}
	if item.State == domain.NotificationPending && item.NextAttemptAt == nil {
		return domain.Notification{}, fmt.Errorf("%w: pending notification %s has no next attempt",
			persistence.ErrCorrupt, item.ID)
	}
	if item.State == domain.NotificationDelivered && item.DeliveredAt == nil {
		return domain.Notification{}, fmt.Errorf("%w: delivered notification %s has no delivery instant",
			persistence.ErrCorrupt, item.ID)
	}
	return item, nil
}

// validateNotificationFilter rejects undeclared filter values before they reach SQL.
func validateNotificationFilter(filter domain.NotificationFilter) error {
	for _, state := range filter.States {
		if !state.IsKnown() {
			return fmt.Errorf("%w: undeclared notification state %q", persistence.ErrInvalidRecord, state)
		}
	}
	for _, kind := range filter.Kinds {
		if !kind.IsKnown() {
			return fmt.Errorf("%w: undeclared notification kind %q", persistence.ErrInvalidRecord, kind)
		}
	}
	return nil
}

// clampNotificationLimit applies a bounded page size to an internal query.
func clampNotificationLimit(limit int, fallback int, maximum int) int {
	switch {
	case limit <= 0:
		return fallback
	case limit > maximum:
		return maximum
	default:
		return limit
	}
}
