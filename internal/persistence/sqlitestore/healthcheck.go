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

// healthcheckRepo implements the Healthchecks.io binding and check-in queue (Issue #27).
//
// The queue is deliberately downstream of the Task Engine: enqueue is a local insert performed
// after the task transaction commits, and delivery is a separate bounded pass. An external
// outage therefore has no path back into a task's state.
type healthcheckRepo struct {
	r *repos
}

var _ persistence.HealthcheckRepository = (*healthcheckRepo)(nil)

// Bounds for the list queries. The service applies its own policy on top.
const (
	defaultHealthcheckBindingLimit = 100
	maxHealthcheckBindingLimit     = 200
	defaultHealthcheckPingLimit    = 50
	maxHealthcheckPingLimit        = 500
)

const healthcheckBindingColumns = `
	id, check_uuid, check_name, node_id, task_type, management_mode, state, ping_url,
	period_seconds, grace_seconds, created_at, updated_at, last_ping_at, last_ping_kind,
	last_ping_outcome, last_status_code, last_latency_ms, consecutive_failures,
	last_error_code, last_error`

// healthcheckBindingColumnsQualified is the same list for a query that joins another table with an
// `id` column.
const healthcheckBindingColumnsQualified = `
	b.id, b.check_uuid, b.check_name, b.node_id, b.task_type, b.management_mode, b.state, b.ping_url,
	b.period_seconds, b.grace_seconds, b.created_at, b.updated_at, b.last_ping_at, b.last_ping_kind,
	b.last_ping_outcome, b.last_status_code, b.last_latency_ms, b.consecutive_failures,
	b.last_error_code, b.last_error`

const healthcheckPingColumns = `
	id, dedup_key, binding_id, check_uuid, node_id, task_id, task_type, kind, state,
	attempts, next_attempt_at, created_at, updated_at, delivered_at, status_code,
	latency_ms, last_error_code, last_error, terminal_reason`

// CreateBinding stores one new binding.
func (h *healthcheckRepo) CreateBinding(ctx context.Context, binding domain.HealthcheckBinding) error {
	if err := binding.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return h.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx, `
INSERT INTO healthcheck_bindings (
	id, check_uuid, check_name, node_id, task_type, management_mode, state, ping_url,
	period_seconds, grace_seconds, created_at, updated_at, last_ping_at, last_ping_kind,
	last_ping_outcome, last_status_code, last_latency_ms, consecutive_failures,
	last_error_code, last_error
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			binding.ID, binding.CheckUUID, binding.CheckName, binding.NodeID, binding.TaskType,
			string(binding.Mode), string(binding.State), binding.PingURL,
			binding.PeriodSeconds, binding.GraceSeconds,
			formatTime(binding.CreatedAt), formatTime(binding.UpdatedAt),
			formatTimePtr(binding.LastPingAt), string(binding.LastPingKind),
			string(binding.LastPingOutcome), binding.LastStatusCode, binding.LastLatencyMS,
			binding.ConsecutiveFailures, binding.LastErrorCode, binding.LastError,
		)
		if err != nil {
			return fmt.Errorf("create healthcheck binding: %w", err)
		}
		return nil
	})
}

// UpdateBinding replaces the mutable columns of one binding.
func (h *healthcheckRepo) UpdateBinding(ctx context.Context, binding domain.HealthcheckBinding) error {
	if err := binding.Validate(); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return h.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE healthcheck_bindings
   SET check_name = ?, state = ?, period_seconds = ?, grace_seconds = ?, updated_at = ?,
       last_ping_at = ?, last_ping_kind = ?, last_ping_outcome = ?, last_status_code = ?,
       last_latency_ms = ?, consecutive_failures = ?, last_error_code = ?, last_error = ?
 WHERE id = ?`,
			binding.CheckName, string(binding.State), binding.PeriodSeconds, binding.GraceSeconds,
			formatTime(binding.UpdatedAt), formatTimePtr(binding.LastPingAt),
			string(binding.LastPingKind), string(binding.LastPingOutcome),
			binding.LastStatusCode, binding.LastLatencyMS, binding.ConsecutiveFailures,
			binding.LastErrorCode, binding.LastError, binding.ID,
		)
		if err != nil {
			return fmt.Errorf("update healthcheck binding: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("update healthcheck binding: %w", err)
		}
		if changed == 0 {
			return persistence.ErrNotFound
		}
		return nil
	})
}

// GetBinding returns one binding by local id.
func (h *healthcheckRepo) GetBinding(ctx context.Context, id string) (domain.HealthcheckBinding, error) {
	if id == "" {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: a binding id is required", persistence.ErrInvalidRecord)
	}
	row := h.r.read().QueryRowContext(ctx, `SELECT `+healthcheckBindingColumns+`
  FROM healthcheck_bindings
 WHERE id = ?`, id)
	binding, err := scanHealthcheckBinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.HealthcheckBinding{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.HealthcheckBinding{}, err
	}
	return binding, nil
}

// GetBindingForNodeTask returns the live binding for a node/task type.
func (h *healthcheckRepo) GetBindingForNodeTask(ctx context.Context, nodeID domain.NodeID, taskType string) (domain.HealthcheckBinding, error) {
	if nodeID == "" || taskType == "" {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: node and task type are required", persistence.ErrInvalidRecord)
	}
	row := h.r.read().QueryRowContext(ctx, `SELECT `+healthcheckBindingColumns+`
  FROM healthcheck_bindings
 WHERE node_id = ? AND task_type = ? AND state <> 'unbound'`, nodeID, taskType)
	binding, err := scanHealthcheckBinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.HealthcheckBinding{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.HealthcheckBinding{}, err
	}
	return binding, nil
}

// FindLiveBindingByCheck returns the live binding that already holds a check uuid.
func (h *healthcheckRepo) FindLiveBindingByCheck(ctx context.Context, checkUUID string) (domain.HealthcheckBinding, error) {
	if checkUUID == "" {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: a check uuid is required", persistence.ErrInvalidRecord)
	}
	row := h.r.read().QueryRowContext(ctx, `SELECT `+healthcheckBindingColumns+`
  FROM healthcheck_bindings
 WHERE check_uuid = ? AND state <> 'unbound'`, checkUUID)
	binding, err := scanHealthcheckBinding(row)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.HealthcheckBinding{}, persistence.ErrNotFound
	}
	if err != nil {
		return domain.HealthcheckBinding{}, err
	}
	return binding, nil
}

// ListBindings returns bounded bindings matching the filter.
func (h *healthcheckRepo) ListBindings(ctx context.Context, filter domain.HealthcheckBindingFilter, limit int) ([]domain.HealthcheckBinding, error) {
	limit = clampHealthcheckLimit(limit, defaultHealthcheckBindingLimit, maxHealthcheckBindingLimit)

	var (
		conditions []string
		args       []any
	)
	if filter.NodeID != nil {
		conditions = append(conditions, "node_id = ?")
		args = append(args, *filter.NodeID)
	}
	if len(filter.States) > 0 {
		placeholders := make([]string, 0, len(filter.States))
		for _, state := range filter.States {
			if !state.IsKnown() {
				return nil, fmt.Errorf("%w: undeclared binding state %q", persistence.ErrInvalidRecord, state)
			}
			placeholders = append(placeholders, "?")
			args = append(args, string(state))
		}
		conditions = append(conditions, "state IN ("+strings.Join(placeholders, ", ")+")")
	}
	if filter.Scoped && !filter.Unrestricted {
		if len(filter.AllowedNodeIDs) == 0 {
			return []domain.HealthcheckBinding{}, nil
		}
		placeholders := make([]string, 0, len(filter.AllowedNodeIDs))
		for _, nodeID := range filter.AllowedNodeIDs {
			placeholders = append(placeholders, "?")
			args = append(args, nodeID)
		}
		conditions = append(conditions, "node_id IN ("+strings.Join(placeholders, ", ")+")")
	}
	query := `SELECT ` + healthcheckBindingColumns + ` FROM healthcheck_bindings`
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY created_at ASC, id ASC LIMIT ?"
	args = append(args, limit)

	rows, err := h.r.read().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list healthcheck bindings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	bindings := make([]domain.HealthcheckBinding, 0, limit)
	for rows.Next() {
		binding, scanErr := scanHealthcheckBinding(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list healthcheck bindings: %w", err)
	}
	return bindings, nil
}

// ListDisabledNodeBindings returns active bindings whose node stopped.
func (h *healthcheckRepo) ListDisabledNodeBindings(ctx context.Context, limit int) ([]domain.HealthcheckBinding, error) {
	limit = clampHealthcheckLimit(limit, defaultHealthcheckBindingLimit, maxHealthcheckBindingLimit)
	rows, err := h.r.read().QueryContext(ctx, `SELECT `+healthcheckBindingColumnsQualified+`
  FROM healthcheck_bindings b
  JOIN nodes n ON n.id = b.node_id
 WHERE b.state = 'active' AND n.status IN ('disabled', 'retired')
 ORDER BY b.created_at ASC, b.id ASC
 LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list healthcheck bindings for disabled nodes: %w", err)
	}
	defer func() { _ = rows.Close() }()

	bindings := make([]domain.HealthcheckBinding, 0, limit)
	for rows.Next() {
		binding, scanErr := scanHealthcheckBinding(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list healthcheck bindings for disabled nodes: %w", err)
	}
	return bindings, nil
}

// EnqueuePing inserts one pending ping, evicting the oldest pending row when the queue is full.
func (h *healthcheckRepo) EnqueuePing(ctx context.Context, ping domain.HealthcheckPing, maxPending int) (bool, error) {
	if maxPending < 1 {
		return false, fmt.Errorf("%w: pending limit must be positive", persistence.ErrInvalidRecord)
	}
	if ping.State != domain.HealthcheckPingPending {
		return false, fmt.Errorf("%w: a new ping must be pending", persistence.ErrInvalidRecord)
	}
	if err := ping.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	inserted := false
	err := h.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		// A replayed transition must not evict unrelated pending work, so the duplicate check
		// runs before the queue bound is applied.
		var existing int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM healthcheck_pings WHERE dedup_key = ?`, ping.DedupKey).Scan(&existing); err != nil {
			return fmt.Errorf("read healthcheck ping dedup key: %w", err)
		}
		if existing > 0 {
			return nil
		}
		var pending int
		if err := tx.QueryRowContext(ctx,
			`SELECT count(*) FROM healthcheck_pings WHERE state = 'pending'`).Scan(&pending); err != nil {
			return fmt.Errorf("count pending healthcheck pings: %w", err)
		}
		if pending >= maxPending {
			if _, err := tx.ExecContext(ctx, `
UPDATE healthcheck_pings
   SET state = 'expired', terminal_reason = 'queue_full', next_attempt_at = NULL, updated_at = ?
 WHERE id = (
	SELECT id FROM healthcheck_pings
	 WHERE state = 'pending'
	 ORDER BY created_at ASC, id ASC
	 LIMIT 1
 )`, formatTime(ping.CreatedAt)); err != nil {
				return fmt.Errorf("evict oldest pending healthcheck ping: %w", err)
			}
		}
		result, err := tx.ExecContext(ctx, `
INSERT INTO healthcheck_pings (
	id, dedup_key, binding_id, check_uuid, node_id, task_id, task_type, kind, state,
	attempts, next_attempt_at, created_at, updated_at, delivered_at, status_code,
	latency_ms, last_error_code, last_error, terminal_reason
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)
ON CONFLICT (dedup_key) DO NOTHING`,
			ping.ID, ping.DedupKey, ping.BindingID, ping.CheckUUID, ping.NodeID, ping.TaskID,
			ping.TaskType, string(ping.Kind), string(ping.State), ping.Attempts,
			formatTimePtr(ping.NextAttemptAt), formatTime(ping.CreatedAt), formatTime(ping.UpdatedAt),
			ping.StatusCode, ping.LatencyMS, ping.LastErrorCode, ping.LastError, ping.TerminalReason,
		)
		if err != nil {
			return fmt.Errorf("enqueue healthcheck ping: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("enqueue healthcheck ping: %w", err)
		}
		inserted = changed > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return inserted, nil
}

// DuePings leaves disabled nodes to reconciliation, even when a remote pause failed.
// Filter before LIMIT so these rows cannot block deliveries to other nodes.
func (h *healthcheckRepo) DuePings(ctx context.Context, now domain.Timestamp, limit int) ([]domain.HealthcheckPing, error) {
	if now.IsZero() {
		return nil, fmt.Errorf("%w: a delivery instant is required", persistence.ErrInvalidRecord)
	}
	limit = clampHealthcheckLimit(limit, defaultHealthcheckPingLimit, maxHealthcheckPingLimit)
	rows, err := h.r.read().QueryContext(ctx, `SELECT `+healthcheckPingColumns+`
  FROM healthcheck_pings
 WHERE state = 'pending' AND next_attempt_at <= ?
   AND EXISTS (SELECT 1 FROM nodes n WHERE n.id = healthcheck_pings.node_id AND n.status NOT IN ('disabled', 'retired'))
 ORDER BY next_attempt_at ASC, id ASC
 LIMIT ?`, formatTime(now), limit)
	if err != nil {
		return nil, fmt.Errorf("read due healthcheck pings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	pings := make([]domain.HealthcheckPing, 0, limit)
	for rows.Next() {
		ping, scanErr := scanHealthcheckPing(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		pings = append(pings, ping)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read due healthcheck pings: %w", err)
	}
	return pings, nil
}

// RecordPingAttempt records one attempt and moves the row to the decided state.
func (h *healthcheckRepo) RecordPingAttempt(ctx context.Context, update persistence.HealthcheckPingUpdate) (bool, error) {
	if err := update.Ping.Validate(); err != nil {
		return false, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	recorded := false
	err := h.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE healthcheck_pings
   SET attempts = ?, state = ?, next_attempt_at = ?, updated_at = ?, delivered_at = ?,
       status_code = ?, latency_ms = ?, last_error_code = ?, last_error = ?, terminal_reason = ?
 WHERE id = ? AND state = 'pending' AND attempts = ?`,
			update.Ping.Attempts, string(update.Ping.State), formatTimePtr(update.Ping.NextAttemptAt),
			formatTime(update.Ping.UpdatedAt), formatTimePtr(update.Ping.DeliveredAt),
			update.Ping.StatusCode, update.Ping.LatencyMS, update.Ping.LastErrorCode,
			update.Ping.LastError, update.Ping.TerminalReason, update.Ping.ID,
			update.ExpectedAttempts,
		)
		if err != nil {
			return fmt.Errorf("record healthcheck ping attempt: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("record healthcheck ping attempt: %w", err)
		}
		recorded = changed > 0
		return nil
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}

// ExpirePendingPings expires pings older than the TTL.
func (h *healthcheckRepo) ExpirePendingPings(ctx context.Context, now domain.Timestamp, createdBefore domain.Timestamp) (int, error) {
	if now.IsZero() || createdBefore.IsZero() {
		return 0, fmt.Errorf("%w: expiry instants are required", persistence.ErrInvalidRecord)
	}
	expired := 0
	err := h.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE healthcheck_pings
   SET state = 'expired', terminal_reason = 'ttl_expired', next_attempt_at = NULL, updated_at = ?
 WHERE state = 'pending' AND created_at < ?`, formatTime(now), formatTime(createdBefore))
		if err != nil {
			return fmt.Errorf("expire pending healthcheck pings: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("expire pending healthcheck pings: %w", err)
		}
		expired = int(changed)
		return nil
	})
	return expired, err
}

// ExpirePingsForBinding cancels pending pings of one binding.
func (h *healthcheckRepo) ExpirePingsForBinding(ctx context.Context, bindingID string, now domain.Timestamp, reason string) (int, error) {
	if bindingID == "" || now.IsZero() {
		return 0, fmt.Errorf("%w: binding and instant are required", persistence.ErrInvalidRecord)
	}
	switch reason {
	case domain.HealthcheckReasonBindingUnbound, domain.HealthcheckReasonBindingPaused:
	default:
		return 0, fmt.Errorf("%w: undeclared expiry reason %q", persistence.ErrInvalidRecord, reason)
	}
	expired := 0
	err := h.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, `
UPDATE healthcheck_pings
   SET state = 'expired', terminal_reason = ?, next_attempt_at = NULL, updated_at = ?
 WHERE binding_id = ? AND state = 'pending'`, reason, formatTime(now), bindingID)
		if err != nil {
			return fmt.Errorf("cancel pending healthcheck pings: %w", err)
		}
		changed, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("cancel pending healthcheck pings: %w", err)
		}
		expired = int(changed)
		return nil
	})
	return expired, err
}

// ListPings returns bounded pings matching the filter, newest first.
func (h *healthcheckRepo) ListPings(ctx context.Context, filter domain.HealthcheckPingFilter, limit int) ([]domain.HealthcheckPing, error) {
	limit = clampHealthcheckLimit(limit, defaultHealthcheckPingLimit, maxHealthcheckPingLimit)
	var (
		conditions []string
		args       []any
	)
	if filter.BindingID != nil {
		conditions = append(conditions, "binding_id = ?")
		args = append(args, *filter.BindingID)
	}
	if filter.NodeID != nil {
		conditions = append(conditions, "node_id = ?")
		args = append(args, *filter.NodeID)
	}
	if len(filter.States) > 0 {
		placeholders := make([]string, 0, len(filter.States))
		for _, state := range filter.States {
			if !state.IsKnown() {
				return nil, fmt.Errorf("%w: undeclared ping state %q", persistence.ErrInvalidRecord, state)
			}
			placeholders = append(placeholders, "?")
			args = append(args, string(state))
		}
		conditions = append(conditions, "state IN ("+strings.Join(placeholders, ", ")+")")
	}
	query := `SELECT ` + healthcheckPingColumns + ` FROM healthcheck_pings`
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY created_at DESC, id DESC LIMIT ?"
	args = append(args, limit)

	rows, err := h.r.read().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list healthcheck pings: %w", err)
	}
	defer func() { _ = rows.Close() }()

	pings := make([]domain.HealthcheckPing, 0, limit)
	for rows.Next() {
		ping, scanErr := scanHealthcheckPing(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		pings = append(pings, ping)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list healthcheck pings: %w", err)
	}
	return pings, nil
}

// Status reports integration health without exposing a check uuid or a ping URL.
func (h *healthcheckRepo) Status(ctx context.Context, failureThreshold int) (domain.HealthcheckStatus, error) {
	if failureThreshold < 1 {
		return domain.HealthcheckStatus{}, fmt.Errorf("%w: failure threshold must be positive", persistence.ErrInvalidRecord)
	}
	var (
		status          domain.HealthcheckStatus
		oldestPending   sql.NullString
		lastDeliveredAt sql.NullString
		lastFailureAt   sql.NullString
	)
	err := h.r.read().QueryRowContext(ctx, `
SELECT
	(SELECT count(*) FROM healthcheck_bindings WHERE management_mode = 'managed'),
	(SELECT count(*) FROM healthcheck_bindings WHERE management_mode = 'linked'),
	(SELECT count(*) FROM healthcheck_bindings WHERE state = 'active'),
	(SELECT count(*) FROM healthcheck_bindings WHERE state = 'paused'),
	(SELECT count(*) FROM healthcheck_bindings WHERE state = 'unbound'),
	(SELECT count(*) FROM healthcheck_pings WHERE state = 'pending'),
	(SELECT count(*) FROM healthcheck_pings WHERE state = 'delivered'),
	(SELECT count(*) FROM healthcheck_pings WHERE state = 'failed'),
	(SELECT count(*) FROM healthcheck_pings WHERE state = 'expired'),
	(SELECT count(*) FROM healthcheck_bindings WHERE state = 'active' AND consecutive_failures >= ?),
	(SELECT min(created_at) FROM healthcheck_pings WHERE state = 'pending'),
	(SELECT max(delivered_at) FROM healthcheck_pings WHERE state = 'delivered'),
	(SELECT max(updated_at) FROM healthcheck_pings WHERE state IN ('failed', 'expired'))`,
		failureThreshold).Scan(
		&status.ManagedBindings, &status.LinkedBindings, &status.ActiveBindings,
		&status.PausedBindings, &status.UnboundBindings, &status.PendingPings,
		&status.DeliveredPings, &status.FailedPings, &status.ExpiredPings,
		&status.AlertingBindings, &oldestPending, &lastDeliveredAt, &lastFailureAt,
	)
	if err != nil {
		return domain.HealthcheckStatus{}, fmt.Errorf("read healthcheck status: %w", err)
	}
	if status.OldestPending, err = parseOptionalHealthcheckTime(oldestPending); err != nil {
		return domain.HealthcheckStatus{}, err
	}
	if status.LastDeliveredAt, err = parseOptionalHealthcheckTime(lastDeliveredAt); err != nil {
		return domain.HealthcheckStatus{}, err
	}
	if status.LastFailureAt, err = parseOptionalHealthcheckTime(lastFailureAt); err != nil {
		return domain.HealthcheckStatus{}, err
	}
	return status, nil
}

// scanHealthcheckBinding reads one binding row in healthcheckBindingColumns order.
func scanHealthcheckBinding(row interface{ Scan(dest ...any) error }) (domain.HealthcheckBinding, error) {
	var (
		binding         domain.HealthcheckBinding
		mode            string
		state           string
		createdAt       string
		updatedAt       string
		lastPingAt      sql.NullString
		lastPingKind    string
		lastPingOutcome string
	)
	err := row.Scan(
		&binding.ID, &binding.CheckUUID, &binding.CheckName, &binding.NodeID, &binding.TaskType,
		&mode, &state, &binding.PingURL, &binding.PeriodSeconds, &binding.GraceSeconds,
		&createdAt, &updatedAt, &lastPingAt, &lastPingKind, &lastPingOutcome,
		&binding.LastStatusCode, &binding.LastLatencyMS, &binding.ConsecutiveFailures,
		&binding.LastErrorCode, &binding.LastError,
	)
	if err != nil {
		return domain.HealthcheckBinding{}, err
	}
	binding.Mode = domain.HealthcheckManagementMode(mode)
	binding.State = domain.HealthcheckBindingState(state)
	binding.LastPingKind = domain.HealthcheckPingKind(lastPingKind)
	binding.LastPingOutcome = domain.HealthcheckAttemptOutcome(lastPingOutcome)
	if !binding.Mode.IsKnown() || !binding.State.IsKnown() {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: stored healthcheck binding enum is invalid", persistence.ErrCorrupt)
	}
	if binding.LastPingKind != "" && !binding.LastPingKind.IsKnown() {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: stored healthcheck ping kind is invalid", persistence.ErrCorrupt)
	}
	if binding.LastPingOutcome != "" && !binding.LastPingOutcome.IsKnown() {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: stored healthcheck outcome is invalid", persistence.ErrCorrupt)
	}
	parsedCreated, parseErr := parseTime(createdAt)
	if parseErr != nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
	}
	parsedUpdated, parseErr := parseTime(updatedAt)
	if parseErr != nil {
		return domain.HealthcheckBinding{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
	}
	binding.CreatedAt = parsedCreated
	binding.UpdatedAt = parsedUpdated
	if binding.LastPingAt, parseErr = parseOptionalHealthcheckTime(lastPingAt); parseErr != nil {
		return domain.HealthcheckBinding{}, parseErr
	}
	return binding, nil
}

// scanHealthcheckPing reads one ping row in healthcheckPingColumns order.
func scanHealthcheckPing(row interface{ Scan(dest ...any) error }) (domain.HealthcheckPing, error) {
	var (
		ping           domain.HealthcheckPing
		kind           string
		state          string
		nextAttemptAt  sql.NullString
		createdAt      string
		updatedAt      string
		deliveredAt    sql.NullString
		terminalReason string
	)
	err := row.Scan(
		&ping.ID, &ping.DedupKey, &ping.BindingID, &ping.CheckUUID, &ping.NodeID,
		&ping.TaskID, &ping.TaskType, &kind, &state, &ping.Attempts, &nextAttemptAt,
		&createdAt, &updatedAt, &deliveredAt, &ping.StatusCode, &ping.LatencyMS,
		&ping.LastErrorCode, &ping.LastError, &terminalReason,
	)
	if err != nil {
		return domain.HealthcheckPing{}, err
	}
	ping.Kind = domain.HealthcheckPingKind(kind)
	ping.State = domain.HealthcheckPingState(state)
	ping.TerminalReason = terminalReason
	if !ping.Kind.IsKnown() || !ping.State.IsKnown() {
		return domain.HealthcheckPing{}, fmt.Errorf("%w: stored healthcheck ping enum is invalid", persistence.ErrCorrupt)
	}
	parsedCreated, parseErr := parseTime(createdAt)
	if parseErr != nil {
		return domain.HealthcheckPing{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
	}
	parsedUpdated, parseErr := parseTime(updatedAt)
	if parseErr != nil {
		return domain.HealthcheckPing{}, fmt.Errorf("%w: %w", persistence.ErrCorrupt, parseErr)
	}
	ping.CreatedAt = parsedCreated
	ping.UpdatedAt = parsedUpdated
	if ping.NextAttemptAt, parseErr = parseOptionalHealthcheckTime(nextAttemptAt); parseErr != nil {
		return domain.HealthcheckPing{}, parseErr
	}
	if ping.DeliveredAt, parseErr = parseOptionalHealthcheckTime(deliveredAt); parseErr != nil {
		return domain.HealthcheckPing{}, parseErr
	}
	return ping, nil
}

// parseOptionalHealthcheckTime reads a nullable fixed-width timestamp.
func parseOptionalHealthcheckTime(raw sql.NullString) (*domain.Timestamp, error) {
	if !raw.Valid || raw.String == "" {
		return nil, nil
	}
	parsed, err := parseTime(raw.String)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, err)
	}
	return &parsed, nil
}

// clampHealthcheckLimit applies the repository bound.
func clampHealthcheckLimit(limit, fallback, maximum int) int {
	if limit <= 0 {
		return fallback
	}
	if limit > maximum {
		return maximum
	}
	return limit
}
