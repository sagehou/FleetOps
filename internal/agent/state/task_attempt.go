package state

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Local task attempt tracking (Issue #20).
//
// The Control Plane is the source of truth for task state, but it cannot tell an Agent whether
// *this* process already applied the side effect before it restarted: the task is handed back to
// the same identity with the same attempt number. The Agent's local database is the only place
// that knows. A row is written before execution starts and after a result is accepted, so a
// restart can report `unknown` instead of running the operation a second time.
//
// The row is advisory to the Control Plane and authoritative only for this Agent's own restart
// behaviour. A stale or inconsistent row makes the loop conservative (do not execute), never
// optimistic.

// Local attempt states. They are local vocabulary, not the contract's task statuses.
const (
	// TaskAttemptClaimed means the lease was claimed but the executor has not been called.
	TaskAttemptClaimed = "claimed"
	// TaskAttemptRunning means the executor was called. The side effect may have started.
	TaskAttemptRunning = "running"
	// TaskAttemptUnknown means an `unknown` result was accepted by the Control Plane.
	TaskAttemptUnknown = "unknown"
	// TaskAttemptReported means a terminal result was accepted by the Control Plane.
	TaskAttemptReported = "reported"
)

// ErrTaskAttemptState reports that a local attempt row is not in the state a write requires.
var ErrTaskAttemptState = errors.New("the local task attempt is not in the required state")

// TaskAttempt is the durable local record of one attempt this Agent was granted.
type TaskAttempt struct {
	TaskID          string
	Attempt         int64
	State           string
	LeaseExpiresAt  time.Time
	StartedAt       *time.Time
	ReportedOutcome string
}

// Started reports whether execution may have begun for this attempt.
//
// `unknown` and `reported` are true because they can only be written after the executor was
// called (or after the loop decided the Control Plane's `running` state means someone started it).
func (a TaskAttempt) Started() bool {
	switch a.State {
	case TaskAttemptRunning, TaskAttemptUnknown, TaskAttemptReported:
		return true
	default:
		return false
	}
}

// Reported reports whether a result for this attempt was already accepted locally.
func (a TaskAttempt) Reported() bool {
	return a.State == TaskAttemptUnknown || a.State == TaskAttemptReported
}

// TaskAttemptClaim is one claim the loop is about to accept.
type TaskAttemptClaim struct {
	TaskID          string
	PlanFingerprint string
	LeaseExpiresAt  time.Time
	ConfigRevision  int64
	Now             time.Time
}

// TaskAttemptStore is the Agent-side durable attempt ledger the task loop depends on.
//
// It is an interface so the loop can be tested with a fake, but production wiring always passes
// *TaskStore bound to the local SQLite database. A nil store makes the loop refuse to start
// rather than claim work it cannot restart safely.
type TaskAttemptStore interface {
	// BeginAttempt returns the attempt to use for this claim. It inserts a new row, keeps the
	// existing row for a replayed claim, or starts a new attempt when the Control Plane granted a
	// new lease to a task the Agent already saw.
	BeginAttempt(ctx context.Context, claim TaskAttemptClaim) (TaskAttempt, error)
	// MarkStarted durably records that the executor is about to be called.
	MarkStarted(ctx context.Context, taskID string, attempt int64, at time.Time) error
	// MarkReported records the accepted outcome for the attempt.
	MarkReported(ctx context.Context, taskID string, attempt int64, outcome string) error
	// ForgetAttempt drops a terminal task's row. It is best effort: a leftover terminal row is
	// harmless because the loop never executes a task whose row says it already started.
	ForgetAttempt(ctx context.Context, taskID string) error
}

// TaskStore implements TaskAttemptStore on the Agent's local database.
type TaskStore struct {
	db *DB
}

// NewTaskStore binds a task attempt store to an open database.
func NewTaskStore(db *DB) *TaskStore {
	return &TaskStore{db: db}
}

var _ TaskAttemptStore = (*TaskStore)(nil)

// BeginAttempt returns the local attempt for a claim, creating or advancing it as needed.
//
// A claim is a replay when the Control Plane returns the same lease: the existing attempt and its
// started state are returned unchanged. A different lease is a new attempt, so the counter is
// advanced and the started marker is cleared; only then may the executor run.
func (s *TaskStore) BeginAttempt(ctx context.Context, claim TaskAttemptClaim) (TaskAttempt, error) {
	if s == nil || s.db == nil {
		return TaskAttempt{}, errors.New("agent task attempt store is not open")
	}
	if claim.TaskID == "" {
		return TaskAttempt{}, fmt.Errorf("%w: task id is required", ErrTaskAttemptState)
	}
	now := claim.Now.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}

	tx, err := s.db.sql.BeginTx(ctx, nil)
	if err != nil {
		return TaskAttempt{}, fmt.Errorf("begin task attempt write: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		attempt    int64
		state      string
		leaseRaw   sql.NullString
		startedRaw sql.NullString
		resultRaw  sql.NullString
	)
	err = tx.QueryRowContext(ctx, `
SELECT attempt, state, lease_expires_at, started_at, result_json
  FROM agent_task
 WHERE task_id = ?`, claim.TaskID).Scan(&attempt, &state, &leaseRaw, &startedRaw, &resultRaw)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		record := TaskAttempt{
			TaskID:         claim.TaskID,
			Attempt:        1,
			State:          TaskAttemptClaimed,
			LeaseExpiresAt: claim.LeaseExpiresAt.UTC(),
		}
		if _, err := tx.ExecContext(ctx, `
INSERT INTO agent_task (
    task_id, plan_fingerprint, state, config_revision,
    claimed_at, updated_at, result_json, attempt, lease_expires_at, started_at
) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?, NULL)`,
			claim.TaskID, claim.PlanFingerprint, TaskAttemptClaimed, claim.ConfigRevision,
			FormatTime(now), FormatTime(now), record.Attempt, nullTime(record.LeaseExpiresAt)); err != nil {
			return TaskAttempt{}, fmt.Errorf("insert task attempt: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return TaskAttempt{}, fmt.Errorf("commit task attempt: %w", err)
		}
		return record, nil
	case err != nil:
		return TaskAttempt{}, fmt.Errorf("read task attempt: %w", err)
	}

	record := TaskAttempt{TaskID: claim.TaskID, Attempt: attempt, State: state}
	if leaseRaw.Valid && leaseRaw.String != "" {
		record.LeaseExpiresAt, err = ParseTime(leaseRaw.String)
		if err != nil {
			return TaskAttempt{}, err
		}
	}
	if startedRaw.Valid && startedRaw.String != "" {
		started, parseErr := ParseTime(startedRaw.String)
		if parseErr != nil {
			return TaskAttempt{}, parseErr
		}
		record.StartedAt = &started
	}
	if resultRaw.Valid && resultRaw.String != "" {
		var outcome string
		if unmarshalErr := json.Unmarshal([]byte(resultRaw.String), &outcome); unmarshalErr == nil {
			record.ReportedOutcome = outcome
		}
	}

	// A claimed row with the same lease is a replay of the claim the Agent already holds. Any
	// other state is returned unchanged: the caller decides not to execute, it never resets a
	// started attempt back to claimed.
	if state == TaskAttemptClaimed && !sameInstant(record.LeaseExpiresAt, claim.LeaseExpiresAt) {
		record.Attempt++
		record.LeaseExpiresAt = claim.LeaseExpiresAt.UTC()
		record.StartedAt = nil
		record.ReportedOutcome = ""
		if _, err := tx.ExecContext(ctx, `
UPDATE agent_task
   SET attempt = ?, state = ?, lease_expires_at = ?, started_at = NULL,
       result_json = NULL, config_revision = ?, claimed_at = ?, updated_at = ?
 WHERE task_id = ?`,
			record.Attempt, TaskAttemptClaimed, nullTime(record.LeaseExpiresAt),
			claim.ConfigRevision, FormatTime(now), FormatTime(now), claim.TaskID); err != nil {
			return TaskAttempt{}, fmt.Errorf("advance task attempt: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return TaskAttempt{}, fmt.Errorf("commit task attempt: %w", err)
	}
	return record, nil
}

// MarkStarted records that the executor is about to run.
//
// It only succeeds from `claimed` for the same attempt. A row that already moved to a newer
// attempt is a hard error: executing anyway is exactly the duplicate side effect this table
// exists to prevent.
func (s *TaskStore) MarkStarted(ctx context.Context, taskID string, attempt int64, at time.Time) error {
	if s == nil || s.db == nil {
		return errors.New("agent task attempt store is not open")
	}
	at = at.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	result, err := s.db.sql.ExecContext(ctx, `
UPDATE agent_task
   SET state = ?, started_at = ?, updated_at = ?
 WHERE task_id = ? AND attempt = ? AND state = ?`,
		TaskAttemptRunning, FormatTime(at), FormatTime(at), taskID, attempt, TaskAttemptClaimed)
	if err != nil {
		return fmt.Errorf("mark task attempt started: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read task attempt update count: %w", err)
	}
	if changed != 1 {
		return fmt.Errorf("%w: task %s attempt %d cannot start", ErrTaskAttemptState, taskID, attempt)
	}
	return nil
}

// MarkReported records the accepted outcome for an attempt.
func (s *TaskStore) MarkReported(ctx context.Context, taskID string, attempt int64, outcome string) error {
	if s == nil || s.db == nil {
		return errors.New("agent task attempt store is not open")
	}
	state := TaskAttemptReported
	if outcome == "unknown" {
		state = TaskAttemptUnknown
	}
	encoded, err := json.Marshal(outcome)
	if err != nil {
		return fmt.Errorf("encode task outcome: %w", err)
	}
	result, err := s.db.sql.ExecContext(ctx, `
UPDATE agent_task
   SET state = ?, result_json = ?, updated_at = ?
 WHERE task_id = ? AND attempt = ?`,
		state, string(encoded), FormatTime(time.Now().UTC()), taskID, attempt)
	if err != nil {
		return fmt.Errorf("mark task attempt reported: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("read task attempt update count: %w", err)
	}
	if changed != 1 {
		return fmt.Errorf("%w: task %s attempt %d is no longer current", ErrTaskAttemptState, taskID, attempt)
	}
	return nil
}

// ForgetAttempt drops a terminal task's local row.
func (s *TaskStore) ForgetAttempt(ctx context.Context, taskID string) error {
	if s == nil || s.db == nil {
		return errors.New("agent task attempt store is not open")
	}
	if _, err := s.db.sql.ExecContext(ctx, `DELETE FROM agent_task WHERE task_id = ?`, taskID); err != nil {
		return fmt.Errorf("forget task attempt: %w", err)
	}
	return nil
}

// sameInstant compares two lease instants, treating two zero values as equal.
func sameInstant(left, right time.Time) bool {
	if left.IsZero() || right.IsZero() {
		return left.IsZero() && right.IsZero()
	}
	return left.Equal(right)
}

// nullTime renders a zero instant as SQL NULL.
func nullTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return FormatTime(value)
}
