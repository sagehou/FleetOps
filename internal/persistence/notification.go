package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// NotificationRepository stores the notification pipeline's durable state.
//
// Issue #15 owns this repository against schema additions it appends in migration 0004. The
// repository consumes the event log rather than being called from the ingestion transaction:
// notification work can therefore fail, slow down or be restarted without touching the
// acknowledgement an Agent depends on.
//
// Idempotency rules:
//
//   - an event is observed at most once, keyed by its event id;
//   - one active episode exists per (node, alert type, resource), and a repeat only increments
//     its counter;
//   - a delivery attempt is appended only when the queue row is still pending at the expected
//     attempt number, so two overlapping sweeps cannot double-count a retry.
type NotificationRepository interface {
	// UnseenEvents returns committed events that no pipeline pass has observed yet, oldest
	// received first. Only node-scoped events are returned: notification aggregation is defined
	// per node, so an instance-wide event has no meaningful episode key.
	UnseenEvents(ctx context.Context, receivedAfter domain.Timestamp, limit int) ([]UnseenEvent, error)

	// RecordIntake marks events observed and applies their routing candidates in one
	// transaction. A replayed event is skipped, never applied twice. Enqueuing is bounded by
	// MaxPending; reaching the bound expires the oldest pending row with a recorded reason.
	RecordIntake(ctx context.Context, intake NotificationIntake) (NotificationIntakeResult, error)

	// DueNotifications returns pending notifications whose next attempt is due at now.
	DueNotifications(ctx context.Context, now domain.Timestamp, limit int) ([]domain.Notification, error)

	// RecordAttempt appends one immutable attempt and moves the queue row to the state the
	// service decided. It reports false without an error when another pass already moved the
	// row (a concurrent or replayed delivery), which is not a failure.
	RecordAttempt(ctx context.Context, update NotificationAttemptUpdate) (bool, error)

	// ExpirePending marks pending notifications created before the cutoff as expired and
	// reports how many rows changed.
	ExpirePending(ctx context.Context, now domain.Timestamp, createdBefore domain.Timestamp) (int, error)

	// PruneSeenEvents removes observation markers older than the cutoff. It never touches the
	// event log or a notification.
	PruneSeenEvents(ctx context.Context, olderThan domain.Timestamp) (int, error)

	// ListNotifications returns one cursor page for the operator query surface.
	ListNotifications(ctx context.Context, filter domain.NotificationFilter, page Page) (NotificationPage, error)

	// Status reports queue health without exposing message bodies.
	Status(ctx context.Context) (domain.NotificationStatus, error)

	// ListAttempts returns the append-only attempt ledger of one notification.
	ListAttempts(ctx context.Context, notificationID string) ([]domain.NotificationAttempt, error)
}

// UnseenEvent is one committed event plus the instant the Control Plane received it.
type UnseenEvent struct {
	Event      domain.Event
	ReceivedAt domain.Timestamp
}

// ObservedEvent is one event with its routing decision, or nil when the route table or the
// severity floor excluded it. An excluded event is still marked observed so it is not scanned
// forever.
type ObservedEvent struct {
	UnseenEvent
	Candidate *domain.NotificationCandidate
}

// NotificationIntake is one bounded intake transaction.
type NotificationIntake struct {
	RecordedAt domain.Timestamp
	// MaxPending bounds the queue. Zero is rejected by the repository rather than interpreted
	// as "unbounded".
	MaxPending int
	Observed   []ObservedEvent
}

// NotificationIntakeResult counts what the transaction did.
type NotificationIntakeResult struct {
	Observed   int
	Queued     int
	Suppressed int
	Ignored    int
}

// NotificationAttemptUpdate is one attempt plus the state transition it implies.
type NotificationAttemptUpdate struct {
	Attempt domain.NotificationAttempt
	// NewState is pending for a scheduled retry and terminal otherwise.
	NewState domain.NotificationState
	// NextAttemptAt is required when NewState is pending.
	NextAttemptAt *domain.Timestamp
	// TerminalReason explains a failed or expired row in stable machine terms.
	TerminalReason string
	// LastError is the sanitized failure description, never a credential or a raw response.
	LastError string
}

// NotificationPage is one page of notifications.
type NotificationPage struct {
	Items      []domain.Notification
	NextCursor string
	HasMore    bool
}
