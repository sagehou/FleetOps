package persistence

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
)

// HealthcheckRepository stores Healthchecks.io bindings and the durable check-in queue.
//
// Issue #27 owns this repository against migration 0024. The queue exists so a task transition
// never calls an external service: enqueue is a local insert, delivery is a separate bounded pass,
// and an outage therefore cannot fail or delay the Task Engine.
//
// Idempotency rules:
//
//   - a binding is live (active or paused) for at most one node/task-type pair and for at most one
//     check; unbound rows are history and do not reserve either;
//   - a ping is enqueued at most once per canonical dedup key, so a replayed transition cannot
//     produce a second check-in;
//   - an attempt is recorded only while the row is pending at the expected attempt number, so two
//     overlapping delivery passes cannot double-count a retry.
type HealthcheckRepository interface {
	// CreateBinding stores one new binding. A live duplicate is rejected with ErrConflict.
	CreateBinding(ctx context.Context, binding domain.HealthcheckBinding) error

	// UpdateBinding replaces the mutable columns of one binding. It never changes the creation
	// instant.
	UpdateBinding(ctx context.Context, binding domain.HealthcheckBinding) error

	// GetBinding returns one binding by local id.
	GetBinding(ctx context.Context, id string) (domain.HealthcheckBinding, error)

	// GetBindingForNodeTask returns the live (active or paused) binding for a node/task type.
	GetBindingForNodeTask(ctx context.Context, nodeID domain.NodeID, taskType string) (domain.HealthcheckBinding, error)

	// FindLiveBindingByCheck returns the live binding that already holds a check uuid.
	FindLiveBindingByCheck(ctx context.Context, checkUUID string) (domain.HealthcheckBinding, error)

	// ListBindings returns bounded bindings matching the filter, oldest first.
	ListBindings(ctx context.Context, filter domain.HealthcheckBindingFilter, limit int) ([]domain.HealthcheckBinding, error)

	// ListDisabledNodeBindings returns active bindings whose node is disabled or retired. It is
	// the bounded query the reconciliation pass uses to pause managed checks and unbind linked
	// ones; it never deletes anything.
	ListDisabledNodeBindings(ctx context.Context, limit int) ([]domain.HealthcheckBinding, error)

	// EnqueuePing inserts one pending ping. It reports false without an error when the canonical
	// dedup key already exists. MaxPending bounds the queue: reaching it expires the oldest
	// pending row with reason queue_full before the insert.
	EnqueuePing(ctx context.Context, ping domain.HealthcheckPing, maxPending int) (bool, error)

	// DuePings returns pending pings whose next attempt is due at now.
	DuePings(ctx context.Context, now domain.Timestamp, limit int) ([]domain.HealthcheckPing, error)

	// RecordPingAttempt appends the result of one attempt and moves the row to the state the
	// service decided. It reports false without an error when another pass already advanced the
	// row.
	RecordPingAttempt(ctx context.Context, update HealthcheckPingUpdate) (bool, error)

	// ExpirePendingPings marks pending pings older than the cutoff as expired with reason
	// ttl_expired.
	ExpirePendingPings(ctx context.Context, now domain.Timestamp, createdBefore domain.Timestamp) (int, error)

	// ExpirePingsForBinding cancels every pending ping of one binding with the given reason.
	ExpirePingsForBinding(ctx context.Context, bindingID string, now domain.Timestamp, reason string) (int, error)

	// ListPings returns bounded pings matching the filter, newest first.
	ListPings(ctx context.Context, filter domain.HealthcheckPingFilter, limit int) ([]domain.HealthcheckPing, error)

	// Status reports integration health. AlertingBindings counts bindings whose consecutive
	// terminal failures reached failureThreshold.
	Status(ctx context.Context, failureThreshold int) (domain.HealthcheckStatus, error)
}

// HealthcheckPingUpdate is one recorded attempt plus the state transition it implies.
type HealthcheckPingUpdate struct {
	// Ping is the row after the update. State, attempts, next attempt instant, delivery instant,
	// status code, latency, error fields and terminal reason are all read from it.
	Ping domain.HealthcheckPing
	// ExpectedAttempts is the attempts value the caller observed. The update matches only a
	// pending row at that number.
	ExpectedAttempts int
}
