package tasks

import (
	"context"
	"log/slog"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// transitionObserverTimeout bounds the post-commit observation call.
//
// The observer enqueues a local row; it never calls an external service. The bound exists so a
// locked database or a buggy observer cannot hold a task request open indefinitely. Reaching it is
// an operational warning, never a task failure.
const transitionObserverTimeout = 2 * time.Second

// observe reports one committed task state to the transition observer.
//
// It runs after the task row and its audit record commit, so an observer failure cannot roll back
// or rewrite the task. The request context's cancellation is deliberately detached: the task is
// already durable, and a client disconnect must not suppress the observation. The call is bounded
// and panic-safe because a feature observer must never take the Task Engine down with it.
func (s *Service) observe(ctx context.Context, task domain.Task) {
	s.observeWithAgent(ctx, task, task.ClaimedByAgentID)
}

// observeWithAgent reports one committed task with explicit Agent provenance.
//
// Lease expiry clears the persisted Agent column before the observation runs; the caller passes
// the identity it read before the clear so a group- or instance-targeted task can still resolve
// the node the work actually ran on.
func (s *Service) observeWithAgent(ctx context.Context, task domain.Task, agentID *domain.AgentIdentityID) {
	if s == nil || s.transitions == nil {
		return
	}
	occurredAt := task.UpdatedAt
	if occurredAt.IsZero() {
		occurredAt = s.Now()
	}
	transition := domain.TaskTransition{
		TaskID:     task.ID,
		TaskType:   task.Type,
		Status:     task.Status(),
		AgentID:    agentID,
		Targets:    append([]domain.ResourceScope(nil), task.Targets...),
		OccurredAt: occurredAt,
	}
	observerCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), transitionObserverTimeout)
	defer cancel()
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				s.logger.Warn("task transition observer panicked",
					slog.String("task_id", task.ID),
					slog.String("status", string(task.Status())))
			}
		}()
		s.transitions.TaskTransitioned(observerCtx, transition)
	}()
}
