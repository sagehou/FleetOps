package mcpapi

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/controlplane/tasks"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// TaskListenSource feeds the Task Engine's post-commit changes into one
// subscriptions/listen stream.
//
// It is the content half of #34's channel and deliberately thin:
//
//   - the lease, keep-alive, idle/max lifetime and concurrency bounds stay in mcphttp;
//   - this source only translates a task event into notifications/tasks;
//   - every event is re-read through app.TaskService with the stream's authenticated actor,
//     so a task that became invisible (scope reduction, revocation) stops being delivered even
//     though the stream is still open. The keep-alive revalidation closes the stream itself.
//   - each notification carries the complete DetailedTask that tasks/get would return, because
//     SEP-2663 requires the two shapes to be identical.
//
// No replay is attempted. A client that missed events polls tasks/get, which reads the same
// durable row.
type TaskListenSource struct {
	// Broker publishes changes after the Task Engine commits them.
	Broker *tasks.Broker
	// Tasks re-reads and authorizes each event.
	Tasks app.TaskService
	// Logger receives operational lines; it never receives task parameters.
	Logger *slog.Logger
}

var _ mcphttp.ListenSource = (*TaskListenSource)(nil)

// Subscribe implements mcphttp.ListenSource.
func (s *TaskListenSource) Subscribe(ctx context.Context, actor app.Actor, subscription mcphttp.ListenSubscription) (<-chan mcphttp.ListenEvent, error) {
	if s.Broker == nil || s.Tasks == nil {
		return nil, errors.New("task listen source is not wired")
	}
	logger := s.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	events := s.Broker.Subscribe(ctx)
	out := make(chan mcphttp.ListenEvent, 32)
	go func() {
		defer close(out)
		last := make(map[domain.TaskID]string)
		currentActor := actor
		for {
			select {
			case <-ctx.Done():
				return
			case event, ok := <-events:
				if !ok {
					return
				}
				if !subscription.Filters.TaskSubscribed(event.TaskID) {
					continue
				}
				// Re-resolve the stream principal before every event. A permission reduced
				// after the stream opened must not keep receiving this task's updates.
				if subscription.RefreshActor != nil {
					refreshed, err := subscription.RefreshActor(ctx)
					if err != nil {
						logger.Debug("mcp task event actor refresh failed", "task_id", event.TaskID, "error", err)
						return
					}
					currentActor = refreshed
				}
				task, err := s.Tasks.GetTask(ctx, currentActor, event.TaskID)
				if err != nil {
					// The caller may no longer see the task. The event is dropped; the next
					// tasks/get repeats the same authorization decision.
					logger.Debug("mcp task event skipped", "task_id", event.TaskID, "error", err)
					continue
				}
				params := mcp.TaskStatusParams(task)
				key := statusKey(params)
				if last[task.ID] == key {
					continue
				}
				last[task.ID] = key
				select {
				case out <- mcphttp.ListenEvent{Method: mcp.NotificationTasks, Params: params}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// statusKey is a stable coalescing key for one task observation.
//
// Ordinary task updates are coalesced to the latest state: a client that falls behind sees the
// current status and progress, not a replay of every intermediate percentage.
func statusKey(params map[string]any) string {
	return fmt.Sprintf("%v|%v|%v|%v|%v",
		params["status"], params["fleetopsStatus"], params["lastUpdatedAt"],
		params["currentStepId"], params["progressPercent"])
}
