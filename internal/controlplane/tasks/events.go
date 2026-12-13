package tasks

import (
	"context"
	"sync"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Task change events.
//
// The Task Engine is the durable source of truth; this broker is a best-effort notification
// fan-out for the MCP subscription channel. It deliberately carries no business data beyond the
// task id: every consumer re-reads the task through app.TaskService, which authorizes the caller
// and applies the current scope. An event that is dropped (a slow consumer, a restart) therefore
// loses nothing authoritative: the client polls tasks/get.
//
// The broker has no persistence and no replay. That matches the 2026-07-28 subscription
// contract: a reconnect opens a new stream and re-subscribes.

// TaskEvent is one observed change to a durable task.
type TaskEvent struct {
	TaskID        domain.TaskID
	Status        domain.TaskStatus
	Progress      float64
	CurrentStepID string
	UpdatedAt     domain.Timestamp
}

// EventSink receives task events after the state change commits.
//
// An implementation must not block the engine: Publish is called from the request path after a
// transaction, and a subscriber that cannot keep up is dropped rather than slowing the engine.
type EventSink interface {
	Publish(TaskEvent)
}

// Broker is a bounded, fan-out EventSink for in-process subscribers.
//
// It is safe for concurrent use. Subscribers receive a buffered channel; a full buffer drops the
// newest event for that subscriber instead of blocking the engine or evicting the task state that
// the client can poll.
type Broker struct {
	mu     sync.Mutex
	next   int
	buffer int
	subs   map[int]chan TaskEvent
	closed bool
}

// NewBroker builds a broker with the given per-subscriber buffer.
func NewBroker(buffer int) *Broker {
	if buffer <= 0 {
		buffer = 64
	}
	if buffer > 4096 {
		buffer = 4096
	}
	return &Broker{buffer: buffer, subs: make(map[int]chan TaskEvent)}
}

var _ EventSink = (*Broker)(nil)

// Publish delivers one event to every current subscriber without blocking.
func (b *Broker) Publish(event TaskEvent) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	for _, subscriber := range b.subs {
		select {
		case subscriber <- event:
		default:
			// Best effort: polling is authoritative, and a blocked engine is worse than a
			// missed notification.
		}
	}
}

// Subscribe registers one subscriber. The returned channel is closed when ctx is cancelled or
// the broker is closed.
func (b *Broker) Subscribe(ctx context.Context) <-chan TaskEvent {
	if b == nil {
		closed := make(chan TaskEvent)
		close(closed)
		return closed
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		closed := make(chan TaskEvent)
		close(closed)
		return closed
	}
	id := b.next
	b.next++
	channel := make(chan TaskEvent, b.buffer)
	b.subs[id] = channel
	b.mu.Unlock()

	go func() {
		<-ctx.Done()
		b.mu.Lock()
		defer b.mu.Unlock()
		if existing, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(existing)
		}
	}()
	return channel
}

// Close ends every subscription. A later Subscribe returns an already-closed channel.
func (b *Broker) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for id, subscriber := range b.subs {
		delete(b.subs, id)
		close(subscriber)
	}
}

// publish is the engine-side helper. A nil sink is the documented "no MCP consumers" state.
func (s *Service) publish(task domain.Task) {
	if s == nil || s.events == nil {
		return
	}
	s.events.Publish(TaskEvent{
		TaskID:        task.ID,
		Status:        task.Status(),
		Progress:      task.ProgressPercent,
		CurrentStepID: currentTaskStep(task),
		UpdatedAt:     task.UpdatedAt,
	})
}

// currentTaskStep returns the first running step of a task, or an empty string.
func currentTaskStep(task domain.Task) string {
	for _, step := range task.Steps {
		if step.Status() == contract.StepStatusRunning {
			return step.StepID
		}
	}
	return ""
}
