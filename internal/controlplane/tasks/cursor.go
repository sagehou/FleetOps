package tasks

import (
	"encoding/json"
	"slices"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/auth"
	"github.com/sagehou/FleetOps/internal/domain"
)

const (
	taskCursorLifetime = 15 * time.Minute
	taskCursorCapacity = 4096
)

// Continuations are disposable read positions. Only the random handle goes on
// the wire. No task data, grants or lease decisions are retained here.
type taskCursor struct {
	key     string
	binding string
	expires time.Time
}

type taskCursors struct {
	mu      sync.Mutex
	entries map[string]taskCursor
	order   []string
	oldest  int
}

// Bind the logical query, not the page size or authorization. A client can
// request a smaller page, and a scope reduction must apply on its next read.
func taskCursorBinding(actor app.Actor, filter app.TaskFilter, descending bool) (string, error) {
	statuses := slices.Clone(filter.Statuses)
	slices.Sort(statuses)
	filter.Statuses = slices.Compact(statuses)
	if len(filter.Statuses) == 0 {
		filter.Statuses = nil
	}
	encoded, err := json.Marshal(struct {
		Kind       domain.PrincipalKind
		ID         string
		Filter     app.TaskFilter
		Descending bool
	}{actor.Principal.Kind, actor.Principal.ID, filter, descending})
	if err != nil {
		return "", validationError("filter", "invalid task filter")
	}
	return auth.Digest(string(encoded)), nil
}

func invalidTaskCursor() error {
	return validationError("cursor", "the task cursor is invalid or expired")
}

func (c *taskCursors) resolve(token, binding string, now time.Time) (string, error) {
	if token == "" {
		return "", nil
	}
	if len(token) > 512 {
		return "", invalidTaskCursor()
	}
	digest := auth.Digest(token)
	c.mu.Lock()
	entry, ok := c.entries[digest]
	c.mu.Unlock()
	if !ok || entry.binding != binding || !now.Before(entry.expires) {
		return "", invalidTaskCursor()
	}
	return entry.key, nil
}

func (c *taskCursors) issue(key, binding string, now time.Time) (string, error) {
	if key == "" {
		return "", nil
	}
	token, err := auth.NewToken(auth.TokenBytes)
	if err != nil {
		return "", app.NewAuthError(app.AuthCodeDependencyUnavailable, "cannot issue a task cursor")
	}
	digest := auth.Digest(token)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]taskCursor)
	}
	// FIFO eviction also bounds unused entries without a cleanup goroutine.
	if len(c.order) == taskCursorCapacity {
		delete(c.entries, c.order[c.oldest])
		c.order[c.oldest] = digest
		c.oldest = (c.oldest + 1) % taskCursorCapacity
	} else {
		c.order = append(c.order, digest)
	}
	c.entries[digest] = taskCursor{key: key, binding: binding, expires: now.Add(taskCursorLifetime)}
	return token, nil
}
