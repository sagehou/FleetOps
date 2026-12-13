package logs

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/domain"
)

// Relay errors. They are internal sentinels; the service maps them onto stable API errors.
var (
	errRequestGone    = errors.New("the log request is no longer active")
	errRequestTimeout = errors.New("the log request timed out")
	errTooMany        = errors.New("the log request limit is exhausted")
	errNotOwner       = errors.New("the log request belongs to another Agent")
	errClientClosed   = errors.New("the log client disconnected")
	errSourceFailed   = errors.New("the Agent could not read the log source")
)

// requestStatus is the lifecycle of one in-memory log request.
type requestStatus int

const (
	requestPending requestStatus = iota
	requestClaimed
	requestFinished
)

// relayRequest is one in-memory log request.
//
// It is deliberately not persisted. A query is an interactive read with a lease and a hard
// deadline; a database row would outlive the connection, accumulate content and turn a
// bounded read into a retention surface. A restart loses pending requests, which the user
// sees as a retryable failure rather than as stale content.
type relayRequest struct {
	id        string
	agentID   string
	nodeID    domain.NodeID
	principal string
	source    domain.LogSourceKind
	target    string
	lines     int
	maxBytes  int
	since     time.Time
	until     time.Time
	follow    bool

	createdAt time.Time
	deadline  time.Time
	lease     time.Time

	status   requestStatus
	sequence int64

	lineCount int
	byteCount int
	truncated bool
	stored    []domain.LogLine
	streamCh  chan domain.LogLine

	done       chan struct{}
	finishOnce sync.Once
	err        error
}

// relay owns the bounded request registry.
type relay struct {
	mu       sync.Mutex
	requests map[string]*relayRequest
	byAgent  map[string]int
	streams  map[string]int
	queries  map[string]int

	maxRequests    int
	maxPerAgent    int
	maxStreams     int
	maxQueries     int
	lease          time.Duration
	streamDuration time.Duration
	queryDuration  time.Duration
}

// newRelay builds a bounded registry.
func newRelay(maxRequests, maxPerAgent, maxStreams, maxQueries int,
	lease, streamDuration, queryDuration time.Duration) *relay {
	return &relay{
		requests:       make(map[string]*relayRequest),
		byAgent:        make(map[string]int),
		streams:        make(map[string]int),
		queries:        make(map[string]int),
		maxRequests:    maxRequests,
		maxPerAgent:    maxPerAgent,
		maxStreams:     maxStreams,
		maxQueries:     maxQueries,
		lease:          lease,
		streamDuration: streamDuration,
		queryDuration:  queryDuration,
	}
}

// create registers one request and reserves its quota slot.
func (r *relay) create(principal, agentID string, nodeID domain.NodeID, source domain.LogSourceKind,
	target string, lines, maxBytes int, since, until time.Time, follow bool, now time.Time) (*relayRequest, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.requests) >= r.maxRequests {
		return nil, errTooMany
	}
	if r.byAgent[agentID] >= r.maxPerAgent {
		return nil, errTooMany
	}
	if follow {
		if r.streams[principal] >= r.maxStreams {
			return nil, errTooMany
		}
	} else if r.queries[principal] >= r.maxQueries {
		return nil, errTooMany
	}

	duration := r.queryDuration
	if follow {
		duration = r.streamDuration
	}
	request := &relayRequest{
		id:        uuid.NewString(),
		agentID:   agentID,
		nodeID:    nodeID,
		principal: principal,
		source:    source,
		target:    target,
		lines:     lines,
		maxBytes:  maxBytes,
		since:     since,
		until:     until,
		follow:    follow,
		createdAt: now,
		deadline:  now.Add(duration),
		lease:     now.Add(r.lease),
		status:    requestPending,
		done:      make(chan struct{}),
	}
	if follow {
		request.streamCh = make(chan domain.LogLine, 64)
	}
	r.requests[request.id] = request
	r.byAgent[agentID]++
	if follow {
		r.streams[principal]++
	} else {
		r.queries[principal]++
	}
	return request, nil
}

// claim leases the oldest pending request addressed to the Agent.
//
// A request is claimed once. Re-claiming would restart a read from the beginning and duplicate
// lines, so a lost claim fails the query rather than silently replaying content.
func (r *relay) claim(agentID string, now time.Time) *relayRequest {
	r.mu.Lock()
	defer r.mu.Unlock()

	var oldest *relayRequest
	for _, request := range r.requests {
		if request.agentID != agentID || request.status != requestPending {
			continue
		}
		if oldest == nil || request.createdAt.Before(oldest.createdAt) {
			oldest = request
		}
	}
	if oldest == nil {
		return nil
	}
	oldest.status = requestClaimed
	oldest.lease = now.Add(r.lease)
	return oldest
}

// submit appends one idempotent chunk.
func (r *relay) submit(agentID, requestID string, sequence int64, lines []domain.LogLine,
	done, truncated bool, failure string, now time.Time) (accepted, canceled bool, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	request, found := r.requests[requestID]
	if !found {
		return false, false, errRequestGone
	}
	if request.agentID != agentID {
		return false, false, errNotOwner
	}
	if request.status == requestFinished {
		return true, true, nil
	}
	if now.After(request.deadline) || now.After(request.lease) {
		r.finishLocked(request, errRequestTimeout)
		return false, true, errRequestTimeout
	}
	// The sequence makes a retried delivery safe. A duplicate below the watermark is
	// acknowledged without appending, so an Agent retry cannot duplicate lines.
	if sequence <= request.sequence && request.sequence != 0 {
		return true, false, nil
	}
	request.sequence = sequence
	request.lease = now.Add(r.lease)
	if request.lease.After(request.deadline) {
		request.lease = request.deadline
	}

	for _, line := range lines {
		if request.lineCount >= request.lines {
			request.truncated = true
			r.finishLocked(request, nil)
			return true, true, nil
		}
		if request.byteCount+len(line.Message) > request.maxBytes {
			request.truncated = true
			r.finishLocked(request, nil)
			return true, true, nil
		}
		request.lineCount++
		request.byteCount += len(line.Message)
		if request.follow {
			select {
			case request.streamCh <- line:
			default:
				// A slow WebSocket client must not make the relay buffer without bound.
				// Ending the stream is visible to the client and stops the Agent read.
				request.truncated = true
				r.finishLocked(request, nil)
				return true, true, nil
			}
		} else {
			request.stored = append(request.stored, line)
		}
	}
	if truncated {
		request.truncated = true
	}
	if done || truncated {
		if failure != "" {
			r.finishLocked(request, fmt.Errorf("%w: %s", errSourceFailed, failure))
		} else {
			r.finishLocked(request, nil)
		}
		return true, true, nil
	}
	return true, false, nil
}

// find returns one request without changing its state.
func (r *relay) find(requestID string) *relayRequest {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.requests[requestID]
}

// cancel terminates a request only when it belongs to the Agent.
func (r *relay) cancel(agentID, requestID string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	request, found := r.requests[requestID]
	if !found || request.agentID != agentID {
		return
	}
	r.finishLocked(request, err)
}

// wait blocks for a query result or the deadline.
func (r *relay) wait(ctx context.Context, request *relayRequest, timeout time.Duration) error {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-request.done:
		return request.err
	case <-timer.C:
		r.finish(request, errRequestTimeout)
		return errRequestTimeout
	case <-ctx.Done():
		r.finish(request, errClientClosed)
		return ctx.Err()
	}
}

// finish terminates a request and returns its quota slot.
func (r *relay) finish(request *relayRequest, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.finishLocked(request, err)
}

// finishLocked is finish with the lock already held.
func (r *relay) finishLocked(request *relayRequest, err error) {
	request.finishOnce.Do(func() {
		request.status = requestFinished
		request.err = err
		close(request.done)
		if request.streamCh != nil {
			close(request.streamCh)
		}
		delete(r.requests, request.id)
		if r.byAgent[request.agentID] > 0 {
			r.byAgent[request.agentID]--
		}
		if request.follow {
			if r.streams[request.principal] > 0 {
				r.streams[request.principal]--
			}
		} else {
			if r.queries[request.principal] > 0 {
				r.queries[request.principal]--
			}
		}
	})
}

// sweep terminates requests whose lease or deadline passed.
func (r *relay) sweep(now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, request := range r.requests {
		if request.status == requestFinished {
			continue
		}
		if now.After(request.deadline) || (request.status == requestClaimed && now.After(request.lease)) {
			r.finishLocked(request, errRequestTimeout)
		}
	}
}

// requestCount reports the number of registered requests. Tests and health use it.
func (r *relay) requestCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

// stream is the caller-facing handle for one live request.
type stream struct {
	relay     *relay
	request   *relayRequest
	closeOnce sync.Once
}

// Lines returns the bounded line channel. It is closed when the stream ends.
func (s *stream) Lines() <-chan domain.LogLine { return s.request.streamCh }

// Done is closed when the stream ends.
func (s *stream) Done() <-chan struct{} { return s.request.done }

// Err reports why the stream ended. A nil error means it completed normally.
func (s *stream) Err() error { return s.request.err }

// Truncated reports whether a line, byte or time bound ended the stream.
func (s *stream) Truncated() bool { return s.request.truncated }

// Reason maps the internal end error onto a stable frame reason.
func (s *stream) Reason() string {
	switch {
	case s.request.err == nil:
		return ""
	case errors.Is(s.request.err, errRequestTimeout):
		return "timeout"
	case errors.Is(s.request.err, errClientClosed):
		return "client_closed"
	case errors.Is(s.request.err, errSourceFailed):
		return "source_failed"
	case errors.Is(s.request.err, errRequestGone):
		return "request_gone"
	default:
		return "agent_failure"
	}
}

// Close releases the stream and tells the Agent to stop at its next chunk.
func (s *stream) Close() {
	s.closeOnce.Do(func() {
		s.relay.finish(s.request, errClientClosed)
	})
}
