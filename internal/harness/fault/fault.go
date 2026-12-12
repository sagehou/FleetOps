// Package fault provides the deterministic fault injectors the harness cases
// use: duplicate delivery, network interruption, process restart, SQLite busy
// and disk pressure.
//
// Each injector is a small, observable switch rather than a mock of the whole
// component, so a case can say exactly what broke and can restore service
// afterwards. Nothing here retries silently: the fault surfaces to the code
// under test and the case asserts on how it behaved.
package fault

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// Duplication is a duplicate-delivery injector.
//
// Delivery in FleetOps is at-least-once, so a batch, sample or task result can
// arrive twice. The injector hands the same envelope to a delivery function
// repeatedly with a stable identity and records how the receiver responded, so a
// case can prove the second delivery is deduplicated instead of applied twice.
type Duplication struct {
	mu      sync.Mutex
	seen    map[string]int
	results []DuplicateResult
}

// DuplicateResult is one delivery attempt.
type DuplicateResult struct {
	// Identity is the stable batch/sample/task identity of the envelope.
	Identity  string
	// Attempt is 1 for the first delivery.
	Attempt   int
	// Duplicate reports whether the receiver already knew the identity.
	Duplicate bool
	// Delivered reports whether the receiver accepted the envelope.
	Delivered bool
	// Err is the receiver's error, if any.
	Err       error
}

// NewDuplication creates an injector with no recorded deliveries.
func NewDuplication() *Duplication {
	return &Duplication{seen: make(map[string]int)}
}

// DeliverFn receives one envelope. It reports whether the identity was already
// known, and may fail to simulate a receiver that could not persist the work.
type DeliverFn func(identity string, payload []byte) (duplicate bool, err error)

// Deliver sends the payload attempts times with the same identity and returns
// every attempt result.
//
// The receiver is expected to be idempotent: after the first successful
// delivery, later attempts must report duplicate and must not change state.
func (d *Duplication) Deliver(identity string, payload []byte, attempts int, deliver DeliverFn) ([]DuplicateResult, error) {
	if identity == "" {
		return nil, errors.New("fault: duplicate delivery needs a stable identity")
	}
	if attempts < 1 {
		attempts = 1
	}

	results := make([]DuplicateResult, 0, attempts)
	for attempt := 1; attempt <= attempts; attempt++ {
		duplicate, err := deliver(identity, payload)

		result := DuplicateResult{
			Identity:  identity,
			Attempt:   attempt,
			Duplicate: duplicate,
			Delivered: err == nil,
			Err:       err,
		}

		d.mu.Lock()
		d.seen[identity]++
		d.results = append(d.results, result)
		d.mu.Unlock()

		results = append(results, result)
	}

	return results, nil
}

// Results returns every recorded delivery attempt.
func (d *Duplication) Results() []DuplicateResult {
	d.mu.Lock()
	defer d.mu.Unlock()

	return append([]DuplicateResult(nil), d.results...)
}

// Deliveries reports how many attempts were made for one identity.
func (d *Duplication) Deliveries(identity string) int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.seen[identity]
}

// Reset forgets every recorded attempt.
func (d *Duplication) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()

	d.seen = make(map[string]int)
	d.results = nil
}

// Restarter is the narrow surface the restart injector needs. The process
// supervisor implements it, and so does any fake used in a unit test.
type Restarter interface {
	Name() string
	Restart(ctx context.Context, hard bool) error
	Alive() bool
	Starts() int
}

// Restart injects a process restart, either graceful (SIGTERM) or hard (SIGKILL,
// which stands in for a crash).
//
// After the restart the caller must confirm the process is serving again and
// that the work accepted before the restart survived it.
type Restart struct {
	Restarter   Restarter
	// SettleDelay is how long to wait after the restart before probing the
	// process. Zero uses 50ms.
	SettleDelay time.Duration
}

// Inject performs the restart and reports the start count before and after.
func (r Restart) Inject(ctx context.Context, hard bool) (before, after int, err error) {
	if r.Restarter == nil {
		return 0, 0, errors.New("fault: restart injector needs a restarter")
	}

	before = r.Restarter.Starts()
	if err := r.Restarter.Restart(ctx, hard); err != nil {
		return before, r.Restarter.Starts(), fmt.Errorf("fault: restart %s: %w", r.Restarter.Name(), err)
	}

	delay := r.SettleDelay
	if delay <= 0 {
		delay = 50 * time.Millisecond
	}
	time.Sleep(delay)

	if !r.Restarter.Alive() {
		return before, r.Restarter.Starts(), fmt.Errorf("fault: %s is not alive after restart", r.Restarter.Name())
	}

	return before, r.Restarter.Starts(), nil
}

// BusyAttempt is one attempt against a busy datastore.
type BusyAttempt struct {
	Attempt int
	Err     error
	Waited  time.Duration
}

// Busy repeatedly calls attempt until it succeeds, the retry budget is spent or
// the error is not a busy error.
//
// This models the bounded busy-handler retry the Control Plane is required to
// have: retries are finite, every attempt is observable, and the last error is
// returned rather than swallowed.
func Busy(attempt func() error, maxAttempts int, isBusy func(error) bool, backoff time.Duration) ([]BusyAttempt, error) {
	if maxAttempts < 1 {
		maxAttempts = 1
	}
	if backoff <= 0 {
		backoff = 5 * time.Millisecond
	}

	history := make([]BusyAttempt, 0, maxAttempts)
	var lastErr error
	for i := 1; i <= maxAttempts; i++ {
		start := time.Now()
		err := attempt()
		history = append(history, BusyAttempt{Attempt: i, Err: err, Waited: time.Since(start)})
		if err == nil {
			return history, nil
		}
		lastErr = err
		if isBusy != nil && !isBusy(err) {
			// A non-busy error is a real failure: retrying cannot fix it.
			return history, err
		}
		if i < maxAttempts {
			time.Sleep(backoff)
		}
	}

	return history, lastErr
}
