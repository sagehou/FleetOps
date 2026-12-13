// Package scheduler runs the Agent's independent loops.
//
// Issue #5 requires that heartbeat, collection, upload, inventory, event delivery
// and task polling are separate loops, each with its own cadence, and that the
// cadence can change at runtime. The design that follows from that:
//
//   - There is no shared ticker. Every loop owns its own timer and re-reads the
//     accepted configuration before each tick, so a slow collection cycle cannot
//     delay a heartbeat. A single ticker with a switch would produce exactly that
//     coupling.
//   - There is no fixed interval in code. A loop asks the revision supplier for
//     its cadence, so applying a new revision changes the next wait without
//     restarting the process.
//   - A configuration change interrupts a pending wait. Without that, a loop with
//     a 24 hour inventory interval would keep the old cadence for a day after the
//     server changed it.
//   - Every wait is cancellable and every unit of work is bounded by its own
//     deadline, so shutdown does not wait for a hung collector and one stuck loop
//     does not stall the others.
//   - Retries are bounded and exponential with jitter. An unbounded retry is the
//     classic way to turn a Control Plane outage into an Agent CPU problem.
//
// Cadence semantics are deliberate: the interval is measured from the end of the
// previous run, so an overrunning run delays its own next tick instead of stacking
// runs on top of each other.
package scheduler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
)

// Defaults that bound one loop's behaviour.
const (
	// DefaultTimeout is the per-run deadline applied when a loop does not set one.
	DefaultTimeout = 30 * time.Second
	// DefaultMaxBackoff caps exponential retry backoff.
	DefaultMaxBackoff = 5 * time.Minute
	// DefaultBackoffBase is the first retry delay after a failure.
	DefaultBackoffBase = time.Second
	// parkInterval is how often a loop with no cadence re-checks the
	// configuration. It never performs work while parked.
	parkInterval = 5 * time.Second
)

// Job is one unit of work a loop performs.
//
// It receives a context with the per-run deadline already applied. Returning an
// error marks the run as failed and starts the loop's backoff; returning nil resets
// it.
type Job func(ctx context.Context) error

// Spec declares one loop.
type Spec struct {
	// Name is a stable loop identifier, normally a config.Loop* constant.
	Name string
	// Job performs one run.
	Job Job
	// Timeout bounds one run. Zero means DefaultTimeout.
	Timeout time.Duration
	// MaxBackoff caps the retry delay. Zero means DefaultMaxBackoff.
	MaxBackoff time.Duration
	// BackoffBase is the first retry delay. Zero means DefaultBackoffBase.
	BackoffBase time.Duration
	// RunOnStart runs the job once before the first interval elapses. It is set for
	// loops whose first report should not wait a full cycle, such as a heartbeat.
	RunOnStart bool
	// Cadence overrides the revision-derived cadence for this loop. It exists for adaptive
	// loops whose interval is runtime state (the sampling tier) rather than configuration.
	// A nil function keeps the default Revision.Interval(Name) behaviour.
	Cadence func(config.Revision) time.Duration
}

// Configuration supplies the accepted revision.
//
// It is an interface so a test can change cadence at will and so the scheduler
// does not depend on the configuration store.
type Configuration interface {
	// Active returns the revision in force.
	Active() config.Revision
}

// Options configure a Runner.
type Options struct {
	// Config is the revision supplier. It is required.
	Config Configuration
	// Logger receives structured loop events. A nil logger discards them.
	Logger *slog.Logger
	// Clock supplies time. A nil clock uses the system clock.
	Clock Clock
	// Rand returns a value in [0,1) for jitter. It is called from every loop, so an
	// implementation must be safe for concurrent use. A nil function supplies one.
	Rand func() float64
	// OnLoopError is called after a failed run, for health accounting.
	OnLoopError func(loop string, err error)
}

// Clock is the subset of time behaviour the scheduler needs.
//
// It mirrors adapters.Clock without importing the adapters package, so the
// scheduler is testable with a fake clock and carries no host-capability
// dependency.
type Clock interface {
	Now() time.Time
	After(ctx context.Context, d time.Duration) <-chan time.Time
}

// Runner owns the set of running loops.
type Runner struct {
	options Options
	specs   []Spec

	mu      sync.Mutex
	started bool
	cancel  context.CancelFunc
	done    chan struct{}
	// change is closed and replaced whenever NotifyConfigChanged is called, so a
	// pending wait re-reads the cadence immediately.
	change chan struct{}
	// counters is per-loop execution accounting, read by Health.
	counters map[string]*loopCounters
	// rng guards the jitter source, which is shared by all loops.
	rngMu sync.Mutex
}

// loopCounters is the per-loop accounting reported through Health.
type loopCounters struct {
	runs        int64
	failures    int64
	lastError   string
	lastRunAt   time.Time
	lastSuccess time.Time
}

// NewRunner validates the specs and builds a runner.
//
// A duplicate loop name or a missing job is rejected at construction: both are
// programming errors, and catching them here keeps a typo from producing a loop
// that silently never runs.
func NewRunner(options Options, specs []Spec) (*Runner, error) {
	if options.Config == nil {
		return nil, errors.New("scheduler configuration source is required")
	}
	if len(specs) == 0 {
		return nil, errors.New("scheduler requires at least one loop")
	}
	if options.Clock == nil {
		options.Clock = systemClock{}
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}

	seen := make(map[string]struct{}, len(specs))
	counters := make(map[string]*loopCounters, len(specs))
	normalised := make([]Spec, 0, len(specs))
	for _, spec := range specs {
		if spec.Name == "" {
			return nil, errors.New("scheduler loop name is required")
		}
		if spec.Job == nil {
			return nil, fmt.Errorf("scheduler loop %q has no job", spec.Name)
		}
		if _, duplicate := seen[spec.Name]; duplicate {
			return nil, fmt.Errorf("duplicate scheduler loop %q", spec.Name)
		}
		if spec.Timeout <= 0 {
			spec.Timeout = DefaultTimeout
		}
		if spec.MaxBackoff <= 0 {
			spec.MaxBackoff = DefaultMaxBackoff
		}
		if spec.BackoffBase <= 0 {
			spec.BackoffBase = DefaultBackoffBase
		}
		if spec.BackoffBase > spec.MaxBackoff {
			return nil, fmt.Errorf("scheduler loop %q backoff base %s exceeds max %s",
				spec.Name, spec.BackoffBase, spec.MaxBackoff)
		}
		seen[spec.Name] = struct{}{}
		counters[spec.Name] = &loopCounters{}
		normalised = append(normalised, spec)
	}

	runner := &Runner{
		options:  options,
		specs:    normalised,
		counters: counters,
		change:   make(chan struct{}),
	}
	if options.Rand == nil {
		// A private source avoids the global generator's lock and keeps the jitter
		// sequence independent of other packages. Jitter needs no cryptographic
		// randomness, only spread.
		source := rand.New(rand.NewSource(time.Now().UnixNano()))
		runner.options.Rand = func() float64 {
			runner.rngMu.Lock()
			defer runner.rngMu.Unlock()
			return source.Float64()
		}
	} else {
		userRand := options.Rand
		runner.options.Rand = func() float64 {
			runner.rngMu.Lock()
			defer runner.rngMu.Unlock()
			return userRand()
		}
	}

	return runner, nil
}

// Start launches every loop and returns once they have been started.
//
// A second call is rejected: two copies of a heartbeat loop would double the
// server load and make a cadence assertion meaningless.
func (r *Runner) Start(ctx context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started {
		return errors.New("scheduler is already started")
	}
	r.started = true

	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.done = make(chan struct{})

	var wg sync.WaitGroup
	wg.Add(len(r.specs))
	for _, spec := range r.specs {
		go func(spec Spec) {
			defer wg.Done()
			r.runLoop(runCtx, spec)
		}(spec)
	}

	go func() {
		wg.Wait()
		close(r.done)
	}()

	return nil
}

// Stop cancels every loop and waits for them to return.
//
// Waiting is what makes "shutdown flush" meaningful: a caller flushes the outbox
// after Stop returns, knowing no loop can still be writing.
func (r *Runner) Stop() error {
	r.mu.Lock()
	cancel := r.cancel
	done := r.done
	r.started = false
	r.cancel = nil
	r.mu.Unlock()

	if cancel == nil {
		return nil
	}
	cancel()
	if done != nil {
		<-done
	}
	return nil
}

// NotifyConfigChanged wakes every loop so it re-reads its cadence.
//
// It is safe to call before Start and after Stop; in both cases the next loop
// iteration simply reads the current revision.
func (r *Runner) NotifyConfigChanged() {
	r.mu.Lock()
	defer r.mu.Unlock()
	close(r.change)
	r.change = make(chan struct{})
}

// changeSignal returns the channel closed by the next NotifyConfigChanged call.
func (r *Runner) changeSignal() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.change
}

// runLoop is one loop's lifecycle.
func (r *Runner) runLoop(ctx context.Context, spec Spec) {
	// The logger is bound once, so every record from this loop carries its name.
	logger := r.options.Logger.With(slog.String("loop", spec.Name))
	backoff := spec.BackoffBase
	first := spec.RunOnStart

	for {
		if !first {
			interval := r.interval(spec)
			if interval <= 0 {
				// An unscheduled loop parks instead of spinning, and still wakes on a
				// configuration change so a later revision can enable it.
				logger.Warn("loop has no cadence and is parked")
				select {
				case <-ctx.Done():
					return
				case <-r.changeSignal():
					continue
				case <-r.options.Clock.After(ctx, parkInterval):
					continue
				}
			}

			wait := jitter(interval, r.options.Config.Active().JitterFraction, r.nextFloat)
			select {
			case <-ctx.Done():
				return
			case <-r.changeSignal():
				// A new revision arrived: re-read the cadence instead of running on a
				// stale one. The run is deferred to the new schedule.
				continue
			case <-r.options.Clock.After(ctx, wait):
			}
		}
		first = false

		err := r.runOnce(ctx, spec)
		r.record(spec.Name, err)
		switch {
		case err == nil:
			backoff = spec.BackoffBase
		case ctx.Err() != nil:
			// Shutdown interrupted the run. That is not a loop failure, so it is not
			// reported as one.
			return
		default:
			logger.Warn("loop run failed",
				slog.String("error", err.Error()),
				slog.Duration("backoff", backoff))
			if r.options.OnLoopError != nil {
				r.options.OnLoopError(spec.Name, err)
			}
			select {
			case <-ctx.Done():
				return
			case <-r.changeSignal():
			case <-r.options.Clock.After(ctx, jitter(backoff, config.DefaultJitter, r.nextFloat)):
			}
			backoff = nextBackoff(backoff, spec.MaxBackoff)
		}
	}
}

// runOnce applies the per-run deadline and calls the job.
func (r *Runner) runOnce(ctx context.Context, spec Spec) error {
	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	return spec.Job(runCtx)
}

// interval reads the cadence for one loop from the active revision, unless the spec
// declares an adaptive cadence function.
func (r *Runner) interval(spec Spec) time.Duration {
	revision := r.options.Config.Active()
	if spec.Cadence != nil {
		return spec.Cadence(revision)
	}
	return revision.Interval(spec.Name)
}

// nextFloat draws the next jitter sample.
func (r *Runner) nextFloat() float64 { return r.options.Rand() }

// record updates per-loop accounting.
func (r *Runner) record(loop string, err error) {
	now := r.options.Clock.Now()

	r.mu.Lock()
	defer r.mu.Unlock()
	counters, ok := r.counters[loop]
	if !ok {
		return
	}
	counters.runs++
	counters.lastRunAt = now
	if err != nil {
		counters.failures++
		counters.lastError = err.Error()
		return
	}
	counters.lastError = ""
	counters.lastSuccess = now
}

// Health reports per-loop accounting.
type Health struct {
	Loop        string
	Runs        int64
	Failures    int64
	LastError   string
	LastRunAt   time.Time
	LastSuccess time.Time
}

// Health returns a snapshot of every loop's accounting, in spec order.
func (r *Runner) Health() []Health {
	r.mu.Lock()
	defer r.mu.Unlock()

	health := make([]Health, 0, len(r.specs))
	for _, spec := range r.specs {
		counters := r.counters[spec.Name]
		health = append(health, Health{
			Loop:        spec.Name,
			Runs:        counters.runs,
			Failures:    counters.failures,
			LastError:   counters.lastError,
			LastRunAt:   counters.lastRunAt,
			LastSuccess: counters.lastSuccess,
		})
	}
	return health
}

// Loops reports the scheduled loop names in spec order.
func (r *Runner) Loops() []string {
	names := make([]string, 0, len(r.specs))
	for _, spec := range r.specs {
		names = append(names, spec.Name)
	}
	return names
}

// jitter spreads a duration by ±fraction, clamped so the result stays positive.
//
// Symmetric jitter matters for a fleet: without it, every Agent enrolled at the
// same time would keep reaching the Control Plane at the same instant forever. A
// zero fraction returns the interval unchanged, which is what a test that asserts
// an exact cadence relies on.
func jitter(d time.Duration, fraction float64, randFloat func() float64) time.Duration {
	if d <= 0 {
		return d
	}
	if fraction <= 0 {
		return d
	}
	if fraction > config.MaxJitterFraction {
		fraction = config.MaxJitterFraction
	}
	// randFloat is in [0,1); map it to [-1,1).
	offset := (randFloat()*2 - 1) * fraction
	result := time.Duration(float64(d) * (1 + offset))
	if result <= 0 {
		return time.Nanosecond
	}
	return result
}

// nextBackoff doubles the delay, capped at ceiling.
//
// The cap is named ceiling rather than max so the code does not shadow the builtin.
func nextBackoff(current, ceiling time.Duration) time.Duration {
	if current <= 0 {
		return DefaultBackoffBase
	}
	next := current * 2
	if next > ceiling {
		return ceiling
	}
	return next
}

// systemClock is the production Clock.
type systemClock struct{}

// Now implements Clock.
func (systemClock) Now() time.Time { return time.Now() }

// After implements Clock.
//
// The timer is stopped when the context ends, so a cancelled wait does not leak a
// timer for the remainder of a long interval.
func (systemClock) After(ctx context.Context, d time.Duration) <-chan time.Time {
	ch := make(chan time.Time, 1)
	timer := time.NewTimer(d)

	go func() {
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case instant := <-timer.C:
			select {
			case ch <- instant:
			default:
			}
		}
	}()

	return ch
}
