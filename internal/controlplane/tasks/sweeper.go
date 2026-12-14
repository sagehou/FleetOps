package tasks

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"
)

// Sweeper runs the lease-expiry, TTL and plan/approval expiry sweeps on a fixed cadence.
//
// The sweeps are what make a lost Agent recoverable without operator intervention: an expired
// lease returns the task to the queue, and a lapsed TTL moves it to `expired` so it stops being
// claimable. The plan sweep closes an approval window that was never decided and an approved plan
// that was never executed. All of them are idempotent and compare-and-set based, so overlapping
// runs — two processes after a restart, or a manual run during a scheduled one — cannot apply a
// transition twice.
//
// It owns one goroutine and its lifecycle: Start launches it, Stop cancels it and waits. Starting
// twice is an error instead of silently creating a second sweep, and Stop is idempotent.
type Sweeper struct {
	engine   *Service
	interval time.Duration
	logger   *slog.Logger

	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	started bool
	stopped bool
}

// SweeperConfig configures the periodic sweep.
type SweeperConfig struct {
	// Engine is the Task Engine. It is required.
	Engine *Service
	// Interval is the sweep cadence. It must be positive.
	Interval time.Duration
	// Logger receives sweep summaries. A nil logger discards them.
	Logger *slog.Logger
}

// NewSweeper validates the configuration and returns a stopped sweeper.
func NewSweeper(config SweeperConfig) (*Sweeper, error) {
	if config.Engine == nil {
		return nil, errors.New("task sweep needs a task engine")
	}
	if config.Interval <= 0 {
		return nil, errors.New("task sweep interval must be positive")
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Sweeper{
		engine:   config.Engine,
		interval: config.Interval,
		logger:   logger,
		done:     make(chan struct{}),
	}, nil
}

// Start launches the sweep loop. It rejects a second start.
func (s *Sweeper) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("task sweep context is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return errors.New("task sweep is stopped")
	}
	if s.started {
		return errors.New("task sweep is already started")
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.started = true
	go s.loop(runCtx)
	return nil
}

// Stop cancels the loop and waits for it to finish. It is idempotent.
func (s *Sweeper) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	cancel := s.cancel
	started := s.started
	s.mu.Unlock()
	if !started {
		return
	}
	if cancel != nil {
		cancel()
	}
	<-s.done
}

// loop runs one sweep immediately, then on each tick.
//
// The first pass runs at start so a Control Plane that restarted after a crash recovers lapsed
// leases before an Agent's first poll, instead of making it wait a full interval.
func (s *Sweeper) loop(ctx context.Context) {
	defer close(s.done)
	s.RunOnce(ctx)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.RunOnce(ctx)
		}
	}
}

// RunOnce performs one sweep of every expiry path.
//
// The passes are independent: the lease sweep no longer returns early on a failure, but even a
// whole-pass failure must not skip the TTL or plan sweep. Stopping a later pass because an earlier
// one had a problem is how "one bad row" became "nothing is ever expired again" — the queue then
// keeps offering work whose deadline has passed, and every lapsed lease stays lapsed.
//
// Every pass is always attempted; their problems are reported together at the end. It is
// exported so a test (and a manual operator action) can run the same code the loop runs instead of
// reimplementing it.
func (s *Sweeper) RunOnce(ctx context.Context) {
	now := s.engine.Now()
	leases, leaseErr := s.engine.ExpireLeases(ctx, now)
	due, ttlErr := s.engine.ExpireDueTasks(ctx, now)
	plans, planErr := s.engine.ExpireDuePlans(ctx, now)
	// The unknown-outcome check is bounded and read-only by construction: it re-reads stored
	// evidence, appends at most MaxAutomaticUnknownChecks ledger rows per task and never moves a
	// task out of `unknown`. It runs here so an operator does not have to remember it, and because
	// the same cadence that closes leases is the honest one for "look once more".
	unknownChecks, unknownErr := s.engine.SweepUnknownOutcomes(ctx, now)
	if len(leases) > 0 || len(due) > 0 || plans > 0 || unknownChecks > 0 {
		s.logger.Info("sweep applied expiries",
			slog.Int("leases", len(leases)),
			slog.Int("ttl", len(due)),
			slog.Int("plans", plans),
			slog.Int("unknown_checks", unknownChecks))
	}
	if ctx.Err() != nil {
		return
	}
	if leaseErr != nil {
		s.logger.Warn("task lease expiry sweep reported failures",
			slog.Int("expired", len(leases)),
			slog.String("error", leaseErr.Error()))
	}
	if ttlErr != nil {
		s.logger.Warn("task TTL expiry sweep reported failures",
			slog.Int("expired", len(due)),
			slog.String("error", ttlErr.Error()))
	}
	if planErr != nil {
		s.logger.Warn("plan and approval expiry sweep reported failures",
			slog.Int("expired", plans),
			slog.String("error", planErr.Error()))
	}
	if unknownErr != nil {
		s.logger.Warn("unknown-outcome check reported failures",
			slog.Int("checked", unknownChecks),
			slog.String("error", unknownErr.Error()))
	}
}

// Describe renders the sweep state for diagnostics without exposing task content.
func (s *Sweeper) Describe() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.stopped:
		return "stopped"
	case s.started:
		return fmt.Sprintf("running interval=%s", s.interval)
	default:
		return "not started"
	}
}
