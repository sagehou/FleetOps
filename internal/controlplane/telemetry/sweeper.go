package telemetry

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// RetentionService is the Control Plane's per-category retention entry point.
//
// It is separate from app.HeartbeatService so the sweeper stays usable without retention in
// tests and in a deployment that keeps telemetry forever.
type RetentionService interface {
	SweepRetention(ctx context.Context, now domain.Timestamp) (RetentionResult, error)
}

// SweeperConfig configures the periodic liveness sweep.
type SweeperConfig struct {
	// Service is the heartbeat application surface. It is required.
	Service app.HeartbeatService
	// Retention is optional. When set, the same tick applies the configured per-category
	// retention policy after the liveness evaluation.
	Retention RetentionService
	// Interval is the sweep cadence. It must be positive.
	Interval time.Duration
	// Clock supplies the evaluation instant. A nil clock uses the system clock in UTC.
	Clock domain.Clock
	// Logger receives transition summaries. A nil logger discards them.
	Logger *slog.Logger
}

// Sweeper runs EvaluateConnectivity on a fixed cadence.
//
// It owns one goroutine and its lifecycle: Start launches it, Stop cancels it and waits for
// it to finish. The Control Plane entrypoint defers Stop before closing the database, so a
// shutdown never races the store. Starting twice is an error instead of silently creating a
// second sweep, and Stop is idempotent.
type Sweeper struct {
	service   app.HeartbeatService
	retention RetentionService
	interval  time.Duration
	clock     domain.Clock
	logger    *slog.Logger

	mu      sync.Mutex
	cancel  context.CancelFunc
	done    chan struct{}
	started bool
	stopped bool
}

// NewSweeper validates the configuration and returns a stopped sweeper.
func NewSweeper(config SweeperConfig) (*Sweeper, error) {
	if config.Service == nil {
		return nil, errors.New("liveness sweep needs a heartbeat service")
	}
	if config.Interval <= 0 {
		return nil, errors.New("liveness sweep interval must be positive")
	}
	clock := config.Clock
	if clock == nil {
		clock = domain.SystemClock{}
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	return &Sweeper{
		service:   config.Service,
		retention: config.Retention,
		interval:  config.Interval,
		clock:     clock,
		logger:    logger,
	}, nil
}

// Start launches the sweep loop. It rejects a second start.
func (s *Sweeper) Start(ctx context.Context) error {
	if ctx == nil {
		return errors.New("liveness sweep context is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return errors.New("liveness sweep is stopped")
	}
	if s.started {
		return errors.New("liveness sweep is already started")
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.done = make(chan struct{})
	s.started = true
	go s.run(runCtx)
	return nil
}

// Stop cancels the sweep and waits for the loop to exit. It is safe to call twice.
func (s *Sweeper) Stop() {
	s.mu.Lock()
	cancel, done := s.cancel, s.done
	s.stopped = true
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// run performs one evaluation immediately, then on the configured cadence.
//
// The immediate pass classifies Agents that went silent while the process was down; later
// passes only do work when a threshold is crossed.
func (s *Sweeper) run(ctx context.Context) {
	defer close(s.done)

	s.evaluate(ctx)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.evaluate(ctx)
		}
	}
}

// evaluate applies one sweep and logs what actually changed.
func (s *Sweeper) evaluate(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	now := s.clock.Now()
	if s.retention != nil {
		result, retentionErr := s.retention.SweepRetention(ctx, now)
		if retentionErr != nil {
			s.logger.Warn("telemetry retention sweep failed",
				slog.String("error", retentionErr.Error()))
		} else if result.Total() > 0 {
			s.logger.Info("telemetry retention sweep applied",
				slog.Int64("raw_samples", result.RawSamples),
				slog.Int64("aggregates", result.Aggregates),
				slog.Int64("events", result.Events),
				slog.Int64("task_results", result.TaskResults))
		}
	}
	transitions, err := s.service.EvaluateConnectivity(ctx, now)
	if err != nil {
		// A failed sweep is reported and retried on the next tick: it never stops the
		// loop, because an unreachable database would otherwise silence liveness forever.
		s.logger.Warn("liveness sweep failed", slog.String("error", err.Error()))
		return
	}
	if len(transitions) == 0 {
		return
	}
	for _, transition := range transitions {
		s.logger.Info("liveness transition applied",
			slog.String("node_id", transition.NodeID),
			slog.String("from", string(transition.From)),
			slog.String("to", string(transition.To)))
	}
}
