package scheduler_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
)

// stubConfig is a settable scheduler.Configuration.
type stubConfig struct {
	mu       sync.Mutex
	revision config.Revision
}

func newStubConfig(t *testing.T) *stubConfig {
	t.Helper()
	return &stubConfig{revision: config.DefaultRevision(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))}
}

// Active implements scheduler.Configuration.
func (s *stubConfig) Active() config.Revision {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revision
}

// set replaces the revision under the lock.
func (s *stubConfig) set(revision config.Revision) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revision = revision
}

// counter records how many times a job ran and on which fake-clock instant.
type counter struct {
	mu      sync.Mutex
	runs    int
	at      []time.Time
	err     error
	blockOn chan struct{}
}

func (c *counter) job(now func() time.Time) scheduler.Job {
	return func(ctx context.Context) error {
		c.mu.Lock()
		c.runs++
		if now != nil {
			c.at = append(c.at, now())
		}
		block := c.blockOn
		c.mu.Unlock()

		if block != nil {
			select {
			case <-block:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return c.err
	}
}

func (c *counter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runs
}

// waitBudget bounds every polling wait in these tests.
const waitBudget = 2 * time.Second

// noJitter returns a fixed sample, so a cadence assertion is exact.
func noJitter() float64 { return 0.5 }

// newRunner builds a runner wired to a fake clock with deterministic jitter.
func newRunner(t *testing.T, cfg scheduler.Configuration, clock scheduler.Clock, specs []scheduler.Spec) *scheduler.Runner {
	t.Helper()

	runner, err := scheduler.NewRunner(scheduler.Options{
		Config: cfg,
		Clock:  clock,
		Rand:   noJitter,
	}, specs)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return runner
}

func TestNewRunnerRejectsInvalidSpecs(t *testing.T) {
	t.Parallel()

	cfg := newStubConfig(t)
	clock := adapters.NewFakeClock(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))

	tests := []struct {
		name   string
		config scheduler.Configuration
		specs  []scheduler.Spec
	}{
		{"no config source", nil, []scheduler.Spec{{Name: "a", Job: func(context.Context) error { return nil }}}},
		{"no loops", cfg, nil},
		{"empty name", cfg, []scheduler.Spec{{Name: "", Job: func(context.Context) error { return nil }}}},
		{"no job", cfg, []scheduler.Spec{{Name: "a"}}},
		{
			"duplicate name",
			cfg,
			[]scheduler.Spec{
				{Name: "a", Job: func(context.Context) error { return nil }},
				{Name: "a", Job: func(context.Context) error { return nil }},
			},
		},
		{
			"backoff base above max",
			cfg,
			[]scheduler.Spec{{
				Name:        "a",
				Job:         func(context.Context) error { return nil },
				BackoffBase: time.Minute,
				MaxBackoff:  time.Second,
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := scheduler.NewRunner(scheduler.Options{Config: test.config, Clock: clock}, test.specs); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestLoopsRunOnIndependentCadences(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = 2 * time.Minute
	revision.CollectionInterval = 10 * time.Minute
	cfg.set(revision)

	heartbeat := &counter{}
	collection := &counter{}
	runner := newRunner(t, cfg, clock, []scheduler.Spec{
		{Name: config.LoopHeartbeat, Job: heartbeat.job(clock.Now)},
		{Name: config.LoopCollection, Job: collection.job(clock.Now)},
	})

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	// Advance ten minutes: the heartbeat must have run about five times and the
	// collection exactly once. A shared ticker would force the collection cadence on
	// the heartbeat or delay it behind a slow collection.
	runUntil(t, clock, time.Minute, 10*time.Minute, func() bool {
		return heartbeat.count() >= 5 && collection.count() >= 1
	})

	gotHeartbeat := heartbeat.count()
	gotCollection := collection.count()
	if gotHeartbeat < 5 {
		t.Errorf("heartbeat runs in 10m = %d, want at least 5 at a 2m cadence", gotHeartbeat)
	}
	if gotCollection != 1 {
		t.Errorf("collection runs in 10m = %d, want exactly 1 at a 10m cadence", gotCollection)
	}
}

func TestCadenceChangeTakesEffectWithoutRestart(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = time.Hour
	cfg.set(revision)

	heartbeat := &counter{}
	runner := newRunner(t, cfg, clock, []scheduler.Spec{
		{Name: config.LoopHeartbeat, Job: heartbeat.job(clock.Now)},
	})

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	// An hourly cadence must not fire inside the first minute.
	for elapsed := time.Duration(0); elapsed < time.Minute; elapsed += 30 * time.Second {
		advance(t, clock, 1, 30*time.Second)
	}
	if got := heartbeat.count(); got != 0 {
		t.Fatalf("heartbeat runs before its cadence = %d, want 0", got)
	}

	// A new revision with a short cadence must be picked up immediately: the pending
	// wait is interrupted, not merely re-read a day later. The notification drops the
	// parked waiter, so the loop re-registers with the new cadence; waiting for that
	// re-registration is what makes the assertion about the new cadence, not the old.
	revision.HeartbeatInterval = 30 * time.Second
	cfg.set(revision)
	runner.NotifyConfigChanged()

	runUntil(t, clock, 30*time.Second, 30*time.Second, func() bool { return heartbeat.count() >= 1 })
}

func TestFailingLoopBacksOffWithoutBlockingOthers(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = 10 * time.Second
	revision.CollectionInterval = 10 * time.Second
	cfg.set(revision)

	failing := &counter{err: errors.New("network is unreachable")}
	healthy := &counter{}

	var failedLoop []string
	var failedMu sync.Mutex

	runner, err := scheduler.NewRunner(scheduler.Options{
		Config: cfg,
		Clock:  clock,
		Rand:   noJitter,
		OnLoopError: func(loop string, _ error) {
			failedMu.Lock()
			defer failedMu.Unlock()
			failedLoop = append(failedLoop, loop)
		},
	}, []scheduler.Spec{
		{Name: config.LoopUpload, Job: failing.job(clock.Now), BackoffBase: time.Second, MaxBackoff: time.Minute},
		{Name: config.LoopHeartbeat, Job: healthy.job(clock.Now)},
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	runUntil(t, clock, 10*time.Second, 30*time.Second, func() bool {
		return failing.count() >= 1 && healthy.count() >= 1
	})

	// A failing upload must not stop the heartbeat: that is the whole reason the loops
	// are independent.
	before := healthy.count()
	runUntil(t, clock, time.Second, 60*time.Second, func() bool { return healthy.count() > before })

	failedMu.Lock()
	defer failedMu.Unlock()
	if len(failedLoop) == 0 {
		t.Error("a failing loop must be reported so health can surface it")
	}

	// The failing loop must not run as often as a healthy one on the same cadence:
	// backoff slows it down instead of retrying at full speed.
	if failing.count() >= healthy.count() {
		t.Errorf("failing loop ran %d times, healthy loop %d times: backoff is not slowing the failing loop",
			failing.count(), healthy.count())
	}
}

func TestRunIsBoundedByTimeout(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = 10 * time.Second
	cfg.set(revision)

	// The job blocks until its context ends, which is how a hung collector behaves.
	var mu sync.Mutex
	cancelled := 0
	job := func(ctx context.Context) error {
		<-ctx.Done()
		mu.Lock()
		cancelled++
		mu.Unlock()
		return ctx.Err()
	}

	// The per-run deadline is a real context timer, not the fake clock, so it is kept
	// short: the property under test is that the deadline cancels a hung job at all.
	runner := newRunner(t, cfg, clock, []scheduler.Spec{{
		Name:    config.LoopHeartbeat,
		Job:     job,
		Timeout: 50 * time.Millisecond,
	}})

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	runUntil(t, clock, 10*time.Second, 30*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return cancelled >= 1
	})
}

func TestStopWaitsForRunningLoops(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = 10 * time.Second
	cfg.set(revision)

	entered := make(chan struct{}, 1)
	job := func(ctx context.Context) error {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done()
		return ctx.Err()
	}

	runner := newRunner(t, cfg, clock, []scheduler.Spec{
		{Name: config.LoopHeartbeat, Job: job, Timeout: time.Hour},
	})

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}

	runUntil(t, clock, 10*time.Second, 30*time.Second, func() bool { return len(entered) > 0 })

	// Stop must not return until the loop has actually exited: a flush after Stop
	// relies on that guarantee.
	stopped := make(chan struct{})
	go func() {
		_ = runner.Stop()
		close(stopped)
	}()

	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after cancelling the loop")
	}
}

func TestStartTwiceIsRejected(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	runner := newRunner(t, cfg, clock, []scheduler.Spec{
		{Name: config.LoopHeartbeat, Job: func(context.Context) error { return nil }},
	})

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	if err := runner.Start(context.Background()); err == nil {
		t.Fatal("a second Start must be rejected so one loop cannot run twice")
	}
}

func TestLoopWithoutCadenceParks(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	// An unknown loop name has no cadence, so the scheduler must park instead of
	// spinning or dividing by a zero interval.
	job := &counter{}
	runner := newRunner(t, cfg, clock, []scheduler.Spec{
		{Name: "not_a_configured_loop", Job: job.job(clock.Now)},
	})

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	for elapsed := time.Duration(0); elapsed < time.Minute; elapsed += 10 * time.Second {
		advance(t, clock, 1, 10*time.Second)
	}
	if got := job.count(); got != 0 {
		t.Errorf("parked loop ran %d times, want 0", got)
	}
}

func TestHealthReportsPerLoopAccounting(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = 10 * time.Second
	revision.HealthInterval = 60 * time.Second
	cfg.set(revision)

	ok := &counter{}
	bad := &counter{err: errors.New("boom")}

	runner, err := scheduler.NewRunner(scheduler.Options{
		Config: cfg,
		Clock:  clock,
		Rand:   noJitter,
	}, []scheduler.Spec{
		{Name: config.LoopHeartbeat, Job: ok.job(clock.Now)},
		{Name: config.LoopUpload, Job: bad.job(clock.Now)},
	})
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })

	// Both loops must have recorded a run before the snapshot is taken: the upload loop
	// fails, and a snapshot taken between the two runs would read as "never ran".
	runUntil(t, clock, 10*time.Second, 30*time.Second, func() bool {
		runs := 0
		for _, entry := range runner.Health() {
			if entry.Runs > 0 {
				runs++
			}
		}
		return runs == 2
	})

	health := runner.Health()
	if len(health) != 2 {
		t.Fatalf("health entries = %d, want 2", len(health))
	}
	// Spec order is preserved so a report is stable between runs.
	if health[0].Loop != config.LoopHeartbeat || health[1].Loop != config.LoopUpload {
		t.Errorf("health order = %q,%q, want %q,%q",
			health[0].Loop, health[1].Loop, config.LoopHeartbeat, config.LoopUpload)
	}

	var sawFailure bool
	for _, entry := range health {
		if entry.Loop == config.LoopUpload {
			if entry.Runs == 0 {
				t.Error("the failing loop must still count its runs")
			}
			if entry.Failures == 0 || entry.LastError == "" {
				t.Error("a failing run must be counted and its error surfaced")
			}
			sawFailure = true
		}
	}
	if !sawFailure {
		t.Error("upload loop health is missing")
	}
}

func TestRunnerSurvivesCancelledParentContext(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	clock := adapters.NewFakeClock(start)
	cfg := newStubConfig(t)

	revision := cfg.Active()
	revision.JitterFraction = 0
	revision.HeartbeatInterval = 10 * time.Second
	cfg.set(revision)

	job := &counter{}
	runner := newRunner(t, cfg, clock, []scheduler.Spec{
		{Name: config.LoopHeartbeat, Job: job.job(clock.Now)},
	})

	ctx, cancel := context.WithCancel(context.Background())
	if err := runner.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	runUntil(t, clock, 10*time.Second, 30*time.Second, func() bool { return job.count() >= 1 })

	cancel()
	// Stop after the parent context is already cancelled must still return promptly.
	done := make(chan struct{})
	go func() {
		_ = runner.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after the parent context was cancelled")
	}
}

// waitFor polls until the condition holds or the deadline passes.
//
// A short poll is the deterministic way to observe an effect that a loop reaches on its
// own goroutine. The budget is a constant because every call site needs the same bound:
// a longer wait would only hide a scheduler that never fires.
func waitFor(t *testing.T, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(waitBudget)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("condition was not satisfied within %s", waitBudget)
}

// advance moves the fake clock forward by one step once the expected waits are parked.
//
// A loop registers its next wait only after its previous run returns, and a configuration
// change drops the parked wait and re-registers it. Advancing before the registration
// would miss the tick entirely, so the wait is observed first: that is what makes the
// sequence deterministic instead of timing-dependent.
func advance(t *testing.T, clock *adapters.FakeClock, waiters int, d time.Duration) {
	t.Helper()

	waitFor(t, func() bool { return clock.Waiters() >= waiters })
	clock.Advance(d)
}

// runUntil advances the clock in steps until the condition holds.
//
// A single jump fires each registered wait at most once, because a loop re-registers its
// next wait only after the previous run returns. Stepping the clock repeatedly is what lets
// a loop with a short cadence run several times inside a span, which is how a cadence
// assertion becomes meaningful.
//
// Each step waits for a parked wait first, so it never jumps past a timer that was about to
// be registered. The total span is bounded so a broken scheduler fails the test instead of
// hanging it.
func runUntil(t *testing.T, clock *adapters.FakeClock, step, span time.Duration, condition func() bool) {
	t.Helper()

	deadline := time.Now().Add(waitBudget)
	for elapsed := time.Duration(0); elapsed < span; elapsed += step {
		if condition() {
			return
		}
		for clock.Waiters() == 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		clock.Advance(step)
	}
	if !condition() {
		t.Fatalf("condition was not satisfied within the %s span", span)
	}
}
