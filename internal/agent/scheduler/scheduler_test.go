package scheduler_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
)

// These tests run inside a synctest bubble where the time package uses a fake clock
// that only advances when every goroutine is durably blocked. That makes cadence
// assertions exact: "ten minutes pass" really means ten minutes of virtual time with no
// wall-clock waiting, and no test can pass or fail because a goroutine happened to be
// scheduled late. The scheduler uses the real clock, which the bubble virtualizes.
//
// A test that leaves a goroutine running would hang the bubble, so every test stops its
// runner before returning.

// stubConfig is a settable scheduler.Configuration.
type stubConfig struct {
	mu       sync.Mutex
	revision config.Revision
}

// newStubConfig builds a configuration with a fixed revision and no jitter, so a cadence
// assertion is exact rather than statistical.
func newStubConfig() *stubConfig {
	revision := config.DefaultRevision(time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC))
	revision.JitterFraction = 0
	return &stubConfig{revision: revision}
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

// counter counts job runs and records an optional failure.
type counter struct {
	mu      sync.Mutex
	runs    int
	err     error
	blockOn chan struct{}
}

// job builds a scheduler.Job backed by the counter.
func (c *counter) job() scheduler.Job {
	return func(ctx context.Context) error {
		c.mu.Lock()
		c.runs++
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

// count reports the current run count.
func (c *counter) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runs
}

// newRunner builds a runner with the real (bubble-virtualized) clock.
func newRunner(t *testing.T, cfg scheduler.Configuration, specs []scheduler.Spec) *scheduler.Runner {
	t.Helper()

	runner, err := scheduler.NewRunner(scheduler.Options{Config: cfg}, specs)
	if err != nil {
		t.Fatalf("NewRunner: %v", err)
	}
	return runner
}

// start runs the runner and registers a stop that completes inside the bubble.
func start(t *testing.T, runner *scheduler.Runner) {
	t.Helper()

	if err := runner.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = runner.Stop() })
}

func TestNewRunnerRejectsInvalidSpecs(t *testing.T) {
	t.Parallel()

	cfg := newStubConfig()
	noop := func(context.Context) error { return nil }

	tests := []struct {
		name   string
		config scheduler.Configuration
		specs  []scheduler.Spec
	}{
		{"no config source", nil, []scheduler.Spec{{Name: "a", Job: noop}}},
		{"no loops", cfg, nil},
		{"empty name", cfg, []scheduler.Spec{{Name: "", Job: noop}}},
		{"no job", cfg, []scheduler.Spec{{Name: "a"}}},
		{"duplicate name", cfg, []scheduler.Spec{{Name: "a", Job: noop}, {Name: "a", Job: noop}}},
		{
			"backoff base above max",
			cfg,
			[]scheduler.Spec{{Name: "a", Job: noop, BackoffBase: time.Minute, MaxBackoff: time.Second}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			if _, err := scheduler.NewRunner(scheduler.Options{Config: test.config}, test.specs); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

// TestLoopsRunOnIndependentCadences is the acceptance criterion "the collection and
// upload cycles are independent": the heartbeat keeps its own cadence while the slower
// collection runs once.
func TestLoopsRunOnIndependentCadences(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = 2 * time.Minute
		revision.CollectionInterval = 10 * time.Minute
		cfg.set(revision)

		heartbeat := &counter{}
		collection := &counter{}
		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: heartbeat.job()},
			{Name: config.LoopCollection, Job: collection.job()},
		})
		start(t, runner)

		synctest.Sleep(10 * time.Minute)

		if got := heartbeat.count(); got != 5 {
			t.Errorf("heartbeat runs in 10m = %d, want 5 at a 2m cadence", got)
		}
		if got := collection.count(); got != 1 {
			t.Errorf("collection runs in 10m = %d, want 1 at a 10m cadence", got)
		}
	})
}

// TestCadenceChangeTakesEffectWithoutRestart proves a new revision changes the next wait
// without a restart, and that the change interrupts a pending wait rather than waiting
// out the old interval.
func TestCadenceChangeTakesEffectWithoutRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = time.Hour
		cfg.set(revision)

		heartbeat := &counter{}
		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: heartbeat.job()},
		})
		start(t, runner)

		// At an hourly cadence nothing runs within a minute.
		synctest.Sleep(time.Minute)
		if got := heartbeat.count(); got != 0 {
			t.Fatalf("heartbeat runs before its cadence = %d, want 0", got)
		}

		// A revision with a 30 second cadence must take effect immediately. If the loop
		// waited out the old hour first, this sleep would still show zero runs.
		revision.HeartbeatInterval = 30 * time.Second
		cfg.set(revision)
		runner.NotifyConfigChanged()

		synctest.Sleep(30 * time.Second)
		if got := heartbeat.count(); got != 1 {
			t.Errorf("heartbeat runs after the cadence change = %d, want 1", got)
		}
	})
}

// TestFailingLoopBacksOffWithoutBlockingOthers proves a failing loop slows down and that
// the other loops keep their own cadence.
func TestFailingLoopBacksOffWithoutBlockingOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = 10 * time.Second
		revision.UploadInterval = 10 * time.Second
		cfg.set(revision)

		failing := &counter{err: errors.New("network is unreachable")}
		healthy := &counter{}

		var (
			failedMu   sync.Mutex
			failedLoop []string
		)
		runner, err := scheduler.NewRunner(scheduler.Options{
			Config: cfg,
			OnLoopError: func(loop string, _ error) {
				failedMu.Lock()
				defer failedMu.Unlock()
				failedLoop = append(failedLoop, loop)
			},
		}, []scheduler.Spec{
			{Name: config.LoopUpload, Job: failing.job(), BackoffBase: time.Second, MaxBackoff: time.Minute},
			{Name: config.LoopHeartbeat, Job: healthy.job()},
		})
		if err != nil {
			t.Fatalf("NewRunner: %v", err)
		}
		start(t, runner)

		synctest.Sleep(10 * time.Second)
		if failing.count() != 1 || healthy.count() != 1 {
			t.Fatalf("runs after one interval = %d failing / %d healthy, want 1 / 1",
				failing.count(), healthy.count())
		}

		synctest.Sleep(50 * time.Second)

		// The healthy loop keeps its 10s cadence: six runs in sixty seconds.
		if got := healthy.count(); got != 6 {
			t.Errorf("healthy loop runs in 60s = %d, want 6", got)
		}
		// The failing loop backs off, so it runs strictly less often on the same cadence.
		if failing.count() >= healthy.count() {
			t.Errorf("failing loop ran %d times, healthy %d: backoff is not slowing it",
				failing.count(), healthy.count())
		}

		failedMu.Lock()
		defer failedMu.Unlock()
		if len(failedLoop) == 0 {
			t.Error("a failing loop must be reported so health can surface it")
		}
	})
}

// TestRunIsBoundedByTimeout proves a hung job cannot outlive its per-run deadline.
func TestRunIsBoundedByTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = 10 * time.Second
		cfg.set(revision)

		var (
			mu        sync.Mutex
			cancelled int
		)
		job := func(ctx context.Context) error {
			<-ctx.Done()
			mu.Lock()
			cancelled++
			mu.Unlock()
			return ctx.Err()
		}

		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: job, Timeout: 5 * time.Second},
		})
		start(t, runner)

		// The run starts at the 10s tick and its deadline expires 5s later, so the test
		// has to cross 15s. Sleeping only to the tick would assert before the deadline.
		synctest.Sleep(15 * time.Second)

		mu.Lock()
		defer mu.Unlock()
		if cancelled != 1 {
			t.Errorf("cancelled runs = %d, want 1: the 5s deadline must end the run", cancelled)
		}
	})
}

// TestStopWaitsForRunningLoops proves Stop does not return while a job is still running,
// which is what makes a flush after Stop meaningful.
func TestStopWaitsForRunningLoops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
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

		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: job, Timeout: time.Hour},
		})
		if err := runner.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}

		synctest.Sleep(10 * time.Second)
		select {
		case <-entered:
		default:
			t.Fatal("the job never started, so the assertion below would be vacuous")
		}

		if err := runner.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
		// Reaching this line means Stop waited for the job to observe cancellation. A
		// bubble would also hang here if Stop returned without the goroutine exiting.
		if got := runner.Health()[0].Runs; got != 1 {
			t.Errorf("runs = %d, want 1", got)
		}
	})
}

func TestStartTwiceIsRejected(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: func(context.Context) error { return nil }},
		})
		start(t, runner)

		if err := runner.Start(context.Background()); err == nil {
			t.Fatal("a second Start must be rejected so one loop cannot run twice")
		}
	})
}

// TestLoopWithoutCadenceParks proves an unknown loop name parks instead of spinning or
// dividing by a zero interval.
func TestLoopWithoutCadenceParks(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		job := &counter{}
		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: "not_a_configured_loop", Job: job.job()},
		})
		start(t, runner)

		synctest.Sleep(time.Hour)
		if got := job.count(); got != 0 {
			t.Errorf("parked loop ran %d times, want 0", got)
		}
	})
}

// TestHealthReportsPerLoopAccounting proves a failed run is counted and its error
// surfaced, which is what health and any future readiness probe depend on.
func TestHealthReportsPerLoopAccounting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = 10 * time.Second
		revision.UploadInterval = 10 * time.Second
		cfg.set(revision)

		ok := &counter{}
		bad := &counter{err: errors.New("boom")}

		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: ok.job()},
			{Name: config.LoopUpload, Job: bad.job(), BackoffBase: time.Second},
		})
		start(t, runner)

		synctest.Sleep(10 * time.Second)

		health := runner.Health()
		if len(health) != 2 {
			t.Fatalf("health entries = %d, want 2", len(health))
		}
		// Spec order is preserved so a report is stable between runs.
		if health[0].Loop != config.LoopHeartbeat || health[1].Loop != config.LoopUpload {
			t.Errorf("health order = %q,%q, want %q,%q",
				health[0].Loop, health[1].Loop, config.LoopHeartbeat, config.LoopUpload)
		}
		if health[0].Runs != 1 || health[0].Failures != 0 {
			t.Errorf("heartbeat health = %+v, want one successful run", health[0])
		}
		if health[1].Runs != 1 || health[1].Failures != 1 {
			t.Errorf("upload health = %+v, want one failed run", health[1])
		}
		if health[1].LastError == "" {
			t.Error("a failed run must surface its error")
		}
	})
}

// TestRunnerSurvivesCancelledParentContext proves Stop still returns once the parent
// context is already cancelled, which is the shutdown path a signal handler takes.
func TestRunnerSurvivesCancelledParentContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = 10 * time.Second
		cfg.set(revision)

		job := &counter{}
		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: job.job()},
		})

		ctx, cancel := context.WithCancel(context.Background())
		if err := runner.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}

		synctest.Sleep(10 * time.Second)
		if got := job.count(); got != 1 {
			t.Fatalf("runs = %d, want 1", got)
		}

		cancel()
		if err := runner.Stop(); err != nil {
			t.Fatalf("Stop: %v", err)
		}
	})
}

// TestRunOnStartRunsImmediately proves a loop marked RunOnStart does not wait a full
// interval before its first run, which is what a heartbeat needs.
func TestRunOnStartRunsImmediately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		revision := cfg.Active()
		revision.HeartbeatInterval = time.Hour
		cfg.set(revision)

		job := &counter{}
		runner := newRunner(t, cfg, []scheduler.Spec{
			{Name: config.LoopHeartbeat, Job: job.job(), RunOnStart: true},
		})
		start(t, runner)

		// No time has passed: the run must already have happened.
		synctest.Wait()
		if got := job.count(); got != 1 {
			t.Errorf("runs before any interval = %d, want 1 for RunOnStart", got)
		}
	})
}

// TestAdaptiveCadenceOverrideTakesEffect proves a Spec.Cadence function is re-read before
// every wait, which is how the telemetry tier changes sampling and upload frequency without
// restarting a loop.
func TestAdaptiveCadenceOverrideTakesEffect(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newStubConfig()
		counter := &counter{}
		var mu sync.Mutex
		cadence := 60 * time.Second
		runner := newRunner(t, cfg, []scheduler.Spec{{
			Name:       "adaptive",
			Job:        counter.job(),
			RunOnStart: true,
			Cadence: func(config.Revision) time.Duration {
				mu.Lock()
				defer mu.Unlock()
				return cadence
			},
		}})
		start(t, runner)

		synctest.Sleep(time.Second)
		if got := counter.count(); got != 1 {
			t.Fatalf("runs after start = %d, want 1", got)
		}
		mu.Lock()
		cadence = 5 * time.Second
		mu.Unlock()
		runner.NotifyConfigChanged()
		synctest.Sleep(5 * time.Second)
		if got := counter.count(); got != 2 {
			t.Fatalf("runs after the 5s cadence = %d, want 2", got)
		}
	})
}
