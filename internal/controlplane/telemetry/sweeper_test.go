package telemetry_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
)

// sweepRecorder records sweep calls and can fail them.
type sweepRecorder struct {
	mu    sync.Mutex
	calls int
	err   error
	seen  chan struct{}
}

// SubmitHeartbeat implements app.HeartbeatService; the sweep does not use it.
func (r *sweepRecorder) SubmitHeartbeat(context.Context, app.Actor, domain.Heartbeat) (domain.HeartbeatAck, error) {
	return domain.HeartbeatAck{}, nil
}

// EvaluateConnectivity implements app.HeartbeatService.
func (r *sweepRecorder) EvaluateConnectivity(_ context.Context, _ domain.Timestamp) ([]domain.ConnectivityTransition, error) {
	r.mu.Lock()
	r.calls++
	err := r.err
	r.mu.Unlock()
	select {
	case r.seen <- struct{}{}:
	default:
	}
	return nil, err
}

// count reports how many sweeps ran.
func (r *sweepRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

// TestSweeperRunsOnStartAndStopsCleanly proves the Control Plane's liveness loop is
// started, runs immediately, keeps its cadence and stops without leaving a goroutine.
func TestSweeperRunsOnStartAndStopsCleanly(t *testing.T) {
	t.Parallel()

	recorder := &sweepRecorder{seen: make(chan struct{}, 1)}
	sweeper, err := controltelemetry.NewSweeper(controltelemetry.SweeperConfig{
		Service:  recorder,
		Interval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("build sweeper: %v", err)
	}
	if err := sweeper.Start(context.Background()); err != nil {
		t.Fatalf("start sweeper: %v", err)
	}
	select {
	case <-recorder.seen:
	case <-time.After(2 * time.Second):
		sweeper.Stop()
		t.Fatal("the sweeper did not evaluate connectivity after Start")
	}
	deadline := time.Now().Add(2 * time.Second)
	for recorder.count() < 2 {
		if time.Now().After(deadline) {
			sweeper.Stop()
			t.Fatalf("sweeps = %d, want at least 2 on the configured cadence", recorder.count())
		}
		time.Sleep(time.Millisecond)
	}
	sweeper.Stop()
	after := recorder.count()
	time.Sleep(20 * time.Millisecond)
	if got := recorder.count(); got != after {
		t.Fatalf("sweeps continued after Stop: %d then %d", after, got)
	}
	// Stop is idempotent; a second call must not block or panic.
	sweeper.Stop()
}

// TestSweeperRejectsASecondStart proves the loop has one owner.
func TestSweeperRejectsASecondStart(t *testing.T) {
	t.Parallel()

	sweeper, err := controltelemetry.NewSweeper(controltelemetry.SweeperConfig{
		Service:  &sweepRecorder{seen: make(chan struct{}, 1)},
		Interval: time.Hour,
	})
	if err != nil {
		t.Fatalf("build sweeper: %v", err)
	}
	if err := sweeper.Start(context.Background()); err != nil {
		t.Fatalf("first start: %v", err)
	}
	defer sweeper.Stop()
	if err := sweeper.Start(context.Background()); err == nil {
		t.Fatal("a second Start was accepted")
	}
}

// TestSweeperValidatesConfig proves an unusable sweep is refused at construction.
func TestSweeperValidatesConfig(t *testing.T) {
	t.Parallel()

	if _, err := controltelemetry.NewSweeper(controltelemetry.SweeperConfig{Interval: time.Minute}); err == nil {
		t.Fatal("a sweeper without a service was accepted")
	}
	if _, err := controltelemetry.NewSweeper(controltelemetry.SweeperConfig{
		Service: &sweepRecorder{seen: make(chan struct{}, 1)},
	}); err == nil {
		t.Fatal("a sweeper without an interval was accepted")
	}
}

// TestSweeperKeepsRunningAfterAFailedSweep proves one bad evaluation does not stop
// liveness classification forever.
func TestSweeperKeepsRunningAfterAFailedSweep(t *testing.T) {
	t.Parallel()

	recorder := &sweepRecorder{seen: make(chan struct{}, 1), err: errors.New("database unavailable")}
	sweeper, err := controltelemetry.NewSweeper(controltelemetry.SweeperConfig{
		Service:  recorder,
		Interval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("build sweeper: %v", err)
	}
	if err := sweeper.Start(context.Background()); err != nil {
		t.Fatalf("start sweeper: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for recorder.count() < 2 {
		if time.Now().After(deadline) {
			sweeper.Stop()
			t.Fatalf("sweeps after a failure = %d, want the loop to keep running", recorder.count())
		}
		time.Sleep(time.Millisecond)
	}
	sweeper.Stop()
}
