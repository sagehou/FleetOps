package agent_test

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// testLogger discards output so a passing run is quiet.
func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

// testNow is a fixed instant, so a failure message is reproducible.
var testNow = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func TestNewRequiresDataDir(t *testing.T) {
	t.Parallel()

	if _, err := agent.New(context.Background(), agent.Options{Logger: testLogger()}); err == nil {
		t.Fatal("expected an error when the data directory is missing")
	}
}

func TestNewRequiresLogger(t *testing.T) {
	t.Parallel()

	if _, err := agent.New(context.Background(), agent.Options{DataDir: t.TempDir()}); err == nil {
		t.Fatal("expected an error when the logger is missing")
	}
}

func TestNewCreatesLocalStateOnFirstStart(t *testing.T) {
	t.Parallel()

	runtime, err := agent.New(context.Background(), agent.Options{
		DataDir: t.TempDir(),
		Logger:  testLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })

	report := runtime.Health()
	if report.State != contract.HealthStateOk {
		t.Errorf("health state = %q, want ok on a fresh start", report.State)
	}
	if report.Database == nil || report.Database.State != contract.HealthStateOk {
		t.Errorf("database health = %+v, want ok", report.Database)
	}
	// A fresh Agent runs on the documented defaults, not on an absent revision.
	if got := runtime.Config().Active().Revision; got != 0 {
		t.Errorf("config revision = %d, want 0 before any server revision", got)
	}
}

func TestLivenessIgnoresDependencies(t *testing.T) {
	t.Parallel()

	runtime, err := agent.New(context.Background(), agent.Options{
		DataDir: t.TempDir(),
		Logger:  testLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })

	// Liveness must stay ok even though the Control Plane is not reachable in a unit
	// test: restarting a healthy process cannot fix an upstream outage.
	if got := runtime.Liveness().State; got != contract.HealthStateOk {
		t.Errorf("liveness = %q, want ok", got)
	}
}

func TestApplyRevisionPersistsAndReports(t *testing.T) {
	t.Parallel()

	runtime, err := agent.New(context.Background(), agent.Options{
		DataDir: t.TempDir(),
		Logger:  testLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })

	revision := config.DefaultRevision(testNow)
	revision.Revision = 6
	revision.HeartbeatInterval = 90 * time.Second
	if err := runtime.ApplyRevision(context.Background(), revision, testNow); err != nil {
		t.Fatalf("ApplyRevision: %v", err)
	}

	if got := runtime.Config().Active().Revision; got != 6 {
		t.Errorf("active revision = %d, want 6", got)
	}
	if got := runtime.Config().Active().HeartbeatInterval; got != 90*time.Second {
		t.Errorf("heartbeat = %s, want 90s", got)
	}
	if report := runtime.Health(); report.Config == nil || report.Config.State != contract.HealthStateOk {
		t.Errorf("config health = %+v, want ok after an accepted revision", report.Config)
	}
}

func TestApplyRevisionRejectsInvalidRevision(t *testing.T) {
	t.Parallel()

	runtime, err := agent.New(context.Background(), agent.Options{
		DataDir: t.TempDir(),
		Logger:  testLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })

	bad := config.DefaultRevision(testNow)
	bad.Revision = 3
	bad.CollectionInterval = time.Second // below the local minimum

	if err := runtime.ApplyRevision(context.Background(), bad, testNow); err == nil {
		t.Fatal("expected the invalid revision to be rejected")
	}
	// A rejected revision must leave the Agent on its previous cadence.
	if got := runtime.Config().Active().Revision; got != 0 {
		t.Errorf("active revision = %d, want 0 after a rejected update", got)
	}
}

func TestAcceptedRevisionSurvivesRestart(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	first, err := agent.New(context.Background(), agent.Options{DataDir: dir, Logger: testLogger()})
	if err != nil {
		t.Fatalf("first New: %v", err)
	}
	revision := config.DefaultRevision(testNow)
	revision.Revision = 12
	revision.UploadInterval = 5 * time.Minute
	if err := first.ApplyRevision(context.Background(), revision, testNow); err != nil {
		t.Fatalf("ApplyRevision: %v", err)
	}
	if err := first.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	// A restart must resume on the accepted revision, not on the defaults: that is
	// the whole point of persisting it before publishing it.
	second, err := agent.New(context.Background(), agent.Options{DataDir: dir, Logger: testLogger()})
	if err != nil {
		t.Fatalf("second New: %v", err)
	}
	t.Cleanup(func() { _ = second.Shutdown(context.Background()) })

	restored := second.Config().Active()
	if restored.Revision != 12 {
		t.Errorf("restored revision = %d, want 12", restored.Revision)
	}
	if restored.UploadInterval != 5*time.Minute {
		t.Errorf("restored upload interval = %s, want 5m", restored.UploadInterval)
	}
}

func TestRunStartsAndStopsCleanly(t *testing.T) {
	t.Parallel()

	runtime, err := agent.New(context.Background(), agent.Options{
		DataDir:         t.TempDir(),
		Logger:          testLogger(),
		ShutdownTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runtime.Run(ctx) }()

	// Give the loops a moment to start, then request shutdown the way systemd does.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run returned %v, want nil on a clean shutdown", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
}

func TestShutdownIsIdempotentEnoughToCloseOnce(t *testing.T) {
	t.Parallel()

	runtime, err := agent.New(context.Background(), agent.Options{
		DataDir:         t.TempDir(),
		Logger:          testLogger(),
		ShutdownTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if err := runtime.Shutdown(context.Background()); err != nil {
		t.Fatalf("first Shutdown: %v", err)
	}
	// A second close on an already closed handle must not report a spurious failure
	// that a unit file would read as a crash.
	if err := runtime.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
}
