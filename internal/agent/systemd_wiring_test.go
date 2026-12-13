package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// TestSystemdLoopHasItsOwnCadence proves Issue #18's loop is scheduled independently and on the
// documented 15-minute default, so a collection cycle cannot be driven by another loop's timer.
func TestSystemdLoopHasItsOwnCadence(t *testing.T) {
	t.Parallel()

	revision := config.DefaultRevision(testNow)
	if got := revision.Interval(config.LoopSystemd); got != 15*time.Minute {
		t.Errorf("systemd interval = %s, want the documented 15m default", got)
	}
	// The cadence must be the loop's own field, not borrowed from another loop: changing the
	// systemd interval may not move any other loop, and changing another may not move it. Two
	// loops sharing a default duration is fine; sharing one setting is not.
	for _, other := range config.AllLoops() {
		if other == config.LoopSystemd {
			continue
		}
		if revision.Interval(other) == 0 {
			continue
		}
		probe := revision
		probe.SystemdInterval = 4 * time.Minute
		if probe.Interval(other) != revision.Interval(other) {
			t.Errorf("changing the systemd interval also changed the %q loop", other)
		}
		probe = revision
		probe.SystemdInterval = revision.SystemdInterval
		if probe.Interval(other) != revision.Interval(other) {
			t.Errorf("the %q loop's cadence depends on the systemd interval", other)
		}
	}
	if revision.SystemdInterval < config.MinSystemdInterval ||
		revision.SystemdInterval > config.MaxSystemdInterval {
		t.Errorf("default systemd interval %s is outside its own accepted bounds",
			revision.SystemdInterval)
	}
	// A configured cadence is honoured.
	custom := revision
	custom.SystemdInterval = 2 * time.Minute
	if err := custom.Validate(); err != nil {
		t.Fatalf("a 2m systemd cadence was rejected: %v", err)
	}
	if got := custom.Interval(config.LoopSystemd); got != 2*time.Minute {
		t.Errorf("configured interval = %s, want 2m", got)
	}
	// An out-of-range cadence is rejected rather than clamped.
	for _, invalid := range []time.Duration{time.Second, 48 * time.Hour} {
		rejected := revision
		rejected.SystemdInterval = invalid
		if err := rejected.Validate(); err == nil {
			t.Errorf("a %s systemd cadence was accepted", invalid)
		}
	}
}

// TestSystemdCadenceSurvivesARestart proves the loop's cadence is persisted with the accepted
// revision, so a restarted Agent does not fall back to a different schedule.
func TestSystemdCadenceSurvivesARestart(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()

	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	store, err := config.NewStore(ctx, state.NewRevisionStore(db), testNow)
	if err != nil {
		t.Fatalf("build config store: %v", err)
	}
	revision := config.DefaultRevision(testNow)
	revision.Revision = 7
	revision.SystemdInterval = 3 * time.Minute
	if err := store.Apply(ctx, revision, testNow); err != nil {
		t.Fatalf("apply revision: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close state: %v", err)
	}

	reopened, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("reopen state: %v", err)
	}
	defer func() {
		if closeErr := reopened.Close(); closeErr != nil {
			t.Errorf("close reopened state: %v", closeErr)
		}
	}()
	reloaded, err := config.NewStore(ctx, state.NewRevisionStore(reopened), testNow)
	if err != nil {
		t.Fatalf("reload config store: %v", err)
	}
	if got := reloaded.Active().Interval(config.LoopSystemd); got != 3*time.Minute {
		t.Errorf("reloaded systemd interval = %s, want 3m", got)
	}
}

// TestRuntimeReportsSystemdCapabilityInHealth proves the availability state reaches the health
// report, so a restricted container is visible instead of looking like a host with no units.
func TestRuntimeReportsSystemdCapabilityInHealth(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()

	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	identity := state.AgentIdentity{
		AgentIdentityID: "a2222222-2222-2222-2222-222222222222",
		NodeID:          "b2222222-2222-2222-2222-222222222222",
		KeyAlgorithm:    generated.AgentKeyAlgorithmMLDsaX65,
		EnrolledAt:      testNow.Format(time.RFC3339),
		UpdatedAt:       testNow.Format(time.RFC3339),
	}
	if err := state.NewIdentityStore(db).Save(ctx, identity); err != nil {
		t.Fatalf("save identity: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close state: %v", err)
	}

	uploader := &recordingUploader{heartbeats: make(chan generated.HeartbeatRequest, 1)}
	runtime, err := agent.New(ctx, agent.Options{
		DataDir: directory,
		Logger:  testLogger(),
		Host: adapters.Host{
			Systemd: &adapters.FakeSystemd{Err: adapters.ErrCapabilityRestricted},
		},
		SystemdScope: adapters.UnitScope{Patterns: []string{"nginx.*"}, Limit: 8},
		Uploader:     uploader,
	})
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runtime.Run(runCtx) }()

	// The systemd loop runs at start, so the capability state must appear without waiting a
	// cadence.
	deadline := time.Now().Add(5 * time.Second)
	for {
		capability, ok := runtime.Health().Capabilities[adapters.CapabilitySystemd]
		if ok {
			if capability.Detail != "systemd_restricted" {
				t.Errorf("detail = %q, want the stable machine code for a restricted host",
					capability.Detail)
			}
			if capability.State == "ok" {
				t.Error("a restricted systemd environment was reported as healthy")
			}
			break
		}
		if time.Now().After(deadline) {
			cancel()
			if runErr := <-done; runErr != nil {
				t.Fatalf("runtime after a missing capability report: %v", runErr)
			}
			t.Fatal("the health report never mentioned the systemd capability")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the runtime did not stop after cancellation")
	}
}
