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

// TestPackagesLoopHasItsOwnCadence proves Issue #24's detection loop is scheduled independently
// on the documented six-hour default.
func TestPackagesLoopHasItsOwnCadence(t *testing.T) {
	t.Parallel()

	revision := config.DefaultRevision(testNow)
	if got := revision.Interval(config.LoopPackages); got != 6*time.Hour {
		t.Errorf("packages interval = %s, want the documented 6h default", got)
	}
	for _, other := range config.AllLoops() {
		if other == config.LoopPackages || other == config.LoopSystemd {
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
	}
}

// TestRuntimeReportsPackageCapabilityInHealth proves the package availability state reaches the
// health report, so a restricted container is visible instead of looking like a host with no
// updates.
func TestRuntimeReportsPackageCapabilityInHealth(t *testing.T) {
	ctx := context.Background()
	directory := t.TempDir()

	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	identity := state.AgentIdentity{
		AgentIdentityID: "a3333333-3333-3333-3333-333333333333",
		NodeID:          "b3333333-3333-3333-3333-333333333333",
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
		DataDir:      directory,
		Logger:       testLogger(),
		PackageLimit: 8,
		Host: adapters.Host{
			Packages: &adapters.FakePackages{DetectErr: adapters.ErrCapabilityRestricted},
		},
		Uploader: uploader,
	})
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- runtime.Run(runCtx) }()

	deadline := time.Now().Add(5 * time.Second)
	for {
		capability, ok := runtime.Health().Capabilities[adapters.CapabilityPackages]
		if ok {
			if capability.Detail != "package_manager_restricted" {
				t.Errorf("detail = %q, want the stable machine code for a restricted host",
					capability.Detail)
			}
			if capability.State == "ok" {
				t.Error("a restricted package environment was reported as healthy")
			}
			break
		}
		if time.Now().After(deadline) {
			cancel()
			if runErr := <-done; runErr != nil {
				t.Fatalf("runtime after a missing capability report: %v", runErr)
			}
			t.Fatal("the health report never mentioned the package capability")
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
