package agent

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"testing"
	"testing/synctest"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/scheduler"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
)

// pollTestFetcher satisfies config.Fetcher without touching a network or requiring a disk key.
type pollTestFetcher struct{}

// FetchConfig implements config.Fetcher.
func (pollTestFetcher) FetchConfig(context.Context, string) (generated.AgentConfigSnapshot, bool, error) {
	return generated.AgentConfigSnapshot{}, false, config.ErrNoConfiguration
}

func seedPollIdentity(t *testing.T, directory string) {
	t.Helper()
	ctx := context.Background()
	db, err := state.Open(ctx, directory)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	enrolled := state.AgentIdentity{
		AgentIdentityID: "a1711711-1711-4711-8171-171171171171",
		NodeID:          "b1711711-1711-4711-8171-171171171171",
		KeyAlgorithm:    generated.AgentKeyAlgorithmMLDsaX65,
		EnrolledAt:      "2026-12-27T00:00:00Z",
		UpdatedAt:       "2026-12-27T00:00:00Z",
	}
	if err := state.NewIdentityStore(db).Save(ctx, enrolled); err != nil {
		_ = db.Close()
		t.Fatalf("save identity: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close state: %v", err)
	}
}

func openPollRuntime(t *testing.T, directory string, options Options) *Runtime {
	t.Helper()
	options.DataDir = directory
	options.Logger = slog.New(slog.DiscardHandler)
	runtime, err := New(context.Background(), options)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })
	return runtime
}

// requirePollDetail checks the startup task_poll diagnostic without weakening probes.
func requirePollDetail(t *testing.T, runtime *Runtime, want string) {
	t.Helper()
	report := runtime.Health()
	if report.State != contract.HealthStateOk {
		t.Fatalf("readiness = %q, want ok", report.State)
	}
	if got := runtime.Liveness().State; got != contract.HealthStateOk {
		t.Fatalf("liveness = %q, want ok", got)
	}
	component := report.Capabilities[config.LoopTaskPoll]
	enabled := want == "enabled"
	state := contract.HealthStateUnavailable
	if enabled {
		state = contract.HealthStateOk
	}
	if component.Detail != want || component.State != state {
		t.Fatalf("task_poll = %+v, want %s (%s)", component, want, state)
	}
	if slices.Contains(runtime.runner.Loops(), config.LoopTaskPoll) != enabled {
		t.Fatalf("scheduled loops %v disagree with %s", runtime.runner.Loops(), want)
	}
}

func TestTaskPollingDisabledAtStartup(t *testing.T) {
	t.Parallel()
	for _, detail := range []string{"disabled_polling_off", "disabled_no_transport", "disabled_no_identity", "disabled_no_executor"} {
		t.Run(detail, func(t *testing.T) {
			directory := t.TempDir()
			client := &fakeTaskClient{}
			options := Options{}
			switch detail {
			case "disabled_no_transport":
				// Opted in, but the Agent is not enrolled so no signed client exists.
				options.TaskPolling = true
			case "disabled_no_identity":
				options.TaskClient = client
			case "disabled_no_executor":
				options.TaskClient = client
				seedPollIdentity(t, directory)
				options.Fetcher = pollTestFetcher{}
			}
			for range 2 {
				runtime := openPollRuntime(t, directory, options)
				requirePollDetail(t, runtime, detail)
				if err := runtime.Shutdown(context.Background()); err != nil {
					t.Fatalf("shutdown: %v", err)
				}
			}
			if client.claims != 0 || len(client.progress) != 0 || len(client.results) != 0 {
				t.Fatal("disabled task loop contacted the task client")
			}
		})
	}
}

// CheckLocal must forward the opt-in, otherwise -check reports polling off even
// when the operator asked for it and the stored client was never built.
func TestCheckLocalPreservesTaskPollingOptIn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		polling bool
		want    string
	}{
		{name: "default off", polling: false, want: "disabled_polling_off"},
		{name: "stored client wired", polling: true, want: "disabled_no_executor"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			directory := t.TempDir()
			seedPollIdentity(t, directory)
			if _, _, err := identity.NewFileStore(directory).LoadOrCreate(); err != nil {
				t.Fatalf("create test key: %v", err)
			}
			report, err := CheckLocal(context.Background(), Options{
				DataDir:     directory,
				Logger:      slog.New(slog.DiscardHandler),
				ServerURL:   "https://control.invalid",
				TaskPolling: tc.polling,
			})
			if err != nil {
				t.Fatalf("CheckLocal: %v", err)
			}
			if report.State != contract.HealthStateOk {
				t.Fatalf("readiness = %q, want ok", report.State)
			}
			component := report.Capabilities[config.LoopTaskPoll]
			if component.Detail != tc.want || component.State != contract.HealthStateUnavailable {
				t.Fatalf("task_poll = %+v, want %s (unavailable)", component, tc.want)
			}
		})
	}
}

func TestTaskPollingRequiresStoredKey(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	seedPollIdentity(t, directory)
	ctx := context.Background()
	options := Options{
		DataDir:     directory,
		Logger:      slog.New(slog.DiscardHandler),
		ServerURL:   "https://control.invalid",
		TaskPolling: true,
	}
	runtime, err := New(ctx, options)
	if runtime != nil {
		_ = runtime.Shutdown(ctx)
		t.Fatal("started an enrolled Agent without its key")
	}
	if !errors.Is(err, identity.ErrKeyMissing) {
		t.Fatalf("missing disk key: %v", err)
	}
	// Exercise local transport construction with a synthetic key. No server
	// verifies this fixture and no scheduler starts.
	if _, _, err := identity.NewFileStore(directory).LoadOrCreate(); err != nil {
		t.Fatalf("create test key: %v", err)
	}
	// The stored key now also signs task polling, so the detail advances past
	// disabled_no_transport. Without a host executor the loop stays out of the
	// scheduler, and reaching this detail proves the runtime built the task client.
	reopened := openPollRuntime(t, directory, options)
	requirePollDetail(t, reopened, "disabled_no_executor")
	if reopened.telemetryManager == nil {
		t.Fatal("stored telemetry transport was not configured")
	}
}

func TestTaskPollingEnabledAndIdle(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	seedPollIdentity(t, directory)
	for _, claimErr := range []error{nil, errors.New("claim unavailable")} {
		client := &fakeTaskClient{claimErr: claimErr}
		executor := &fakeExecutor{}
		runtime := openPollRuntime(t, directory, Options{
			Fetcher:      pollTestFetcher{},
			TaskClient:   client,
			TaskExecutor: executor,
		})
		requirePollDetail(t, runtime, "enabled")

		// Run the production task spec alone so unrelated host collectors cannot
		// race the startup check. Virtual time stays at the first poll.
		specs := buildSpecs(runtime)
		index := slices.IndexFunc(specs, func(spec scheduler.Spec) bool { return spec.Name == config.LoopTaskPoll })
		if index < 0 {
			t.Fatal("missing task poll spec")
		}
		synctest.Test(t, func(t *testing.T) {
			runner, err := scheduler.NewRunner(scheduler.Options{Config: runtime.store}, specs[index:index+1])
			if err != nil {
				t.Fatal(err)
			}
			if err := runner.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			if err := runner.Stop(); err != nil {
				t.Fatal(err)
			}
			got := runner.Health()[0]
			if got.Runs != 1 || (got.Failures == 1) != (claimErr != nil) || got.LastSuccess.IsZero() != (claimErr != nil) {
				t.Fatalf("scheduler health = %+v, claim error %v", got, claimErr)
			}
		})
		if client.claims != 1 || executor.ran != 0 {
			t.Fatalf("claims = %d executions = %d, want 1 and 0", client.claims, executor.ran)
		}
		if err := runtime.Shutdown(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}
