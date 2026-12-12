package agent_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// fakeConfigFetcher serves a controllable effective configuration.
type fakeConfigFetcher struct {
	snapshot    generated.AgentConfigSnapshot
	notModified bool
	err         error
}

// FetchConfig implements config.ConfigFetcher.
func (f *fakeConfigFetcher) FetchConfig(context.Context, string) (generated.AgentConfigSnapshot, bool, error) {
	return f.snapshot, f.notModified, f.err
}

// effectiveSnapshot builds the contract shape the runtime consumes.
func effectiveSnapshot(revision, heartbeat, normal int64) generated.AgentConfigSnapshot {
	return generated.AgentConfigSnapshot{
		Revision:                 revision,
		ETAG:                     `"rev-config"`,
		GeneratedAt:              time.Now().UTC(),
		HeartbeatIntervalSeconds: heartbeat,
		CollectionPolicy: generated.EffectiveCollectionPolicy{
			ResolvedFrom: generated.CollectionPolicyScopeGlobal,
			Revision:     1,
			RevisionID:   "00000000-0000-0000-0000-000000000001",
			Categories:   []generated.MetricCategory{generated.MetricCategoryBasic},
			Sampling: generated.SamplingPolicy{
				NormalSeconds:        normal,
				AnomalySeconds:       15,
				SevereAnomalySeconds: 5,
			},
			Upload: generated.UploadPolicy{
				NormalSeconds:               900,
				AnomalySeconds:              300,
				SevereAnomalyInitialSeconds: 60,
			},
		},
	}
}

// TestRuntimeAppliesFetchedConfigurationWithoutRestart proves the whole Agent sync seam:
// fetch, validate, persist and publish in one live Runtime.
func TestRuntimeAppliesFetchedConfigurationWithoutRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	fetcher := &fakeConfigFetcher{snapshot: effectiveSnapshot(1, 120, 45)}
	runtime, err := agent.New(ctx, agent.Options{
		DataDir:       t.TempDir(),
		Logger:        testLogger(),
		ConfigFetcher: fetcher,
	})
	if err != nil {
		t.Fatalf("build runtime: %v", err)
	}
	t.Cleanup(func() {
		if shutdownErr := runtime.Shutdown(ctx); shutdownErr != nil {
			t.Errorf("shutdown: %v", shutdownErr)
		}
	})

	if err := runtime.SyncConfig(ctx); err != nil {
		t.Fatalf("first config sync: %v", err)
	}
	active := runtime.Config().Active()
	if active.Revision != 1 {
		t.Errorf("revision = %d, want 1", active.Revision)
	}
	if active.HeartbeatInterval != 2*time.Minute || active.CollectionInterval != 45*time.Second {
		t.Errorf("cadence = %s/%s, want 2m/45s", active.HeartbeatInterval, active.CollectionInterval)
	}

	// A new revision changes the accepted cadence in the same running process.
	fetcher.snapshot = effectiveSnapshot(2, 60, 20)
	if err := runtime.SyncConfig(ctx); err != nil {
		t.Fatalf("second config sync: %v", err)
	}
	active = runtime.Config().Active()
	if active.Revision != 2 {
		t.Errorf("revision = %d, want 2", active.Revision)
	}
	if active.HeartbeatInterval != time.Minute || active.CollectionInterval != 20*time.Second {
		t.Errorf("cadence = %s/%s, want 1m/20s", active.HeartbeatInterval, active.CollectionInterval)
	}

	// Invalid and failed fetches keep the last accepted revision.
	fetcher.snapshot = effectiveSnapshot(3, 1, 20)
	if err := runtime.SyncConfig(ctx); err == nil {
		t.Fatal("an invalid revision must be reported")
	}
	if runtime.Config().Active().Revision != 2 {
		t.Errorf("invalid revision changed the active revision to %d", runtime.Config().Active().Revision)
	}
	fetcher.err = errors.New("control plane unavailable")
	if err := runtime.SyncConfig(ctx); err == nil {
		t.Fatal("a fetch failure must be reported")
	}
	if runtime.Config().Active().Revision != 2 {
		t.Errorf("fetch failure changed the active revision to %d", runtime.Config().Active().Revision)
	}
}
