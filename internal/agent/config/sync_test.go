package config_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// fakeFetcher is a controllable configuration endpoint.
type fakeFetcher struct {
	snapshot    generated.AgentConfigSnapshot
	notModified bool
	err         error
	calls       int
	etags       []string
}

// FetchConfig implements config.Fetcher.
func (f *fakeFetcher) FetchConfig(_ context.Context, etag string) (generated.AgentConfigSnapshot, bool, error) {
	f.calls++
	f.etags = append(f.etags, etag)
	return f.snapshot, f.notModified, f.err
}

// snapshotFor builds a complete contract snapshot.
func snapshotFor(revision int64, heartbeat int64, normal int64,
	categories ...generated.MetricCategory) generated.AgentConfigSnapshot {
	return generated.AgentConfigSnapshot{
		Revision:                 revision,
		ETAG:                     fmt.Sprintf(`"rev-%d"`, revision),
		GeneratedAt:              testNow,
		HeartbeatIntervalSeconds: heartbeat,
		CollectionPolicy: generated.EffectiveCollectionPolicy{
			ResolvedFrom: generated.CollectionPolicyScopeGlobal,
			Revision:     1,
			RevisionID:   "00000000-0000-0000-0000-000000000001",
			Categories:   categories,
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

// TestSyncerAppliesNewRevisionsWithoutRestart proves a fetched revision takes effect and
// survives a restart.
func TestSyncerAppliesNewRevisionsWithoutRestart(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	persister := &fakePersister{}
	store, err := config.NewStore(ctx, persister, testNow)
	if err != nil {
		t.Fatalf("build store: %v", err)
	}
	fetcher := &fakeFetcher{snapshot: snapshotFor(1, 120, 30,
		generated.MetricCategoryBasic, generated.MetricCategoryDisk)}
	syncer, err := config.NewSyncer(store, fetcher, func() time.Time { return testNow })
	if err != nil {
		t.Fatalf("build syncer: %v", err)
	}

	result, err := syncer.Sync(ctx)
	if err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if !result.Applied || result.Revision != 1 {
		t.Fatalf("first sync result = %+v, want applied revision 1", result)
	}
	if got := store.Active().HeartbeatInterval; got != 2*time.Minute {
		t.Errorf("heartbeat = %s, want 2m", got)
	}
	if got := store.Active().CollectionInterval; got != 30*time.Second {
		t.Errorf("collection = %s, want 30s", got)
	}
	if len(store.Active().EnabledCategories) != 2 {
		t.Errorf("categories = %v, want basic and disk", store.Active().EnabledCategories)
	}
	if persister.saves != 1 {
		t.Errorf("persister saves = %d, want 1", persister.saves)
	}
	if fetcher.etags[0] != "" {
		t.Errorf("first conditional request sent ETag %q, want empty", fetcher.etags[0])
	}

	// A 304 must not rewrite the accepted revision or the durable row.
	fetcher.notModified = true
	result, err = syncer.Sync(ctx)
	if err != nil {
		t.Fatalf("not-modified sync: %v", err)
	}
	if !result.NotModified || persister.saves != 1 {
		t.Errorf("not-modified sync = %+v saves=%d, want no write", result, persister.saves)
	}
	fetcher.notModified = false

	fetcher.snapshot = snapshotFor(2, 300, 60, generated.MetricCategoryBasic)
	result, err = syncer.Sync(ctx)
	if err != nil {
		t.Fatalf("second sync: %v", err)
	}
	if !result.Applied || store.Active().Revision != 2 {
		t.Fatalf("second sync result = %+v active=%d", result, store.Active().Revision)
	}
	if fetcher.etags[len(fetcher.etags)-1] != `"rev-1"` {
		t.Errorf("conditional ETag = %q, want the accepted revision validator",
			fetcher.etags[len(fetcher.etags)-1])
	}
	if persister.saves != 2 {
		t.Errorf("persister saves = %d, want 2", persister.saves)
	}

	// A restart reads the durable row, not the in-memory value.
	restarted, err := config.NewStore(ctx, persister, testNow)
	if err != nil {
		t.Fatalf("restart store: %v", err)
	}
	if restarted.Active().Revision != 2 {
		t.Errorf("revision after restart = %d, want 2", restarted.Active().Revision)
	}
	if restarted.Active().HeartbeatInterval != 5*time.Minute {
		t.Errorf("heartbeat after restart = %s, want 5m", restarted.Active().HeartbeatInterval)
	}
}

// TestSyncerKeepsLastAcceptedRevisionOnFailure proves every failure mode is non-destructive.
func TestSyncerKeepsLastAcceptedRevisionOnFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	persister := &fakePersister{}
	store, err := config.NewStore(ctx, persister, testNow)
	if err != nil {
		t.Fatalf("build store: %v", err)
	}
	fetcher := &fakeFetcher{snapshot: snapshotFor(2, 120, 30, generated.MetricCategoryBasic)}
	syncer, err := config.NewSyncer(store, fetcher, func() time.Time { return testNow })
	if err != nil {
		t.Fatalf("build syncer: %v", err)
	}
	if _, err := syncer.Sync(ctx); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// Delivery failure.
	fetcher.err = errors.New("network down")
	if _, err := syncer.Sync(ctx); err == nil {
		t.Fatal("a fetch failure must be reported")
	}
	if store.Active().Revision != 2 || syncer.LastError() == nil {
		t.Errorf("fetch failure changed the active revision or was not reported")
	}

	// Invalid configuration.
	fetcher.err = nil
	fetcher.snapshot = snapshotFor(3, 1, 30, generated.MetricCategoryBasic)
	if _, err := syncer.Sync(ctx); err == nil {
		t.Fatal("an invalid heartbeat cadence must be rejected")
	}
	if store.Active().Revision != 2 {
		t.Errorf("invalid revision changed the active revision to %d", store.Active().Revision)
	}

	// Stale revision.
	fetcher.snapshot = snapshotFor(1, 120, 30, generated.MetricCategoryBasic)
	if _, err := syncer.Sync(ctx); !errors.Is(err, config.ErrStaleRevision) {
		t.Fatalf("stale revision error = %v, want ErrStaleRevision", err)
	}
	if store.Active().Revision != 2 {
		t.Errorf("stale revision changed the active revision to %d", store.Active().Revision)
	}

	// Persistence failure.
	persister.saveErr = errors.New("disk full")
	fetcher.snapshot = snapshotFor(3, 120, 30, generated.MetricCategoryBasic)
	if _, err := syncer.Sync(ctx); err == nil {
		t.Fatal("a persistence failure must be reported")
	}
	if store.Active().Revision != 2 {
		t.Errorf("a failed save changed the active revision to %d", store.Active().Revision)
	}
}

// TestSyncerTreatsNoConfigurationAsIdle keeps a fresh deployment out of a failure loop.
func TestSyncerTreatsNoConfigurationAsIdle(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	persister := &fakePersister{}
	store, err := config.NewStore(ctx, persister, testNow)
	if err != nil {
		t.Fatalf("build store: %v", err)
	}
	fetcher := &fakeFetcher{err: config.ErrNoConfiguration}
	syncer, err := config.NewSyncer(store, fetcher, func() time.Time { return testNow })
	if err != nil {
		t.Fatalf("build syncer: %v", err)
	}
	result, err := syncer.Sync(ctx)
	if err != nil {
		t.Fatalf("no-configuration sync: %v", err)
	}
	if !result.NoConfiguration || result.Applied {
		t.Errorf("result = %+v, want no configuration", result)
	}
	if persister.saves != 0 {
		t.Errorf("no-configuration sync saved %d revisions, want 0", persister.saves)
	}
	if store.Active().Revision != 0 {
		t.Errorf("active revision = %d, want the local default 0", store.Active().Revision)
	}
}

// TestFromSnapshotCopiesCategoryGate proves the categories reach the local revision.
func TestFromSnapshotCopiesCategoryGate(t *testing.T) {
	t.Parallel()

	snapshot := snapshotFor(4, 120, 30,
		generated.MetricCategoryBasic, generated.MetricCategoryDisk, generated.MetricCategoryNetwork)
	revision, err := config.FromSnapshot(snapshot, testNow)
	if err != nil {
		t.Fatalf("FromSnapshot: %v", err)
	}
	want := []contract.MetricCategory{
		contract.MetricCategoryBasic,
		contract.MetricCategoryDisk,
		contract.MetricCategoryNetwork,
	}
	if len(revision.EnabledCategories) != len(want) {
		t.Fatalf("categories = %v, want %v", revision.EnabledCategories, want)
	}
	for index := range want {
		if revision.EnabledCategories[index] != want[index] {
			t.Errorf("category %d = %q, want %q", index, revision.EnabledCategories[index], want[index])
		}
	}
	if got := revision.Interval(config.LoopConfig); got != config.DefaultConfigSyncInterval {
		t.Errorf("config loop interval = %s, want %s", got, config.DefaultConfigSyncInterval)
	}
}

// TestValidateRejectsAnIncoherentCategoryGate proves a broken gate cannot be accepted.
func TestValidateRejectsAnIncoherentCategoryGate(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		categories []contract.MetricCategory
	}{
		{"missing basic", []contract.MetricCategory{contract.MetricCategoryDisk}},
		{"unknown category", []contract.MetricCategory{contract.MetricCategoryBasic, "gpu"}},
		{"duplicate category", []contract.MetricCategory{contract.MetricCategoryBasic, contract.MetricCategoryBasic}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			revision := config.DefaultRevision(testNow)
			revision.EnabledCategories = test.categories
			if err := revision.Validate(); !errors.Is(err, config.ErrInvalidRevision) {
				t.Errorf("Validate error = %v, want ErrInvalidRevision", err)
			}
		})
	}
}

// resetFetcher adds the optional baseline-reset method without changing the base Fetcher.
type resetFetcher struct {
	*fakeFetcher
	resetToken string
}

func (f *resetFetcher) FetchConfigWithReset(ctx context.Context, etag string) (generated.AgentConfigSnapshot, string, bool, error) {
	snapshot, notModified, err := f.FetchConfig(ctx, etag)
	return snapshot, f.resetToken, notModified, err
}

// TestSyncerStoresBaselineResetTokenOn304 proves the reset token travels on a conditional
// response, where no new configuration revision is applied.
func TestSyncerStoresBaselineResetTokenOn304(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store, err := config.NewStore(ctx, &fakePersister{}, testNow)
	if err != nil {
		t.Fatalf("build store: %v", err)
	}
	fetcher := &resetFetcher{
		fakeFetcher: &fakeFetcher{notModified: true},
		resetToken:  "reset-9",
	}
	syncer, err := config.NewSyncer(store, fetcher, func() time.Time { return testNow })
	if err != nil {
		t.Fatalf("build syncer: %v", err)
	}
	result, err := syncer.Sync(ctx)
	if err != nil {
		t.Fatalf("sync: %v", err)
	}
	if !result.NotModified {
		t.Fatalf("sync result = %+v, want not modified", result)
	}
	if got := store.BaselineResetToken(); got != "reset-9" {
		t.Fatalf("stored reset token = %q, want reset-9", got)
	}
}
