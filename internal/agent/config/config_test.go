package config_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// fakePersister is an in-memory config.Persister.
type fakePersister struct {
	stored   config.StoredRevision
	hasValue bool
	loadErr  error
	saveErr  error
	saves    int
}

func (f *fakePersister) LoadRevision(context.Context) (config.StoredRevision, error) {
	if f.loadErr != nil {
		return config.StoredRevision{}, f.loadErr
	}
	if !f.hasValue {
		return config.StoredRevision{}, config.ErrNoRevision
	}
	return f.stored, nil
}

func (f *fakePersister) SaveRevision(_ context.Context, revision config.StoredRevision) error {
	if f.saveErr != nil {
		return f.saveErr
	}
	f.saves++
	f.stored = revision
	f.hasValue = true
	return nil
}

// testNow is a fixed instant, so a failure message is reproducible.
var testNow = time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)

func TestDefaultRevisionIsValid(t *testing.T) {
	t.Parallel()

	revision := config.DefaultRevision(testNow)
	if err := revision.Validate(); err != nil {
		t.Fatalf("default revision is not valid: %v", err)
	}
	if revision.Revision != 0 {
		t.Errorf("default revision token = %d, want 0", revision.Revision)
	}
}

func TestValidateRejectsOutOfRangeCadences(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		mutate func(*config.Revision)
	}{
		{"heartbeat too short", func(r *config.Revision) { r.HeartbeatInterval = time.Second }},
		{"heartbeat too long", func(r *config.Revision) { r.HeartbeatInterval = 24 * time.Hour }},
		{"task poll too short", func(r *config.Revision) { r.TaskPollInterval = time.Millisecond }},
		{"collection too short", func(r *config.Revision) { r.CollectionInterval = time.Second }},
		{"upload too short", func(r *config.Revision) { r.UploadInterval = time.Second }},
		{"inventory too long", func(r *config.Revision) { r.InventoryInterval = 365 * 24 * time.Hour }},
		{"jitter negative", func(r *config.Revision) { r.JitterFraction = -0.1 }},
		{"jitter too large", func(r *config.Revision) { r.JitterFraction = 0.9 }},
		{"negative revision token", func(r *config.Revision) { r.Revision = -1 }},
		{"retention too short", func(r *config.Revision) { r.Limits.OfflineBufferRetention = time.Minute }},
		{"buffer too small", func(r *config.Revision) { r.Limits.OfflineBufferMaxBytes = 1 }},
		{"log lines zero", func(r *config.Revision) { r.Limits.MaxLogLinesPerRequest = 0 }},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			revision := config.DefaultRevision(testNow)
			test.mutate(&revision)

			err := revision.Validate()
			if err == nil {
				t.Fatal("expected a validation error")
			}
			if !errors.Is(err, config.ErrInvalidRevision) {
				t.Errorf("error = %v, want it to wrap ErrInvalidRevision", err)
			}
		})
	}
}

func TestIntervalsAreIndependentPerLoop(t *testing.T) {
	t.Parallel()

	revision := config.DefaultRevision(testNow)
	revision.HeartbeatInterval = 30 * time.Second
	revision.CollectionInterval = 2 * time.Minute
	revision.UploadInterval = 10 * time.Minute

	intervals := revision.Intervals()
	if got := intervals[config.LoopHeartbeat]; got != 30*time.Second {
		t.Errorf("heartbeat = %s, want 30s", got)
	}
	if got := intervals[config.LoopCollection]; got != 2*time.Minute {
		t.Errorf("collection = %s, want 2m", got)
	}
	if got := intervals[config.LoopUpload]; got != 10*time.Minute {
		t.Errorf("upload = %s, want 10m", got)
	}
	for _, loop := range config.AllLoops() {
		if _, ok := intervals[loop]; !ok {
			t.Errorf("intervals is missing loop %q", loop)
		}
	}
}

func TestIntervalRejectsUnknownLoop(t *testing.T) {
	t.Parallel()

	revision := config.DefaultRevision(testNow)
	if got := revision.Interval("not_a_loop"); got != 0 {
		t.Errorf("Interval(unknown) = %s, want 0 so the loop is not scheduled", got)
	}
}

func TestFromSnapshotUsesContractCadences(t *testing.T) {
	t.Parallel()

	taskPoll := int64(45)
	snapshot := generated.AgentConfigSnapshot{
		Revision:                 7,
		ETAG:                     `"rev-7"`,
		GeneratedAt:              testNow.Add(-time.Minute),
		HeartbeatIntervalSeconds: 120,
		TaskPollIntervalSeconds:  &taskPoll,
		CollectionPolicy: generated.EffectiveCollectionPolicy{
			Sampling: generated.SamplingPolicy{NormalSeconds: 30, AnomalySeconds: 15, SevereAnomalySeconds: 5},
			Upload:   generated.UploadPolicy{NormalSeconds: 600, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60},
		},
		Limits: &generated.AgentRuntimeLimits{
			OfflineBufferRetentionHours: 48,
			OfflineBufferMaxBytes:       128 << 20,
			MaxLogLinesPerRequest:       2000,
		},
		EnabledCapabilities: []generated.AgentCapabilityKind{
			generated.AgentCapabilityKindInventory,
			generated.AgentCapabilityKindMetrics,
		},
	}

	revision, err := config.FromSnapshot(snapshot, testNow)
	if err != nil {
		t.Fatalf("FromSnapshot: %v", err)
	}

	if revision.Revision != 7 || revision.ETag != `"rev-7"` {
		t.Errorf("revision token/etag = %d/%q, want 7/%q", revision.Revision, revision.ETag, `"rev-7"`)
	}
	if revision.HeartbeatInterval != 2*time.Minute {
		t.Errorf("heartbeat = %s, want 2m", revision.HeartbeatInterval)
	}
	if revision.TaskPollInterval != 45*time.Second {
		t.Errorf("task poll = %s, want 45s", revision.TaskPollInterval)
	}
	// The collection and upload cadences come from the effective policy, which the
	// Control Plane already resolved: the Agent never merges policies itself.
	if revision.CollectionInterval != 30*time.Second {
		t.Errorf("collection = %s, want 30s from sampling.normal_seconds", revision.CollectionInterval)
	}
	if revision.UploadInterval != 10*time.Minute {
		t.Errorf("upload = %s, want 10m from upload.normal_seconds", revision.UploadInterval)
	}
	if revision.Limits.OfflineBufferRetention != 48*time.Hour {
		t.Errorf("retention = %s, want 48h", revision.Limits.OfflineBufferRetention)
	}
	if revision.Limits.OfflineBufferMaxBytes != 128<<20 {
		t.Errorf("buffer max = %d, want %d", revision.Limits.OfflineBufferMaxBytes, int64(128<<20))
	}
	if !revision.HasCapability(generated.AgentCapabilityKindMetrics) {
		t.Error("metrics capability was not carried over")
	}
	if revision.HasCapability(generated.AgentCapabilityKindLogStream) {
		t.Error("a capability that was not enabled must not report as present")
	}
	// The acceptance instant is local and must not be replaced by the server
	// generation time.
	if !revision.AcceptedAt.Equal(testNow) {
		t.Errorf("accepted at = %s, want the local acceptance instant %s", revision.AcceptedAt, testNow)
	}
	if !revision.GeneratedAt.Equal(snapshot.GeneratedAt) {
		t.Errorf("generated at = %s, want %s", revision.GeneratedAt, snapshot.GeneratedAt)
	}
}

func TestFromSnapshotRejectsInvalidCadence(t *testing.T) {
	t.Parallel()

	snapshot := generated.AgentConfigSnapshot{
		Revision:                 1,
		HeartbeatIntervalSeconds: 1, // below the 15s local minimum
		CollectionPolicy: generated.EffectiveCollectionPolicy{
			Sampling: generated.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 15, SevereAnomalySeconds: 5},
			Upload:   generated.UploadPolicy{NormalSeconds: 900, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60},
		},
	}

	if _, err := config.FromSnapshot(snapshot, testNow); err == nil {
		t.Fatal("expected an error for a heartbeat below the local minimum")
	}
}

func TestStoreStartsOnDefaultsWithoutStoredRevision(t *testing.T) {
	t.Parallel()

	store, err := config.NewStore(context.Background(), &fakePersister{}, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.LastError() != nil {
		t.Errorf("LastError = %v, want nil for a missing revision", store.LastError())
	}
	if got := store.Active().Revision; got != 0 {
		t.Errorf("active revision = %d, want 0", got)
	}
}

func TestStoreApplyPersistsBeforePublishing(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	store, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	revision := config.DefaultRevision(testNow)
	revision.Revision = 3
	revision.CollectionInterval = 30 * time.Second

	if err := store.Apply(context.Background(), revision, testNow); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if persister.saves != 1 {
		t.Errorf("persister saved %d times, want 1", persister.saves)
	}
	if got := store.Active().CollectionInterval; got != 30*time.Second {
		t.Errorf("active collection interval = %s, want 30s", got)
	}
}

func TestStoreRejectsInvalidRevisionAndKeepsPrevious(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	store, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	good := config.DefaultRevision(testNow)
	good.Revision = 2
	good.HeartbeatInterval = 60 * time.Second
	if err := store.Apply(context.Background(), good, testNow); err != nil {
		t.Fatalf("Apply(good): %v", err)
	}

	bad := config.DefaultRevision(testNow)
	bad.Revision = 3
	bad.HeartbeatInterval = time.Second // invalid
	if err := store.Apply(context.Background(), bad, testNow); err == nil {
		t.Fatal("expected the invalid revision to be rejected")
	}

	// A rejected revision must not disturb the accepted one, and must not be stored.
	if got := store.Active().Revision; got != 2 {
		t.Errorf("active revision = %d, want 2 after a rejected update", got)
	}
	if got := store.Active().HeartbeatInterval; got != 60*time.Second {
		t.Errorf("active heartbeat = %s, want 60s after a rejected update", got)
	}
	if got := store.LastRejectedRevision(); got != 3 {
		t.Errorf("last rejected revision = %d, want 3", got)
	}
	if store.LastError() == nil {
		t.Error("LastError must describe the rejection so health can report it")
	}
}

func TestStoreRejectsStaleRevision(t *testing.T) {
	t.Parallel()

	store, err := config.NewStore(context.Background(), &fakePersister{}, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	newer := config.DefaultRevision(testNow)
	newer.Revision = 5
	if err := store.Apply(context.Background(), newer, testNow); err != nil {
		t.Fatalf("Apply(5): %v", err)
	}

	older := config.DefaultRevision(testNow)
	older.Revision = 4
	err = store.Apply(context.Background(), older, testNow)
	if !errors.Is(err, config.ErrStaleRevision) {
		t.Fatalf("error = %v, want ErrStaleRevision", err)
	}
	if got := store.Active().Revision; got != 5 {
		t.Errorf("active revision = %d, want 5 after a stale update", got)
	}
}

func TestStoreApplyIsIdempotentForDuplicateDelivery(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	store, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	revision := config.DefaultRevision(testNow)
	revision.Revision = 2
	if err := store.Apply(context.Background(), revision, testNow); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if err := store.Apply(context.Background(), revision, testNow); err != nil {
		t.Fatalf("replayed Apply: %v", err)
	}
	if persister.saves != 1 {
		t.Errorf("persister saved %d times, want 1 for a replayed revision", persister.saves)
	}
}

func TestStoreKeepsPreviousRevisionOnPersistFailure(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	store, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	first := config.DefaultRevision(testNow)
	first.Revision = 1
	if err := store.Apply(context.Background(), first, testNow); err != nil {
		t.Fatalf("Apply(1): %v", err)
	}

	persister.saveErr = errors.New("disk full")

	second := config.DefaultRevision(testNow)
	second.Revision = 2
	if err := store.Apply(context.Background(), second, testNow); err == nil {
		t.Fatal("expected a persistence failure")
	}
	if got := store.Active().Revision; got != 1 {
		t.Errorf("active revision = %d, want 1 because the new revision was not durable", got)
	}
}

func TestStoreRestoresPersistedRevision(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	first, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	revision := config.DefaultRevision(testNow)
	revision.Revision = 9
	revision.UploadInterval = 5 * time.Minute
	revision.Limits.OfflineBufferMaxBytes = 32 << 20
	revision.EnabledCapabilities = []generated.AgentCapabilityKind{generated.AgentCapabilityKindDockerDiscovery}
	if err := first.Apply(context.Background(), revision, testNow); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// A restart: a new store reading the same persisted row.
	restarted, err := config.NewStore(context.Background(), persister, testNow.Add(time.Hour))
	if err != nil {
		t.Fatalf("NewStore after restart: %v", err)
	}
	restored := restarted.Active()
	if restored.Revision != 9 {
		t.Errorf("restored revision = %d, want 9", restored.Revision)
	}
	if restored.UploadInterval != 5*time.Minute {
		t.Errorf("restored upload interval = %s, want 5m", restored.UploadInterval)
	}
	if restored.Limits.OfflineBufferMaxBytes != 32<<20 {
		t.Errorf("restored buffer max = %d, want %d", restored.Limits.OfflineBufferMaxBytes, int64(32<<20))
	}
	if !restored.HasCapability(generated.AgentCapabilityKindDockerDiscovery) {
		t.Error("restored revision lost its enabled capabilities")
	}
}

func TestStoredRevisionRoundTripPreservesValues(t *testing.T) {
	t.Parallel()

	revision := config.DefaultRevision(testNow)
	revision.Revision = 11
	revision.ETag = `"e11"`
	revision.GeneratedAt = testNow.Add(-time.Hour)
	revision.CollectionInterval = 45 * time.Second
	revision.JitterFraction = 0.2
	revision.Limits.MaxLogLinesPerRequest = 500

	restored := revision.ToStored().ToRevision()
	if restored.Revision != revision.Revision {
		t.Errorf("revision = %d, want %d", restored.Revision, revision.Revision)
	}
	if restored.CollectionInterval != revision.CollectionInterval {
		t.Errorf("collection = %s, want %s", restored.CollectionInterval, revision.CollectionInterval)
	}
	if restored.JitterFraction != revision.JitterFraction {
		t.Errorf("jitter = %v, want %v", restored.JitterFraction, revision.JitterFraction)
	}
	if restored.Limits.MaxLogLinesPerRequest != revision.Limits.MaxLogLinesPerRequest {
		t.Errorf("max log lines = %d, want %d",
			restored.Limits.MaxLogLinesPerRequest, revision.Limits.MaxLogLinesPerRequest)
	}
	if !restored.GeneratedAt.Equal(revision.GeneratedAt) {
		t.Errorf("generated at = %s, want %s", restored.GeneratedAt, revision.GeneratedAt)
	}
	// Whole seconds are the storage unit, so the round trip must be exact for any
	// cadence the validation accepts.
	if err := restored.Validate(); err != nil {
		t.Errorf("restored revision is not valid: %v", err)
	}
}

func TestActiveReturnsACopy(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	store, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	revision := config.DefaultRevision(testNow)
	revision.Revision = 1
	revision.EnabledCapabilities = []generated.AgentCapabilityKind{generated.AgentCapabilityKindMetrics}
	if err := store.Apply(context.Background(), revision, testNow); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	active := store.Active()
	active.EnabledCapabilities[0] = generated.AgentCapabilityKindBackupOrchestration
	active.HeartbeatInterval = time.Hour

	fresh := store.Active()
	if fresh.EnabledCapabilities[0] != generated.AgentCapabilityKindMetrics {
		t.Error("mutating the returned revision changed the active one")
	}
	if fresh.HeartbeatInterval == time.Hour {
		t.Error("mutating the returned revision changed the active cadence")
	}
}

func TestHeartbeatHintIsAuthoritativeAndClamped(t *testing.T) {
	t.Parallel()

	persister := &fakePersister{}
	store, err := config.NewStore(context.Background(), persister, testNow)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	if !store.SetHeartbeatHint(90 * time.Second) {
		t.Error("the first hint did not report a cadence change")
	}
	if active := store.Active(); active.HeartbeatInterval != 90*time.Second {
		t.Errorf("heartbeat interval = %s, want the server hint %s",
			active.HeartbeatInterval, 90*time.Second)
	}
	if store.SetHeartbeatHint(90 * time.Second) {
		t.Error("repeating the same hint reported a cadence change")
	}

	store.SetHeartbeatHint(time.Nanosecond)
	if active := store.Active(); active.HeartbeatInterval != config.MinHeartbeatInterval {
		t.Errorf("low hint clamped to %s, want %s", active.HeartbeatInterval, config.MinHeartbeatInterval)
	}
	store.SetHeartbeatHint(48 * time.Hour)
	if active := store.Active(); active.HeartbeatInterval != config.MaxHeartbeatInterval {
		t.Errorf("high hint clamped to %s, want %s", active.HeartbeatInterval, config.MaxHeartbeatInterval)
	}

	// A newly accepted revision supersedes the hint; otherwise a stale server hint would
	// outlive the policy revision it came from.
	revision := config.DefaultRevision(testNow)
	revision.Revision = 1
	revision.HeartbeatInterval = 6 * time.Minute
	if err := store.Apply(context.Background(), revision, testNow); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if active := store.Active(); active.HeartbeatInterval != 6*time.Minute {
		t.Errorf("heartbeat interval after a new revision = %s, want 6m", active.HeartbeatInterval)
	}
}

// TestFromSnapshotCarriesAdaptivePolicy proves the accepted revision carries every tier and
// the detector policy, so a config sync changes behaviour without a restart.
func TestFromSnapshotCarriesAdaptivePolicy(t *testing.T) {
	t.Parallel()

	enabled := true
	window := int64(240)
	warning := 2.5
	critical := 8.0
	confirmation := int64(4)
	recovery := 0.5
	immediate := false
	snapshot := generated.AgentConfigSnapshot{
		Revision:                 8,
		HeartbeatIntervalSeconds: 300,
		CollectionPolicy: generated.EffectiveCollectionPolicy{
			Sampling: generated.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 20, SevereAnomalySeconds: 10},
			Upload: generated.UploadPolicy{
				NormalSeconds: 900, AnomalySeconds: 240, SevereAnomalyInitialSeconds: 90,
				CriticalEventsImmediate: &immediate,
			},
			AnomalyDetection: &generated.AnomalyPolicy{
				Enabled:                        &enabled,
				WindowSamples:                  &window,
				MadMultiplierWarning:           &warning,
				MadMultiplierCritical:          &critical,
				ConsecutiveConfirmationSamples: &confirmation,
				RecoveryThresholdRatio:         &recovery,
			},
		},
	}
	revision, err := config.FromSnapshot(snapshot, testNow)
	if err != nil {
		t.Fatalf("FromSnapshot: %v", err)
	}
	if revision.SamplingAnomaly != 20*time.Second || revision.SamplingSevere != 10*time.Second {
		t.Errorf("sampling tiers = %s/%s, want 20s/10s",
			revision.SamplingAnomaly, revision.SamplingSevere)
	}
	if revision.UploadAnomaly != 4*time.Minute || revision.UploadSevereInitial != 90*time.Second {
		t.Errorf("upload tiers = %s/%s, want 4m/90s",
			revision.UploadAnomaly, revision.UploadSevereInitial)
	}
	if revision.CriticalEventsImmediate {
		t.Error("the server's false critical-events-immediate switch was not applied")
	}
	if revision.Anomaly.WindowSamples != 240 || revision.Anomaly.MADMultiplierWarning != 2.5 ||
		revision.Anomaly.MADMultiplierCritical != 8 || revision.Anomaly.ConsecutiveConfirmationSamples != 4 ||
		revision.Anomaly.RecoveryThresholdRatio != 0.5 {
		t.Errorf("anomaly policy = %+v", revision.Anomaly)
	}
}
