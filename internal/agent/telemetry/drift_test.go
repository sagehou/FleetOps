package telemetry_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
)

var _ drift.Store = (*testDriftStore)(nil)

// testDriftStore is the in-memory baseline used by the reporting tests.
type testDriftStore struct {
	baselines map[string]drift.Fingerprint
	pending   map[string]drift.Pending
	kinds     map[drift.Kind]bool
}

func newTestDriftStore() *testDriftStore {
	return &testDriftStore{
		baselines: make(map[string]drift.Fingerprint),
		pending:   make(map[string]drift.Pending),
		kinds:     make(map[drift.Kind]bool),
	}
}

func (s *testDriftStore) LoadFingerprints(context.Context) (map[string]drift.Fingerprint, error) {
	return s.baselines, nil
}

func (s *testDriftStore) SaveFingerprint(_ context.Context, fingerprint drift.Fingerprint) error {
	s.baselines[fingerprint.KeyOf()] = fingerprint
	return nil
}

func (s *testDriftStore) DeleteFingerprint(_ context.Context, key string) error {
	delete(s.baselines, key)
	return nil
}

func (s *testDriftStore) LoadPending(context.Context) (map[string]drift.Pending, error) {
	return s.pending, nil
}

func (s *testDriftStore) SavePending(_ context.Context, pending drift.Pending) error {
	s.pending[drift.StorageKey(pending.Change.Kind, pending.Change.Key)] = pending
	return nil
}

func (s *testDriftStore) DeletePending(_ context.Context, key string) error {
	delete(s.pending, key)
	return nil
}

func (s *testDriftStore) KindInitialized(_ context.Context, kind drift.Kind) (bool, error) {
	return s.kinds[kind], nil
}

func (s *testDriftStore) MarkKindInitialized(_ context.Context, kind drift.Kind, _ time.Time) error {
	s.kinds[kind] = true
	return nil
}

func TestDriftFingerprintsIgnoreRuntimeStateAndContainerOrder(t *testing.T) {
	t.Parallel()
	containers := []adapters.ContainerState{{
		ID:          "container-1",
		Name:        "api-1",
		Image:       "nginx:1.27",
		ImageDigest: "sha256:aaaa",
		Status:      "running",
		Health:      "healthy",
		Ports:       []string{"8080:80/tcp", "8443:443/tcp"},
		Limits:      adapters.ResourceLimits{MemoryBytes: 512 << 20},
	}}
	docker := &fakeDockerDiscovery{containers: containers}
	store := newTestDriftStore()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
		config.Drift = &agenttelemetry.DriftSettings{Store: store, Window: 0, Threshold: 1}
	})
	ctx := context.Background()
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("baseline collection: %v", err)
	}
	if err := f.manager.Flush(ctx); err != nil {
		t.Fatalf("flush baseline: %v", err)
	}
	if events := f.up.eventCalls(); len(events) != 0 {
		t.Fatalf("baseline collection emitted %d reports, want 0", len(events))
	}

	// Runtime state changed, the port list order changed, and the container's display name
	// changed. None of these is configuration.
	changedRuntime := append([]adapters.ContainerState(nil), containers...)
	changedRuntime[0].Status = "exited"
	changedRuntime[0].Health = "unhealthy"
	changedRuntime[0].Name = "renamed"
	changedRuntime[0].Ports = []string{"8443:443/tcp", "8080:80/tcp"}
	docker.containers = changedRuntime
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("runtime collection: %v", err)
	}
	if err := f.manager.Flush(ctx); err != nil {
		t.Fatalf("flush runtime: %v", err)
	}
	if events := f.up.eventCalls(); len(events) != 0 {
		t.Fatalf("runtime state produced %d drift reports, want 0", len(events))
	}
}

func TestComposeServiceFingerprintIsOrderIndependent(t *testing.T) {
	t.Parallel()
	first := adapters.ContainerState{
		ID: "web-1", ImageDigest: "sha256:web", ComposeProject: "shop",
		ComposeService: "web", Ports: []string{"8080:80/tcp"},
	}
	second := adapters.ContainerState{
		ID: "db-1", ImageDigest: "sha256:db", ComposeProject: "shop",
		ComposeService: "db", Ports: []string{"5432:5432/tcp"},
	}
	docker := &fakeDockerDiscovery{containers: []adapters.ContainerState{first, second}}
	store := newTestDriftStore()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
		config.Drift = &agenttelemetry.DriftSettings{Store: store, Window: 0, Threshold: 1}
	})
	ctx := context.Background()
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	docker.containers = []adapters.ContainerState{second, first}
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("reordered: %v", err)
	}
	if err := f.manager.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	if events := f.up.eventCalls(); len(events) != 0 {
		t.Fatalf("container order produced %d drift reports, want 0", len(events))
	}
}

func TestDriftEventIsDeliveredThroughTheEventPipeline(t *testing.T) {
	t.Parallel()
	container := adapters.ContainerState{
		ID: "container-1", Name: "api-1", Image: "nginx:1.27", ImageDigest: "sha256:aaaa",
		Ports: []string{"8080:80/tcp"}, Limits: adapters.ResourceLimits{MemoryBytes: 512 << 20},
	}
	docker := &fakeDockerDiscovery{containers: []adapters.ContainerState{container}}
	store := newTestDriftStore()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
		config.Drift = &agenttelemetry.DriftSettings{Store: store, Window: 0, Threshold: 1}
	})
	ctx := context.Background()
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	changed := container
	changed.ImageDigest = "sha256:bbbb"
	docker.containers = []adapters.ContainerState{changed}
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("change: %v", err)
	}
	if err := f.manager.Flush(ctx); err != nil {
		t.Fatalf("flush: %v", err)
	}
	reports := f.up.eventCalls()
	if len(reports) != 1 || len(reports[0].Events) != 1 {
		t.Fatalf("event reports = %+v, want one report with one event", reports)
	}
	event := reports[0].Events[0]
	if string(event.Type) != string(contract.EventTypeConfigDriftDetected) {
		t.Fatalf("event type = %s, want config.drift_detected", event.Type)
	}
	payload, err := drift.ParsePayload(event.Payload)
	if err != nil {
		t.Fatalf("parse delivered payload: %v", err)
	}
	if payload.ResourceKind != drift.KindDockerContainer || payload.ResourceKey != "container-1" {
		t.Fatalf("payload identity = %s/%s", payload.ResourceKind, payload.ResourceKey)
	}
	if payload.ChangeType != drift.ChangeModified {
		t.Fatalf("change type = %s, want modified", payload.ChangeType)
	}
	found := false
	for _, field := range payload.Fields {
		if field.Field == "image_digest" {
			found = true
			if field.Before != "sha256:aaaa" || field.After != "sha256:bbbb" {
				t.Errorf("image digest field = %q -> %q", field.Before, field.After)
			}
		}
	}
	if !found {
		t.Errorf("delivered diff has no image_digest field: %+v", payload.Fields)
	}
}

func TestUnavailableDockerCollectorDoesNotReportRemovals(t *testing.T) {
	t.Parallel()
	docker := &fakeDockerDiscovery{
		containers: []adapters.ContainerState{{
			ID: "container-1", Image: "nginx:1.27", ImageDigest: "sha256:aaaa",
		}},
	}
	store := newTestDriftStore()
	f := newAgentFixture(t, func(config *agenttelemetry.Config) {
		config.Docker = docker
		config.Drift = &agenttelemetry.DriftSettings{Store: store, Window: 0, Threshold: 1}
	})
	ctx := context.Background()
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	docker.containers = nil
	docker.capability = adapters.DockerCapability{State: adapters.CapabilityStateUnavailable}
	if err := f.manager.CollectDrift(ctx); err != nil {
		t.Fatalf("unavailable: %v", err)
	}
	key := drift.StorageKey(drift.KindDockerContainer, "container-1")
	if _, found := store.baselines[key]; !found {
		t.Fatal("an unavailable collector removed the container baseline")
	}
	if len(store.pending) != 0 {
		t.Fatalf("an unavailable collector opened %d drift episodes", len(store.pending))
	}
}
