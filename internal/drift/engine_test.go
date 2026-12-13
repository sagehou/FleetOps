package drift_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
)

var _ drift.Store = (*memoryStore)(nil)

type memoryStore struct {
	baselines map[string]drift.Fingerprint
	pending   map[string]drift.Pending
	kinds     map[drift.Kind]bool
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		baselines: make(map[string]drift.Fingerprint),
		pending:   make(map[string]drift.Pending),
		kinds:     make(map[drift.Kind]bool),
	}
}

func (m *memoryStore) LoadFingerprints(context.Context) (map[string]drift.Fingerprint, error) {
	return m.baselines, nil
}

func (m *memoryStore) SaveFingerprint(_ context.Context, fingerprint drift.Fingerprint) error {
	m.baselines[fingerprint.KeyOf()] = fingerprint
	return nil
}

func (m *memoryStore) DeleteFingerprint(_ context.Context, key string) error {
	delete(m.baselines, key)
	return nil
}

func (m *memoryStore) LoadPending(context.Context) (map[string]drift.Pending, error) {
	return m.pending, nil
}

func (m *memoryStore) SavePending(_ context.Context, pending drift.Pending) error {
	m.pending[drift.StorageKey(pending.Change.Kind, pending.Change.Key)] = pending
	return nil
}

func (m *memoryStore) DeletePending(_ context.Context, key string) error {
	delete(m.pending, key)
	return nil
}

func (m *memoryStore) KindInitialized(_ context.Context, kind drift.Kind) (bool, error) {
	return m.kinds[kind], nil
}

func (m *memoryStore) MarkKindInitialized(_ context.Context, kind drift.Kind, _ time.Time) error {
	m.kinds[kind] = true
	return nil
}

func unitFingerprint(t *testing.T, enabled string) drift.Fingerprint {
	t.Helper()
	fingerprint, err := drift.Compute(drift.KindSystemdUnit, "nginx.service", map[string]drift.Field{
		"kind":            drift.NewField("service", false),
		"load_state":      drift.NewField("loaded", false),
		"unit_file_state": drift.NewField(enabled, false),
	})
	if err != nil {
		t.Fatalf("compute unit fingerprint: %v", err)
	}
	return fingerprint
}

func newEngine(t *testing.T, store drift.Store, now *time.Time, window time.Duration,
	threshold int) *drift.Engine {
	t.Helper()
	engine, err := drift.New(drift.Config{
		NodeID:    "node-1",
		Store:     store,
		Window:    window,
		Threshold: threshold,
		Now:       func() time.Time { return *now },
	})
	if err != nil {
		t.Fatalf("build engine: %v", err)
	}
	return engine
}

func observe(t *testing.T, engine *drift.Engine, observation drift.Observation,
	events *[]domain.Event) drift.Result {
	t.Helper()
	result, err := engine.Observe(context.Background(), []drift.Observation{observation},
		func(event domain.Event) error {
			*events = append(*events, event)
			return nil
		})
	if err != nil {
		t.Fatalf("observe: %v", err)
	}
	return result
}

func TestFirstObservationEstablishesBaselineWithoutDrift(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, 5*time.Minute, 2)
	var events []domain.Event
	result := observe(t, engine, drift.Observation{
		Kind:     drift.KindSystemdUnit,
		Complete: true,
		Items:    []drift.Fingerprint{unitFingerprint(t, "enabled")},
	}, &events)
	if len(events) != 0 {
		t.Fatalf("first observation emitted %d events, want 0", len(events))
	}
	if len(result.Initialized) != 1 || result.Initialized[0] != drift.KindSystemdUnit {
		t.Fatalf("initialised = %v, want systemd_unit", result.Initialized)
	}
	if len(store.baselines) != 1 {
		t.Fatalf("baselines = %d, want 1", len(store.baselines))
	}
}

func TestDebounceWindowAndThresholdSuppressAFlappingChange(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, 5*time.Minute, 2)
	var events []domain.Event
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "enabled")},
	}, &events)

	// A short flap must not alert. Each new value restarts the episode because its diff differs.
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "disabled")},
	}, &events)
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "enabled")},
	}, &events)
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "disabled")},
	}, &events)
	if len(events) != 0 {
		t.Fatalf("flapping change emitted %d events, want 0", len(events))
	}

	// The same changed value must now persist for the whole window and be seen twice.
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "disabled")},
	}, &events)
	if len(events) != 0 {
		t.Fatalf("change emitted before the window elapsed")
	}
	now = now.Add(5 * time.Minute)
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "disabled")},
	}, &events)
	if len(events) != 1 {
		t.Fatalf("sustained change emitted %d events, want 1", len(events))
	}
	if events[0].Type != contract.EventTypeConfigDriftDetected ||
		events[0].Severity != contract.SeverityWarning {
		t.Fatalf("event = %s/%s, want config.drift_detected/warning", events[0].Type, events[0].Severity)
	}
	payload, err := drift.ParsePayload(events[0].Payload)
	if err != nil {
		t.Fatalf("parse event payload: %v", err)
	}
	if payload.Classification != drift.ClassificationUnplanned || payload.OccurrenceCount < 2 {
		t.Errorf("payload = %+v, want unplanned with at least two observations", payload)
	}

	// A repeated sample of the same drift must not announce it again.
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "disabled")},
	}, &events)
	if len(events) != 1 {
		t.Fatalf("repeated sample emitted %d events, want 1 total", len(events))
	}
	if result := observe(t, engine, drift.Observation{
		Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{unitFingerprint(t, "disabled")},
	}, &events); result.Pending != 1 {
		t.Fatalf("pending = %d, want 1: a real change must stay visible after the window", result.Pending)
	}
}

func TestRecoveryClearsAnAnnouncedDriftExactlyOnce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, 0, 1)
	var events []domain.Event
	baseline := unitFingerprint(t, "enabled")
	changed := unitFingerprint(t, "disabled")
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &events)
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{changed}}, &events)
	if len(events) != 1 {
		t.Fatalf("detected event count = %d, want 1", len(events))
	}
	now = now.Add(time.Minute)
	result := observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &events)
	if len(events) != 2 || events[1].Type != contract.EventTypeConfigDriftCleared {
		t.Fatalf("events = %+v, want one derivation and one clearance", events)
	}
	if result.Pending != 0 {
		t.Fatalf("pending = %d after recovery, want 0", result.Pending)
	}
	// A second recovery has nothing active to clear.
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &events)
	if len(events) != 2 {
		t.Fatalf("a second recovery emitted another event")
	}
}

func TestEngineRestartDoesNotReannounceAnEpisode(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	baseline := unitFingerprint(t, "enabled")
	changed := unitFingerprint(t, "disabled")
	first := newEngine(t, store, &now, 0, 1)
	var firstEvents []domain.Event
	observe(t, first, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &firstEvents)
	now = now.Add(time.Minute)
	observe(t, first, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{changed}}, &firstEvents)
	if len(firstEvents) != 1 {
		t.Fatalf("first engine emitted %d events, want 1", len(firstEvents))
	}

	// A new process loads the same durable store. The episode is still active and already
	// announced, so it must not announce again.
	second := newEngine(t, store, &now, 0, 1)
	var secondEvents []domain.Event
	result := observe(t, second, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{changed}}, &secondEvents)
	if len(secondEvents) != 0 {
		t.Fatalf("restart emitted %d duplicate events, want 0", len(secondEvents))
	}
	if result.Pending != 1 {
		t.Fatalf("restart lost the pending episode")
	}
	now = now.Add(time.Minute)
	observe(t, second, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &secondEvents)
	if len(secondEvents) != 1 || secondEvents[0].Type != contract.EventTypeConfigDriftCleared {
		t.Fatalf("after restart events = %+v, want one clearance", secondEvents)
	}
}

func TestExpectedChangeIsAdoptedWithoutDebounce(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, time.Hour, 10)
	var events []domain.Event
	baseline := unitFingerprint(t, "enabled")
	expected := unitFingerprint(t, "disabled")
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &events)
	now = now.Add(time.Second)
	result := observe(t, engine, drift.Observation{
		Kind:     drift.KindSystemdUnit,
		Complete: true,
		Expected: true,
		Items:    []drift.Fingerprint{expected},
	}, &events)
	if len(events) != 1 || events[0].Severity != contract.SeverityInfo {
		t.Fatalf("events = %+v, want one info event", events)
	}
	payload, err := drift.ParsePayload(events[0].Payload)
	if err != nil {
		t.Fatalf("parse payload: %v", err)
	}
	if payload.Classification != drift.ClassificationExpected {
		t.Fatalf("classification = %q, want expected_change", payload.Classification)
	}
	if result.Pending != 0 {
		t.Fatalf("an expected change opened %d unplanned episodes", result.Pending)
	}
	if got := store.baselines[expected.KeyOf()].Digest; got != expected.Digest {
		t.Fatalf("baseline digest = %s, want the expected value", got)
	}
}

func TestAnIncompleteObservationNeverInfersRemoval(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, 0, 1)
	var events []domain.Event
	baseline := unitFingerprint(t, "enabled")
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &events)
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: false}, &events)
	if len(events) != 0 {
		t.Fatalf("an unreadable host emitted %d removal events, want 0", len(events))
	}
	if len(store.baselines) != 1 {
		t.Fatalf("an unreadable host deleted the baseline")
	}
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true}, &events)
	if len(events) != 1 {
		t.Fatalf("a complete empty observation emitted %d events, want one removal", len(events))
	}
	payload, err := drift.ParsePayload(events[0].Payload)
	if err != nil {
		t.Fatalf("parse removal payload: %v", err)
	}
	if payload.ChangeType != drift.ChangeRemoved {
		t.Fatalf("change type = %q, want removed", payload.ChangeType)
	}
}

func TestConfirmAdoptsTheCurrentChangeWithoutAnAlert(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, time.Hour, 10)
	var events []domain.Event
	baseline := unitFingerprint(t, "enabled")
	changed := unitFingerprint(t, "disabled")
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{baseline}}, &events)
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{changed}}, &events)
	if err := engine.Confirm(context.Background(), changed.KeyOf()); err != nil {
		t.Fatalf("confirm: %v", err)
	}
	result := observe(t, engine, drift.Observation{Kind: drift.KindSystemdUnit, Complete: true,
		Items: []drift.Fingerprint{changed}}, &events)
	if len(events) != 0 {
		t.Fatalf("confirmed change emitted %d events, want 0", len(events))
	}
	if result.Pending != 0 {
		t.Fatalf("confirmed change left %d pending episodes", result.Pending)
	}
	if store.baselines[changed.KeyOf()].Digest != changed.Digest {
		t.Fatalf("confirm did not adopt the observed fingerprint")
	}
}

func TestAnEmptyBaselineStillDetectsALaterAddition(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	store := newMemoryStore()
	engine := newEngine(t, store, &now, 0, 1)
	var events []domain.Event
	// The first complete observation genuinely found nothing. That is a baseline, not "not yet
	// observed": a later container must be an addition, not another silent first collection.
	observe(t, engine, drift.Observation{Kind: drift.KindDockerContainer, Complete: true}, &events)
	if len(events) != 0 {
		t.Fatalf("an empty first observation emitted %d events, want 0", len(events))
	}
	container, err := drift.Compute(drift.KindDockerContainer, "container-1",
		map[string]drift.Field{"image": drift.NewField("nginx:1.27", false)})
	if err != nil {
		t.Fatalf("compute container: %v", err)
	}
	now = now.Add(time.Minute)
	observe(t, engine, drift.Observation{Kind: drift.KindDockerContainer, Complete: true,
		Items: []drift.Fingerprint{container}}, &events)
	if len(events) != 1 {
		t.Fatalf("an addition after an empty baseline emitted %d events, want 1", len(events))
	}
	payload, err := drift.ParsePayload(events[0].Payload)
	if err != nil {
		t.Fatalf("parse addition payload: %v", err)
	}
	if payload.ChangeType != drift.ChangeAdded {
		t.Fatalf("change type = %q, want added", payload.ChangeType)
	}
}
