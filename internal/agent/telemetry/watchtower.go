package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	agentwatchtower "github.com/sagehou/FleetOps/internal/agent/watchtower"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	shared "github.com/sagehou/FleetOps/internal/watchtower"
)

// ErrWatchtowerUnavailable reports that no Watchtower observer is configured.
var ErrWatchtowerUnavailable = errors.New("watchtower observation is not configured")

// WatchtowerObserver performs one read-only observation.
type WatchtowerObserver interface {
	Observe(ctx context.Context, nodeID domain.NodeID,
		prior agentwatchtower.PriorState) (agentwatchtower.Observation, error)
}

// WatchtowerStateStore is the Agent's durable observation state.
type WatchtowerStateStore interface {
	Load(ctx context.Context) (agentwatchtower.PriorState, error)
	Save(ctx context.Context, prior agentwatchtower.PriorState) error
}

// WatchtowerSettings wires the observation loop.
type WatchtowerSettings struct {
	Observer WatchtowerObserver
	Store    WatchtowerStateStore
}

// WatchtowerState is the last observation's availability, shared by health and inventory.
type WatchtowerState struct {
	State      adapters.CapabilityState
	Detail     string
	ObservedAt time.Time
	Instances  int
}

// CollectWatchtower runs one bounded observation and publishes its structured events.
//
// A host condition is not a loop failure: no Docker, no Watchtower, a permission refusal, an
// unreadable log and an unsupported Watchtower version are all reported through the collector
// state, so a healthy host with no Watchtower does not look like a broken Agent. The local state
// advances only after every event was durably queued; deterministic event ids make a re-read of
// the same log line a duplicate at the Control Plane rather than a second correlation.
func (m *Manager) CollectWatchtower(ctx context.Context) error {
	if m.config.Watchtower == nil {
		return ErrWatchtowerUnavailable
	}
	prior, err := m.config.Watchtower.Store.Load(ctx)
	if err != nil {
		return fmt.Errorf("load watchtower state: %w", err)
	}
	observation, err := m.config.Watchtower.Observer.Observe(ctx, m.config.NodeID, prior)
	if err != nil {
		return fmt.Errorf("observe watchtower: %w", err)
	}
	state := WatchtowerState{
		State:      observation.State,
		Detail:     observation.Detail,
		ObservedAt: observation.ObservedAt.UTC(),
		Instances:  len(observation.Instances),
	}
	m.mu.Lock()
	m.watchtower = &state
	m.mu.Unlock()
	m.logWatchtowerTransition(state)

	for _, event := range observation.Events {
		translated, translateErr := m.watchtowerEvent(event)
		if translateErr != nil {
			return translateErr
		}
		if publishErr := m.PublishEvent(ctx, translated); publishErr != nil {
			return publishErr
		}
	}
	if observation.Advance {
		if err := m.config.Watchtower.Store.Save(ctx, observation.Next); err != nil {
			return fmt.Errorf("save watchtower state: %w", err)
		}
	}
	return nil
}

// Watchtower reports the last observation, if one has run.
func (m *Manager) Watchtower() (WatchtowerState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.watchtower == nil {
		return WatchtowerState{}, false
	}
	return *m.watchtower, true
}

// watchtowerEvent translates one observation event into the durable event shape.
func (m *Manager) watchtowerEvent(event agentwatchtower.Event) (domain.Event, error) {
	var (
		payload     map[string]any
		occurredAt  time.Time
		resourceID  domain.ResourceID
		correlation string
		err         error
	)
	switch {
	case event.Observed != nil:
		payload, err = shared.MarshalObservation(*event.Observed)
		occurredAt = event.Observed.CollectedAt
	case event.Update != nil:
		payload, err = shared.MarshalUpdate(*event.Update)
		occurredAt = event.Update.ObservedAt
		correlation = event.Update.UpdateID
	case event.Alert != nil:
		payload, err = shared.MarshalAlert(*event.Alert)
		occurredAt = event.Alert.ObservedAt
	default:
		return domain.Event{}, errors.New("watchtower event has no payload")
	}
	if err != nil {
		return domain.Event{}, fmt.Errorf("encode watchtower %s payload: %w", event.Type, err)
	}
	if occurredAt.IsZero() {
		return domain.Event{}, fmt.Errorf("watchtower %s event has no occurrence instant", event.Type)
	}
	nodeID := m.config.NodeID
	out := domain.Event{
		ID:            event.ID,
		Type:          event.Type,
		Severity:      event.Severity,
		OccurredAt:    occurredAt.UTC(),
		NodeID:        &nodeID,
		Source:        shared.EventSource,
		CorrelationID: correlation,
		Payload:       payload,
	}
	resourceID = event.ResourceID
	if resourceID != "" {
		out.ResourceID = &resourceID
	}
	return out, nil
}

// logWatchtowerTransition records a change in observation availability.
func (m *Manager) logWatchtowerTransition(state WatchtowerState) {
	m.mu.Lock()
	key := string(state.State) + "/" + state.Detail
	previous := m.watchtowerLogged
	m.watchtowerLogged = key
	m.mu.Unlock()
	if previous == key {
		return
	}
	attributes := []any{
		slog.String("state", string(state.State)),
		slog.String("detail", state.Detail),
		slog.Int("instances", state.Instances),
	}
	if state.State == adapters.CapabilityStateAvailable {
		m.logger.Info("watchtower observed", attributes...)
		return
	}
	// No Watchtower is a normal host. A permission refusal, an unreadable log or an
	// unsupported version is a condition the operator may need to fix, but it is still not a
	// loop failure.
	m.logger.Warn("watchtower observation is not available", attributes...)
}

// watchtowerCollectorStatus renders the last observation as the inventory collector entry.
//
// The generic collector_status read then answers "is Watchtower observable on this node?"
// without a second route or a contract change. The entry is omitted before the first
// observation, which claims nothing rather than reporting a failure. It never makes the
// inventory incomplete: the collector owns no resource kind, so its failure cannot make the
// Docker or systemd evidence partial.
func (m *Manager) watchtowerCollectorStatus() *generated.CollectorStatus {
	m.mu.Lock()
	state := m.watchtower
	m.mu.Unlock()
	if state == nil {
		return nil
	}
	status := generated.CollectorStatus{
		Collector:  domain.CollectorWatchtower,
		State:      collectorAvailability(state.State),
		ObservedAt: timestampPointer(state.ObservedAt.UTC()),
	}
	return &status
}
