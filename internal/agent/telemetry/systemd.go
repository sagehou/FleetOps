package telemetry

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/idgen"
)

// Systemd collection.
//
// Issue #18 collects Services and Timers in a registered scope. The result reaches the
// Control Plane on both paths the contract already provides, and neither is invented here:
//
//   - unit identity and provenance travel in the inventory snapshot as `systemd_unit`
//     resources, so a unit has one stable Resource identity on one node (#40 reads this);
//   - the observed states travel as `state` metrics in the declared `systemd` category, so
//     active/sub/enabled are values with a history rather than a rewritten label.
//
// The category gate from the accepted policy (#11) is checked before any sample is built, so a
// deployment that did not opt in to `systemd` pays no buffer space for it. Trigger instants are
// reported as ages and countdowns, not as timestamps: the contract has no timestamp metric unit,
// and an age is also what an operator alerts on.

// Systemd series keys. They are stable machine identifiers, never localized.
const (
	// seriesSystemdActiveState reports the systemd ActiveState as a state value.
	seriesSystemdActiveState = "systemd.unit.active_state"
	// seriesSystemdSubState reports the systemd SubState as a state value.
	seriesSystemdSubState = "systemd.unit.sub_state"
	// seriesSystemdEnabled reports the enablement state as a state value.
	seriesSystemdEnabled = "systemd.unit.unit_file_state"
	// seriesSystemdLastTriggerAge reports seconds since the last activation.
	seriesSystemdLastTriggerAge = "systemd.unit.last_trigger_age_seconds"
	// seriesSystemdNextTriggerIn reports seconds until the next scheduled activation.
	seriesSystemdNextTriggerIn = "systemd.unit.next_trigger_in_seconds"
)

// ErrSystemdUnavailable reports that no systemd collector is configured.
var ErrSystemdUnavailable = errors.New("systemd collection is not configured")

// SystemdState is the manager's view of the last systemd collection.
//
// It is exported so the health loop can report the availability state without re-running a
// collection, and so an operator can see "restricted" instead of an empty node.
type SystemdState struct {
	// State is the observable availability.
	State adapters.CapabilityState
	// Detail is a stable machine reason.
	Detail string
	// Units is how many units the last available collection returned.
	Units int
}

// CollectSystemd runs one bounded collection and buffers its state samples.
//
// The availability state is reported through Systemd() rather than as an error: a host
// without systemd, a restricted container and a permission refusal are all normal operating
// conditions, and turning them into loop failures would make every such node look broken.
func (m *Manager) CollectSystemd(ctx context.Context) error {
	m.refreshPolicy()
	if m.config.Systemd == nil {
		return ErrSystemdUnavailable
	}
	inventory, err := m.config.Systemd.Collect(ctx)
	if err != nil {
		return err
	}
	state := SystemdState{State: inventory.State, Detail: inventory.Detail, Units: len(inventory.Units)}
	m.mu.Lock()
	m.systemd = &state
	m.mu.Unlock()

	if !inventory.Available() {
		// A non-available state is reported once per transition. Logging it every cycle would
		// turn a permanently restricted container into a flood, and silence would hide it.
		m.logTransition(state)
		return nil
	}
	m.logTransition(state)

	samples, err := m.systemdSamples(inventory)
	if err != nil {
		return err
	}
	m.ingestSamples(samples)
	return nil
}

// Systemd reports the last systemd collection, if one has run.
func (m *Manager) Systemd() (SystemdState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.systemd == nil {
		return SystemdState{}, false
	}
	return *m.systemd, true
}

// logTransition records a change in systemd availability.
func (m *Manager) logTransition(state SystemdState) {
	m.mu.Lock()
	key := string(state.State) + "/" + state.Detail
	previous := m.systemdLogged
	m.systemdLogged = key
	m.mu.Unlock()
	if previous == key {
		return
	}
	attributes := []any{
		slog.String("state", string(state.State)),
		slog.String("detail", state.Detail),
		slog.Int("units", state.Units),
	}
	if state.State == adapters.CapabilityStateAvailable {
		m.logger.Info("systemd inventory collected", attributes...)
		return
	}
	// A non-available state is a warning, not an error: the Agent keeps working and the node
	// simply has no service-manager evidence.
	m.logger.Warn("systemd inventory is not available", attributes...)
}

// systemdSamples maps one collection onto contract state and gauge samples.
func (m *Manager) systemdSamples(inventory collector.SystemdInventory) ([]generated.MetricSample, error) {
	if len(inventory.Units) == 0 {
		return nil, nil
	}
	enabled := m.enabledCategories()
	if enabled != nil {
		if _, allowed := enabled[contract.MetricCategorySystemd]; !allowed {
			// The policy did not opt in to this category. Returning no samples keeps a disabled
			// collector from consuming buffer space or creating IDs that are never sent.
			return nil, nil
		}
	}

	sampledAt := inventory.CollectedAt
	if sampledAt.IsZero() {
		sampledAt = m.config.Now().UTC()
	}
	category := contract.MetricCategorySystemd
	convertedCategory := generated.MetricCategory(category)

	// Each unit contributes at most five samples and one label, so the batch stays proportional
	// to the registered scope rather than to whatever the host happens to run.
	samples := make([]generated.MetricSample, 0, 5*len(inventory.Units))
	add := func(unit collector.SystemdUnit, series string, kind contract.MetricKind,
		unitKind contract.MetricUnit, value float64, stateValue string) error {
		id, err := idgen.UUID()
		if err != nil {
			return fmt.Errorf("generate systemd sample id: %w", err)
		}
		sample := generated.MetricSample{
			SampleID:  id,
			SeriesKey: series,
			Kind:      generated.MetricKind(kind),
			Category:  &convertedCategory,
			Unit:      generated.MetricUnit(unitKind),
			Value:     value,
			Labels:    map[string]string{"unit": unit.Name},
			SampledAt: sampledAt,
		}
		if stateValue != "" {
			label := stateValue
			sample.StateValue = &label
		}
		samples = append(samples, sample)
		return nil
	}

	for _, unit := range inventory.Units {
		if err := add(unit, seriesSystemdActiveState, contract.MetricKindState,
			contract.MetricUnitCount, 0, unit.ActiveState); err != nil {
			return nil, err
		}
		if err := add(unit, seriesSystemdSubState, contract.MetricKindState,
			contract.MetricUnitCount, 0, unit.SubState); err != nil {
			return nil, err
		}
		if err := add(unit, seriesSystemdEnabled, contract.MetricKindState,
			contract.MetricUnitCount, 0, unit.UnitFileState); err != nil {
			return nil, err
		}
		if !unit.LastTrigger.IsZero() {
			age := sampledAt.Sub(unit.LastTrigger).Seconds()
			if age < 0 {
				// A future last-trigger instant is a clock problem the collector already
				// dropped the value for; keeping the guard here means a negative age can never
				// reach the wire even if a caller constructs the inventory directly.
				age = 0
			}
			if err := add(unit, seriesSystemdLastTriggerAge, contract.MetricKindGauge,
				contract.MetricUnitSeconds, age, ""); err != nil {
				return nil, err
			}
		}
		if !unit.NextTrigger.IsZero() {
			remaining := unit.NextTrigger.Sub(sampledAt).Seconds()
			if err := add(unit, seriesSystemdNextTriggerIn, contract.MetricKindGauge,
				contract.MetricUnitSeconds, remaining, ""); err != nil {
				return nil, err
			}
		}
	}
	return samples, nil
}

// systemdResources contributes the collected units to an inventory snapshot.
//
// A non-available collection contributes nothing and marks the snapshot incomplete instead.
// Contributing an empty list would publish "this node has no units", which is exactly the false
// claim the four availability states exist to prevent.
func (m *Manager) systemdResources(ctx context.Context, collectedAt domain.Timestamp) ([]domain.Resource, []domain.RelationshipObservation, []generated.CollectorStatus, bool) {
	if m.config.Systemd == nil {
		// An unconfigured collector did not run. It contributes no status, so the Control
		// Plane must not read its absence as an empty host or age its resources.
		return nil, nil, nil, false
	}
	inventory, err := m.config.Systemd.Collect(ctx)
	if err != nil {
		// A cancelled context is the caller's decision, not an incomplete host. Reporting it as
		// incomplete would mark a shutdown as a partial snapshot.
		if ctx.Err() != nil {
			return nil, nil, nil, false
		}
		m.logger.Warn("systemd inventory collection failed", slog.String("error", err.Error()))
		return nil, nil, []generated.CollectorStatus{
			collectorFailureForError(CollectorNameSystemd, err, collectedAt),
		}, true
	}
	state := SystemdState{State: inventory.State, Detail: inventory.Detail, Units: len(inventory.Units)}
	m.mu.Lock()
	m.systemd = &state
	m.mu.Unlock()
	status := systemdCollectorStatus(inventory, collectedAt)
	if !inventory.Available() {
		// No units are contributed, and the snapshot is marked incomplete so a reader does not
		// mistake an unanswerable collector for a bare host.
		return nil, nil, []generated.CollectorStatus{status}, true
	}
	return inventory.Resources(m.config.NodeID, collectedAt),
		inventory.Relationships(m.config.NodeID, collectedAt),
		[]generated.CollectorStatus{status}, false
}

// systemdCollectorStatus renders the systemd collector's availability for the snapshot.
func systemdCollectorStatus(inventory collector.SystemdInventory,
	collectedAt domain.Timestamp) generated.CollectorStatus {
	observedAt := inventory.CollectedAt
	if observedAt.IsZero() {
		observedAt = collectedAt
	}
	return generated.CollectorStatus{
		Collector:  CollectorNameSystemd,
		State:      collectorAvailability(inventory.State),
		ObservedAt: timestampPointer(observedAt.UTC()),
	}
}

// CollectorNameSystemd is the stable collector name for systemd inventory.
const CollectorNameSystemd = domain.CollectorSystemd

// generatedRelationships converts domain relationship observations into the contract wire shape.
//
// The conversion is explicit for the same reason as generatedResources: a new contract field must
// be a deliberate edit here rather than a silently omitted value.
func generatedRelationships(observations []domain.RelationshipObservation) []generated.ResourceRelationship {
	out := make([]generated.ResourceRelationship, 0, len(observations))
	for _, observation := range observations {
		converted := generated.ResourceRelationship{
			FromResourceID:   generated.ResourceID(observation.FromResourceID),
			ToResourceID:     generated.ResourceID(observation.ToResourceID),
			RelationshipType: generated.RelationshipType(observation.Type),
			Visibility:       generated.ResourceVisibility(observation.Visibility),
			Source:           generated.RelationshipSource(observation.Source),
			ObservedAt:       timestampPointer(observation.ObservedAt),
		}
		if observation.Confidence != 0 {
			confidence := observation.Confidence
			converted.Confidence = &confidence
		}
		out = append(out, converted)
	}
	return out
}

// generatedResources converts domain resources into the contract wire shape.
//
// The conversion is explicit rather than reflective so a new contract field is a compile
// error here, not a silently omitted value on the wire.
func generatedResources(resources []domain.Resource) []generated.Resource {
	out := make([]generated.Resource, 0, len(resources))
	for _, resource := range resources {
		converted := generated.Resource{
			ID:          generated.ResourceID(resource.ID),
			Kind:        generated.ResourceKind(resource.Kind),
			DisplayName: resource.DisplayName,
			Visibility:  generated.ResourceVisibility(resource.Visibility),
			Provenance: &generated.ResourceProvenance{
				Source:     generated.RelationshipSource(resource.Provenance.Source),
				ObservedAt: resource.Provenance.ObservedAt,
			},
		}
		if resource.NodeID != nil {
			nodeID := generated.NodeID(*resource.NodeID)
			converted.NodeID = &nodeID
		}
		if resource.Provenance.Confidence != 0 {
			confidence := resource.Provenance.Confidence
			converted.Provenance.Confidence = &confidence
		}
		out = append(out, converted)
	}
	return out
}
