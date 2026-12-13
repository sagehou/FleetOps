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
	"github.com/sagehou/FleetOps/internal/packages"
)

// Package update collection and reporting (Issue #24).
//
// Detection is read-only and reports through two existing channels:
//
//   - the inventory snapshot carries one `package` resource per available update, with a stable
//     identity and `agent_discovery` provenance, so an approved plan can target an exact package;
//   - the event stream carries one `package.updates_detected` event with the typed snapshot, so
//     the Control Plane has a current state to generate a plan from without inventing a REST
//     route the frozen contract does not publish.
//
// Aggregate metrics make the state observable without high-cardinality package labels: update
// counts, security count, reboot requirement, disk capacity and availability. Per-package
// versions stay in the event and the plan, where their bounds are explicit.

// Package series keys. They are stable machine identifiers, never localized.
const (
	seriesPackageAvailability = "package.availability"
	seriesPackageUpdates      = "package.updates.available"
	seriesPackageSecurity     = "package.updates.security"
	seriesPackageReboot       = "package.reboot_required"
	seriesPackageSupported    = "package.supported"
	seriesPackageDiskFree     = "package.disk.free_bytes"
	seriesPackageDiskTotal    = "package.disk.total_bytes"
	seriesPackageCacheOnly    = "package.metadata_cache_only"
	seriesPackageTruncated    = "package.updates.truncated"
)

// ErrPackagesUnavailable reports that no package collector is configured.
var ErrPackagesUnavailable = errors.New("package update collection is not configured")

// PackageState is the manager's view of the last package detection.
type PackageState struct {
	// State is the observable availability.
	State adapters.CapabilityState
	// Detail is a stable machine reason.
	Detail string
	// Updates is how many updates the last available collection returned.
	Updates int
	// Security is how many updates were classified as security updates.
	Security int
	// RebootRequired reports the host signal or a reboot-relevant update.
	RebootRequired bool
	// Supported reports whether the distribution may produce an upgrade plan.
	Supported bool
	// Manager is `apt`, `dnf` or `unsupported`.
	Manager string
}

// CollectPackages runs one bounded detection and reports its state and event.
//
// A non-available state is still published: the Control Plane must be able to project "this
// node cannot be asked" instead of keeping a stale update list forever. The event payload is
// validated before it is queued, so an invalid snapshot fails the loop rather than becoming a
// permanent poison row in the outbox.
func (m *Manager) CollectPackages(ctx context.Context) error {
	if m.config.Packages == nil {
		return ErrPackagesUnavailable
	}
	inventory, err := m.config.Packages.Collect(ctx)
	if err != nil {
		return err
	}
	state := packageState(inventory)
	m.mu.Lock()
	m.packageInventory = &inventory
	m.packageState = &state
	m.mu.Unlock()
	m.logPackageTransition(state)

	if samples, sampleErr := m.packageSamples(inventory); sampleErr != nil {
		return sampleErr
	} else {
		m.appendSamples(samples)
	}

	event, eventErr := m.packageEvent(inventory)
	if eventErr != nil {
		return eventErr
	}
	return m.PublishEvent(ctx, event)
}

// PackageState reports the last package detection, if one has run.
func (m *Manager) PackageState() (PackageState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.packageState == nil {
		return PackageState{}, false
	}
	return *m.packageState, true
}

// logPackageTransition records a change in package detection availability.
func (m *Manager) logPackageTransition(state PackageState) {
	m.mu.Lock()
	key := string(state.State) + "/" + state.Detail
	previous := m.packageLogged
	m.packageLogged = key
	m.mu.Unlock()
	if previous == key {
		return
	}
	attributes := []any{
		slog.String("state", string(state.State)),
		slog.String("detail", state.Detail),
		slog.String("manager", state.Manager),
		slog.Int("updates", state.Updates),
		slog.Int("security", state.Security),
		slog.Bool("reboot_required", state.RebootRequired),
	}
	if state.State == adapters.CapabilityStateAvailable {
		m.logger.Info("package updates collected", attributes...)
		return
	}
	// A host without a supported manager, a restricted container and a transient lock are
	// warning-level facts, not loop failures: the Agent keeps working and the node simply has
	// no package evidence.
	m.logger.Warn("package update detection is not available", attributes...)
}

// packageEvent builds the versioned `package.updates_detected` event.
func (m *Manager) packageEvent(inventory collector.PackageInventory) (domain.Event, error) {
	updates := make([]packages.Update, 0, len(inventory.Updates))
	for _, update := range inventory.Updates {
		updates = append(updates, packages.Update{
			Name:             update.Name,
			Architecture:     update.Architecture,
			CurrentVersion:   update.CurrentVersion,
			CandidateVersion: update.CandidateVersion,
			Repository:       update.Repository,
			Security:         update.Security,
			SecuritySource:   update.SecuritySource,
			Kind:             string(update.Kind),
		})
	}
	payload := packages.Payload{
		Version: packages.PayloadVersion,
		Manager: inventory.Manager,
		Distribution: packages.Distribution{
			ID:      inventory.Distribution.ID,
			Version: inventory.Distribution.Version,
			Like:    append([]string(nil), inventory.Distribution.Like...),
		},
		Supported:      inventory.Supported,
		State:          string(inventory.State),
		Detail:         inventory.Detail,
		CollectedAt:    inventory.CollectedAt.UTC(),
		Updates:        updates,
		RebootRequired: inventory.RebootRequired,
		RebootSource:   inventory.RebootRequiredSource,
		Disk: packages.Disk{
			Known:      inventory.Disk.Known,
			Path:       inventory.Disk.Path,
			FreeBytes:  inventory.Disk.FreeBytes,
			TotalBytes: inventory.Disk.TotalBytes,
		},
		MetadataCacheOnly: inventory.MetadataCacheOnly,
		Truncated:         inventory.Truncated,
	}
	if err := payload.Validate(); err != nil {
		return domain.Event{}, fmt.Errorf("invalid package update payload: %w", err)
	}
	raw, err := packages.MarshalPayload(payload)
	if err != nil {
		return domain.Event{}, err
	}
	eventID, err := idgen.UUID()
	if err != nil {
		return domain.Event{}, fmt.Errorf("generate package event id: %w", err)
	}
	nodeID := m.config.NodeID
	return domain.Event{
		ID:         domain.EventID(eventID),
		Type:       contract.EventTypePackageUpdatesDetected,
		Severity:   contract.SeverityInfo,
		OccurredAt: inventory.CollectedAt.UTC(),
		NodeID:     &nodeID,
		Source:     packages.EventSource,
		Payload:    raw,
	}, nil
}

// packageSamples maps one detection onto aggregate contract metrics.
//
// No package name or version is used as a label: versions are high-cardinality evidence and
// belong in the bounded event/plan, not in the metric dimension space. The samples deliberately
// carry no category because the contract's declared category set does not include packages; the
// package loop has its own cadence and is not gated by a policy category.
func (m *Manager) packageSamples(inventory collector.PackageInventory) ([]generated.MetricSample, error) {
	sampledAt := inventory.CollectedAt
	if sampledAt.IsZero() {
		sampledAt = m.config.Now().UTC()
	}
	samples := make([]generated.MetricSample, 0, 10)
	add := func(series string, kind contract.MetricKind, unit contract.MetricUnit, value float64, stateValue string) error {
		id, err := idgen.UUID()
		if err != nil {
			return fmt.Errorf("generate package sample id: %w", err)
		}
		sample := generated.MetricSample{
			SampleID:  id,
			SeriesKey: series,
			Kind:      generated.MetricKind(kind),
			Unit:      generated.MetricUnit(unit),
			Value:     value,
			SampledAt: sampledAt,
		}
		if stateValue != "" {
			label := stateValue
			sample.StateValue = &label
		}
		samples = append(samples, sample)
		return nil
	}

	if err := add(seriesPackageAvailability, contract.MetricKindState, contract.MetricUnitCount,
		0, string(inventory.State)); err != nil {
		return nil, err
	}
	if !inventory.Available() {
		return samples, nil
	}
	if err := add(seriesPackageUpdates, contract.MetricKindGauge, contract.MetricUnitCount,
		float64(len(inventory.Updates)), ""); err != nil {
		return nil, err
	}
	if err := add(seriesPackageSecurity, contract.MetricKindGauge, contract.MetricUnitCount,
		float64(securityCount(inventory.Updates)), ""); err != nil {
		return nil, err
	}
	reboot := 0.0
	if inventory.RequiresReboot() {
		reboot = 1
	}
	if err := add(seriesPackageReboot, contract.MetricKindGauge, contract.MetricUnitBool,
		reboot, ""); err != nil {
		return nil, err
	}
	supported := 0.0
	if inventory.Supported {
		supported = 1
	}
	if err := add(seriesPackageSupported, contract.MetricKindGauge, contract.MetricUnitBool,
		supported, ""); err != nil {
		return nil, err
	}
	if inventory.Disk.Known {
		if err := add(seriesPackageDiskFree, contract.MetricKindGauge, contract.MetricUnitBytes,
			float64(inventory.Disk.FreeBytes), ""); err != nil {
			return nil, err
		}
		if err := add(seriesPackageDiskTotal, contract.MetricKindGauge, contract.MetricUnitBytes,
			float64(inventory.Disk.TotalBytes), ""); err != nil {
			return nil, err
		}
	}
	cacheOnly := 0.0
	if inventory.MetadataCacheOnly {
		cacheOnly = 1
	}
	if err := add(seriesPackageCacheOnly, contract.MetricKindGauge, contract.MetricUnitBool,
		cacheOnly, ""); err != nil {
		return nil, err
	}
	truncated := 0.0
	if inventory.Truncated {
		truncated = 1
	}
	if err := add(seriesPackageTruncated, contract.MetricKindGauge, contract.MetricUnitBool,
		truncated, ""); err != nil {
		return nil, err
	}
	return samples, nil
}

// securityCount counts security updates.
func securityCount(updates []domain.PackageUpdate) int {
	count := 0
	for _, update := range updates {
		if update.Security {
			count++
		}
	}
	return count
}

// packageResources contributes the collected package resources and collector status to an
// inventory snapshot.
//
// A non-available collection contributes no resource and marks the snapshot incomplete, so a
// reader cannot mistake "could not ask" for "no updates". An available empty collection is
// complete and contributes no resource, which is the real "nothing to upgrade" answer.
func (m *Manager) packageResources(ctx context.Context, collectedAt domain.Timestamp) ([]domain.Resource, *generated.CollectorStatus, bool) {
	if m.config.Packages == nil {
		return nil, nil, false
	}
	inventory, err := m.packageInventorySnapshot(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, false
		}
		m.logger.Warn("package update collection failed", slog.String("error", err.Error()))
		status := packageCollectorStatus(adapters.CapabilityStateFailed, collectedAt)
		return nil, &status, true
	}
	status := packageCollectorStatus(inventory.State, collectedAt)
	if !inventory.Available() {
		return nil, &status, true
	}
	return inventory.Resources(m.config.NodeID, collectedAt), &status, false
}

// packageInventorySnapshot returns the cached detection or runs one.
func (m *Manager) packageInventorySnapshot(ctx context.Context) (collector.PackageInventory, error) {
	m.mu.Lock()
	cached := m.packageInventory
	m.mu.Unlock()
	if cached != nil {
		return *cached, nil
	}
	inventory, err := m.config.Packages.Collect(ctx)
	if err != nil {
		return collector.PackageInventory{}, err
	}
	state := packageState(inventory)
	m.mu.Lock()
	m.packageInventory = &inventory
	m.packageState = &state
	m.mu.Unlock()
	return inventory, nil
}

// packageState maps one inventory onto the health view.
func packageState(inventory collector.PackageInventory) PackageState {
	return PackageState{
		State:          inventory.State,
		Detail:         inventory.Detail,
		Updates:        len(inventory.Updates),
		Security:       securityCount(inventory.Updates),
		RebootRequired: inventory.RequiresReboot(),
		Supported:      inventory.Supported,
		Manager:        inventory.Manager,
	}
}

// packageCollectorStatus renders the reported availability of the package collector.
func packageCollectorStatus(state adapters.CapabilityState, observedAt domain.Timestamp) generated.CollectorStatus {
	return generated.CollectorStatus{
		Collector:  "packages",
		State:      collectorAvailability(state),
		ObservedAt: &observedAt,
	}
}
