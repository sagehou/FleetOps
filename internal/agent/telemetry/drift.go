package telemetry

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/collector"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/agent/files"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
)

// DriftSettings enable the configuration fingerprint loop (Issue #22).
//
// Window and Threshold are the debounce controls: a change must be observed at least Threshold
// times and for at least Window before it is announced. The content limits bound the structured
// diff carried by one event.
type DriftSettings struct {
	// Store is the durable baseline and pending-episode store.
	Store drift.Store
	// Files is the optional registered-file collector.
	Files *files.Collector
	// Window is how long an unplanned change must persist before it is announced.
	Window time.Duration
	// Threshold is the minimum number of observations in that window.
	Threshold int
	// MaxDiffLines and MaxDiffBytes bound one structured content diff.
	MaxDiffLines int
	MaxDiffBytes int
}

// CollectDrift observes the fingerprinted configuration and publishes due drift events.
//
// It is a separate loop from inventory and systemd collection because its cadence is a debounce
// decision, not a full-snapshot decision. A collector that is unavailable contributes an
// incomplete observation, never an empty one: the engine may not infer a removal from a host it
// could not read.
func (m *Manager) CollectDrift(ctx context.Context) error {
	if m.drift == nil {
		return nil
	}
	observations, err := m.driftObservations(ctx)
	if err != nil {
		return err
	}
	publish := func(event domain.Event) error { return m.PublishEvent(ctx, event) }
	_, err = m.drift.Observe(ctx, observations, publish)
	return err
}

// driftObservations builds one observation per available fingerprint source.
func (m *Manager) driftObservations(ctx context.Context) ([]drift.Observation, error) {
	observations := make([]drift.Observation, 0, 5)

	if m.config.Docker != nil {
		capability := m.config.Docker.Capability(ctx)
		complete := capability.State == adapters.CapabilityStateAvailable
		containers, discoverErr := m.config.Docker.Discover(ctx)
		if discoverErr != nil {
			// A partial list is still evidence of what was read, but it is not evidence that
			// anything absent was removed.
			complete = false
		}
		observations = append(observations,
			containerObservation(m.config.NodeID, containers, complete),
			composeServiceObservation(m.config.NodeID, containers, complete))
	}

	if m.config.Systemd != nil {
		inventory, err := m.config.Systemd.Collect(ctx)
		if err != nil {
			return nil, err
		}
		observations = append(observations, systemdObservation(m.config.NodeID, inventory))
	}

	if m.config.Drift != nil && m.config.Drift.Files != nil {
		observations = append(observations, m.config.Drift.Files.Collect(ctx))
	}

	revision := m.config.Store.Accepted()
	agentObservation, err := agentConfigObservation(revision)
	if err != nil {
		return nil, err
	}
	observations = append(observations, agentObservation)
	return observations, nil
}

// containerObservation turns observed containers into fingerprints.
func containerObservation(nodeID domain.NodeID, containers []adapters.ContainerState,
	complete bool) drift.Observation {
	observation := drift.Observation{
		Kind:     drift.KindDockerContainer,
		Complete: complete,
		Items:    make([]drift.Fingerprint, 0, len(containers)),
	}
	for _, container := range containers {
		if strings.TrimSpace(container.ID) == "" {
			observation.Complete = false
			continue
		}
		fingerprint, err := containerFingerprint(nodeID, container)
		if err != nil {
			observation.Complete = false
			continue
		}
		observation.Items = append(observation.Items, fingerprint)
	}
	sort.Slice(observation.Items, func(i, j int) bool {
		return observation.Items[i].Key < observation.Items[j].Key
	})
	return observation
}

// containerFingerprint builds one container's configuration fingerprint.
//
// Runtime state (status, health, started instant) and environment variables are deliberately
// absent. Discovery never collected environment variables, and active/running state is a metric
// question, not a configuration one.
func containerFingerprint(nodeID domain.NodeID,
	container adapters.ContainerState) (drift.Fingerprint, error) {
	ports := append([]string(nil), container.Ports...)
	sort.Strings(ports)
	fields := map[string]drift.Field{
		"image":           drift.NewField(container.Image, false),
		"image_digest":    drift.NewField(container.ImageDigest, false),
		"ports":           drift.NewField(strings.Join(uniqueStrings(ports), ","), false),
		"memory_bytes":    drift.NewField(strconv.FormatInt(container.Limits.MemoryBytes, 10), false),
		"nano_cpus":       drift.NewField(strconv.FormatInt(container.Limits.NanoCPUs, 10), false),
		"cpu_shares":      drift.NewField(strconv.FormatInt(container.Limits.CPUShares, 10), false),
		"pids_limit":      drift.NewField(pidsLimit(container.Limits.PidsLimit), false),
		"mounts":          drift.NewField(renderMounts(container.Mounts), false),
		"compose_project": drift.NewField(container.ComposeProject, false),
		"compose_service": drift.NewField(container.ComposeService, false),
		"compose_workdir": drift.NewField(container.ComposeWorkingDir, false),
		"compose_config":  drift.NewField(strings.Join(uniqueStrings(container.ComposeConfigFiles), ","), false),
	}
	fingerprint, err := drift.Compute(drift.KindDockerContainer, container.ID, fields)
	if err != nil {
		return drift.Fingerprint{}, err
	}
	fingerprint.ResourceID = discovery.ContainerResourceID(nodeID, container.ID)
	if container.Name != "" {
		fingerprint.DisplayName = container.Name
	}
	return fingerprint, nil
}

// composeServiceObservation aggregates containers into one fingerprint per Compose service.
//
// A Compose service definition is observed through the containers that belong to it. The
// aggregate is deliberately set-like: a replica count is included, but container order and
// container identity are not, so scaling a service and changing its image are distinguishable.
func composeServiceObservation(nodeID domain.NodeID, containers []adapters.ContainerState,
	complete bool) drift.Observation {
	type serviceState struct {
		project string
		service string
		images  map[string]struct{}
		ports   map[string]struct{}
		limits  map[string]struct{}
		mounts  map[string]struct{}
		count   int
	}
	services := make(map[string]*serviceState)
	for _, container := range containers {
		project := strings.TrimSpace(container.ComposeProject)
		service := strings.TrimSpace(container.ComposeService)
		if project == "" || service == "" {
			continue
		}
		key := project + "/" + service
		state, found := services[key]
		if !found {
			state = &serviceState{
				project: project,
				service: service,
				images:  make(map[string]struct{}),
				ports:   make(map[string]struct{}),
				limits:  make(map[string]struct{}),
				mounts:  make(map[string]struct{}),
			}
			services[key] = state
		}
		if container.ImageDigest != "" {
			state.images[container.ImageDigest] = struct{}{}
		} else if container.Image != "" {
			state.images[container.Image] = struct{}{}
		}
		for _, port := range container.Ports {
			state.ports[port] = struct{}{}
		}
		state.limits[limitRendering(container.Limits)] = struct{}{}
		state.mounts[renderMounts(container.Mounts)] = struct{}{}
		state.count++
	}
	observation := drift.Observation{
		Kind:     drift.KindComposeService,
		Complete: complete,
		Items:    make([]drift.Fingerprint, 0, len(services)),
	}
	for key, state := range services {
		fields := map[string]drift.Field{
			"project":       drift.NewField(state.project, false),
			"service":       drift.NewField(state.service, false),
			"image_digests": drift.NewField(strings.Join(sortedSet(state.images), ","), false),
			"ports":         drift.NewField(strings.Join(sortedSet(state.ports), ","), false),
			"limits":        drift.NewField(strings.Join(sortedSet(state.limits), "|"), false),
			"mounts":        drift.NewField(strings.Join(sortedSet(state.mounts), "|"), false),
			"replicas":      drift.NewField(strconv.Itoa(state.count), false),
		}
		fingerprint, err := drift.Compute(drift.KindComposeService, key, fields)
		if err != nil {
			observation.Complete = false
			continue
		}
		fingerprint.ResourceID = discovery.ServiceResourceID(nodeID, state.project, state.service)
		fingerprint.DisplayName = key
		observation.Items = append(observation.Items, fingerprint)
	}
	return observation
}

// systemdObservation turns the collected unit scope into fingerprints.
//
// Only controlled properties are included. ActiveState and SubState are runtime state, and the
// trigger instants are timestamps; neither is configuration. Enablement and load state belong to
// the unit's declarative configuration and do change without the unit being restarted.
func systemdObservation(nodeID domain.NodeID, inventory collector.SystemdInventory) drift.Observation {
	observation := drift.Observation{
		Kind:     drift.KindSystemdUnit,
		Complete: inventory.Available(),
		Items:    make([]drift.Fingerprint, 0, len(inventory.Units)),
	}
	for _, unit := range inventory.Units {
		fields := map[string]drift.Field{
			"kind":            drift.NewField(unit.Kind, false),
			"load_state":      drift.NewField(unit.LoadState, false),
			"unit_file_state": drift.NewField(unit.UnitFileState, false),
		}
		fingerprint, err := drift.Compute(drift.KindSystemdUnit, unit.Name, fields)
		if err != nil {
			observation.Complete = false
			continue
		}
		fingerprint.ResourceID = collector.UnitResourceID(nodeID, unit.Name)
		fingerprint.DisplayName = unit.Name
		observation.Items = append(observation.Items, fingerprint)
	}
	return observation
}

// agentConfigObservation fingerprints the effective accepted configuration.
//
// A revision change is expected: the Control Plane generated it. The observation carries that
// classification so the change is recorded at info severity instead of opening an unplanned
// drift episode.
func agentConfigObservation(revision config.Revision) (drift.Observation, error) {
	fields := map[string]drift.Field{
		"revision":                    drift.NewField(strconv.FormatInt(revision.Revision, 10), false),
		"heartbeat_interval_seconds":  secondsField(revision.HeartbeatInterval),
		"task_poll_interval_seconds":  secondsField(revision.TaskPollInterval),
		"collection_interval_seconds": secondsField(revision.CollectionInterval),
		"upload_interval_seconds":     secondsField(revision.UploadInterval),
		"inventory_interval_seconds":  secondsField(revision.InventoryInterval),
		"systemd_interval_seconds":    secondsField(revision.SystemdInterval),
		"event_interval_seconds":      secondsField(revision.EventInterval),
		"health_interval_seconds":     secondsField(revision.HealthInterval),
		"jitter_fraction":             drift.NewField(strconv.FormatFloat(revision.JitterFraction, 'f', 4, 64), false),
		"offline_retention_seconds":   secondsField(revision.Limits.OfflineBufferRetention),
		"offline_buffer_max_bytes":    drift.NewField(strconv.FormatInt(revision.Limits.OfflineBufferMaxBytes, 10), false),
		"max_log_lines_per_request":   drift.NewField(strconv.Itoa(revision.Limits.MaxLogLinesPerRequest), false),
		"enabled_capabilities":        drift.NewField(joinCapabilities(revision.EnabledCapabilities), false),
		"enabled_categories":          drift.NewField(joinCategories(revision.EnabledCategories), false),
	}
	fingerprint, err := drift.Compute(drift.KindAgentConfig, "effective", fields)
	if err != nil {
		return drift.Observation{}, err
	}
	return drift.Observation{
		Kind:     drift.KindAgentConfig,
		Complete: true,
		Expected: true,
		Items:    []drift.Fingerprint{fingerprint},
	}, nil
}

// secondsField renders a duration in whole seconds.
func secondsField(duration time.Duration) drift.Field {
	return drift.NewField(strconv.FormatInt(int64(duration/time.Second), 10), false)
}

// pidsLimit renders an absent process limit as "unlimited" rather than zero, because zero is a
// valid limit and the two mean different things.
func pidsLimit(limit *int64) string {
	if limit == nil {
		return "unlimited"
	}
	return strconv.FormatInt(*limit, 10)
}

// limitRendering renders every configured limit in a stable order.
func limitRendering(limits adapters.ResourceLimits) string {
	return fmt.Sprintf("memory=%d nano_cpus=%d cpu_shares=%d pids=%s",
		limits.MemoryBytes, limits.NanoCPUs, limits.CPUShares, pidsLimit(limits.PidsLimit))
}

// renderMounts renders mount metadata without any host path or content.
func renderMounts(mounts []adapters.MountRef) string {
	rendered := make([]string, 0, len(mounts))
	for _, mount := range mounts {
		mode := "rw"
		if mount.ReadOnly {
			mode = "ro"
		}
		rendered = append(rendered, mount.Type+":"+mount.Name+":"+mount.Destination+":"+mode)
	}
	sort.Strings(rendered)
	return strings.Join(rendered, "|")
}

// uniqueStrings returns the sorted unique values.
func uniqueStrings(values []string) []string {
	set := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		set[value] = struct{}{}
	}
	return sortedSet(set)
}

// sortedSet returns the sorted keys of a set.
func sortedSet(set map[string]struct{}) []string {
	values := make([]string, 0, len(set))
	for value := range set {
		values = append(values, value)
	}
	sort.Strings(values)
	return values
}

// joinCapabilities renders the enabled capability set in a stable order.
func joinCapabilities(values []generated.AgentCapabilityKind) string {
	rendered := make([]string, 0, len(values))
	for _, value := range values {
		rendered = append(rendered, string(value))
	}
	sort.Strings(rendered)
	return strings.Join(rendered, ",")
}

// joinCategories renders the enabled metric category set in a stable order.
func joinCategories(values []contract.MetricCategory) string {
	rendered := make([]string, 0, len(values))
	for _, value := range values {
		rendered = append(rendered, string(value))
	}
	sort.Strings(rendered)
	return strings.Join(rendered, ",")
}
