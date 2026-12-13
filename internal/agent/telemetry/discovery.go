package telemetry

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// DockerDiscovery is the discovery input an inventory snapshot consumes.
//
// It is an interface rather than the concrete Docker adapter so a test can present
// containers without an Engine, and so #18 (systemd) can add its own observer later without
// changing this contract.
type DockerDiscovery interface {
	// Discover returns the observed containers.
	//
	// An error reports an unavailable capability and never fails the process: a host without
	// Docker is normal. Any containers returned alongside an error are still used.
	Discover(ctx context.Context) ([]adapters.ContainerState, error)
	// Capability reports the Engine availability and identity.
	//
	// It is separate from Discover because the availability must be reported even when the
	// container list is empty or the read failed: "no containers" and "could not read the
	// host" are different facts, and only the first is an empty Docker host.
	Capability(ctx context.Context) adapters.DockerCapability
}

// discoveredResources is the discovery contribution to one inventory snapshot.
type discoveredResources struct {
	Resources []generated.Resource
	// Relationships are the typed directed edges derived from the same observation.
	Relationships []domain.RelationshipObservation
	// Collectors reports every attempted collector's availability, including the ones that
	// read nothing. It is the field that makes the unavailable states distinguishable to the
	// Control Plane instead of being collapsed into an empty resource list.
	Collectors []generated.CollectorStatus
	// Incomplete reports that discovery could not read the host fully, so the snapshot is
	// partial and the Control Plane must not infer removals from it.
	Incomplete bool
}

// collectDiscovery reads Docker state and converts it into inventory resources.
//
// Every unavailable state is non-fatal and sets Incomplete, because "the host has no
// containers" and "the Agent could not read the host" are different facts and the second must
// never be reported as the first.
//
// The adapter is present on every production host, including one without Docker: the state is
// reported rather than the adapter omitted. A nil adapter here therefore means the embedding
// program wired no discovery at all (for example the `--check` path), not that Docker is
// missing, and such a snapshot claims nothing about Docker either way.
func (m *Manager) collectDiscovery(ctx context.Context, now time.Time) (discoveredResources, error) {
	if m.config.Docker == nil {
		return discoveredResources{}, nil
	}

	// The capability is read even when discovery fails, so the Control Plane learns *why*
	// the container list is what it is rather than only that it was partial.
	capability := m.config.Docker.Capability(ctx)
	collector := collectorStatus(capability, now)
	readable := capability.State == adapters.CapabilityStateAvailable

	containers, discoverErr := m.config.Docker.Discover(ctx)
	result := discovery.Derive(m.config.NodeID, containers, m.projectStates(), now.UTC())

	contribution := discoveredResources{
		Resources:     discoveryResources(result),
		Relationships: result.Relationships,
		Collectors:    []generated.CollectorStatus{collector},
		// A successful derivation over a host the Agent could not read is still partial
		// evidence, so the flag follows the capability, not only the error.
		Incomplete: result.Incomplete || !readable,
	}
	if discoverErr != nil {
		// The capability probe may have succeeded while the container read failed. The
		// collector did not produce a complete list, so it must not be reported `available`;
		// otherwise the Control Plane could age Docker resources from a partial read. When the
		// capability already names a failure (permission denied, restricted, and so on), keep
		// that more specific state instead of collapsing it into query_failed.
		if readable {
			contribution.Collectors = []generated.CollectorStatus{
				collectorFailure(CollectorNameDocker, now),
			}
		}
		contribution.Incomplete = true
		return contribution, discoverErr
	}
	return contribution, nil
}

// collectorFailure renders a collector that ran but could not produce a complete read.
func collectorFailure(name string, now time.Time) generated.CollectorStatus {
	return collectorFailureWithState(name,
		generated.CollectorAvailability(contract.CollectorAvailabilityQueryFailed), now)
}

// collectorFailureWithState renders a rejected collector read with its operator-facing reason.
func collectorFailureWithState(name string, state generated.CollectorAvailability,
	now time.Time) generated.CollectorStatus {
	return generated.CollectorStatus{
		Collector:  name,
		State:      state,
		ObservedAt: timestampPointer(now.UTC()),
	}
}

// collectorFailureForError maps a collector error onto the declared availability vocabulary.
//
// A host without the collector and an account that may not read it are different operator
// actions, so they are not collapsed into query_failed.
func collectorFailureForError(name string, err error, now time.Time) generated.CollectorStatus {
	state := generated.CollectorAvailability(contract.CollectorAvailabilityQueryFailed)
	switch {
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		state = generated.CollectorAvailability(contract.CollectorAvailabilityNotInstalled)
	case errors.Is(err, adapters.ErrCapabilityRestricted):
		state = generated.CollectorAvailability(contract.CollectorAvailabilityRestricted)
	case errors.Is(err, adapters.ErrPermissionDenied):
		state = generated.CollectorAvailability(contract.CollectorAvailabilityPermissionDenied)
	case errors.Is(err, adapters.ErrUnsupportedVersion):
		state = generated.CollectorAvailability(contract.CollectorAvailabilityUnsupportedVersion)
	}
	return collectorFailureWithState(name, state, now)
}

// collectorStatus renders one capability observation as a contract value.
//
// Identity fields are omitted, not zeroed, when the Engine was not read: a version nobody
// read is not a fact, and omitting it keeps a report from claiming one.
func collectorStatus(capability adapters.DockerCapability, now time.Time) generated.CollectorStatus {
	status := generated.CollectorStatus{
		Collector:  CollectorNameDocker,
		State:      collectorAvailability(capability.State),
		ObservedAt: timestampPointer(now.UTC()),
	}
	if capability.State != adapters.CapabilityStateAvailable {
		return status
	}
	status.ServerVersion = stringPointer(capability.ServerVersion)
	status.APIVersion = stringPointer(capability.APIVersion)
	status.OSType = stringPointer(capability.OSType)
	status.Architecture = stringPointer(capability.Architecture)
	return status
}

// collectorAvailability narrows the Agent's capability taxonomy to the contract vocabulary.
//
// The two are not identical on purpose. The Agent states what it observed; the contract names
// the operator action. `unavailable` for the Docker capability means this host has no Engine,
// which the contract calls `not_installed`, and a failed query is `query_failed`. Everything
// else maps one to one, so no state is invented and none is collapsed.
func collectorAvailability(state adapters.CapabilityState) generated.CollectorAvailability {
	switch state {
	case adapters.CapabilityStateUnavailable:
		return generated.CollectorAvailability(contract.CollectorAvailabilityNotInstalled)
	case adapters.CapabilityStateFailed:
		return generated.CollectorAvailability(contract.CollectorAvailabilityQueryFailed)
	case adapters.CapabilityStateAvailable:
		return generated.CollectorAvailability(contract.CollectorAvailabilityAvailable)
	case adapters.CapabilityStatePermissionDenied:
		return generated.CollectorAvailability(contract.CollectorAvailabilityPermissionDenied)
	case adapters.CapabilityStateRestricted:
		return generated.CollectorAvailability(contract.CollectorAvailabilityRestricted)
	case adapters.CapabilityStateUnsupportedVersion:
		return generated.CollectorAvailability(contract.CollectorAvailabilityUnsupportedVersion)
	default:
		// An unknown state must not be reported as available: "the host has none" is the one
		// answer that may never be guessed.
		return generated.CollectorAvailability(contract.CollectorAvailabilityQueryFailed)
	}
}

// CollectorNameDocker is the stable collector name for Docker discovery.
//
// It is a machine identifier on the wire, never a localized label.
const CollectorNameDocker = domain.CollectorDocker

// timestampPointer returns a pointer to a copy of value.
//
// generated.Timestamp is an alias for time.Time, so the address of the copy is already the
// pointer the contract wants.
func timestampPointer(value time.Time) *generated.Timestamp {
	return &value
}

// ProjectDecisionStore persists the discovery decisions delivered by the Control Plane.
//
// It is an optional input: an Agent without it reports every project as discovered, which is
// the correct default but never reflects a human decision.
type ProjectDecisionStore interface {
	// Replace stores the decisions from one acknowledgement.
	Replace(ctx context.Context, nodeID domain.NodeID, decisions []domain.ProjectDiscoveryState) error
}

// recordProjectDecisions persists the decisions carried by one inventory acknowledgement.
//
// A persistence failure is logged, not returned: the report itself was accepted, and failing
// the delivery would make the Agent re-upload a snapshot the Control Plane already stored. The
// stored state simply lags by one cycle.
func (m *Manager) recordProjectDecisions(ctx context.Context, nodeID generated.NodeID,
	decisions []generated.ProjectDecision) {
	if m.config.ProjectDecisions == nil || len(decisions) == 0 {
		return
	}
	converted := make([]domain.ProjectDiscoveryState, 0, len(decisions))
	for _, decision := range decisions {
		converted = append(converted, domain.ProjectDiscoveryState{
			Project: decision.Project,
			State:   domain.DiscoveryState(decision.State),
		})
	}
	if err := m.config.ProjectDecisions.Replace(ctx, domain.NodeID(nodeID), converted); err != nil {
		m.logger.Warn("persist discovery decisions failed", slog.String("error", err.Error()))
	}
}

// projectStates returns the human decisions this Agent has cached.
//
// A nil cache means no project has been reviewed, so every project is discovered. The Agent
// never derives a managed state on its own; the Control Plane is the only writer.
func (m *Manager) projectStates() discovery.ProjectStates {
	if m.config.Projects == nil {
		return discovery.MapStates{}
	}
	return m.config.Projects
}

// discoveryResources maps a discovery result onto contract resources.
func discoveryResources(result discovery.Result) []generated.Resource {
	resources := make([]generated.Resource, 0,
		len(result.Containers)+len(result.Projects)+len(result.Services))
	appendResource := func(resource discovery.Resource) {
		nodeID := generated.NodeID(resource.NodeID)
		// The discovery state is carried on the resource so the Control Plane can read back
		// the state the Agent observed. It is a *report*: only a human decision recorded by
		// the Control Plane makes a project managed, and the value here grants nothing.
		state := generated.DiscoveryState(resource.State)
		resources = append(resources, generated.Resource{
			ID:          generated.ResourceID(resource.ID),
			Kind:        generated.ResourceKind(resource.Kind),
			NodeID:      &nodeID,
			DisplayName: resource.DisplayName,
			// Discovery reports `unverified`, never `active`: an Agent observation is not a
			// confirmed relationship, and promotion is the Control Plane's decision.
			Visibility:     generated.ResourceVisibility(resource.Visibility),
			DiscoveryState: &state,
			Provenance: &generated.ResourceProvenance{
				Source:     generated.RelationshipSource(resource.Provenance.Source),
				ObservedAt: resource.Provenance.ObservedAt,
			},
		})
	}
	for _, resource := range result.Containers {
		appendResource(resource)
	}
	for _, project := range result.Projects {
		appendResource(project.Resource)
	}
	for _, service := range result.Services {
		appendResource(service)
	}
	return resources
}

// discoveryReason reduces a discovery error to a stable machine value for a log line.
//
// The value never contains host text, so a log line cannot leak a container name or a path.
func discoveryReason(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, adapters.ErrPermissionDenied):
		return "permission_denied"
	case errors.Is(err, adapters.ErrUnsupportedVersion):
		return "unsupported_version"
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		return "unavailable"
	default:
		return "query_failed"
	}
}
