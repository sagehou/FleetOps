package telemetry

import (
	"context"
	"errors"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/discovery"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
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
}

// discoveredResources is the discovery contribution to one inventory snapshot.
type discoveredResources struct {
	Resources []generated.Resource
	// Incomplete reports that discovery could not read the host fully, so the snapshot is
	// partial and the Control Plane must not infer removals from it.
	Incomplete bool
}

// collectDiscovery reads Docker state and converts it into inventory resources.
//
// The three unavailable states are all non-fatal. Each one sets Incomplete, because "the
// host has no containers" and "the Agent could not read the host" are different facts and
// the second must never be reported as the first.
func (m *Manager) collectDiscovery(ctx context.Context, now time.Time) (discoveredResources, error) {
	if m.config.Docker == nil {
		// No adapter configured: this Agent does not do discovery. The snapshot is complete
		// with respect to what this Agent claims to collect.
		return discoveredResources{}, nil
	}

	containers, err := m.config.Docker.Discover(ctx)
	if err != nil {
		// A failed discovery is partial evidence, not an empty host.
		partial := discovery.Derive(domain.NodeID(m.config.NodeID), containers, m.projectStates(), domain.Timestamp(now.UTC()))
		return discoveredResources{
			Resources:  discoveryResources(partial),
			Incomplete: true,
		}, err
	}

	result := discovery.Derive(domain.NodeID(m.config.NodeID), containers, m.projectStates(), domain.Timestamp(now.UTC()))
	return discoveredResources{
		Resources:  discoveryResources(result),
		Incomplete: result.Incomplete,
	}, nil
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
		resources = append(resources, generated.Resource{
			ID:          generated.ResourceID(resource.ID),
			Kind:        generated.ResourceKind(resource.Kind),
			NodeID:      &nodeID,
			DisplayName: resource.DisplayName,
			// Discovery reports `unverified`, never `active`: an Agent observation is not a
			// confirmed relationship, and promotion is the Control Plane's decision.
			Visibility: generated.ResourceVisibility(resource.Visibility),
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
