package domain

import (
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Collector names are stable machine identifiers. They are persisted and reported, never
// localized, and they are the key that ties an observation to the collector that produced it.
const (
	// CollectorDocker owns container and Compose resources.
	CollectorDocker = "docker"
	// CollectorSystemd owns systemd units.
	CollectorSystemd = "systemd"
	// CollectorWatchtower reports the observation-only Watchtower collector (#23).
	//
	// It owns no resource kind: Watchtower updates are correlated onto the container resource
	// the Docker collector already owns, so a missing Watchtower observation must never
	// tombstone a container or a Compose project.
	CollectorWatchtower = "watchtower"
)

// CollectorIsComplete reports whether a collector actually ran and declared a complete read.
//
// Only `available` means the collector was readable and produced its complete list. Any other
// state — not installed, permission denied, restricted, unsupported version or query failed —
// means it did not declare the absence of a resource. A collector that did not run is not in the
// report at all.
func CollectorIsComplete(status CollectorStatus) bool {
	return status.State == string(contract.CollectorAvailabilityAvailable)
}

// CompleteCollectors returns the set of collector names that produced a complete observation.
func CompleteCollectors(statuses []CollectorStatus) map[string]struct{} {
	complete := make(map[string]struct{}, len(statuses))
	for _, status := range statuses {
		if status.Collector == "" || !CollectorIsComplete(status) {
			continue
		}
		complete[status.Collector] = struct{}{}
	}
	return complete
}

// CollectorForResourceKind maps one resource kind onto the collector that observes it.
//
// A kind with no mapping is deliberately not owned by any collector: the node identity, task and
// export resources belong to other lifecycles, and a future package/volume collector must add
// its own mapping before its resources can participate in missing detection. Returning false is
// the fail-closed answer, not an invitation to attribute the resource to the nearest collector.
func CollectorForResourceKind(kind ResourceKind) (string, bool) {
	switch kind {
	case contract.ResourceKindContainer,
		contract.ResourceKindComposeProject,
		contract.ResourceKindComposeService:
		return CollectorDocker, true
	case contract.ResourceKindSystemdUnit:
		return CollectorSystemd, true
	default:
		return "", false
	}
}

// CollectorForRelationshipKinds maps a directed edge onto the collector that observed it.
//
// The edge is owned when exactly one endpoint kind belongs to a collector, or when both endpoints
// belong to the same collector. A mixed edge (for example a container depending on a systemd
// unit) has no single owner: discovery never produces it, and guessing an owner would let one
// collector's absence delete another collector's evidence. Such an edge is not aged.
func CollectorForRelationshipKinds(from, to ResourceKind) (string, bool) {
	fromCollector, fromOwned := CollectorForResourceKind(from)
	toCollector, toOwned := CollectorForResourceKind(to)
	switch {
	case fromOwned && toOwned && fromCollector != toCollector:
		return "", false
	case fromOwned:
		return fromCollector, true
	case toOwned:
		return toCollector, true
	default:
		return "", false
	}
}
