package docker

import (
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Error values distinguishing the unavailable states #17 requires.
//
// Each one wraps an adapter sentinel, so two different readers are both satisfied:
// a collector that only knows the adapter package classifies the failure with
// errors.Is(err, adapters.ErrPermissionDenied), and an operator-facing surface can tell the
// three deployment states apart with errors.Is(err, ErrNotInstalled) and friends.
//
// The distinction is operational, not cosmetic:
//
//   - Docker is not installed. A normal host. Nothing is wrong.
//   - Docker is installed but the Agent account cannot read the socket. A misconfigured
//     service account; an operator must fix it, and the Agent must say so instead of
//     reporting "no containers".
//   - Docker access is restricted because the Agent runs in a container behind a
//     read-only proxy that refuses the call. A deliberate deployment, reported as such.
//
// They are package variables wrapping a sentinel, never a single "unavailable" value,
// because collapsing them would make the three states indistinguishable exactly where the
// acceptance criteria require them to differ.
var (
	// ErrNotInstalled reports that no Engine socket exists or the daemon is not listening.
	ErrNotInstalled = fmt.Errorf("%w: Docker Engine is not installed", adapters.ErrCapabilityUnavailable)
	// ErrPermissionDenied reports that the socket exists but this account may not use it.
	ErrPermissionDenied = fmt.Errorf("%w: the Agent account may not read the Docker socket", adapters.ErrPermissionDenied)
	// ErrRestricted reports that a deployment in front of the daemon refused the call, for
	// example a socket proxy without this endpoint, or a container runtime without a socket.
	ErrRestricted = fmt.Errorf("%w: Docker access is restricted in this deployment", adapters.ErrCapabilityUnavailable)
	// ErrUnsupportedAPI reports an Engine API version this adapter cannot speak.
	ErrUnsupportedAPI = fmt.Errorf("%w: the Docker Engine API version is not supported", adapters.ErrUnsupportedVersion)
	// ErrQuery reports a failed read against an otherwise reachable daemon.
	ErrQuery = fmt.Errorf("%w: the Docker Engine query failed", adapters.ErrQueryFailed)
)

// stateOf classifies an error into the stable machine value reported to the Control Plane.
//
// The value is language-neutral and never contains the underlying message, so a report
// stays free of any host-specific text while an operator-facing log can still carry the
// detail.
func stateOf(err error) string {
	switch {
	case err == nil:
		return StateAvailable
	case errors.Is(err, ErrPermissionDenied):
		return StatePermissionDenied
	case errors.Is(err, ErrRestricted):
		return StateRestricted
	case errors.Is(err, ErrUnsupportedAPI):
		return StateUnsupported
	case errors.Is(err, ErrNotInstalled):
		return StateNotInstalled
	default:
		return StateQueryFailed
	}
}

// Availability states reported to health, to inventory and to the Control Plane.
//
// They are stable machine values. "available" is the only one that permits a "no containers
// running" conclusion; every other state means the container list is unknown, which is a
// different fact and must not be read as an empty Docker host.
const (
	// StateAvailable reports that the daemon answered a read.
	StateAvailable = "available"
	// StateNotInstalled reports that no Engine socket exists on this host.
	StateNotInstalled = "not_installed"
	// StatePermissionDenied reports that the socket is present but unreadable.
	StatePermissionDenied = "permission_denied"
	// StateRestricted reports that a restricted environment refused the call.
	StateRestricted = "restricted"
	// StateUnsupported reports an incompatible Engine API version.
	StateUnsupported = "unsupported_version"
	// StateQueryFailed reports a transient read failure.
	StateQueryFailed = "query_failed"
)
