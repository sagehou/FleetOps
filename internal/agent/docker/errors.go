package docker

import (
	"fmt"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
)

// Error values distinguishing the unavailable states #17 requires.
//
// Each one wraps an adapter sentinel, so two different readers are both satisfied:
// adapters.ClassifyCapabilityState sees the shared sentinels and produces the Agent-side
// state, and a caller that needs the narrower operational distinction can still tell
// ErrNotInstalled from ErrRestricted with the values below.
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
// because collapsing them would make the states indistinguishable exactly where the
// acceptance criteria require them to differ.
var (
	// ErrNotInstalled reports that no Engine socket exists or the daemon is not listening.
	ErrNotInstalled = fmt.Errorf("%w: Docker Engine is not installed", adapters.ErrCapabilityUnavailable)
	// ErrPermissionDenied reports that the socket exists but this account may not use it.
	ErrPermissionDenied = fmt.Errorf("%w: the Agent account may not read the Docker socket", adapters.ErrPermissionDenied)
	// ErrRestricted reports that a deployment in front of the daemon refused the call, for
	// example a socket proxy without this endpoint, or a container runtime without a socket.
	ErrRestricted = fmt.Errorf("%w: Docker access is restricted in this deployment", adapters.ErrCapabilityRestricted)
	// ErrUnsupportedAPI reports an Engine API version this adapter cannot speak.
	ErrUnsupportedAPI = fmt.Errorf("%w: the Docker Engine API version is not supported", adapters.ErrUnsupportedVersion)
	// ErrQuery reports a failed read against an otherwise reachable daemon.
	ErrQuery = fmt.Errorf("%w: the Docker Engine query failed", adapters.ErrQueryFailed)
)
