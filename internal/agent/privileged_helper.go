package agent

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
	helperclient "github.com/sagehou/FleetOps/internal/privileged/client"
)

// Restricted privileged helper wiring (Issue #52).
//
// The Agent stays unprivileged. When a helper is configured, lifecycle mutations are delegated
// to it and the Agent keeps only its read-only observation adapters. Two modes exist, and
// neither of them can silently gain privilege:
//
//   - required: the helper must answer at start-up, and every mutation goes through it. An
//     unavailable helper is a start-up error, and a call that fails is reported as a definite
//     failure — never retried with the Agent's own privilege.
//   - preferred: the helper is used when it answers at start-up, otherwise the Agent keeps the
//     adapters it was configured with. The decision is taken once, logged, and never revisited
//     mid-task: switching privilege source between two steps of one approved batch would make
//     the task result ambiguous.
const (
	// PrivilegedHelperModeRequired refuses to fall back to the Agent's own adapters.
	PrivilegedHelperModeRequired = "required"
	// PrivilegedHelperModePreferred uses the helper when it is reachable at start-up.
	PrivilegedHelperModePreferred = "preferred"
)

// PrivilegedHelperOptions selects the restricted privileged helper.
type PrivilegedHelperOptions struct {
	// SocketPath is the helper's Unix socket. Required when the options are set.
	SocketPath string
	// Mode is PrivilegedHelperModeRequired or PrivilegedHelperModePreferred. Empty means
	// required: configuring a helper means intending to use it.
	Mode string
	// Timeout bounds one helper round trip. Zero uses the client default.
	Timeout time.Duration
}

// Validate checks the mode and the socket path.
func (o *PrivilegedHelperOptions) Validate() error {
	if o == nil {
		return nil
	}
	if strings.TrimSpace(o.SocketPath) == "" {
		return fmt.Errorf("a privileged-helper socket path is required")
	}
	switch o.Mode {
	case "", PrivilegedHelperModeRequired, PrivilegedHelperModePreferred:
		return nil
	default:
		return fmt.Errorf("unknown privileged-helper mode %q", o.Mode)
	}
}

// resolveLifecycleAdapters decides which lifecycle adapters the executor receives.
//
// It returns the helper-backed adapters for the capability kinds the helper advertises and
// keeps the Agent's own adapters for the rest (preferred mode) or leaves them absent
// (required mode). The handshake is signed, so a wrong pinned key, a protocol mismatch or a
// stopped helper is reported here instead of on the first approved task.
func resolveLifecycleAdapters(ctx context.Context, options Options, enrolled state.AgentIdentity) (adapters.ContainerLifecycle, adapters.UnitLifecycle, error) {
	if options.PrivilegedHelper == nil {
		return options.DockerLifecycle, options.SystemdLifecycle, nil
	}
	config := options.PrivilegedHelper
	mode := config.Mode
	if mode == "" {
		mode = PrivilegedHelperModeRequired
	}
	keyStore := identity.NewFileStore(options.DataDir)
	client, err := helperclient.New(helperclient.Config{
		SocketPath: config.SocketPath,
		AgentID:    enrolled.AgentIdentityID,
		NodeID:     enrolled.NodeID,
		Keys:       keyStore.Load,
		Timeout:    config.Timeout,
		Logger:     options.Logger,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("build the restricted privileged helper client: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, helperProbeTimeout(config.Timeout))
	defer cancel()
	handshake, handshakeErr := client.Describe(probeCtx)
	if handshakeErr != nil {
		if mode == PrivilegedHelperModeRequired {
			return nil, nil, fmt.Errorf(
				"the restricted privileged helper is required but unavailable at %s: %w",
				config.SocketPath, handshakeErr)
		}
		options.Logger.Warn("restricted privileged helper unavailable; keeping the agent's own adapters",
			slog.String("socket", config.SocketPath),
			slog.String("error", handshakeErr.Error()))
		return options.DockerLifecycle, options.SystemdLifecycle, nil
	}
	served := make(map[string]bool, len(handshake.Capabilities))
	for _, capability := range handshake.Capabilities {
		served[capability.Operation] = true
	}
	docker := options.DockerLifecycle
	if served[domain.OperationDockerStart] {
		docker = client
	}
	if served[domain.OperationDockerStart] && options.Host.Docker == nil {
		// The helper can mutate containers, but the Agent cannot resolve or verify a
		// container target without its read-only adapter. Advertising the capability would
		// hand it work it must then fail, so it stays unclaimed.
		options.Logger.Warn("restricted helper serves container operations but the agent has no Docker observer; container lifecycle stays unclaimed")
		docker = nil
	}
	unit := options.SystemdLifecycle
	if served[domain.OperationSystemdStart] {
		unit = client
	}
	if served[domain.OperationSystemdStart] && options.Host.Systemd == nil {
		options.Logger.Warn("restricted helper serves unit operations but the agent has no registered systemd scope; unit lifecycle stays unclaimed")
		unit = nil
	}
	options.Logger.Info("restricted privileged helper connected",
		slog.String("socket", config.SocketPath),
		slog.String("mode", mode),
		slog.String("helper_version", handshake.HelperVersion),
		slog.Int("operations", len(handshake.Capabilities)))
	return docker, unit, nil
}

// helperProbeTimeout bounds the start-up handshake.
func helperProbeTimeout(configured time.Duration) time.Duration {
	if configured > 0 && configured < 15*time.Second {
		return configured
	}
	return 15 * time.Second
}
