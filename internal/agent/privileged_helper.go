package agent

import (
	"context"
	"errors"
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

// HelperStatus is the readable state of the restricted-helper decision (Issue #52).
//
// It is the Agent-side record an operator (or a test) can read instead of scraping logs: whether
// a helper was configured, which mode was selected, whether the start-up handshake succeeded, what
// the helper advertised, and whether the Agent fell back to its own adapters.
type HelperStatus struct {
	// Configured reports whether the Agent was started with a helper socket.
	Configured bool `json:"configured"`
	// State is the machine-readable decision: not_configured, not_ready, connected, fallback or
	// refused. It is always set, so "nothing to report" is never mistaken for "no helper".
	State string `json:"state"`
	// Mode is "required" or "preferred", or empty when no helper is configured.
	Mode string `json:"mode,omitempty"`
	// Socket is the configured helper socket path.
	Socket string `json:"socket,omitempty"`
	// Connected reports whether the signed start-up handshake succeeded.
	Connected bool `json:"connected"`
	// HelperVersion and Operations are what the handshake reported.
	HelperVersion string   `json:"helper_version,omitempty"`
	Operations    []string `json:"operations,omitempty"`
	// Fallback reports that the Agent kept its own lifecycle adapters. It is only ever true in
	// preferred mode: required mode refuses to start without the helper.
	Fallback bool `json:"fallback"`
	// Error carries the reason the state is not connected, empty on success.
	Error string `json:"error,omitempty"`
}

// Helper states reported by HelperStatus.
const (
	// HelperStateNotConfigured means the Agent runs without a helper at all.
	HelperStateNotConfigured = "not_configured"
	// HelperStateNotReady means a helper is configured but the Agent never reached the handshake:
	// it has no task transport, or it is not enrolled yet.
	HelperStateNotReady = "not_ready"
	// HelperStateConnected means the signed handshake succeeded and the helper is in use.
	HelperStateConnected = "connected"
	// HelperStateFallback means preferred mode kept the Agent's own adapters.
	HelperStateFallback = "fallback"
	// HelperStateRefused means a required helper refused to start.
	HelperStateRefused = "refused"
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
func resolveLifecycleAdapters(ctx context.Context, options Options, enrolled state.AgentIdentity) (adapters.ContainerLifecycle, adapters.UnitLifecycle, adapters.UnitDropin, HelperStatus, error) {
	if options.PrivilegedHelper == nil {
		return options.DockerLifecycle, options.SystemdLifecycle, options.SystemdDropin, HelperStatus{
			State: HelperStateNotConfigured,
			Error: "no restricted privileged helper is configured",
		}, nil
	}
	config := options.PrivilegedHelper
	mode := config.Mode
	if mode == "" {
		mode = PrivilegedHelperModeRequired
	}
	status := HelperStatus{Configured: true, Mode: mode, Socket: config.SocketPath, State: HelperStateNotReady}
	// The rule lives here, not in the CLI: an embedding caller that asks for a required helper and
	// also hands the Agent its own lifecycle adapters would otherwise execute locally, which is
	// exactly the silent downgrade "required" forbids.
	if mode == PrivilegedHelperModeRequired && (options.DockerLifecycle != nil || options.SystemdLifecycle != nil || options.SystemdDropin != nil) {
		status.State = HelperStateRefused
		status.Error = "required mode forbids local lifecycle adapters"
		return nil, nil, nil, status, errors.New(
			"the restricted privileged helper is required, but the agent was configured with its own " +
				"lifecycle adapters; remove them or use preferred mode")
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
		status.State = HelperStateRefused
		status.Error = err.Error()
		return nil, nil, nil, status, fmt.Errorf("build the restricted privileged helper client: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, helperProbeTimeout(config.Timeout))
	defer cancel()
	handshake, handshakeErr := client.Describe(probeCtx)
	if handshakeErr != nil {
		status.Error = handshakeErr.Error()
		if mode == PrivilegedHelperModeRequired {
			status.State = HelperStateRefused
			return nil, nil, nil, status, fmt.Errorf(
				"the restricted privileged helper is required but unavailable at %s: %w",
				config.SocketPath, handshakeErr)
		}
		options.Logger.Warn("restricted privileged helper unavailable; keeping the agent's own adapters",
			slog.String("socket", config.SocketPath),
			slog.String("error", handshakeErr.Error()))
		status.Fallback = true
		status.State = HelperStateFallback
		return options.DockerLifecycle, options.SystemdLifecycle, options.SystemdDropin, status, nil
	}
	status.Connected = true
	status.State = HelperStateConnected
	status.Error = ""
	status.HelperVersion = handshake.HelperVersion
	served := make(map[string]bool, len(handshake.Capabilities))
	for _, capability := range handshake.Capabilities {
		served[capability.Operation] = true
		status.Operations = append(status.Operations, capability.Operation)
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
	dropin := options.SystemdDropin
	if served[domain.OperationSystemdStart] {
		unit = client
	}
	if served[domain.OperationSystemdDropinApply] {
		dropin = client
	}
	if served[domain.OperationSystemdStart] && options.Host.Systemd == nil {
		options.Logger.Warn("restricted helper serves unit operations but the agent has no registered systemd scope; unit lifecycle stays unclaimed")
		unit = nil
		dropin = nil
	}
	options.Logger.Info("restricted privileged helper connected",
		slog.String("socket", config.SocketPath),
		slog.String("mode", mode),
		slog.String("helper_version", handshake.HelperVersion),
		slog.Int("operations", len(handshake.Capabilities)))
	return docker, unit, dropin, status, nil
}

// helperProbeTimeout bounds the start-up handshake.
func helperProbeTimeout(configured time.Duration) time.Duration {
	if configured > 0 && configured < 15*time.Second {
		return configured
	}
	return 15 * time.Second
}
