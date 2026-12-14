// Package node wires the restricted helper's typed operations onto the fixed host adapters.
//
// It reuses exactly the adapters Issue #21 introduced — the container adapter that issues one
// fixed Engine POST per verb and the unit adapter that runs one fixed `systemctl` argv inside
// a registered scope — so the helper and the Agent cannot drift into two different mutation
// implementations. What changes is *who* runs them: the helper, with the privilege the Agent
// deliberately does not have.
//
// The helper never trusts the caller about the target. Observe resolves a container id through
// the Engine and returns the name it found, so the helper's denylist runs against the host's
// own observation rather than a caller-supplied label.
package node

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// Config configures the node host.
type Config struct {
	// Containers mutates one container. Nil disables container operations.
	Containers adapters.ContainerLifecycle
	// Docker observes containers so a container id can be resolved to its name. Required when
	// Containers is set: the helper resolves the target itself instead of trusting a name the
	// caller supplies.
	Docker adapters.DockerRuntime
	// Units mutates one registered systemd unit. Nil disables unit operations.
	Units adapters.UnitLifecycle
	// Dropins applies and reads protected systemd drop-ins. Nil disables the drop-in operation.
	Dropins adapters.UnitDropin
}

// Host implements helper.Host over the Agent's fixed adapters.
type Host struct {
	containers adapters.ContainerLifecycle
	docker     adapters.DockerRuntime
	units      adapters.UnitLifecycle
	dropins    adapters.UnitDropin
}

var _ helper.Host = (*Host)(nil)

// New validates the adapter set.
func New(config Config) (*Host, error) {
	if config.Containers != nil && config.Docker == nil {
		return nil, errors.New("helper: container operations require the read-only Docker adapter")
	}
	if config.Containers == nil && config.Units == nil {
		return nil, errors.New("helper: at least one host adapter is required")
	}
	if config.Dropins != nil && config.Units == nil {
		return nil, errors.New("helper: drop-in operations require the fixed unit adapter")
	}
	return &Host{containers: config.Containers, docker: config.Docker, units: config.Units, dropins: config.Dropins}, nil
}

// Kinds reports the target kinds this host can serve.
func (h *Host) Kinds() []protocol.TargetKind {
	kinds := make([]protocol.TargetKind, 0, 2)
	if h.containers != nil && h.docker != nil {
		kinds = append(kinds, protocol.TargetKindContainer)
	}
	if h.units != nil {
		kinds = append(kinds, protocol.TargetKindSystemdUnit)
	}
	return kinds
}

// Observe returns the identity the helper itself sees for one target.
func (h *Host) Observe(ctx context.Context, kind protocol.TargetKind, id string) (string, error) {
	switch kind {
	case protocol.TargetKindContainer:
		return h.observeContainer(ctx, id)
	case protocol.TargetKindSystemdUnit:
		// A unit name is its own identity; the fixed adapter re-validates it against the
		// helper's registered scope before it becomes an argv element.
		return id, nil
	default:
		return "", fmt.Errorf("%w: %q", protocol.ErrTargetInvalid, kind)
	}
}

// observeContainer resolves one container id to the name the Engine reports.
func (h *Host) observeContainer(ctx context.Context, id string) (string, error) {
	if h.docker == nil {
		return "", fmt.Errorf("%w: Docker operations are not configured", protocol.ErrCapabilityUnavailable)
	}
	containers, err := h.docker.ListContainers(ctx)
	if err != nil {
		return "", fmt.Errorf("observe containers: %w", err)
	}
	for _, container := range containers {
		if container.ID != id {
			continue
		}
		name := strings.TrimPrefix(strings.TrimSpace(container.Name), "/")
		if name == "" {
			return "", fmt.Errorf("%w: the Engine reports no name for this container", protocol.ErrTargetInvalid)
		}
		return name, nil
	}
	return "", fmt.Errorf("%w: container %s is not running on this host", protocol.ErrTargetNotFound, id)
}

// Execute runs exactly one fixed operation.
func (h *Host) Execute(ctx context.Context, operation protocol.Operation, id string) error {
	var err error
	switch operation.Kind {
	case protocol.TargetKindContainer:
		if h.containers == nil {
			return fmt.Errorf("%w: Docker operations are not configured", protocol.ErrCapabilityUnavailable)
		}
		ref := adapters.ContainerRef{ID: id}
		switch operation.Verb {
		case "start":
			err = h.containers.StartContainer(ctx, ref)
		case "stop":
			err = h.containers.StopContainer(ctx, ref)
		case "restart":
			err = h.containers.RestartContainer(ctx, ref)
		default:
			// The catalogue only declares the three verbs; an undeclared one is refused rather
			// than passed to an adapter that has no method for it.
			return fmt.Errorf("%w: undeclared container verb", protocol.ErrOperationNotAllowed)
		}
	case protocol.TargetKindSystemdUnit:
		if h.units == nil {
			return fmt.Errorf("%w: systemd operations are not configured", protocol.ErrCapabilityUnavailable)
		}
		ref := adapters.UnitRef{Name: id}
		switch operation.Verb {
		case "start":
			err = h.units.StartUnit(ctx, ref)
		case "stop":
			err = h.units.StopUnit(ctx, ref)
		case "restart":
			err = h.units.RestartUnit(ctx, ref)
		case "enable":
			err = h.units.EnableUnit(ctx, ref)
		case "disable":
			err = h.units.DisableUnit(ctx, ref)
		case "mask":
			err = h.units.MaskUnit(ctx, ref)
		case "unmask":
			err = h.units.UnmaskUnit(ctx, ref)
		case "daemon-reload":
			err = h.units.DaemonReload(ctx, ref)
		default:
			return fmt.Errorf("%w: undeclared unit verb", protocol.ErrOperationNotAllowed)
		}
	default:
		return fmt.Errorf("%w: %q", protocol.ErrTargetInvalid, operation.Kind)
	}
	return classify(err)
}

// ApplyDropin runs one fixed drop-in apply through the same host adapter the Agent uses.
func (h *Host) ApplyDropin(ctx context.Context, unit string, spec protocol.Dropin) (protocol.DropinResult, error) {
	if h.dropins == nil {
		return protocol.DropinResult{}, fmt.Errorf("%w: drop-in operations are not configured",
			protocol.ErrCapabilityUnavailable)
	}
	result, err := h.dropins.ApplyDropin(ctx, adapters.UnitRef{Name: unit}, adapters.DropinSpec{
		Name:     spec.Name,
		Content:  []byte(spec.Content),
		Revision: spec.Revision,
		Before:   spec.Before,
	})
	if err != nil {
		return protocol.DropinResult{Name: spec.Name}, classify(err)
	}
	return protocol.DropinResult{
		Name:           result.Name,
		Path:           result.Path,
		BeforeSHA256:   result.BeforeSHA256,
		AfterSHA256:    result.AfterSHA256,
		Backup:         result.Backup,
		DaemonReloaded: result.DaemonReloaded,
	}, nil
}

// classify maps the fixed adapters' error vocabulary onto the helper's.
func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, adapters.ErrTargetNotFound):
		return fmt.Errorf("%w: %w", protocol.ErrTargetNotFound, err)
	case errors.Is(err, adapters.ErrPermissionDenied):
		return fmt.Errorf("%w: %w", helper.ErrHostPermissionDenied, err)
	case errors.Is(err, adapters.ErrCapabilityUnavailable),
		errors.Is(err, adapters.ErrCapabilityRestricted):
		return fmt.Errorf("%w: %w", protocol.ErrCapabilityUnavailable, err)
	case errors.Is(err, adapters.ErrOperationUncertain):
		return fmt.Errorf("%w: %w", helper.ErrHostUncertain, err)
	case errors.Is(err, adapters.ErrDropinUncertain):
		// The drop-in host could not prove the final state. The helper must answer uncertain so
		// the Agent closes the task as unknown instead of reporting a clean failure or retrying.
		return fmt.Errorf("%w: %w", helper.ErrHostUncertain, err)
	case errors.Is(err, adapters.ErrDropinRolledBack):
		// The previous drop-in version was restored. This is a definite, explainable failure:
		// the Agent maps it to the `dropin_rolled_back` reason code and the task stays failed.
		return fmt.Errorf("%w: %w", helper.ErrHostRolledBack, err)
	case errors.Is(err, adapters.ErrDenied):
		return fmt.Errorf("%w: %w", protocol.ErrTargetNotAllowed, err)
	default:
		return err
	}
}
