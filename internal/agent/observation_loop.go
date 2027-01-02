package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// ObservationLoop executes bounded read-only field observation requests claimed from the
// Control Plane. It never calls a lifecycle or package mutation adapter and never handles a
// task write: every validator reads through a fixed adapter method and returns exact target
// resource ids with bounded state fields.
type ObservationLoop struct {
	client    telemetry.ObservationClient
	host      adapters.Host
	unitScope adapters.UnitScope
	agentID   string
	nodeID    string
	now       func() time.Time
	logger    *slog.Logger
}

// ObservationLoopOptions configure the read-only observation loop.
type ObservationLoopOptions struct {
	Client    telemetry.ObservationClient
	Host      adapters.Host
	UnitScope adapters.UnitScope
	AgentID   string
	NodeID    domain.NodeID
	Now       func() time.Time
	Logger    *slog.Logger
}

// NewObservationLoop validates the loop options.
func NewObservationLoop(options ObservationLoopOptions) (*ObservationLoop, error) {
	if options.Client == nil {
		return nil, errors.New("observation client is required")
	}
	if options.AgentID == "" || options.NodeID == "" {
		return nil, errors.New("observation agent and node ids are required")
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}
	return &ObservationLoop{
		client: options.Client, host: options.Host, unitScope: options.UnitScope,
		agentID: options.AgentID, nodeID: options.NodeID, now: options.Now, logger: options.Logger,
	}, nil
}

// Enabled reports whether the observation loop has a client and identity.
func (l *ObservationLoop) Enabled() bool {
	return l != nil && l.client != nil && l.agentID != "" && l.nodeID != ""
}

// RunOnce claims and answers one bounded batch of read-only observations.
func (l *ObservationLoop) RunOnce(ctx context.Context) error {
	if !l.Enabled() {
		return nil
	}
	claimed, err := l.client.ClaimObservations(ctx, l.agentID)
	if err != nil {
		return fmt.Errorf("claim observations: %w", err)
	}
	var problems []error
	for _, request := range claimed.Requests {
		result, ok := l.observe(ctx, request)
		if !ok {
			continue
		}
		if _, err := l.client.ReportObservation(ctx, request.ID, result); err != nil {
			problems = append(problems, fmt.Errorf("report observation %s: %w", request.ID, err))
		}
	}
	return errors.Join(problems...)
}

func (l *ObservationLoop) observe(ctx context.Context, request generated.ObservationRequest) (generated.ObservationResultRequest, bool) {
	now := l.now().UTC()
	result := generated.ObservationResultRequest{
		RequestID: request.ID, TaskID: request.TaskID, Attempt: request.Attempt,
		PlanFingerprint: request.PlanFingerprint, NodeID: request.NodeID, AgentID: request.AgentID,
		ObservedAt: now,
	}
	if request.AgentID != generated.AgentIdentityID(l.agentID) ||
		request.NodeID != generated.NodeID(l.nodeID) ||
		!request.ValidUntil.After(now) || len(request.TargetResourceIds) == 0 ||
		len(request.TargetResourceIds) > domain.MaxObservationTargets {
		return result, false
	}
	findings, status, errorCode := l.observeTargets(ctx, request, now)
	result.Status = status
	result.Findings = findings
	if errorCode != "" {
		result.ErrorCode = &errorCode
	}
	return result, true
}

func (l *ObservationLoop) observeTargets(ctx context.Context, request generated.ObservationRequest,
	now time.Time) ([]generated.ObservationFinding, string, string) {
	switch request.Validator {
	case domain.ObservationValidatorSystemdUnit:
		return l.observeSystemd(ctx, request.TargetResourceIds, now)
	case domain.ObservationValidatorDockerContainer:
		return l.observeDocker(ctx, request.TargetResourceIds, now)
	default:
		return nil, domain.ObservationResultFailed, "validator_unregistered"
	}
}

func (l *ObservationLoop) observeSystemd(ctx context.Context, targets []generated.ResourceID,
	now time.Time) ([]generated.ObservationFinding, string, string) {
	if l.host.Systemd == nil {
		return nil, domain.ObservationResultUnavailable, "capability_unavailable"
	}
	units, err := l.host.Systemd.ListUnits(ctx, l.unitScope)
	if err != nil {
		return nil, domain.ObservationResultFailed, "read_failed"
	}
	state := make(map[domain.ResourceID]adapters.UnitState, len(units))
	for _, unit := range units {
		state[resourceid.Unit(l.nodeID, unit.Name)] = unit
	}
	findings := make([]generated.ObservationFinding, 0, len(targets))
	for _, target := range targets {
		finding := generated.ObservationFinding{
			TargetResourceID: target, Kind: "systemd_unit", ObservedAt: now,
		}
		if unit, ok := state[domain.ResourceID(target)]; ok {
			finding.Found = true
			finding.State = boundedState(map[string]string{
				"name": unit.Name, "load_state": unit.LoadState, "active_state": unit.ActiveState,
				"sub_state": unit.SubState, "unit_file_state": unit.UnitFileState,
			})
		}
		findings = append(findings, finding)
	}
	return findings, domain.ObservationResultObserved, ""
}

func (l *ObservationLoop) observeDocker(ctx context.Context, targets []generated.ResourceID,
	now time.Time) ([]generated.ObservationFinding, string, string) {
	if l.host.Docker == nil {
		return nil, domain.ObservationResultUnavailable, "capability_unavailable"
	}
	containers, err := l.host.Docker.ListContainers(ctx)
	if err != nil {
		return nil, domain.ObservationResultFailed, "read_failed"
	}
	byID := make(map[domain.ResourceID]adapters.ContainerState, len(containers))
	byService := make(map[domain.ResourceID][]adapters.ContainerState)
	for _, container := range containers {
		if container.ID != "" {
			byID[resourceid.Container(l.nodeID, container.ID)] = container
		}
		if container.ComposeProject != "" && container.ComposeService != "" {
			id := resourceid.Service(l.nodeID, container.ComposeProject, container.ComposeService)
			byService[id] = append(byService[id], container)
		}
	}
	findings := make([]generated.ObservationFinding, 0, len(targets))
	for _, target := range targets {
		finding := generated.ObservationFinding{
			TargetResourceID: target, Kind: "docker_container", ObservedAt: now,
		}
		if container, ok := byID[domain.ResourceID(target)]; ok {
			finding.Found = true
			finding.State = boundedState(containerState(container))
		} else if group := byService[domain.ResourceID(target)]; len(group) > 0 {
			finding.Found = true
			finding.State = serviceState(group)
		}
		findings = append(findings, finding)
	}
	return findings, domain.ObservationResultObserved, ""
}

func containerState(container adapters.ContainerState) map[string]string {
	return map[string]string{
		"container_id": container.ID, "name": container.Name, "image": container.Image,
		"status": container.Status, "health": container.Health,
	}
}

func serviceState(group []adapters.ContainerState) map[string]string {
	names := make([]string, 0, len(group))
	statuses := make([]string, 0, len(group))
	for _, container := range group {
		names = append(names, container.Name)
		statuses = append(statuses, container.Status)
	}
	sort.Strings(names)
	sort.Strings(statuses)
	return boundedState(map[string]string{
		"container_count": fmt.Sprintf("%d", len(group)),
		"names":           strings.Join(names, ","),
		"statuses":        strings.Join(statuses, ","),
	})
}

func boundedState(fields map[string]string) map[string]string {
	state := make(map[string]string, len(fields))
	for key, value := range fields {
		if value == "" {
			continue
		}
		if len(value) > 256 {
			value = value[:256]
		}
		state[key] = value
	}
	return state
}

// buildObservationLoop wires the read-only observation loop from durable Agent identity.
func buildObservationLoop(ctx context.Context, options Options, db *state.DB) (*ObservationLoop, error) {
	if options.ObservationClient == nil {
		return nil, nil
	}
	stored, err := state.NewIdentityStore(db).Load(ctx)
	if err != nil {
		if errors.Is(err, state.ErrNoIdentity) {
			return nil, nil
		}
		return nil, fmt.Errorf("load agent identity for observations: %w", err)
	}
	return NewObservationLoop(ObservationLoopOptions{
		Client: options.ObservationClient, Host: options.Host, UnitScope: options.SystemdScope,
		AgentID: stored.AgentIdentityID, NodeID: stored.NodeID, Now: options.Now, Logger: options.Logger,
	})
}
