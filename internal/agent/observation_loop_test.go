package agent

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

type observationClientFake struct {
	requests []generated.ObservationRequest
	results  []generated.ObservationResultRequest
}

func (f *observationClientFake) ClaimObservations(context.Context, string) (telemetry.ObservationClaimResponse, error) {
	return telemetry.ObservationClaimResponse{Requests: f.requests}, nil
}

func (f *observationClientFake) ReportObservation(_ context.Context, _ string,
	result generated.ObservationResultRequest) (generated.ObservationResultAck, error) {
	f.results = append(f.results, result)
	return generated.ObservationResultAck{Accepted: true, Status: domain.ObservationStatusCompleted}, nil
}

type systemdReadFake struct {
	units []adapters.UnitState
	err   error
}

func (f systemdReadFake) ListUnits(context.Context, adapters.UnitScope) ([]adapters.UnitState, error) {
	return f.units, f.err
}

type dockerReadFake struct {
	containers []adapters.ContainerState
	err        error
}

func (f dockerReadFake) Version(context.Context) (string, error) { return "1.45", nil }
func (f dockerReadFake) ListContainers(context.Context) ([]adapters.ContainerState, error) {
	return f.containers, f.err
}
func (f dockerReadFake) Capability(context.Context) adapters.DockerCapability {
	return adapters.DockerCapability{State: adapters.CapabilityStateAvailable}
}

func TestObservationLoopReportsSystemdAndDockerReadOnlyFindings(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	nodeID := domain.NodeID("22222222-2222-4222-8222-222222222222")
	unitID := resourceid.Unit(nodeID, "nginx.service")
	containerID := resourceid.Container(nodeID, "container-1")
	serviceID := resourceid.Service(nodeID, "web", "api")
	client := &observationClientFake{requests: []generated.ObservationRequest{
		{ID: "obs-systemd", TaskID: "task-1", Attempt: 1, PlanFingerprint: "sha256:plan",
			NodeID: generated.NodeID(nodeID), AgentID: "agent-1", Operation: domain.OperationSystemdRestart,
			Validator: domain.ObservationValidatorSystemdUnit, TargetResourceIds: []generated.ResourceID{generated.ResourceID(unitID)},
			RequestedAt: now.Add(-time.Second), ValidUntil: now.Add(time.Minute)},
		{ID: "obs-docker", TaskID: "task-2", Attempt: 1, PlanFingerprint: "sha256:plan2",
			NodeID: generated.NodeID(nodeID), AgentID: "agent-1", Operation: domain.OperationDockerRestart,
			Validator:         domain.ObservationValidatorDockerContainer,
			TargetResourceIds: []generated.ResourceID{generated.ResourceID(containerID), generated.ResourceID(serviceID)},
			RequestedAt:       now.Add(-time.Second), ValidUntil: now.Add(time.Minute)},
	}}
	loop, err := NewObservationLoop(ObservationLoopOptions{
		Client: client, AgentID: "agent-1", NodeID: nodeID, Now: func() time.Time { return now },
		Host: adapters.Host{
			Systemd: systemdReadFake{units: []adapters.UnitState{{
				Name: "nginx.service", LoadState: "loaded", ActiveState: "active",
				SubState: "running", UnitFileState: "enabled",
			}}},
			Docker: dockerReadFake{containers: []adapters.ContainerState{{
				ID: "container-1", Name: "web-api-1", Image: "api:1", Status: "running",
				ComposeProject: "web", ComposeService: "api",
			}}},
		},
		UnitScope: adapters.UnitScope{Patterns: []string{"nginx.service"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(client.results) != 2 {
		t.Fatalf("results = %+v, want 2", client.results)
	}
	systemd := client.results[0]
	if systemd.Status != domain.ObservationResultObserved || len(systemd.Findings) != 1 ||
		!systemd.Findings[0].Found || systemd.Findings[0].Kind != "systemd_unit" ||
		systemd.Findings[0].State["active_state"] != "active" ||
		systemd.Findings[0].State["unit_file_state"] != "enabled" {
		t.Fatalf("systemd result = %+v", systemd)
	}
	docker := client.results[1]
	if docker.Status != domain.ObservationResultObserved || len(docker.Findings) != 2 ||
		!docker.Findings[0].Found || docker.Findings[0].State["status"] != "running" ||
		!docker.Findings[1].Found || docker.Findings[1].State["container_count"] != "1" ||
		docker.Findings[1].State["statuses"] != "running" {
		t.Fatalf("docker result = %+v", docker)
	}
}

func TestObservationLoopFailClosedCases(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	nodeID := domain.NodeID("22222222-2222-4222-8222-222222222222")
	client := &observationClientFake{requests: []generated.ObservationRequest{
		{ID: "other-node", NodeID: "33333333-3333-4333-8333-333333333333", AgentID: "agent-1",
			Validator: domain.ObservationValidatorSystemdUnit, TargetResourceIds: []generated.ResourceID{"unit"},
			ValidUntil: now.Add(time.Minute)},
		{ID: "expired", NodeID: generated.NodeID(nodeID), AgentID: "agent-1",
			Validator: domain.ObservationValidatorSystemdUnit, TargetResourceIds: []generated.ResourceID{"unit"},
			ValidUntil: now.Add(-time.Second)},
		{ID: "unknown-validator", NodeID: generated.NodeID(nodeID), AgentID: "agent-1",
			Validator: "arbitrary_command", TargetResourceIds: []generated.ResourceID{"unit"},
			ValidUntil: now.Add(time.Minute)},
		{ID: "unavailable", NodeID: generated.NodeID(nodeID), AgentID: "agent-1",
			Validator: domain.ObservationValidatorSystemdUnit, TargetResourceIds: []generated.ResourceID{"unit"},
			ValidUntil: now.Add(time.Minute)},
	}}
	loop, err := NewObservationLoop(ObservationLoopOptions{
		Client: client, AgentID: "agent-1", NodeID: nodeID, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(client.results) != 2 {
		t.Fatalf("results = %+v, want only the two eligible failures", client.results)
	}
	for _, result := range client.results {
		observedAt := result.ObservedAt
		_ = observedAt
		switch result.RequestID {
		case "unknown-validator":
			if result.Status != domain.ObservationResultFailed || result.ErrorCode == nil ||
				*result.ErrorCode != "validator_unregistered" || len(result.Findings) != 0 {
				t.Fatalf("unknown validator result = %+v", result)
			}
		case "unavailable":
			if result.Status != domain.ObservationResultUnavailable || result.ErrorCode == nil ||
				*result.ErrorCode != "capability_unavailable" || len(result.Findings) != 0 {
				t.Fatalf("unavailable result = %+v", result)
			}
		default:
			t.Fatalf("unexpected result %+v", result)
		}
	}
	client.requests = []generated.ObservationRequest{{
		ID: "read-failed", NodeID: generated.NodeID(nodeID), AgentID: "agent-1",
		Validator: domain.ObservationValidatorSystemdUnit, TargetResourceIds: []generated.ResourceID{"unit"},
		ValidUntil: now.Add(time.Minute),
	}}
	client.results = nil
	loop.host.Systemd = systemdReadFake{err: errors.New("read failed")}
	if err := loop.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(client.results) != 1 || client.results[0].Status != domain.ObservationResultFailed ||
		client.results[0].ErrorCode == nil || *client.results[0].ErrorCode != "read_failed" {
		t.Fatalf("read failure result = %+v", client.results)
	}
}
