package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
)

type refusingWriteGate struct {
	err error
}

func (g refusingWriteGate) ConfirmWrite(context.Context, agent.WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	return adapters.WriteConfirmation{}, g.err
}

func TestExecutorRefusesHostWriteWithoutConfirmation(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-web-1", Name: "web", Status: "running"}}}
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID: executorNodeID, Docker: docker, DockerLifecycle: docker, StepTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build executor: %v", err)
	}
	result, steps := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerRestart, "container-web-1"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) ||
		result.ExitSummary["reason_code"] != "write_confirmation_required" {
		t.Fatalf("missing gate result = %+v, want failed/write_confirmation_required", result)
	}
	if len(docker.LifecycleCalls) != 0 || len(steps) != 1 || steps[0].Status != generated.StepStatusFailed {
		t.Fatalf("unconfirmed write reached the adapter: calls=%v steps=%+v", docker.LifecycleCalls, steps)
	}

	ctx := agent.WithWriteConfirmationGate(context.Background(), refusingWriteGate{err: agent.ErrWriteConfirmationRefused})
	result, steps = executor.Execute(ctx, containerTask(t, domain.OperationDockerRestart, "container-web-1"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) ||
		result.ExitSummary["reason_code"] != "write_confirmation_refused" {
		t.Fatalf("refused gate result = %+v, want failed/write_confirmation_refused", result)
	}
	if len(docker.LifecycleCalls) != 0 || len(steps) != 1 || steps[0].Status != generated.StepStatusFailed {
		t.Fatalf("refused confirmation reached the adapter: calls=%v steps=%+v", docker.LifecycleCalls, steps)
	}
}

func TestPackageExecutorRefusesHostWriteWithoutConfirmation(t *testing.T) {
	t.Parallel()
	update := packageUpdateFixture("curl", "1.0", "1.1")
	host := newFakeUpgradeHost(update)
	executor, err := agent.NewPackageExecutor(agent.PackageExecutorOptions{
		NodeID: domain.NodeID(packageNodeID), Packages: host, BatchSize: 2,
		StepTimeout: 5 * time.Second, HealthTimeout: 2 * time.Second, MinDiskFreeBytes: 1 << 30,
		Now: func() time.Time { return mustParseInstant(t, packageTestNow) },
	})
	if err != nil {
		t.Fatalf("build package executor: %v", err)
	}
	result, _ := executor.Execute(context.Background(), packageTask(t, host, update), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) ||
		result.ExitSummary["reason_code"] != "write_confirmation_required" {
		t.Fatalf("missing gate result = %+v, want failed/write_confirmation_required", result)
	}
	if len(host.upgradeCalls) != 0 {
		t.Fatalf("unconfirmed package write reached the host: %v", host.upgradeCalls)
	}
	ctx := agent.WithWriteConfirmationGate(context.Background(), refusingWriteGate{err: agent.ErrWriteConfirmationRefused})
	result, _ = executor.Execute(ctx, packageTask(t, host, update), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) ||
		result.ExitSummary["reason_code"] != "write_confirmation_refused" {
		t.Fatalf("refused gate result = %+v, want failed/write_confirmation_refused", result)
	}
	if len(host.upgradeCalls) != 0 {
		t.Fatalf("refused package confirmation reached the host: %v", host.upgradeCalls)
	}
}

type expiredPermitGate struct{}

func (expiredPermitGate) ConfirmWrite(_ context.Context, request agent.WriteConfirmationRequest) (adapters.WriteConfirmation, error) {
	return adapters.WriteConfirmation{
		ConfirmationID: "expired-permit", BindingDigest: "sha256:" + "0000000000000000000000000000000000000000000000000000000000000000",
		ExpiresAt: time.Now().UTC().Add(-time.Second), AuditID: "audit-expired",
		Attempt: 1, SubOperation: request.SubOperation, ResourceIDs: request.ResourceIDs,
	}, nil
}

func TestExecutorRefusesExpiredPermitBeforeHostCall(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-web-1", Name: "web", Status: "running"}}}
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID: executorNodeID, Docker: docker, DockerLifecycle: docker, StepTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build executor: %v", err)
	}
	ctx := agent.WithWriteConfirmationGate(context.Background(), expiredPermitGate{})
	result, _ := executor.Execute(ctx, containerTask(t, domain.OperationDockerRestart, "container-web-1"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) ||
		result.ExitSummary["reason_code"] != "write_confirmation_expired" {
		t.Fatalf("expired permit result = %+v, want failed/write_confirmation_expired", result)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("expired permit reached the adapter: %v", docker.LifecycleCalls)
	}
}
