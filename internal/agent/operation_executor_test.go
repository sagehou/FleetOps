package agent_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent"
	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

const executorNodeID = "22222222-2222-4222-8222-222222222222"

func scope(value string) *string { return &value }

// resourceHash is the approved binding the executor recomputes from the target.
func resourceHash(t *testing.T, target domain.ResourceID) *string {
	t.Helper()
	hash, err := domain.HashParameters(map[string]any{domain.OperationParameterResourceID: target})
	if err != nil {
		t.Fatalf("hash resource binding: %v", err)
	}
	return &hash
}

func containerTask(t *testing.T, operation, containerID string) generated.Task {
	t.Helper()
	nodeID := domain.NodeID(executorNodeID)
	resourceID := resourceid.Container(nodeID, containerID)
	fingerprint := "sha256:test-plan"
	return generated.Task{
		ID:              generated.TaskID("66666666-6666-4666-8666-666666666666"),
		Type:            operation,
		Risk:            generated.RiskLevelMedium,
		PlanFingerprint: &fingerprint,
		Targets: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: scope(executorNodeID)},
			{ScopeType: generated.ScopeTypeResource, ScopeID: scope(resourceID)},
		},
		Steps: []generated.TaskStep{{
			StepID:         "target-1",
			Operation:      operation,
			ParametersHash: resourceHash(t, resourceID),
			FailurePolicy:  generated.TaskStepFailurePolicyStopDependents,
			Status:         generated.StepStatusPending,
		}},
	}
}

func batchContainerTask(t *testing.T, operation string, containers ...string) generated.Task {
	t.Helper()
	nodeID := domain.NodeID(executorNodeID)
	fingerprint := "sha256:test-plan"
	task := generated.Task{
		ID:              generated.TaskID("77777777-7777-4777-8777-777777777777"),
		Type:            operation,
		Risk:            generated.RiskLevelMedium,
		PlanFingerprint: &fingerprint,
		Targets: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: scope(executorNodeID)},
		},
	}
	for index, containerID := range containers {
		resourceID := resourceid.Container(nodeID, containerID)
		task.Targets = append(task.Targets, generated.ResourceScope{ScopeType: generated.ScopeTypeResource, ScopeID: scope(resourceID)})
		stepID := "target-" + string(rune('1'+index))
		step := generated.TaskStep{
			StepID:         stepID,
			Operation:      operation,
			ParametersHash: resourceHash(t, resourceID),
			FailurePolicy:  generated.TaskStepFailurePolicyStopDependents,
			Status:         generated.StepStatusPending,
		}
		if index > 0 {
			step.DependsOn = []string{"target-" + string(rune('0'+index))}
		}
		task.Steps = append(task.Steps, step)
	}
	return task
}

func newExecutor(t *testing.T, docker *adapters.FakeDocker, systemd *adapters.FakeSystemd, dockerLifecycle adapters.ContainerLifecycle, systemdLifecycle adapters.UnitLifecycle) agent.TaskExecutor {
	t.Helper()
	executor, err := agent.NewOperationExecutor(agent.OperationExecutorOptions{
		NodeID:           executorNodeID,
		Docker:           docker,
		DockerLifecycle:  dockerLifecycle,
		Systemd:          systemd,
		SystemdLifecycle: systemdLifecycle,
		SystemdScope:     adapters.UnitScope{Patterns: []string{"nginx.*", "certbot.*"}, Limit: 16},
		StepTimeout:      5 * time.Second,
	})
	if err != nil {
		t.Fatalf("build executor: %v", err)
	}
	return executor
}

// TestExecutorRestartsAContainerAndVerifiesState proves the whole success path: the target is
// resolved from the approved Resource ID, the fixed adapter runs, and the post-condition is read
// back rather than assumed.
func TestExecutorRestartsAContainerAndVerifiesState(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-web-1", Name: "web", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, steps := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerRestart, "container-web-1"), nil)
	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s, want succeeded (%+v)", result.Outcome, result.ExitSummary)
	}
	if len(result.CompletedSteps) != 1 || result.CompletedSteps[0] != "target-1" {
		t.Fatalf("completed = %v", result.CompletedSteps)
	}
	if len(docker.LifecycleCalls) != 1 || docker.LifecycleCalls[0] != "restart:container-web-1" {
		t.Fatalf("lifecycle calls = %v", docker.LifecycleCalls)
	}
	if steps[0].Status != generated.StepStatusSucceeded || steps[0].ResultSummary["observed_state"] != "running" {
		t.Fatalf("step = %+v, want succeeded with observed running", steps[0])
	}
}

// TestExecutorStopsAContainerAndVerifiesState covers the stop post-condition.
func TestExecutorStopsAContainerAndVerifiesState(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-web-1", Name: "web", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, _ := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerStop, "container-web-1"), nil)
	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s (%+v)", result.Outcome, result.ExitSummary)
	}
	if docker.LifecycleCalls[0] != "stop:container-web-1" {
		t.Fatalf("calls = %v", docker.LifecycleCalls)
	}
}

// TestExecutorFailsFastAndSkipsDependents proves the batch failure fuse: the second step never
// reaches the adapter after the first step fails.
func TestExecutorFailsFastAndSkipsDependents(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{
		Containers: []adapters.ContainerState{
			{ID: "container-a", Name: "a", Status: "running"},
			{ID: "container-b", Name: "b", Status: "running"},
		},
		LifecycleErr: adapters.ErrOperationRejected,
	}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, steps := executor.Execute(context.Background(), batchContainerTask(t, domain.OperationDockerRestart, "container-a", "container-b"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	if len(docker.LifecycleCalls) != 1 {
		t.Fatalf("calls = %v, want exactly the first step", docker.LifecycleCalls)
	}
	if steps[1].Status != generated.StepStatusSkipped {
		t.Fatalf("second step = %s, want skipped", steps[1].Status)
	}
}

// TestExecutorReportsUnknownOnAnUncertainFailure proves a timeout after a request is never
// reported as a definite failure or success.
func TestExecutorReportsUnknownOnAnUncertainFailure(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{
		Containers:   []adapters.ContainerState{{ID: "container-a", Name: "a", Status: "running"}},
		LifecycleErr: adapters.ErrOperationUncertain,
	}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, steps := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerRestart, "container-a"), nil)
	if result.Outcome != string(domain.TaskOutcomeUnknown) {
		t.Fatalf("outcome = %s, want unknown", result.Outcome)
	}
	if steps[0].Status != generated.StepStatusUnknown {
		t.Fatalf("step = %s, want unknown", steps[0].Status)
	}
}

// TestExecutorRefusesProtectedTargetsBeforeAnyMutation proves the denylist is a preflight check
// and not a per-step surprise.
func TestExecutorRefusesProtectedTargetsBeforeAnyMutation(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-agent", Name: "fleetops-agent", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, steps := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerRestart, "container-agent"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("a protected target reached the adapter: %v", docker.LifecycleCalls)
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Fatalf("step = %s, want blocked", steps[0].Status)
	}
}

// inertDocker reports a stable observation but never mutates it, so verification must fail.
type inertDocker struct{}

func (inertDocker) StartContainer(context.Context, adapters.ContainerRef) error   { return nil }
func (inertDocker) StopContainer(context.Context, adapters.ContainerRef) error    { return nil }
func (inertDocker) RestartContainer(context.Context, adapters.ContainerRef) error { return nil }

// TestExecutorReportsAStateVerificationFailure distinguishes "the call failed" from "the call
// succeeded but the expected state did not follow".
func TestExecutorReportsAStateVerificationFailure(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-a", Name: "a", Status: "running"}}}
	executor := newExecutor(t, docker, nil, inertDocker{}, nil)
	result, steps := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerStop, "container-a"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) {
		t.Fatalf("outcome = %s, want failed", result.Outcome)
	}
	if steps[0].Status != generated.StepStatusFailed || steps[0].ResultSummary["reason_code"] != "state_verification_failed" {
		t.Fatalf("step = %+v", steps[0])
	}
}

// TestExecutorStopsBeforeExecutingWhenAlreadyCancelled proves the safe checkpoint.
func TestExecutorStopsBeforeExecutingWhenAlreadyCancelled(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-a", Name: "a", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, _ := executor.Execute(ctx, containerTask(t, domain.OperationDockerRestart, "container-a"), nil)
	if result.Outcome != string(domain.TaskOutcomeCancelled) {
		t.Fatalf("outcome = %s, want cancelled", result.Outcome)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("a cancelled task reached the adapter: %v", docker.LifecycleCalls)
	}
}

// TestExecutorRestartsASystemdUnit covers the systemd success path and its active post-condition.
func TestExecutorRestartsASystemdUnit(t *testing.T) {
	t.Parallel()
	systemd := &adapters.FakeSystemd{Units: []adapters.UnitState{{Name: "nginx.service", Kind: "service", ActiveState: "active"}}}
	executor := newExecutor(t, nil, systemd, nil, systemd)
	node := domain.NodeID(executorNodeID)
	task := generated.Task{
		ID:              generated.TaskID("88888888-8888-4888-8888-888888888888"),
		Type:            domain.OperationSystemdRestart,
		PlanFingerprint: scope("sha256:test-plan"),
		Targets: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: scope(executorNodeID)},
			{ScopeType: generated.ScopeTypeResource, ScopeID: scope(resourceid.Unit(node, "nginx.service"))},
		},
		Steps: []generated.TaskStep{{
			StepID: "target-1", Operation: domain.OperationSystemdRestart,
			ParametersHash: resourceHash(t, resourceid.Unit(node, "nginx.service")),
			FailurePolicy:  generated.TaskStepFailurePolicyStopDependents, Status: generated.StepStatusPending,
		}},
	}
	result, steps := executor.Execute(context.Background(), task, nil)
	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s (%+v)", result.Outcome, result.ExitSummary)
	}
	if len(systemd.LifecycleCalls) != 1 || systemd.LifecycleCalls[0] != "restart:nginx.service" {
		t.Fatalf("calls = %v", systemd.LifecycleCalls)
	}
	if steps[0].ResultSummary["observed_state"] != "active" {
		t.Fatalf("step = %+v", steps[0])
	}
}

// TestExecutorResolvesAComposeService covers service membership and multi-container execution.
func TestExecutorResolvesAComposeService(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		{ID: "container-web-1", Name: "shop-web-1", Status: "running", ComposeProject: "shop", ComposeService: "web"},
		{ID: "container-web-2", Name: "shop-web-2", Status: "running", ComposeProject: "shop", ComposeService: "web"},
		{ID: "container-db-1", Name: "shop-db-1", Status: "running", ComposeProject: "shop", ComposeService: "db"},
	}}
	executor := newExecutor(t, docker, nil, docker, nil)
	node := domain.NodeID(executorNodeID)
	task := generated.Task{
		ID:              generated.TaskID("99999999-9999-4999-8999-999999999999"),
		Type:            domain.OperationComposeRestart,
		PlanFingerprint: scope("sha256:test-plan"),
		Targets: []generated.ResourceScope{
			{ScopeType: generated.ScopeTypeNode, ScopeID: scope(executorNodeID)},
			{ScopeType: generated.ScopeTypeResource, ScopeID: scope(resourceid.Service(node, "shop", "web"))},
		},
		Steps: []generated.TaskStep{{
			StepID: "target-1", Operation: domain.OperationComposeRestart,
			ParametersHash: resourceHash(t, resourceid.Service(node, "shop", "web")),
			FailurePolicy:  generated.TaskStepFailurePolicyStopDependents, Status: generated.StepStatusPending,
		}},
	}
	result, steps := executor.Execute(context.Background(), task, nil)
	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s (%+v)", result.Outcome, result.ExitSummary)
	}
	if len(docker.LifecycleCalls) != 2 {
		t.Fatalf("calls = %v, want two service containers", docker.LifecycleCalls)
	}
	if steps[0].ResultSummary["container_count"] != 2 {
		t.Fatalf("summary = %v", steps[0].ResultSummary)
	}
}

// TestExecutorRefusesAnUnknownTaskType proves an unmapped name never reaches an adapter.
func TestExecutorRefusesAnUnknownTaskType(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-a", Name: "a", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, _ := executor.Execute(context.Background(), containerTask(t, "docker.exec", "container-a"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) || result.ExitSummary["reason_code"] != "unsupported_task_type" {
		t.Fatalf("result = %+v", result)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("unknown operation reached the adapter: %v", docker.LifecycleCalls)
	}
}

// TestExecutorRefusesATargetThatIsNoLongerObserved keeps a stale plan from hitting a new object.
func TestExecutorRefusesATargetThatIsNoLongerObserved(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{}
	executor := newExecutor(t, docker, nil, docker, nil)
	result, _ := executor.Execute(context.Background(), containerTask(t, domain.OperationDockerRestart, "container-missing"), nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) || result.ExitSummary["reason_code"] != "target_not_found" {
		t.Fatalf("result = %+v", result)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("missing target reached the adapter: %v", docker.LifecycleCalls)
	}
}

// TestExecutorRefusesAStepThatDoesNotMatchTheTaskType keeps the plan's one-operation rule
// enforced at execution even if a task row were altered outside the plan service.
func TestExecutorRefusesAStepThatDoesNotMatchTheTaskType(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-a", Name: "a", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	task := containerTask(t, domain.OperationDockerRestart, "container-a")
	task.Steps[0].Operation = domain.OperationDockerStop
	result, _ := executor.Execute(context.Background(), task, nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) || result.ExitSummary["reason_code"] != "operation_mismatch" {
		t.Fatalf("result = %+v", result)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("mismatched step reached the adapter: %v", docker.LifecycleCalls)
	}
}

// TestExecutorRefusesAStepWithAMismatchedParameterHash proves the Agent re-derives the approved
// binding from the target and refuses to execute a task whose hash describes different content.
func TestExecutorRefusesAStepWithAMismatchedParameterHash(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{{ID: "container-a", Name: "a", Status: "running"}}}
	executor := newExecutor(t, docker, nil, docker, nil)
	task := containerTask(t, domain.OperationDockerRestart, "container-a")
	wrong := "sha256:not-the-target-binding"
	task.Steps[0].ParametersHash = &wrong
	result, steps := executor.Execute(context.Background(), task, nil)
	if result.Outcome != string(domain.TaskOutcomeFailed) || result.ExitSummary["reason_code"] != "parameter_binding_mismatch" {
		t.Fatalf("result = %+v, want parameter_binding_mismatch", result)
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatalf("a mismatched binding reached the adapter: %v", docker.LifecycleCalls)
	}
	if steps[0].Status != generated.StepStatusBlocked {
		t.Fatalf("step = %s, want blocked", steps[0].Status)
	}
}
