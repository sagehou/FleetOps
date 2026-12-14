package agent_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// bindingRecorder is a lifecycle adapter that records the plan binding it was called with.
type bindingRecorder struct {
	mu      sync.Mutex
	binding adapters.OperationBinding
	seen    bool
}

// record stores the binding carried by one call.
func (r *bindingRecorder) record(ctx context.Context) {
	binding, ok := adapters.OperationBindingFrom(ctx)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.binding, r.seen = binding, ok
}

// StartContainer implements adapters.ContainerLifecycle.
func (r *bindingRecorder) StartContainer(ctx context.Context, _ adapters.ContainerRef) error {
	r.record(ctx)
	return nil
}

// StopContainer implements adapters.ContainerLifecycle.
func (r *bindingRecorder) StopContainer(ctx context.Context, _ adapters.ContainerRef) error {
	r.record(ctx)
	return nil
}

// RestartContainer implements adapters.ContainerLifecycle.
func (r *bindingRecorder) RestartContainer(ctx context.Context, _ adapters.ContainerRef) error {
	r.record(ctx)
	return nil
}

// planDocumentFor projects one generated task into the helper's signed plan document.
func planDocumentFor(task generated.Task) protocol.Plan {
	document := protocol.Plan{
		TaskType: task.Type,
		Risk:     string(task.Risk),
		Targets:  make([]protocol.PlanScope, 0, len(task.Targets)),
		Steps:    make([]protocol.PlanStep, 0, len(task.Steps)),
	}
	for _, target := range task.Targets {
		document.Targets = append(document.Targets, protocol.PlanScope{
			Type: string(target.ScopeType),
			ID:   optionalString(target.ScopeID),
		})
	}
	for _, step := range task.Steps {
		document.Steps = append(document.Steps, protocol.PlanStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      step.DependsOn,
			FailurePolicy:  string(step.FailurePolicy),
			ParametersHash: optionalString(step.ParametersHash),
		})
	}
	document.ImpactDigest = optionalString(task.ImpactDigest)
	document.ImpactGraphVersion = optionalString(task.ImpactGraphVersion)
	if task.ImpactCapturedAt != nil {
		document.ImpactCapturedAt = task.ImpactCapturedAt.UTC().Format(time.RFC3339Nano)
	}
	return document
}

// optionalString dereferences an optional generated string.
func optionalString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

// TestExecutorCarriesTheApprovedBindingToAPrivilegedAdapter proves the executor tells the
// adapter which approved task step it performs, and that the plan projection it forwards binds to
// the digest the task published — the value the helper recomputes before it executes.
func TestExecutorCarriesTheApprovedBindingToAPrivilegedAdapter(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		{ID: "container-web-1", Name: "web", Status: "running"},
	}}
	recorder := &bindingRecorder{}
	executor := newExecutor(t, docker, nil, recorder, nil)
	task := containerTask(t, domain.OperationDockerRestart, "container-web-1")
	// The fixture task is given the binding of its own plan projection and a frozen-snapshot
	// digest, so the values the executor forwards are the ones a helper can recompute.
	impactDigest := domain.ImpactSnapshotDigest(domain.ImpactSnapshot{})
	task.ImpactDigest = &impactDigest
	document := planDocumentFor(task)
	binding, err := document.BindingDigest()
	if err != nil {
		t.Fatalf("bind the task plan: %v", err)
	}
	task.PlanBindingDigest = &binding
	task.PlanFingerprint = &binding

	result, _ := executor.Execute(context.Background(), task, nil)
	if result.Outcome != string(domain.TaskOutcomeSucceeded) {
		t.Fatalf("outcome = %s (%+v)", result.Outcome, result.ExitSummary)
	}
	if !recorder.seen {
		t.Fatal("the adapter was called without a plan binding")
	}
	if !recorder.binding.Complete() {
		t.Fatalf("binding = %+v", recorder.binding)
	}
	if recorder.binding.TaskID != string(task.ID) {
		t.Fatalf("task id = %q, want %q", recorder.binding.TaskID, task.ID)
	}
	wantResource := resourceid.Container(executorNodeID, "container-web-1")
	if recorder.binding.ResourceID != wantResource {
		t.Fatalf("resource id = %q, want %q", recorder.binding.ResourceID, wantResource)
	}
	plan := recorder.binding.Plan
	if plan.TaskType != domain.OperationDockerRestart || len(plan.Targets) != 2 || len(plan.Steps) == 0 {
		t.Fatalf("plan projection = %+v", plan)
	}
	if plan.ImpactDigest != impactDigest || plan.BindingDigest != binding {
		t.Fatalf("plan digests = %q/%q", plan.ImpactDigest, plan.BindingDigest)
	}
	if plan.Steps[0].ParametersHash != optionalString(task.Steps[0].ParametersHash) {
		t.Fatalf("plan step hash = %q", plan.Steps[0].ParametersHash)
	}
	recomputed, err := planDocumentFor(task).BindingDigest()
	if err != nil {
		t.Fatalf("recompute the binding: %v", err)
	}
	if recomputed != recorder.binding.Plan.BindingDigest {
		t.Fatalf("the projection binds to %s, the executor forwarded %s",
			recomputed, recorder.binding.Plan.BindingDigest)
	}
}
