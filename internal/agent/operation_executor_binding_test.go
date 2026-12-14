package agent_test

import (
	"context"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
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

// TestExecutorCarriesTheApprovedBindingToAPrivilegedAdapter proves the executor tells the
// adapter which approved task step it is performing, so a helper-backed adapter can bind the
// mutation to the plan instead of inventing one.
func TestExecutorCarriesTheApprovedBindingToAPrivilegedAdapter(t *testing.T) {
	t.Parallel()
	docker := &adapters.FakeDocker{Containers: []adapters.ContainerState{
		{ID: "container-web-1", Name: "web", Status: "running"},
	}}
	recorder := &bindingRecorder{}
	executor := newExecutor(t, docker, nil, recorder, nil)
	task := containerTask(t, domain.OperationDockerRestart, "container-web-1")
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
	if task.PlanFingerprint == nil || recorder.binding.PlanFingerprint != *task.PlanFingerprint {
		t.Fatalf("plan fingerprint = %q", recorder.binding.PlanFingerprint)
	}
	wantResource := resourceid.Container(executorNodeID, "container-web-1")
	if recorder.binding.ResourceID != wantResource {
		t.Fatalf("resource id = %q, want %q", recorder.binding.ResourceID, wantResource)
	}
}
