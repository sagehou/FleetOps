package agent

import (
	"context"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
)

// routingExecutor dispatches one claimed task to its typed executor.
//
// The Task Engine hands the Agent whatever task its capability grant allows. Keeping the dispatch
// on the immutable task type means a package task can never be passed to the Docker/systemd
// executor and vice versa; an unmatched type is reported as unsupported instead of being guessed.
type routingExecutor struct {
	packages   TaskExecutor
	operations TaskExecutor
}

var _ TaskExecutor = (*routingExecutor)(nil)

// NewRoutingExecutor combines the package and controlled-operation executors.
//
// A nil component is normal when the Agent process was not configured for that capability. The
// router still refuses the corresponding task when it is claimed, rather than silently pretending
// no work exists.
func NewRoutingExecutor(packages, operations TaskExecutor) TaskExecutor {
	return &routingExecutor{packages: packages, operations: operations}
}

// Execute routes the task and reports an unsupported type when no executor is configured.
func (r *routingExecutor) Execute(ctx context.Context, task generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	if task.Type == corepackages.TaskTypePackageUpgrade && r.packages != nil {
		return r.packages.Execute(ctx, task, progress)
	}
	if r.operations != nil {
		return r.operations.Execute(ctx, task, progress)
	}
	steps := initialSteps(task)
	for index := range steps {
		markStep(&steps[index], generated.StepStatusBlocked)
		steps[index].ResultSummary = map[string]any{"reason_code": "capability_unavailable"}
	}
	return generated.TaskResult{
		Outcome:        string(domain.TaskOutcomeFailed),
		CompletedSteps: []string{},
		FailedSteps:    stepIDs(steps),
		ExitSummary: map[string]any{
			"operation":       task.Type,
			"reason_code":     "capability_unavailable",
			"reason_detail":   "the Agent has no executor configured for this task type",
			"completed_count": 0,
			"failed_count":    len(steps),
		},
	}, steps
}
