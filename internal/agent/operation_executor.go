package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// Controlled operation execution (Issue #21).
//
// This executor is the Agent half of the plan/approval pipeline. It receives a task only after
// the Control Plane leased it, resolves the plan's immutable resource targets against the Agent's
// own observation, and invokes one fixed typed adapter method per step. Three properties are
// structural rather than conventions:
//
//   - The operation name is looked up in the domain catalogue. An unknown name is refused before
//     any host call, so a task cannot smuggle in a command.
//   - The target is a Resource ID from the approved plan. The executor derives the same ID from
//     its current containers/units and mutates only an exact match, so a stale or replayed plan
//     cannot hit a different object that reused a name.
//   - Every step is verified by reading state again. A side effect whose result cannot be read is
//     reported `unknown`, never as success and never retried.
//
// Steps run in dependency order, one at a time. That is the concurrency limit: one Agent executes
// one step at a time, and the operation service chains a batch so the first failure skips every
// dependent step. A batch therefore cannot keep mutating after an unexpected refusal.

// OperationExecutorOptions configure the controlled-operation executor.
type OperationExecutorOptions struct {
	// NodeID is the enrolled Agent's node. Required: resource identities include the node.
	NodeID domain.NodeID
	// Docker observes containers. Required for docker/compose operations.
	Docker adapters.DockerRuntime
	// DockerLifecycle mutates one container. Required for docker/compose operations.
	DockerLifecycle adapters.ContainerLifecycle
	// Systemd observes units. Required for systemd operations.
	Systemd adapters.SystemdUnits
	// SystemdLifecycle mutates one registered unit. Required for systemd operations.
	SystemdLifecycle adapters.UnitLifecycle
	// SystemdDropin applies and reads one protected drop-in. Required for the drop-in operation.
	SystemdDropin adapters.UnitDropin
	// SystemdScope is the registered unit scope used for observation.
	SystemdScope adapters.UnitScope
	// DeniedContainers and DeniedUnits extend the default protected-target lists.
	DeniedContainers []string
	DeniedUnits      []string
	// StepTimeout bounds one host call. Zero uses defaultOperationStepTimeout.
	StepTimeout time.Duration
	// Now supplies report instants. A nil function uses the system clock.
	Now func() time.Time
	// Logger receives structured lines without secrets. Nil discards.
	Logger *slog.Logger
}

// defaultOperationStepTimeout bounds one lifecycle call. systemctl start can wait for a unit's
// dependencies, so it is longer than a Docker start but still well inside the lease renewal budget.
const defaultOperationStepTimeout = 2 * time.Minute

// errStateMismatch marks a completed call whose post-condition was not observed. It is a definite
// failure, not an unknown outcome: the adapter answered, and the read-back disagrees.
var errStateMismatch = errors.New("operation did not reach the expected state")

// operationExecutor implements TaskExecutor for the controlled operation catalogue.
type operationExecutor struct {
	options          OperationExecutorOptions
	deniedContainers map[string]struct{}
	deniedUnits      map[string]struct{}
}

var _ TaskExecutor = (*operationExecutor)(nil)

// NewOperationExecutor validates the adapter set.
func NewOperationExecutor(options OperationExecutorOptions) (TaskExecutor, error) {
	if strings.TrimSpace(options.NodeID) == "" {
		return nil, errors.New("operation executor: node id is required")
	}
	if options.DockerLifecycle != nil && options.Docker == nil {
		return nil, errors.New("operation executor: Docker lifecycle requires the read-only Docker adapter")
	}
	if options.SystemdLifecycle != nil && options.Systemd == nil {
		return nil, errors.New("operation executor: systemd lifecycle requires the read-only systemd adapter")
	}
	if options.SystemdDropin != nil && options.Systemd == nil {
		return nil, errors.New("operation executor: systemd drop-in requires the read-only systemd adapter")
	}
	if options.SystemdLifecycle != nil && len(options.SystemdScope.Patterns) == 0 {
		return nil, errors.New("operation executor: systemd lifecycle requires a registered unit scope")
	}
	if options.StepTimeout <= 0 {
		options.StepTimeout = defaultOperationStepTimeout
	}
	if options.Now == nil {
		options.Now = func() time.Time { return time.Now().UTC() }
	}
	if options.Logger == nil {
		options.Logger = slog.New(slog.DiscardHandler)
	}
	deniedContainers := make(map[string]struct{}, len(options.DeniedContainers))
	for _, name := range options.DeniedContainers {
		if trimmed := strings.TrimPrefix(strings.TrimSpace(name), "/"); trimmed != "" {
			deniedContainers[trimmed] = struct{}{}
		}
	}
	deniedUnits := make(map[string]struct{}, len(options.DeniedUnits))
	for _, unit := range options.DeniedUnits {
		if trimmed := strings.TrimSpace(unit); trimmed != "" {
			deniedUnits[trimmed] = struct{}{}
		}
	}
	return &operationExecutor{options: options, deniedContainers: deniedContainers, deniedUnits: deniedUnits}, nil
}

// Execute runs the task's steps in dependency order and reports what actually happened.
func (e *operationExecutor) Execute(ctx context.Context, task generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	steps := initialSteps(task)
	operation, ok := domain.ControlledOperationFor(task.Type)
	if !ok {
		return e.blockedResult(task, steps, "unsupported_task_type", "the task type is not a controlled lifecycle operation")
	}
	nodeID, targets, err := e.planTargets(task)
	if err != nil {
		e.options.Logger.Warn("operation task target mapping invalid", "task_id", task.ID, "error", err.Error())
		return e.blockedResult(task, steps, "target_mapping_invalid", "the task does not map one approved target to each step")
	}
	if nodeID != e.options.NodeID {
		return e.blockedResult(task, steps, "node_mismatch", "the task targets a different node")
	}
	if len(targets) != len(steps) {
		return e.blockedResult(task, steps, "target_mapping_invalid",
			"the task must have one resource target per step")
	}
	if task.PlanFingerprint == nil || strings.TrimSpace(*task.PlanFingerprint) == "" {
		return e.blockedResult(task, steps, "plan_fingerprint_missing",
			"the task has no approved plan fingerprint")
	}
	// The approved parameter hash binds the target and, for the drop-in workflow, the exact file
	// name and content digest. The Agent recomputes the hash locally; a mismatch means the task
	// content and the approval binding disagree, so nothing may run.
	dropinSpecs := make(map[string]adapters.DropinSpec, len(steps))
	for index, step := range steps {
		if step.ParametersHash == nil || strings.TrimSpace(*step.ParametersHash) == "" {
			return e.blockedResult(task, steps, "parameter_binding_mismatch",
				"a step has no approved parameter hash")
		}
		parameters := map[string]any{domain.OperationParameterResourceID: targets[index].ID}
		if operation.Name == domain.OperationSystemdDropinApply {
			// The content lives on the durable task step, not on the progress copy. Reading the
			// original keeps the checkpoint body out of the result projection while still binding
			// it to the approved parameter hash.
			source := step
			if index < len(task.Steps) {
				source = task.Steps[index]
			}
			spec, specErr := dropinSpecFromStep(source)
			if specErr != nil {
				return e.blockedResult(task, steps, "dropin_spec_invalid", specErr.Error())
			}
			spec.Revision = strings.TrimSpace(spec.Revision)
			digest := sha256Digest(spec.Content)
			if spec.Revision != digest {
				return e.blockedResult(task, steps, "dropin_revision_mismatch",
					"the drop-in checkpoint content does not match its approved revision")
			}
			parameters[domain.OperationParameterDropinName] = spec.Name
			parameters[domain.OperationParameterDropinRevision] = spec.Revision
			if strings.TrimSpace(spec.Before) != "" {
				parameters[domain.OperationParameterDropinBefore] = spec.Before
			}
			dropinSpecs[step.StepID] = spec
		}
		expected, hashErr := domain.HashParameters(parameters)
		if hashErr != nil || *step.ParametersHash != expected {
			return e.blockedResult(task, steps, "parameter_binding_mismatch",
				"a step parameter hash does not match its approved target binding")
		}
	}

	planBinding, err := planBindingFor(task)
	if err != nil {
		e.options.Logger.Warn("operation task plan projection invalid", "task_id", task.ID, "error", err.Error())
		return e.blockedResult(task, steps, "plan_projection_invalid",
			"the task plan is not a self-consistent approved plan projection")
	}
	resolved, err := e.resolveTargets(ctx, operation, targets)
	if err != nil {
		e.options.Logger.Warn("operation target resolution failed", "task_id", task.ID, "error", err.Error())
		return e.blockedResult(task, steps, "target_not_found", "one or more approved targets are not currently observed")
	}
	// Protected targets are refused before the first mutation, not when the batch reaches them.
	// A batch that stops half-way because its second target was protected would already have
	// changed the first, which is exactly the partial application this check exists to avoid.
	for _, target := range targets {
		if reason := e.protectedTargetReason(resolved[target.ID]); reason != "" {
			e.options.Logger.Warn("operation refused a protected target", "task_id", task.ID, "reason", reason)
			return e.blockedResult(task, steps, reason, "the operation targets a protected resource")
		}
	}
	for _, step := range steps {
		if step.Operation != operation.Name {
			return e.blockedResult(task, steps, "operation_mismatch",
				"a step does not match the plan task type")
		}
	}
	order, err := orderedSteps(steps)
	if err != nil {
		e.options.Logger.Warn("operation task step graph invalid", "task_id", task.ID, "error", err.Error())
		return e.blockedResult(task, steps, "step_graph_invalid", "the task dependency graph is not executable")
	}

	result := generated.TaskResult{
		Outcome:        string(domain.TaskOutcomeSucceeded),
		CompletedSteps: []string{},
		FailedSteps:    []string{},
		ExitSummary: map[string]any{
			"operation": operation.Name,
			"node_id":   nodeID,
		},
	}
	positions := make(map[string]int, len(steps))
	for index, step := range steps {
		positions[step.StepID] = index
	}
	skipped := make(map[string]struct{}, len(steps))
	blockedBy := make(map[string]struct{}, len(steps))
	stopTask := false
	unknown := false

	for processed, stepID := range order {
		if stopTask {
			markStep(&steps[positions[stepID]], generated.StepStatusSkipped)
			skipped[stepID] = struct{}{}
			continue
		}
		if err := ctx.Err(); err != nil {
			for _, remaining := range order[processed:] {
				markStep(&steps[positions[remaining]], generated.StepStatusSkipped)
			}
			result.Outcome = string(domain.TaskOutcomeCancelled)
			result.ExitSummary["reason_code"] = "cancelled_at_checkpoint"
			return result, steps
		}
		step := &steps[positions[stepID]]
		if dependencyBlocked(*step, blockedBy) && contract.TaskStepFailurePolicy(step.FailurePolicy) != contract.TaskStepFailurePolicyContinueIndependent {
			markStep(step, generated.StepStatusSkipped)
			skipped[stepID] = struct{}{}
			blockedBy[stepID] = struct{}{}
			continue
		}
		target := targets[positions[stepID]]
		targetResolution := resolved[target.ID]
		if targetResolution == nil {
			markStep(step, generated.StepStatusBlocked)
			result.FailedSteps = append(result.FailedSteps, step.StepID)
			result.ExitSummary["reason_code"] = "target_not_found"
			blockedBy[stepID] = struct{}{}
			stopTask = true
			continue
		}
		started := e.options.Now().UTC()
		step.Status = generated.StepStatusRunning
		step.StartedAt = &started
		reportProgress(progress, processed, len(order), *step, steps)
		if ctx.Err() != nil {
			// The progress response may have carried a cancellation. Do not start the side
			// effect after the stop was requested: this is the safe checkpoint.
			step.Status = generated.StepStatusSkipped
			for _, remaining := range order[processed:] {
				markStep(&steps[positions[remaining]], generated.StepStatusSkipped)
			}
			result.Outcome = string(domain.TaskOutcomeCancelled)
			result.ExitSummary["reason_code"] = "cancelled_at_checkpoint"
			return result, steps
		}

		spec, hasDropin := dropinSpecs[step.StepID]
		var dropin *adapters.DropinSpec
		if hasDropin {
			dropin = &spec
			targetResolution.Dropin = dropin
		}
		actionErr := e.runStep(ctx, adapters.OperationBinding{
			TaskID:          string(task.ID),
			StepID:          step.StepID,
			PlanFingerprint: stringValue(task.PlanFingerprint),
			ResourceID:      targetResolution.ResourceID,
			Plan:            planBinding,
			Dropin:          dropin,
		}, operation.Name, targetResolution)
		finished := e.options.Now().UTC()
		step.FinishedAt = &finished
		if actionErr != nil && isWriteConfirmationError(actionErr) && ctx.Err() != nil {
			// The confirmation gate failed because execution was cancelled or the lease was lost
			// before any host call. Report the safe stop instead of an uncertain side effect.
			step.Status = generated.StepStatusSkipped
			for _, remaining := range order[processed:] {
				markStep(&steps[positions[remaining]], generated.StepStatusSkipped)
			}
			result.Outcome = string(domain.TaskOutcomeCancelled)
			result.ExitSummary["reason_code"] = "cancelled_at_checkpoint"
			return result, steps
		}
		if actionErr != nil {
			e.options.Logger.Warn("operation step failed", "task_id", task.ID, "step_id", step.StepID, "error", actionErr.Error())
			if errors.Is(actionErr, adapters.ErrOperationUncertain) ||
				errors.Is(actionErr, adapters.ErrDropinUncertain) ||
				errors.Is(actionErr, context.DeadlineExceeded) ||
				errors.Is(actionErr, context.Canceled) {
				// A cancellation that arrived while the host call was in flight is not a clean
				// stop: the side effect may have landed. It is reported as unknown, never as a
				// cancelled task or a definite failure.
				reason := "outcome_uncertain"
				if errors.Is(actionErr, context.Canceled) {
					reason = "stop_unconfirmed"
				}
				step.Status = generated.StepStatusUnknown
				step.ResultSummary = map[string]any{"reason_code": reason}
				result.Outcome = string(domain.TaskOutcomeUnknown)
				result.FailedSteps = append(result.FailedSteps, step.StepID)
				result.ExitSummary["reason_code"] = reason
				blockedBy[stepID] = struct{}{}
				unknown = true
				stopTask = true
				continue
			}
			reason := operationFailureReason(actionErr)
			step.Status = generated.StepStatusFailed
			step.ResultSummary = map[string]any{"reason_code": reason}
			result.FailedSteps = append(result.FailedSteps, step.StepID)
			result.ExitSummary["reason_code"] = reason
			blockedBy[stepID] = struct{}{}
			if contract.TaskStepFailurePolicy(step.FailurePolicy) == contract.TaskStepFailurePolicyStopTask {
				stopTask = true
			}
			continue
		}
		verifyCtx, verifyCancel := context.WithTimeout(ctx, e.options.StepTimeout)
		observed, verifyErr := e.verifyTarget(verifyCtx, operation.Name, targetResolution)
		verifyCancel()
		if verifyErr != nil {
			if errors.Is(verifyErr, errStateMismatch) {
				step.Status = generated.StepStatusFailed
				step.ResultSummary = observed
				step.ResultSummary["reason_code"] = "state_verification_failed"
				result.FailedSteps = append(result.FailedSteps, step.StepID)
				result.ExitSummary["reason_code"] = "state_verification_failed"
				blockedBy[stepID] = struct{}{}
				if contract.TaskStepFailurePolicy(step.FailurePolicy) == contract.TaskStepFailurePolicyStopTask {
					stopTask = true
				}
				continue
			}
			step.Status = generated.StepStatusUnknown
			step.ResultSummary = map[string]any{"reason_code": "verification_unreadable"}
			result.Outcome = string(domain.TaskOutcomeUnknown)
			result.FailedSteps = append(result.FailedSteps, step.StepID)
			result.ExitSummary["reason_code"] = "verification_unreadable"
			blockedBy[stepID] = struct{}{}
			unknown = true
			stopTask = true
			continue
		}
		step.Status = generated.StepStatusSucceeded
		step.ResultSummary = observed
		result.CompletedSteps = append(result.CompletedSteps, step.StepID)
	}

	if unknown {
		result.Outcome = string(domain.TaskOutcomeUnknown)
	}
	if result.Outcome != string(domain.TaskOutcomeUnknown) {
		switch {
		case len(result.FailedSteps) == 0:
			result.Outcome = string(domain.TaskOutcomeSucceeded)
		case len(result.CompletedSteps) > 0:
			result.Outcome = string(domain.TaskOutcomePartiallySucceeded)
		default:
			result.Outcome = string(domain.TaskOutcomeFailed)
		}
	}
	result.ExitSummary["completed_count"] = len(result.CompletedSteps)
	result.ExitSummary["failed_count"] = len(result.FailedSteps)
	return result, steps
}

// planBindingFor projects the task into the plan content a privileged adapter re-fingerprints.
//
// The projection carries exactly what a task can reconstruct: the plan type, its risk, the target
// scopes and each step's identity, dependencies, failure policy and parameter hash. The helper
// derives the rest (parameter names, reversibility, approval requirement, impact snapshot) with
// the same domain functions the plan service used, so a task that lost or changed any of these
// values fingerprints differently and is refused.
func planBindingFor(task generated.Task) (adapters.PlanBinding, error) {
	if len(task.Targets) == 0 {
		return adapters.PlanBinding{}, errors.New("the task has no plan targets")
	}
	if len(task.Steps) == 0 {
		return adapters.PlanBinding{}, errors.New("the task has no plan steps")
	}
	// The plan digests travel with the claim. They are copied, not enforced, here: an in-process
	// adapter ignores them, and a privileged one refuses an incomplete binding (Complete), so a
	// deployment without a helper keeps working while the privilege boundary still fails closed.
	binding := adapters.PlanBinding{
		TaskType: task.Type,
		Risk:     string(task.Risk),
		Targets:  make([]adapters.PlanScope, 0, len(task.Targets)),
		Steps:    make([]adapters.PlanStepBinding, 0, len(task.Steps)),
	}
	if task.PlanBindingDigest != nil {
		binding.BindingDigest = *task.PlanBindingDigest
	}
	if task.ImpactDigest != nil {
		binding.ImpactDigest = *task.ImpactDigest
	}
	if task.ImpactGraphVersion != nil {
		binding.ImpactGraphVersion = *task.ImpactGraphVersion
	}
	if task.ImpactCapturedAt != nil {
		binding.ImpactCapturedAt = task.ImpactCapturedAt.UTC().Format(time.RFC3339Nano)
	}
	for _, target := range task.Targets {
		binding.Targets = append(binding.Targets, adapters.PlanScope{
			Type: string(target.ScopeType),
			ID:   stringValue(target.ScopeID),
		})
	}
	for _, step := range task.Steps {
		if step.ParametersHash == nil || strings.TrimSpace(*step.ParametersHash) == "" {
			return adapters.PlanBinding{}, fmt.Errorf("plan step %q has no approved parameter hash", step.StepID)
		}
		binding.Steps = append(binding.Steps, adapters.PlanStepBinding{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			FailurePolicy:  string(step.FailurePolicy),
			ParametersHash: *step.ParametersHash,
		})
	}
	return binding, nil
}

// planTargets extracts the single node target and the ordered resource targets.
func (e *operationExecutor) planTargets(task generated.Task) (domain.NodeID, []domain.ResourceScope, error) {
	var nodeID domain.NodeID
	resources := make([]domain.ResourceScope, 0, len(task.Targets))
	for _, target := range task.Targets {
		switch contract.ScopeType(target.ScopeType) {
		case contract.ScopeTypeNode:
			scopeID := stringValue(target.ScopeID)
			if nodeID != "" && nodeID != scopeID {
				return "", nil, errors.New("the task names more than one node")
			}
			nodeID = scopeID
		case contract.ScopeTypeResource:
			resources = append(resources, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: stringValue(target.ScopeID)})
		default:
			return "", nil, fmt.Errorf("unsupported target scope %q", target.ScopeType)
		}
	}
	if nodeID == "" {
		return "", nil, errors.New("the task has no node target")
	}
	if len(resources) == 0 {
		return "", nil, errors.New("the task has no resource target")
	}
	return nodeID, resources, nil
}

// targetResolution is one current host object the plan addresses.
type targetResolution struct {
	// ResourceID is the approved identity.
	ResourceID domain.ResourceID
	// Container is the live container for a docker operation.
	Container *adapters.ContainerState
	// Containers is the live container set for a compose service operation.
	Containers []adapters.ContainerState
	// Unit is the live unit for a systemd operation.
	Unit *adapters.UnitState
	// Dropin is the approved content for a drop-in step. It is attached immediately before the
	// step runs and used by the read-back verification.
	Dropin *adapters.DropinSpec
	// DropinApplied is the host's bounded result for the apply. It supplies the before/after
	// hashes the task result and audit record carry.
	DropinApplied *adapters.DropinResult
}

// resolveTargets maps every approved Resource ID onto the Agent's current observation.
func (e *operationExecutor) resolveTargets(ctx context.Context, operation domain.ControlledOperation, targets []domain.ResourceScope) (map[domain.ResourceID]*targetResolution, error) {
	resolved := make(map[domain.ResourceID]*targetResolution, len(targets))
	switch operation.TargetKind {
	case contract.ResourceKindContainer:
		if e.options.Docker == nil {
			return nil, errors.New("the Docker adapter is not configured on this Agent")
		}
		containers, err := e.options.Docker.ListContainers(ctx)
		if err != nil {
			return nil, fmt.Errorf("observe containers: %w", err)
		}
		for index := range containers {
			container := containers[index]
			id := resourceid.Container(e.options.NodeID, container.ID)
			resolved[id] = &targetResolution{
				ResourceID: id,
				Container:  &container,
			}
		}
	case contract.ResourceKindComposeService:
		if e.options.Docker == nil {
			return nil, errors.New("the Docker adapter is not configured on this Agent")
		}
		containers, err := e.options.Docker.ListContainers(ctx)
		if err != nil {
			return nil, fmt.Errorf("observe containers: %w", err)
		}
		grouped := make(map[domain.ResourceID][]adapters.ContainerState)
		for _, container := range containers {
			if strings.TrimSpace(container.ComposeProject) == "" || strings.TrimSpace(container.ComposeService) == "" {
				continue
			}
			id := resourceid.Service(e.options.NodeID, container.ComposeProject, container.ComposeService)
			grouped[id] = append(grouped[id], container)
		}
		for id, group := range grouped {
			resolved[id] = &targetResolution{ResourceID: id, Containers: group}
		}
	case contract.ResourceKindSystemdUnit:
		if e.options.Systemd == nil {
			return nil, errors.New("the systemd adapter is not configured on this Agent")
		}
		units, err := e.options.Systemd.ListUnits(ctx, e.options.SystemdScope)
		if err != nil {
			return nil, fmt.Errorf("observe systemd units: %w", err)
		}
		for index := range units {
			unit := units[index]
			id := resourceid.Unit(e.options.NodeID, unit.Name)
			resolved[id] = &targetResolution{ResourceID: id, Unit: &unit}
		}
	default:
		return nil, fmt.Errorf("undeclared target kind %q", operation.TargetKind)
	}
	for _, target := range targets {
		if resolved[target.ID] == nil {
			return nil, fmt.Errorf("resource %s is not currently observed on this node", target.ID)
		}
	}
	return resolved, nil
}

// runStep invokes the fixed adapter method for one resolved target.
//
// The approved plan binding travels with the call so a privileged adapter can prove which task
// and plan asked for the mutation. The in-process adapters ignore it; a helper-backed adapter
// refuses a call without it.
func (e *operationExecutor) runStep(ctx context.Context, binding adapters.OperationBinding, operation string, target *targetResolution) error {
	stepCtx, cancel := context.WithTimeout(ctx, e.options.StepTimeout)
	defer cancel()
	confirmed := func(subOperation int64) (context.Context, error) {
		permit, err := RequestWriteConfirmation(stepCtx, confirmationRequestForBinding(binding, operation, subOperation, []string{binding.ResourceID}))
		if err != nil {
			return stepCtx, err
		}
		if err := stepCtx.Err(); err != nil {
			return stepCtx, fmt.Errorf("%w: execution stopped after confirmation", ErrWriteConfirmationRefused)
		}
		if !e.options.Now().UTC().Before(permit.ExpiresAt) {
			return stepCtx, fmt.Errorf("%w: the permit expired before the host call", ErrWriteConfirmationExpired)
		}
		confirmedBinding := binding
		confirmedBinding.Confirmation = &permit
		return adapters.WithOperationBinding(stepCtx, confirmedBinding), nil
	}
	switch operation {
	case domain.OperationDockerStart, domain.OperationDockerStop, domain.OperationDockerRestart:
		if e.options.DockerLifecycle == nil {
			return fmt.Errorf("%w: Docker lifecycle is not configured", adapters.ErrCapabilityUnavailable)
		}
		if target.Container == nil {
			return adapters.ErrTargetNotFound
		}
		callCtx, err := confirmed(0)
		if err != nil {
			return err
		}
		switch operation {
		case domain.OperationDockerStart:
			return e.options.DockerLifecycle.StartContainer(callCtx, adapters.ContainerRef{ID: target.Container.ID})
		case domain.OperationDockerStop:
			return e.options.DockerLifecycle.StopContainer(callCtx, adapters.ContainerRef{ID: target.Container.ID})
		default:
			return e.options.DockerLifecycle.RestartContainer(callCtx, adapters.ContainerRef{ID: target.Container.ID})
		}
	case domain.OperationComposeStart, domain.OperationComposeStop, domain.OperationComposeRestart:
		if e.options.DockerLifecycle == nil {
			return fmt.Errorf("%w: Docker lifecycle is not configured", adapters.ErrCapabilityUnavailable)
		}
		if len(target.Containers) == 0 {
			return adapters.ErrTargetNotFound
		}
		for index := range target.Containers {
			container := target.Containers[index]
			callCtx, confirmErr := confirmed(int64(index))
			if confirmErr != nil {
				if index > 0 && !errors.Is(confirmErr, ErrWriteConfirmationRefused) {
					return fmt.Errorf("%w: %w", adapters.ErrOperationUncertain, confirmErr)
				}
				if index > 0 {
					// Earlier containers of this service were already changed; refusing the next
					// permit leaves a partial application that must be reconciled.
					return fmt.Errorf("%w: %w", adapters.ErrOperationUncertain, confirmErr)
				}
				return confirmErr
			}
			var err error
			switch operation {
			case domain.OperationComposeStart:
				err = e.options.DockerLifecycle.StartContainer(callCtx, adapters.ContainerRef{ID: container.ID})
			case domain.OperationComposeStop:
				err = e.options.DockerLifecycle.StopContainer(callCtx, adapters.ContainerRef{ID: container.ID})
			default:
				err = e.options.DockerLifecycle.RestartContainer(callCtx, adapters.ContainerRef{ID: container.ID})
			}
			if err != nil {
				if index > 0 && !errors.Is(err, adapters.ErrOperationUncertain) {
					// Earlier containers of this service were already changed, so the step's
					// outcome is not a clean failure. Report it as uncertain and let #43 reconcile.
					return fmt.Errorf("%w: %w", adapters.ErrOperationUncertain, err)
				}
				return err
			}
		}
		return nil
	case domain.OperationSystemdStart, domain.OperationSystemdStop, domain.OperationSystemdRestart,
		domain.OperationSystemdEnable, domain.OperationSystemdDisable, domain.OperationSystemdMask,
		domain.OperationSystemdUnmask, domain.OperationSystemdDaemonReload:
		if e.options.SystemdLifecycle == nil {
			return fmt.Errorf("%w: systemd lifecycle is not configured", adapters.ErrCapabilityUnavailable)
		}
		if target.Unit == nil {
			return adapters.ErrTargetNotFound
		}
		callCtx, err := confirmed(0)
		if err != nil {
			return err
		}
		ref := adapters.UnitRef{Name: target.Unit.Name}
		switch operation {
		case domain.OperationSystemdStart:
			return e.options.SystemdLifecycle.StartUnit(callCtx, ref)
		case domain.OperationSystemdStop:
			return e.options.SystemdLifecycle.StopUnit(callCtx, ref)
		case domain.OperationSystemdRestart:
			return e.options.SystemdLifecycle.RestartUnit(callCtx, ref)
		case domain.OperationSystemdEnable:
			return e.options.SystemdLifecycle.EnableUnit(callCtx, ref)
		case domain.OperationSystemdDisable:
			return e.options.SystemdLifecycle.DisableUnit(callCtx, ref)
		case domain.OperationSystemdMask:
			return e.options.SystemdLifecycle.MaskUnit(callCtx, ref)
		case domain.OperationSystemdUnmask:
			return e.options.SystemdLifecycle.UnmaskUnit(callCtx, ref)
		default:
			return e.options.SystemdLifecycle.DaemonReload(callCtx, ref)
		}
	case domain.OperationSystemdDropinApply:
		if e.options.SystemdDropin == nil {
			return fmt.Errorf("%w: systemd drop-in is not configured", adapters.ErrCapabilityUnavailable)
		}
		if target.Unit == nil {
			return adapters.ErrTargetNotFound
		}
		spec, ok := binding.Dropin, binding.Dropin != nil
		if !ok {
			return fmt.Errorf("%w: the approved drop-in content is missing", adapters.ErrDenied)
		}
		callCtx, err := confirmed(0)
		if err != nil {
			return err
		}
		result, err := e.options.SystemdDropin.ApplyDropin(callCtx, adapters.UnitRef{Name: target.Unit.Name}, *spec)
		if result.Name != "" {
			target.DropinApplied = &result
		}
		return err
	default:
		return fmt.Errorf("%w: %s", adapters.ErrDenied, operation)
	}
}

// confirmationRequestForBinding builds the exact write identity for one adapter call.
func confirmationRequestForBinding(binding adapters.OperationBinding, operation string, subOperation int64, resourceIDs []string) WriteConfirmationRequest {
	parametersHash := ""
	for _, step := range binding.Plan.Steps {
		if step.StepID == binding.StepID {
			parametersHash = step.ParametersHash
			break
		}
	}
	return WriteConfirmationRequest{
		StepID:            binding.StepID,
		SubOperation:      subOperation,
		Operation:         operation,
		ParametersHash:    parametersHash,
		PlanBindingDigest: binding.Plan.BindingDigest,
		ResourceIDs:       append([]string(nil), resourceIDs...),
	}
}

// isWriteConfirmationError reports whether a call failed before reaching a host adapter.
func isWriteConfirmationError(err error) bool {
	return errors.Is(err, ErrWriteConfirmationRequired) ||
		errors.Is(err, ErrWriteConfirmationRefused) ||
		errors.Is(err, ErrWriteConfirmationExpired)
}

// verifyTarget reads the target's state again and returns the bounded observed summary.
func (e *operationExecutor) verifyTarget(ctx context.Context, operation string, target *targetResolution) (map[string]any, error) {
	switch operation {
	case domain.OperationDockerStart, domain.OperationDockerStop, domain.OperationDockerRestart:
		containers, err := e.options.Docker.ListContainers(ctx)
		if err != nil {
			return nil, err
		}
		want := "running"
		if operation == domain.OperationDockerStop {
			want = "stopped"
		}
		state, found := findContainerState(containers, target.Container.ID)
		if !found {
			return nil, errors.New("the container disappeared after the operation")
		}
		if !containerStateMatches(state.Status, want) {
			return map[string]any{
				"expected_state": want,
				"observed_state": state.Status,
				"target":         state.Name,
			}, fmt.Errorf("%w: container state is %q, expected %q", errStateMismatch, state.Status, want)
		}
		return map[string]any{
			"expected_state": want,
			"observed_state": state.Status,
			"target":         state.Name,
		}, nil
	case domain.OperationComposeStart, domain.OperationComposeStop, domain.OperationComposeRestart:
		containers, err := e.options.Docker.ListContainers(ctx)
		if err != nil {
			return nil, err
		}
		want := "running"
		if operation == domain.OperationComposeStop {
			want = "stopped"
		}
		observed := make([]string, 0, len(target.Containers))
		allMatch := true
		for _, expected := range target.Containers {
			state, found := findContainerState(containers, expected.ID)
			if !found {
				return nil, errors.New("a service container disappeared after the operation")
			}
			observed = append(observed, state.Name+"="+state.Status)
			if !containerStateMatches(state.Status, want) {
				allMatch = false
			}
		}
		summary := map[string]any{
			"expected_state":  want,
			"observed_states": observed,
			"container_count": len(observed),
		}
		if !allMatch {
			return summary, fmt.Errorf("%w: one or more service containers do not match %q", errStateMismatch, want)
		}
		return summary, nil
	case domain.OperationSystemdStart, domain.OperationSystemdStop, domain.OperationSystemdRestart,
		domain.OperationSystemdEnable, domain.OperationSystemdDisable, domain.OperationSystemdMask,
		domain.OperationSystemdUnmask, domain.OperationSystemdDaemonReload:
		units, err := e.options.Systemd.ListUnits(ctx, e.options.SystemdScope)
		if err != nil {
			return nil, err
		}
		var state *adapters.UnitState
		for index := range units {
			if units[index].Name == target.Unit.Name {
				state = &units[index]
				break
			}
		}
		if state == nil {
			return nil, errors.New("the unit disappeared after the operation")
		}
		summary := map[string]any{
			"observed_state":   state.ActiveState,
			"observed_enabled": state.UnitFileState,
			"target":           state.Name,
		}
		switch operation {
		case domain.OperationSystemdStart, domain.OperationSystemdRestart:
			summary["expected_state"] = "active"
			if !unitStateMatches(state.ActiveState, "active") {
				return summary, fmt.Errorf("%w: unit state is %q, expected %q", errStateMismatch, state.ActiveState, "active")
			}
		case domain.OperationSystemdStop:
			summary["expected_state"] = "inactive"
			if !unitStateMatches(state.ActiveState, "inactive") {
				return summary, fmt.Errorf("%w: unit state is %q, expected %q", errStateMismatch, state.ActiveState, "inactive")
			}
		case domain.OperationSystemdEnable:
			summary["expected_state"] = "enabled"
			if !unitFileStateMatches(state.UnitFileState, "enabled") {
				return summary, fmt.Errorf("%w: unit file state is %q, expected enabled", errStateMismatch, state.UnitFileState)
			}
		case domain.OperationSystemdDisable:
			summary["expected_state"] = "disabled"
			if !unitFileStateMatches(state.UnitFileState, "disabled") {
				return summary, fmt.Errorf("%w: unit file state is %q, expected disabled", errStateMismatch, state.UnitFileState)
			}
		case domain.OperationSystemdMask:
			summary["expected_state"] = "masked"
			if !unitFileStateMatches(state.UnitFileState, "masked") && state.LoadState != "masked" {
				return summary, fmt.Errorf("%w: unit file state is %q, expected masked", errStateMismatch, state.UnitFileState)
			}
		case domain.OperationSystemdUnmask:
			summary["expected_state"] = "not_masked"
			if state.UnitFileState == "masked" || state.LoadState == "masked" {
				return summary, fmt.Errorf("%w: the unit is still masked", errStateMismatch)
			}
		default:
			// daemon-reload changes manager state, not this unit's declared state. A unit that is
			// failed at read-back is still a definite failure; otherwise the observed state is the
			// evidence the reload did not break it.
			summary["expected_state"] = "not_failed"
			if state.ActiveState == "failed" {
				return summary, fmt.Errorf("%w: the unit is failed after daemon-reload", errStateMismatch)
			}
		}
		return summary, nil
	case domain.OperationSystemdDropinApply:
		if e.options.SystemdDropin == nil {
			return nil, fmt.Errorf("%w: systemd drop-in is not configured", adapters.ErrCapabilityUnavailable)
		}
		if target.Unit == nil {
			return nil, adapters.ErrTargetNotFound
		}
		if target.Dropin == nil {
			return nil, errors.New("the drop-in step has no approved content")
		}
		var actual, before, path string
		if target.DropinApplied != nil {
			// The host's apply already read the installed file back and returned the digest it
			// observed; using that result keeps the helper path typed without inventing a second
			// privileged read operation.
			actual = target.DropinApplied.AfterSHA256
			before = target.DropinApplied.BeforeSHA256
			path = target.DropinApplied.Path
		} else {
			readBack, err := e.options.SystemdDropin.ReadDropin(ctx, adapters.UnitRef{Name: target.Unit.Name}, target.Dropin.Name)
			if err != nil {
				return nil, fmt.Errorf("read back the applied drop-in: %w", err)
			}
			actual = sha256Digest(readBack.Content)
			before = target.Dropin.Before
			path = readBack.Path
		}
		summary := map[string]any{
			"target":        target.Unit.Name,
			"dropin_name":   target.Dropin.Name,
			"dropin_path":   path,
			"before_sha256": before,
			"after_sha256":  actual,
		}
		if actual != target.Dropin.Revision {
			return summary, fmt.Errorf("%w: the installed drop-in digest is %s, expected %s",
				errStateMismatch, actual, target.Dropin.Revision)
		}
		units, err := e.options.Systemd.ListUnits(ctx, e.options.SystemdScope)
		if err != nil {
			return nil, err
		}
		for index := range units {
			if units[index].Name != target.Unit.Name {
				continue
			}
			summary["observed_state"] = units[index].ActiveState
			if units[index].ActiveState == "failed" {
				return summary, fmt.Errorf("%w: the unit is failed after the drop-in", errStateMismatch)
			}
			return summary, nil
		}
		return nil, errors.New("the unit disappeared after the drop-in")
	default:
		return nil, fmt.Errorf("%w: %s", adapters.ErrDenied, operation)
	}
}

// protectedTargetReason applies the default and configured denylists to a resolved target.
func (e *operationExecutor) protectedTargetReason(target *targetResolution) string {
	if target.Container != nil {
		name := strings.TrimPrefix(strings.TrimSpace(target.Container.Name), "/")
		if domain.IsProtectedContainerName(name) {
			return "protected_container"
		}
		if _, denied := e.deniedContainers[name]; denied {
			return "protected_container"
		}
	}
	for _, container := range target.Containers {
		name := strings.TrimPrefix(strings.TrimSpace(container.Name), "/")
		if domain.IsProtectedContainerName(name) {
			return "protected_container"
		}
		if _, denied := e.deniedContainers[name]; denied {
			return "protected_container"
		}
	}
	if target.Unit != nil {
		if domain.IsProtectedSystemdUnit(target.Unit.Name) {
			return "protected_unit"
		}
		if _, denied := e.deniedUnits[target.Unit.Name]; denied {
			return "protected_unit"
		}
	}
	return ""
}

// blockedResult marks every step blocked and returns a failure that did not execute anything.
func (e *operationExecutor) blockedResult(task generated.Task, steps []generated.TaskStep, reason, detail string) (generated.TaskResult, []generated.TaskStep) {
	for index := range steps {
		markStep(&steps[index], generated.StepStatusBlocked)
		steps[index].ResultSummary = map[string]any{"reason_code": reason}
	}
	return generated.TaskResult{
		Outcome:        string(domain.TaskOutcomeFailed),
		CompletedSteps: []string{},
		FailedSteps:    stepIDs(steps),
		ExitSummary: map[string]any{
			"operation":       task.Type,
			"reason_code":     reason,
			"reason_detail":   detail,
			"completed_count": 0,
			"failed_count":    len(steps),
		},
	}, steps
}

// initialSteps copies the task steps into a report without mutating the input.
func initialSteps(task generated.Task) []generated.TaskStep {
	steps := make([]generated.TaskStep, 0, len(task.Steps))
	for _, step := range task.Steps {
		steps = append(steps, generated.TaskStep{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			ParametersHash: step.ParametersHash,
			FailurePolicy:  step.FailurePolicy,
			Status:         generated.StepStatusPending,
		})
	}
	return steps
}

// orderedSteps returns a dependency-respecting order, refusing a cycle or dangling dependency.
func orderedSteps(steps []generated.TaskStep) ([]string, error) {
	positions := make(map[string]int, len(steps))
	for index, step := range steps {
		if _, duplicate := positions[step.StepID]; duplicate {
			return nil, fmt.Errorf("duplicate step id %q", step.StepID)
		}
		positions[step.StepID] = index
	}
	pending := make(map[string]int, len(steps))
	order := make([]string, 0, len(steps))
	for _, step := range steps {
		pending[step.StepID] = len(step.DependsOn)
	}
	for len(order) < len(steps) {
		progress := false
		for _, step := range steps {
			if _, done := pending[step.StepID]; !done {
				continue
			}
			if pending[step.StepID] != 0 {
				continue
			}
			order = append(order, step.StepID)
			delete(pending, step.StepID)
			progress = true
			for _, candidate := range steps {
				for _, dependency := range candidate.DependsOn {
					if dependency == step.StepID {
						if _, exists := pending[candidate.StepID]; exists {
							pending[candidate.StepID]--
						}
					}
				}
			}
		}
		if !progress {
			return nil, errors.New("step dependencies contain a cycle or a dangling reference")
		}
	}
	return order, nil
}

// dependencyBlocked reports whether any dependency did not succeed.
func dependencyBlocked(step generated.TaskStep, skipped map[string]struct{}) bool {
	for _, dependency := range step.DependsOn {
		if _, failed := skipped[dependency]; failed {
			return true
		}
	}
	return false
}

// markStep sets a terminal status without applying the domain lifecycle (the executor is
// reporting what happened, not driving the Control Plane's copy).
func markStep(step *generated.TaskStep, status generated.StepStatus) {
	step.Status = status
}

// reportProgress sends a monotonic progress snapshot.
func reportProgress(progress ProgressReporter, processed, total int, current generated.TaskStep, steps []generated.TaskStep) {
	if progress == nil || total == 0 {
		return
	}
	percent := float64(processed) * 100 / float64(total)
	progress(percent, current.StepID, append([]generated.TaskStep(nil), steps...))
}

// operationFailureReason maps an adapter failure onto a stable machine reason.
// dropinSpecFromStep reads the exact approved content from the task's opaque checkpoint.
//
// The content is bound by the approved parameter hash, so the checkpoint is a transport, not an
// authority: a changed body no longer hashes to the revision the plan approved.
func dropinSpecFromStep(step generated.TaskStep) (adapters.DropinSpec, error) {
	value, ok := step.Checkpoint["systemd_dropin"]
	if !ok {
		return adapters.DropinSpec{}, errors.New("the step checkpoint carries no systemd_dropin entry")
	}
	entry, ok := value.(map[string]any)
	if !ok {
		return adapters.DropinSpec{}, errors.New("the systemd_dropin checkpoint is not an object")
	}
	name, _ := entry["name"].(string)
	content, _ := entry["content"].(string)
	revision, _ := entry["revision"].(string)
	before, _ := entry["before"].(string)
	if err := domain.ValidateDropinName(name); err != nil {
		return adapters.DropinSpec{}, err
	}
	if err := domain.ValidateSHA256Digest(revision); err != nil {
		return adapters.DropinSpec{}, fmt.Errorf("drop-in revision: %w", err)
	}
	if strings.TrimSpace(content) == "" {
		return adapters.DropinSpec{}, errors.New("the drop-in content is empty")
	}
	if len(content) > domain.MaxDropinContentBytes {
		return adapters.DropinSpec{}, fmt.Errorf("the drop-in content exceeds %d bytes", domain.MaxDropinContentBytes)
	}
	if before != "" && before != "absent" && before != "unknown" {
		if err := domain.ValidateSHA256Digest(before); err != nil {
			return adapters.DropinSpec{}, fmt.Errorf("drop-in before digest: %w", err)
		}
	}
	return adapters.DropinSpec{
		Name:     name,
		Content:  []byte(content),
		Revision: revision,
		Before:   before,
	}, nil
}

// sha256Digest renders the canonical digest form the plan also uses.
func sha256Digest(content []byte) string {
	sum := sha256.Sum256(content)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// unitFileStateMatches reports the expected enablement state. systemd distinguishes enabled,
// enabled-runtime, linked, linked-runtime, static and masked; only the two enabled spellings
// satisfy "enabled", and only the literal disabled state satisfies "disabled".
func unitFileStateMatches(actual, expected string) bool {
	state := strings.ToLower(strings.TrimSpace(actual))
	switch expected {
	case "enabled":
		return state == "enabled" || state == "enabled-runtime"
	case "disabled":
		return state == "disabled"
	case "masked":
		return state == "masked"
	default:
		return false
	}
}

func operationFailureReason(err error) string {
	switch {
	case errors.Is(err, ErrWriteConfirmationRequired):
		return "write_confirmation_required"
	case errors.Is(err, ErrWriteConfirmationExpired):
		return "write_confirmation_expired"
	case errors.Is(err, ErrWriteConfirmationRefused):
		return "write_confirmation_refused"
	case errors.Is(err, adapters.ErrTargetNotFound):
		return "target_not_found"
	case errors.Is(err, adapters.ErrDenied):
		return "denied_by_agent_policy"
	case errors.Is(err, adapters.ErrPermissionDenied):
		return "permission_denied"
	case errors.Is(err, adapters.ErrCapabilityUnavailable):
		return "capability_unavailable"
	case errors.Is(err, adapters.ErrCapabilityRestricted):
		return "capability_restricted"
	case errors.Is(err, adapters.ErrOperationUncertain), errors.Is(err, adapters.ErrDropinUncertain):
		return "outcome_uncertain"
	case errors.Is(err, adapters.ErrDropinConflict):
		return "dropin_conflict"
	case errors.Is(err, adapters.ErrDropinVerification):
		return "dropin_verification_failed"
	case errors.Is(err, adapters.ErrDropinRolledBack):
		return "dropin_rolled_back"
	case errors.Is(err, adapters.ErrOperationRejected):
		return "operation_rejected"
	default:
		return "operation_failed"
	}
}

// findContainerState finds one container by daemon identifier.
func findContainerState(containers []adapters.ContainerState, id string) (adapters.ContainerState, bool) {
	for _, container := range containers {
		if container.ID == id {
			return container, true
		}
	}
	return adapters.ContainerState{}, false
}

// containerStateMatches reports the expected post-operation coarse state.
func containerStateMatches(actual, expected string) bool {
	state := strings.ToLower(strings.TrimSpace(actual))
	if expected == "running" {
		return state == "running"
	}
	return state == "exited" || state == "created"
}

// unitStateMatches reports the expected post-operation systemd ActiveState.
func unitStateMatches(actual, expected string) bool {
	state := strings.ToLower(strings.TrimSpace(actual))
	if expected == "active" {
		return state == "active"
	}
	return state == "inactive" || state == "failed"
}

// stepIDs returns the step identifiers in order.
func stepIDs(steps []generated.TaskStep) []string {
	ids := make([]string, 0, len(steps))
	for _, step := range steps {
		ids = append(ids, step.StepID)
	}
	return ids
}

// stringValue reads an optional generated string pointer.
func stringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
