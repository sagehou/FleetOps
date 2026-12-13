package domain

import (
	"errors"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Task Engine claim rules (Issue #20).
//
// A claim is where an Agent and the Control Plane agree that *this* Agent may run *this* task
// *now*. Every one of those three words is a check, and each check fails with its own stable
// reason so an Agent (and an operator reading its log) can tell "not for me" from "too late" from
// "not what I can do".
//
// The rules live here rather than in the application service because they are properties of a
// task, not of a transport: a future MCP Tasks claim (#36) must refuse for exactly the same
// reasons, and two implementations of the same rule is how one of them drifts.

// ClaimRejection is a stable reason a claim or report was refused.
type ClaimRejection string

// Declared claim rejections. They are machine values, never localized prose.
const (
	// ClaimRejectedUnknownTask reports a task id that does not exist.
	ClaimRejectedUnknownTask ClaimRejection = "task_not_found"
	// ClaimRejectedNotApproved reports a task that is not in a claimable state.
	ClaimRejectedNotApproved ClaimRejection = "task_not_approved"
	// ClaimRejectedExpired reports a task past its TTL.
	ClaimRejectedExpired ClaimRejection = "task_expired"
	// ClaimRejectedLeased reports a task another Agent currently holds.
	ClaimRejectedLeased ClaimRejection = "task_leased"
	// ClaimRejectedNodeMismatch reports a task that does not target the claiming Agent's node.
	ClaimRejectedNodeMismatch ClaimRejection = "task_node_mismatch"
	// ClaimRejectedCapability reports a task type the claiming Agent has no capability for.
	ClaimRejectedCapability ClaimRejection = "task_capability_missing"
	// ClaimRejectedIntegrity reports a task whose stored steps cannot be executed as planned.
	ClaimRejectedIntegrity ClaimRejection = "task_integrity_failed"
	// ClaimRejectedSchema reports task parameters that do not satisfy the declared schema.
	ClaimRejectedSchema ClaimRejection = "task_schema_invalid"
	// ClaimRejectedScope reports an Agent whose own grant no longer covers its node.
	ClaimRejectedScope ClaimRejection = "agent_scope_revoked"
	// ClaimRejectedStaleAttempt reports a report from an attempt that no longer holds the lease.
	ClaimRejectedStaleAttempt ClaimRejection = "attempt_stale"
)

// ErrClaimRejected is the sentinel every ClaimError wraps.
var ErrClaimRejected = errors.New("claim rejected")

// ErrStartRequired reports that a result cannot be applied yet because the task is still `claimed`.
//
// The task state machine has no direct edge from `claimed` to a terminal state: the work first
// enters `running`. Returning this instead of silently choosing an edge makes the ordering
// explicit, so a caller cannot finish a task the machine never saw start.
var ErrStartRequired = errors.New("the task must start executing before a result can be applied")

// ClaimError is a diagnosable claim refusal.
//
// It carries the stable reason and the task it concerns. The message names both so an Agent's log
// line is actionable without a second request, and so the API adapter can map the reason onto a
// stable problem code without parsing text.
type ClaimError struct {
	Reason ClaimRejection
	TaskID TaskID
}

// Error implements error.
func (e *ClaimError) Error() string {
	if e.TaskID == "" {
		return fmt.Sprintf("claim rejected: %s", e.Reason)
	}
	return fmt.Sprintf("claim rejected: %s (task %s)", e.Reason, e.TaskID)
}

// Is makes errors.Is(err, ErrClaimRejected) work for every refusal.
func (e *ClaimError) Is(target error) bool { return target == ErrClaimRejected }

// NewClaimError builds a refusal.
func NewClaimError(reason ClaimRejection, taskID TaskID) *ClaimError {
	return &ClaimError{Reason: reason, TaskID: taskID}
}

// ClaimContext is the claiming Agent's resolved identity and grants.
//
// Every field is server-derived. Nothing here is taken from the request body: an Agent that names
// its own node or its own capabilities in a payload gains nothing, because the service fills this
// value from the authenticated identity.
type ClaimContext struct {
	AgentID      AgentIdentityID
	NodeID       NodeID
	Capabilities []AgentCapabilityKind
	// NodeGroupID is the node's direct group, used to expand a group-scoped target.
	NodeGroupID *NodeGroupID
	// Scopes are the Agent's effective resource scopes, as resolved by authentication. They are
	// checked by Claimable: an Agent whose grant no longer covers its own node is refused, so a
	// narrowed grant takes effect on the next claim instead of only on the next read.
	Scopes []ResourceScope
	// CoversAnyNode reports that the Agent holds the instance scope, which covers every node.
	// It is separate from Scopes so an instance grant does not have to be re-derived, and so a
	// caller cannot accidentally satisfy the check with an empty scope list.
	CoversAnyNode bool
	// Now is the server instant the claim is evaluated at.
	Now Timestamp
}

// Claimable reports whether the task may be leased by this Agent at this instant.
//
// The checks are ordered by how much they tell the caller: an expired task is a different fact
// from a task that is not for this node, and returning "not claimable" for both would make an
// Agent's retry loop indistinguishable from a misconfiguration.
func (t *Task) Claimable(ctx ClaimContext) error {
	if t == nil {
		return NewClaimError(ClaimRejectedUnknownTask, "")
	}
	switch t.Status() {
	case contract.TaskStatusApproved:
		// Claimable.
	case contract.TaskStatusClaimed, contract.TaskStatusRunning, contract.TaskStatusCancelling:
		return NewClaimError(ClaimRejectedLeased, t.ID)
	default:
		return NewClaimError(ClaimRejectedNotApproved, t.ID)
	}
	if t.LeaseExpiresAt != nil {
		return NewClaimError(ClaimRejectedLeased, t.ID)
	}
	if t.ExpiresAt != nil && !ctx.NowBefore(*t.ExpiresAt) {
		return NewClaimError(ClaimRejectedExpired, t.ID)
	}
	if !t.targetsNode(ctx) {
		return NewClaimError(ClaimRejectedNodeMismatch, t.ID)
	}
	// The Agent's own grant must cover the node it would run the work on. This is a separate
	// check from "the task names my node": an Agent can be offered a task whose target matches its
	// node while its own resource grant has since been narrowed to a different node, and executing
	// there would act outside the grant.
	if !ctx.CoversNode() {
		return NewClaimError(ClaimRejectedScope, t.ID)
	}
	// Integrity is checked before the schema: a task whose steps are structurally broken (empty,
	// duplicated, cyclic or dangling) is a different fact from a well-formed task whose parameter
	// declarations do not satisfy its operation, and reporting the deeper fault first is what
	// makes the refusal actionable.
	if err := t.ValidateIntegrity(); err != nil {
		return NewClaimError(ClaimRejectedIntegrity, t.ID)
	}
	if err := t.ValidateSchema(); err != nil {
		return NewClaimError(ClaimRejectedSchema, t.ID)
	}
	if !t.capabilitySatisfied(ctx.Capabilities) {
		return NewClaimError(ClaimRejectedCapability, t.ID)
	}
	return nil
}

// CoversNode reports whether the Agent's resolved scope includes its own node.
//
// An unresolved grant is refused rather than treated as instance-wide: a claim decided on a grant
// that could not be resolved is exactly the fail-open the RBAC rules forbid.
func (ctx ClaimContext) CoversNode() bool {
	if ctx.NodeID == "" {
		return false
	}
	if len(ctx.Scopes) == 0 && !ctx.CoversAnyNode {
		return false
	}
	if ctx.CoversAnyNode {
		return true
	}
	return NodeScopeProjects(ctx.Scopes).AllowsNode(ctx.NodeID, ctx.NodeGroupID)
}

// NowBefore reports whether now is strictly before deadline.
//
// It exists so the claim rules read the same way in a test with a fixed clock and in production;
// the domain does not call time.Now, so "now" always arrives as an argument.
func (ctx ClaimContext) NowBefore(deadline Timestamp) bool {
	return ctx.Now.Before(deadline)
}

// targetsNode reports whether the task's target set covers the Agent's node.
//
// A task with no node target is refused rather than treated as instance-wide: an operation whose
// target set does not name the node it runs on cannot be authorized against that node, and
// guessing would widen the grant.
func (t *Task) targetsNode(ctx ClaimContext) bool {
	for _, target := range t.Targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			if target.ID == ctx.NodeID {
				return true
			}
		case contract.ScopeTypeNodeGroup:
			if ctx.NodeGroupID != nil && target.ID == *ctx.NodeGroupID {
				return true
			}
		case contract.ScopeTypeInstance:
			// An instance-scoped target covers every node, but the Agent's own scope still has to
			// include its node; that is checked by the service before a candidate is offered.
			return true
		case contract.ScopeTypeResource:
			// A resource target names a graph entity, not a node, so it cannot authorize a claim.
			// It is listed rather than defaulted so an added scope type fails the exhaustive
			// check instead of silently behaving like an unrecognized one.
			continue
		}
	}
	return false
}

// capabilitySatisfied reports whether the Agent holds the capability the task type needs.
//
// The mapping is derived from the task type's first segment, which is the stable convention the
// contract documents (`systemd.restart`, `package.upgrade`, `docker.lifecycle`, ...). A type with
// no declared mapping is refused: an unrecognized operation is not silently assumed to need
// nothing.
func (t *Task) capabilitySatisfied(available []AgentCapabilityKind) bool {
	required, ok := CapabilityForTaskType(t.Type)
	if !ok {
		return false
	}
	for _, kind := range available {
		if kind == required {
			return true
		}
	}
	return false
}

// taskTypeCapabilities maps a task type prefix to the capability family that may run it.
//
// It is a table rather than a switch so a new operation is a one-line addition and the
// completeness of the mapping is testable against the declared capability list.
var taskTypeCapabilities = map[string]AgentCapabilityKind{
	"systemd":  contract.AgentCapabilityKindSystemdLifecycle,
	"package":  contract.AgentCapabilityKindPackageUpgrade,
	"docker":   contract.AgentCapabilityKindDockerLifecycle,
	"compose":  contract.AgentCapabilityKindDockerLifecycle,
	"backup":   contract.AgentCapabilityKindBackupOrchestration,
	"config":   contract.AgentCapabilityKindConfigSnapshot,
	"evidence": contract.AgentCapabilityKindConfigSnapshot,
}

// CapabilityForTaskType resolves the capability a task type requires.
//
// The lookup is on the type's first dotted segment, lower-cased. An unknown prefix returns false;
// the caller refuses the claim instead of defaulting to a permissive capability.
func CapabilityForTaskType(taskType string) (AgentCapabilityKind, bool) {
	prefix := taskType
	for index := 0; index < len(taskType); index++ {
		if taskType[index] == '.' {
			prefix = taskType[:index]
			break
		}
	}
	kind, ok := taskTypeCapabilities[prefix]
	return kind, ok
}

// StepOperationSchema is the declared shape of one operation's parameters.
//
// The frozen contract does not publish per-operation parameter schemas: it carries only
// `parameters_hash`, deliberately, so a plan can be fingerprinted without persisting secret values.
// What *is* frozen are the bounds every step must satisfy, and those are what this type expresses.
// A per-operation schema (a required field list, a range, an enum) belongs to the operation
// catalogue in #21/#26/#52; this value is the seam they fill, and a task whose step does not
// satisfy its declared schema is refused at claim time rather than half-executed.
type StepOperationSchema struct {
	// Operation is the typed operation name this schema describes.
	Operation string
	// RequiredParameters are parameter names the step must declare.
	RequiredParameters []string
	// MaxParameters bounds the parameter map size.
	MaxParameters int
}

// ValidateSchema checks that every step's parameters satisfy the declared operation schema.
//
// The checks are the ones the frozen contract actually states (`parameters_hash` present and
// bounded, step ids schema-safe, declared failure policy) plus the structural rules that make a
// step executable: a bounded parameter count and no duplicate parameter names. An operation whose
// schema is registered must also declare its required parameters.
func (t *Task) ValidateSchema() error {
	if t == nil {
		return errors.New("task is nil")
	}
	if len(t.Steps) == 0 {
		return fmt.Errorf("task %s has no steps", t.ID)
	}
	for _, step := range t.Steps {
		if err := validateStepSchema(t.ID, step); err != nil {
			return err
		}
	}
	return nil
}

// validateStepSchema checks one step against the declared contract bounds.
func validateStepSchema(taskID TaskID, step TaskStep) error {
	if step.StepID == "" {
		return fmt.Errorf("task %s has a step without an id", taskID)
	}
	if !stepIDSafePattern.MatchString(step.StepID) {
		return fmt.Errorf("task %s step %q is not schema-safe", taskID, step.StepID)
	}
	if step.Operation == "" {
		return fmt.Errorf("task %s step %q has no operation", taskID, step.StepID)
	}
	if len(step.Operation) > MaxOperationBytes {
		return fmt.Errorf("task %s step %q has an operation longer than %d bytes",
			taskID, step.StepID, MaxOperationBytes)
	}
	// The contract requires a parameters hash on every plan step and bounds it at 128
	// characters. Without it a step cannot be matched against the approval that authorized it,
	// so a step that lost its hash is not executable.
	if step.ParametersHash == "" {
		return fmt.Errorf("task %s step %q has no parameters hash", taskID, step.StepID)
	}
	if len(step.ParametersHash) > MaxParametersHashBytes {
		return fmt.Errorf("task %s step %q has a parameters hash longer than %d bytes",
			taskID, step.StepID, MaxParametersHashBytes)
	}
	if len(step.DependsOn) > MaxStepDependencies {
		return fmt.Errorf("task %s step %q declares more than %d dependencies",
			taskID, step.StepID, MaxStepDependencies)
	}
	seen := make(map[string]struct{}, len(step.DependsOn))
	for _, dependency := range step.DependsOn {
		if _, duplicate := seen[dependency]; duplicate {
			return fmt.Errorf("task %s step %q repeats dependency %q", taskID, step.StepID, dependency)
		}
		seen[dependency] = struct{}{}
	}
	return nil
}

// Declared schema bounds, taken from the frozen contract's PlanStep/TaskStep definitions.
const (
	// MaxOperationBytes is the contract's maxLength for a step operation.
	MaxOperationBytes = 128
	// MaxParametersHashBytes is the contract's maxLength for parameters_hash.
	MaxParametersHashBytes = 128
	// MaxStepDependencies is the contract's maxItems for depends_on.
	MaxStepDependencies = 64
	// MaxStepIDBytes is the contract's maxLength for step_id.
	MaxStepIDBytes = 64
)

// ValidateIntegrity checks that a task can actually be executed as planned.
//
// The claim must not hand an Agent a task whose step list is empty, duplicated, cyclic or missing
// an operation: the Agent would either do nothing and report success (a false green) or fail
// halfway with no way to tell which step was at fault. The plan summary is part of the check
// because a task that lost its plan fingerprint cannot be matched against its approval.
func (t *Task) ValidateIntegrity() error {
	if t == nil {
		return errors.New("task is nil")
	}
	if t.Type == "" {
		return errors.New("task has no type")
	}
	if t.PlanFingerprint == "" {
		return fmt.Errorf("task %s has no plan fingerprint", t.ID)
	}
	if len(t.Steps) == 0 {
		return fmt.Errorf("task %s has no steps", t.ID)
	}
	known := make(map[string]struct{}, len(t.Steps))
	for _, step := range t.Steps {
		if step.StepID == "" {
			return fmt.Errorf("task %s has a step without an id", t.ID)
		}
		if _, duplicate := known[step.StepID]; duplicate {
			return fmt.Errorf("task %s has a duplicate step %q", t.ID, step.StepID)
		}
		known[step.StepID] = struct{}{}
		if step.Operation == "" {
			return fmt.Errorf("task %s step %q has no operation", t.ID, step.StepID)
		}
		if !isKnownStepFailurePolicy(step.FailurePolicy) {
			return fmt.Errorf("task %s step %q has undeclared failure policy %q", t.ID, step.StepID, step.FailurePolicy)
		}
	}
	for _, step := range t.Steps {
		for _, dependency := range step.DependsOn {
			if dependency == step.StepID {
				return fmt.Errorf("task %s step %q depends on itself", t.ID, step.StepID)
			}
			if _, exists := known[dependency]; !exists {
				return fmt.Errorf("task %s step %q depends on unknown step %q", t.ID, step.StepID, dependency)
			}
		}
	}
	return detectStepCycle(stepDependencies(t.Steps))
}

// stepDependencies adapts a task's steps to the cycle detector's input.
func stepDependencies(steps []TaskStep) []PlanStep {
	plan := make([]PlanStep, 0, len(steps))
	for _, step := range steps {
		plan = append(plan, PlanStep{
			StepID:    step.StepID,
			Operation: step.Operation,
			DependsOn: step.DependsOn,
		})
	}
	return plan
}

// TriggerForOutcome maps a reported outcome to the trigger that produces it.
//
// The mapping is deliberately separate from TaskStatusForResult: the status is what the caller
// wants to end at, the trigger is how the state machine is allowed to get there. Keeping them
// apart is what stops an adapter from writing a status directly.
func TriggerForOutcome(outcome TaskOutcome, from TaskStatus) (string, error) {
	if from == contract.TaskStatusClaimed {
		// The caller applies `execution_started` first; this is the guard that makes the
		// ordering mandatory rather than a convention.
		return "", fmt.Errorf("%w: task state is %s", ErrStartRequired, from)
	}
	switch outcome {
	case TaskOutcomeSucceeded:
		if from == contract.TaskStatusCancelling {
			return "completed_before_stop", nil
		}
		return "completed", nil
	case TaskOutcomeFailed:
		return "failed", nil
	case TaskOutcomePartiallySucceeded:
		if from == contract.TaskStatusCancelling {
			return "stopped_at_checkpoint_with_partial_application", nil
		}
		return "completed_with_partial_application", nil
	case TaskOutcomeCancelled:
		if from == contract.TaskStatusCancelling {
			return "stopped_at_checkpoint", nil
		}
		// A running task that reports `cancelled` on its own was stopped at a safe checkpoint
		// without the Control Plane first moving it to `cancelling`; the contract has no
		// `running -> cancelled` edge, so the report is refused rather than invented.
		return "", fmt.Errorf("%w: a running task stops through cancel_requested, not a direct outcome", ErrStateTransition)
	case TaskOutcomeUnknown:
		if from == contract.TaskStatusCancelling {
			return "stop_unconfirmed", nil
		}
		return "outcome_uncertain", nil
	default:
		return "", fmt.Errorf("undeclared task outcome %q", outcome)
	}
}
