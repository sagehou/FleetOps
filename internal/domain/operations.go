package domain

import (
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Controlled operation catalogue (Issue #21).
//
// A mutating Docker or systemd operation is not a free-form command. It is one of the entries
// in this table: a fixed operation name, one target resource kind, and a declared task type.
// The table is the single place that decides which lifecycle verbs exist for this release. An
// operation outside it is refused before a plan is created, so a new verb cannot inherit a
// permissive default merely by being named.
//
// The target identity is the immutable Plan target (a `resource` scope), not a step parameter.
// That keeps the raw container identifier or unit name out of persisted plan/task rows while
// still binding the exact object: the fingerprint covers the target list, and the Agent
// resolves the Resource ID back to a live object through its own host adapters.
//
// Issue #52 owns the privileged helper and #54 owns full systemd management. This catalogue is
// deliberately the narrow first slice: start, stop and restart of one container, one Compose
// service and one service/timer unit.

// ControlledOperation is one allowlisted lifecycle operation.
type ControlledOperation struct {
	// Name is the stable operation name used by plans and task types.
	Name string
	// TargetKind is the only resource kind this operation may address.
	TargetKind ResourceKind
	// Reversible reports whether the catalogue declares a reverse action. It is the same value
	// the risk classifier derives from the verb, kept here so callers do not re-parse the name.
	Reversible bool
	// ProtectedTargetsAreRefused reports whether the default protected-target denylist applies.
	// Every current lifecycle operation sets it; the field exists because a future read-like
	// operation on a protected object may be legitimate.
	ProtectedTargetsAreRefused bool
}

// Operation names. They are machine values, never localized.
const (
	OperationDockerStart   = "docker.container.start"
	OperationDockerStop    = "docker.container.stop"
	OperationDockerRestart = "docker.container.restart"

	OperationComposeStart   = "compose.service.start"
	OperationComposeStop    = "compose.service.stop"
	OperationComposeRestart = "compose.service.restart"

	OperationSystemdStart   = "systemd.unit.start"
	OperationSystemdStop    = "systemd.unit.stop"
	OperationSystemdRestart = "systemd.unit.restart"
)

// MaxControlledPlanTargets bounds one controlled batch across every adapter.
//
// A batch is executed one step at a time by one Agent, and the Task Engine caps one attempt at
// 30 minutes. Ten steps at the documented two-minute host-call timeout stay inside that ceiling.
const MaxControlledPlanTargets = 10

// OperationParameterResourceID is the one declared parameter of a controlled step.
//
// It repeats the step's target identity inside the parameter binding, so changing the target
// changes both the plan target list and the step's parameters_hash. Only the hash is stored;
// the value is the Resource ID the plan already names, never a credential.
const OperationParameterResourceID = "resource_id"

// controlledOperations is the complete catalogue in declaration order.
var controlledOperations = []ControlledOperation{
	{Name: OperationDockerStart, TargetKind: contract.ResourceKindContainer, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationDockerStop, TargetKind: contract.ResourceKindContainer, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationDockerRestart, TargetKind: contract.ResourceKindContainer, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationComposeStart, TargetKind: contract.ResourceKindComposeService, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationComposeStop, TargetKind: contract.ResourceKindComposeService, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationComposeRestart, TargetKind: contract.ResourceKindComposeService, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationSystemdStart, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationSystemdStop, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true},
	{Name: OperationSystemdRestart, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true},
}

// ControlledOperations returns the catalogue in declaration order.
func ControlledOperations() []ControlledOperation {
	return append([]ControlledOperation(nil), controlledOperations...)
}

// ControlledOperationFor resolves an operation name.
//
// The boolean is false for every operation outside the catalogue, including a well-formed
// read-only operation such as `docker.inspect`. Callers that accept arbitrary plans should
// treat false as "not a controlled operation", not as "safe".
func ControlledOperationFor(name string) (ControlledOperation, bool) {
	trimmed := strings.TrimSpace(name)
	for _, operation := range controlledOperations {
		if operation.Name == trimmed {
			return operation, true
		}
	}
	return ControlledOperation{}, false
}

// IsControlledOperation reports whether a name is in the catalogue.
func IsControlledOperation(name string) bool {
	_, ok := ControlledOperationFor(name)
	return ok
}

// ValidateControlledOperationTarget checks that one resource kind may be addressed by an
// operation. An operation outside the catalogue is refused here as well, so a caller cannot
// use this helper to authorize a mutating verb the release does not implement.
func ValidateControlledOperationTarget(name string, kind ResourceKind) error {
	operation, ok := ControlledOperationFor(name)
	if !ok {
		return fmt.Errorf("operation %q is not in the controlled operation catalogue", name)
	}
	if kind != operation.TargetKind {
		return fmt.Errorf("operation %s targets %s, not %s", operation.Name, operation.TargetKind, kind)
	}
	return nil
}

// ControlledTargetBlockReason applies the server-side safety floor to an observed resource.
//
// It returns a stable machine reason, or an empty string when the target is allowed. The Agent
// repeats the protected-name check locally; the server check exists so a malformed plan is
// refused before it can be approved, not only when an Agent tries to execute it.
func ControlledTargetBlockReason(resource Resource) string {
	switch resource.Kind {
	case contract.ResourceKindSystemdUnit:
		if IsProtectedSystemdUnit(resource.DisplayName) {
			return "protected_systemd_unit"
		}
	case contract.ResourceKindContainer:
		if IsProtectedContainerName(containerName(resource.DisplayName)) {
			return "protected_container"
		}
	case contract.ResourceKindComposeService:
		if resource.DiscoveryState != contract.DiscoveryStateManaged {
			return "compose_service_not_managed"
		}
	default:
		return ""
	}
	return ""
}

// containerName extracts the Docker name from an inventory display name.
//
// Discovery stores "name (image)" so a UI can show both. The parenthesised suffix is display-only.
func containerName(display string) string {
	trimmed := strings.TrimSpace(display)
	if index := strings.LastIndex(trimmed, " ("); index > 0 {
		trimmed = trimmed[:index]
	}
	return strings.TrimPrefix(trimmed, "/")
}

// ValidateControlledPlanShape checks the parts of a controlled plan that do not need storage.
//
// A controlled plan is deliberately one operation against one node and one resource target per
// step, chained in declaration order. The shape is what lets the Agent map a step to an approved
// Resource ID without a second parameter channel, and the chain is the batch failure fuse. A plan
// whose steps mix operations is refused: its task type cannot name the capability and operation
// the Agent must run.
func ValidateControlledPlanShape(taskType string, targets []ResourceScope, steps []PlanStep) error {
	controlledTask := IsControlledOperation(taskType)
	controlledSteps := 0
	for _, step := range steps {
		if IsControlledOperation(step.Operation) {
			controlledSteps++
		}
	}
	if !controlledTask && controlledSteps == 0 {
		return nil
	}
	if !controlledTask {
		return fmt.Errorf("plan task type %q is not a controlled operation", taskType)
	}
	if controlledSteps != len(steps) {
		return fmt.Errorf("a controlled plan may contain only %s steps", taskType)
	}
	nodeTargets := 0
	resourceTargets := make([]ResourceScope, 0, len(steps))
	for _, target := range targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			nodeTargets++
		case contract.ScopeTypeResource:
			resourceTargets = append(resourceTargets, target)
		case contract.ScopeTypeNodeGroup, contract.ScopeTypeInstance:
			return fmt.Errorf("a controlled plan must name one concrete node, not a %s scope", target.Type)
		default:
			return fmt.Errorf("a controlled plan contains an undeclared target scope %q", target.Type)
		}
	}
	if nodeTargets != 1 {
		return fmt.Errorf("a controlled plan must name exactly one node target")
	}
	if len(resourceTargets) != len(steps) || len(steps) == 0 {
		return fmt.Errorf("a controlled plan needs one resource target per step")
	}
	if len(resourceTargets) > MaxControlledPlanTargets {
		return fmt.Errorf("a controlled plan may target at most %d resources", MaxControlledPlanTargets)
	}
	seen := make(map[ResourceID]struct{}, len(resourceTargets))
	for _, target := range resourceTargets {
		if _, duplicate := seen[target.ID]; duplicate {
			return fmt.Errorf("a controlled plan repeats resource target %s", target.ID)
		}
		seen[target.ID] = struct{}{}
	}
	for index, step := range steps {
		if step.Operation != taskType {
			return fmt.Errorf("step %s runs %s but the plan task type is %s", step.StepID, step.Operation, taskType)
		}
		found := false
		for _, name := range step.ParameterNames {
			if name == OperationParameterResourceID {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("step %s must declare the %s parameter", step.StepID, OperationParameterResourceID)
		}
		if index > 0 {
			previous := steps[index-1]
			if len(step.DependsOn) != 1 || step.DependsOn[0] != previous.StepID {
				return fmt.Errorf("step %s must depend on %s so a failed batch stops", step.StepID, previous.StepID)
			}
			if step.FailurePolicy != contract.TaskStepFailurePolicyStopDependents &&
				step.FailurePolicy != contract.TaskStepFailurePolicyStopTask {
				return fmt.Errorf("step %s must stop the task or its dependents on failure", step.StepID)
			}
		}
	}
	return nil
}

// protectedSystemdUnits are the units a lifecycle operation never touches by default.
//
// The list is a safety floor, not a complete inventory: a unit whose failure can cut the
// Agent's own connectivity, the audit path or the host's service manager is refused locally
// before any command runs. Operators can add more names; they cannot remove these.
var protectedSystemdUnits = map[string]struct{}{
	"auditd.service":                {},
	"containerd.service":            {},
	"cron.service":                  {},
	"crond.service":                 {},
	"dbus.service":                  {},
	"docker.service":                {},
	"fleetops-agent.service":        {},
	"fleetops-controlplane.service": {},
	"network-manager.service":       {},
	"networking.service":            {},
	"rsyslog.service":               {},
	"ssh.service":                   {},
	"sshd.service":                  {},
	"systemd-journald.service":      {},
	"systemd-logind.service":        {},
	"systemd-networkd.service":      {},
	"systemd-resolved.service":      {},
	"systemd-timesyncd.service":     {},
	"systemd-udevd.service":         {},
}

// protectedSystemdPrefixes refuses systemd's own and FleetOps' own units by family.
var protectedSystemdPrefixes = []string{"systemd-", "fleetops-"}

// IsProtectedSystemdUnit reports whether the default denylist refuses a unit name.
//
// The match is on the exact unit name and on the two protected families. A bare `systemd-`
// prefix covers units the table does not enumerate; the exact entries keep the refusal
// explainable for the units an operator is most likely to try.
func IsProtectedSystemdUnit(name string) bool {
	unit := strings.TrimSpace(name)
	if unit == "" {
		return true
	}
	if _, protected := protectedSystemdUnits[unit]; protected {
		return true
	}
	for _, prefix := range protectedSystemdPrefixes {
		if strings.HasPrefix(unit, prefix) {
			return true
		}
	}
	return false
}

// protectedContainerNames are the containers the Agent refuses to stop or restart by default.
//
// Docker container names are operator-chosen, so this list is intentionally small and
// family-based: FleetOps' own components and orchestration system containers. An operator can
// add names, but the defaults cannot be removed.
var protectedContainerNames = map[string]struct{}{
	"fleetops":              {},
	"fleetops-agent":        {},
	"fleetops-controlplane": {},
}

// protectedContainerPrefixes refuses FleetOps and orchestration components by family.
var protectedContainerPrefixes = []string{"fleetops-", "kube-", "systemd-"}

// IsProtectedContainerName reports whether the default denylist refuses a container name.
//
// A name is the Docker display name without a leading slash. An empty name is refused because
// the Agent could not prove it is not the protected target it failed to read.
func IsProtectedContainerName(name string) bool {
	container := strings.TrimPrefix(strings.TrimSpace(name), "/")
	if container == "" {
		return true
	}
	if _, protected := protectedContainerNames[container]; protected {
		return true
	}
	for _, prefix := range protectedContainerPrefixes {
		if strings.HasPrefix(container, prefix) {
			return true
		}
	}
	return false
}
