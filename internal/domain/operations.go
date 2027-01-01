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
	// Parameters is the closed parameter schema. A plan carries the hash of these values; the
	// plan service validates the values against this declaration before the approval is created.
	Parameters []OperationParameterSchema
}

// OperationParameterKind is the declared value type of one controlled-operation parameter.
type OperationParameterKind string

const (
	// OperationParameterKindResourceID is a stable Resource ID that must match the step's target.
	OperationParameterKindResourceID OperationParameterKind = "resource_id"
	// OperationParameterKindSHA256 is a canonical `sha256:<64 lowercase hex>` digest. It binds a
	// drop-in revision or an expected prior content hash without carrying the content itself.
	OperationParameterKindSHA256 OperationParameterKind = "sha256"
	// OperationParameterKindDropinName is a validated systemd drop-in file name, never a path.
	OperationParameterKindDropinName OperationParameterKind = "dropin_name"
)

// OperationParameterSchema declares one parameter's name, type and bounds.
//
// The schema is deliberately small: the first operation catalogue needs exactly one
// non-secret binding parameter. A later operation that needs an enum or numeric range extends
// this type and the validator rather than accepting an unchecked map.
type OperationParameterSchema struct {
	Name      string
	Kind      OperationParameterKind
	Required  bool
	MinLength int
	MaxLength int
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

	// Issue #54 extends the same closed catalogue with administrative verbs. They are still one
	// fixed name, one target kind and one task type; the helper verb is declared separately.
	OperationSystemdEnable       = "systemd.unit.enable"
	OperationSystemdDisable      = "systemd.unit.disable"
	OperationSystemdMask         = "systemd.unit.mask"
	OperationSystemdUnmask       = "systemd.unit.unmask"
	OperationSystemdDaemonReload = "systemd.daemon.reload"
	// OperationSystemdDropinApply is the protected configuration workflow. Its step binds the
	// unit, the drop-in file name and the content digest; the content itself travels in the
	// task's opaque checkpoint, never in the plan or audit chain.
	OperationSystemdDropinApply = "systemd.unit.dropin.apply"
)

// Audit actions recorded by the systemd administration workflow (Issue #54). They are stable
// machine values; audit detail carries hashes and file names, never drop-in content.
const (
	AuditActionSystemdManagementChanged = "systemd.unit.management_changed"
	AuditActionSystemdDropinPlanned     = "systemd.dropin.planned"
	AuditActionSystemdDropinApplied     = "systemd.dropin.applied"
	AuditActionSystemdDropinFailed      = "systemd.dropin.failed"
	AuditActionSystemdDropinRolledBack  = "systemd.dropin.rolled_back"
	AuditActionSystemdDropinRead        = "systemd.dropin.read"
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

// Additional declared parameters of the protected systemd configuration workflow.
const (
	// OperationParameterDropinName is the drop-in file name relative to the unit's `.d` directory.
	// It is a name, never a path: separators, `..` and a leading dash are rejected.
	OperationParameterDropinName = "dropin_name"
	// OperationParameterDropinRevision is the content digest of the exact drop-in the operator
	// approved. The Agent and the helper both recompute it from the content they hold.
	OperationParameterDropinRevision = "dropin_revision"
	// OperationParameterDropinBefore is the digest of the content the operator expects to
	// replace, `absent` when the file did not exist, or `unknown` when no prior version is known.
	// A concrete value makes a stale approval fail before anything is written; unknown still
	// records the actual prior digest on the host instead of overwriting blindly.
	OperationParameterDropinBefore = "dropin_before"
)

// MaxDropinNameLength bounds one drop-in file name.
const MaxDropinNameLength = 96

// MaxDropinContentBytes bounds the exact content an approved drop-in may carry.
const MaxDropinContentBytes = 16 << 10

// controlledOperations is the complete catalogue in declaration order.
var controlledOperations = []ControlledOperation{
	{Name: OperationDockerStart, TargetKind: contract.ResourceKindContainer, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationDockerStop, TargetKind: contract.ResourceKindContainer, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationDockerRestart, TargetKind: contract.ResourceKindContainer, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationComposeStart, TargetKind: contract.ResourceKindComposeService, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationComposeStop, TargetKind: contract.ResourceKindComposeService, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationComposeRestart, TargetKind: contract.ResourceKindComposeService, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdStart, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdStop, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdRestart, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdEnable, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdDisable, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdMask, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdUnmask, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdDaemonReload, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledResourceBinding()},
	{Name: OperationSystemdDropinApply, TargetKind: contract.ResourceKindSystemdUnit, Reversible: true, ProtectedTargetsAreRefused: true, Parameters: controlledDropinBinding()},
}

// OperationHasSingleResourceEffect reports whether one execution of the operation changes
// exactly one resource: the step's own target, exactly once.
//
// Confirmation of a host write is only issued for operations whose complete modified resource set
// can be derived from the frozen plan without guessing. Compose operations expand to every member
// container, a daemon reload changes manager-wide state and a drop-in apply writes a file and then
// reloads the manager; those operations have no authoritative single-resource manifest yet and
// therefore refuse write confirmation instead of binding a partial effect set.
func OperationHasSingleResourceEffect(name string) bool {
	switch name {
	case OperationDockerStart, OperationDockerStop, OperationDockerRestart,
		OperationSystemdStart, OperationSystemdStop, OperationSystemdRestart,
		OperationSystemdEnable, OperationSystemdDisable, OperationSystemdMask, OperationSystemdUnmask:
		return true
	default:
		return false
	}
}

// controlledResourceBinding returns the one-parameter schema shared by every lifecycle operation.
func controlledResourceBinding() []OperationParameterSchema {
	return []OperationParameterSchema{{
		Name:      OperationParameterResourceID,
		Kind:      OperationParameterKindResourceID,
		Required:  true,
		MinLength: 1,
		MaxLength: 128,
	}}
}

// controlledDropinBinding is the closed parameter schema of the drop-in workflow.
func controlledDropinBinding() []OperationParameterSchema {
	return []OperationParameterSchema{
		{Name: OperationParameterResourceID, Kind: OperationParameterKindResourceID, Required: true, MinLength: 1, MaxLength: 128},
		{Name: OperationParameterDropinName, Kind: OperationParameterKindDropinName, Required: true, MinLength: 1, MaxLength: MaxDropinNameLength},
		{Name: OperationParameterDropinRevision, Kind: OperationParameterKindSHA256, Required: true, MinLength: 71, MaxLength: 71},
		{Name: OperationParameterDropinBefore, Kind: OperationParameterKindSHA256, Required: true, MinLength: 6, MaxLength: 71},
	}
}

// RequiredParameterNames returns the names a step must declare for this operation.
func (o ControlledOperation) RequiredParameterNames() []string {
	names := make([]string, 0, len(o.Parameters))
	for _, parameter := range o.Parameters {
		if parameter.Required {
			names = append(names, parameter.Name)
		}
	}
	return names
}

// ValidateOperationParameters checks a controlled step's values against the catalogue schema.
//
// The hash alone is not a validation: a caller could hash an arbitrary value and the approval
// would bind content the executor never resolved. This function checks the declared names, the
// value type and bounds, and rejects an undeclared parameter rather than ignoring it.
func ValidateOperationParameters(operationName string, parameters map[string]any) error {
	operation, ok := ControlledOperationFor(operationName)
	if !ok {
		return fmt.Errorf("operation %q is not in the controlled operation catalogue", operationName)
	}
	declared := make(map[string]OperationParameterSchema, len(operation.Parameters))
	for _, parameter := range operation.Parameters {
		declared[parameter.Name] = parameter
	}
	for name := range parameters {
		if _, known := declared[name]; !known {
			return fmt.Errorf("parameter %q is not declared by %s", name, operation.Name)
		}
	}
	for _, parameter := range operation.Parameters {
		raw, present := parameters[parameter.Name]
		if !present || raw == nil {
			if parameter.Required {
				return fmt.Errorf("parameter %q is required by %s", parameter.Name, operation.Name)
			}
			continue
		}
		switch parameter.Kind {
		case OperationParameterKindResourceID:
			value, ok := raw.(string)
			if !ok {
				return fmt.Errorf("parameter %q must be a string", parameter.Name)
			}
			trimmed := strings.TrimSpace(value)
			if trimmed != value {
				return fmt.Errorf("parameter %q must not have leading or trailing whitespace", parameter.Name)
			}
			if len(value) < parameter.MinLength || len(value) > parameter.MaxLength {
				return fmt.Errorf("parameter %q must be between %d and %d characters",
					parameter.Name, parameter.MinLength, parameter.MaxLength)
			}
			for _, char := range value {
				switch {
				case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z',
					char >= '0' && char <= '9', char == '-', char == '_', char == '.',
					char == ':':
				default:
					return fmt.Errorf("parameter %q contains an unsupported character", parameter.Name)
				}
			}
		case OperationParameterKindSHA256:
			value, ok := raw.(string)
			if !ok {
				return fmt.Errorf("parameter %q must be a string", parameter.Name)
			}
			if parameter.Name == OperationParameterDropinBefore && (value == "absent" || value == "unknown") {
				continue
			}
			if err := ValidateSHA256Digest(value); err != nil {
				return fmt.Errorf("parameter %q: %w", parameter.Name, err)
			}
		case OperationParameterKindDropinName:
			value, ok := raw.(string)
			if !ok {
				return fmt.Errorf("parameter %q must be a string", parameter.Name)
			}
			if err := ValidateDropinName(value); err != nil {
				return fmt.Errorf("parameter %q: %w", parameter.Name, err)
			}
		default:
			return fmt.Errorf("parameter %q has an undeclared type", parameter.Name)
		}
	}
	return nil
}

// ValidateSHA256Digest accepts the canonical `sha256:<64 lowercase hex>` form used by the plan
// and task binding. Uppercase hex, a missing prefix and a non-64-byte value are all refused
// rather than normalized, so the same content has exactly one approved spelling.
func ValidateSHA256Digest(value string) error {
	const prefix = "sha256:"
	if !strings.HasPrefix(value, prefix) || len(value) != len(prefix)+64 {
		return fmt.Errorf("must be a sha256:<64 hex> digest")
	}
	for _, char := range value[len(prefix):] {
		switch {
		case char >= '0' && char <= '9', char >= 'a' && char <= 'f':
		default:
			return fmt.Errorf("must use lowercase hexadecimal digits")
		}
	}
	return nil
}

// ValidateDropinName accepts a bounded drop-in file name, never a path.
//
// The name is joined to `<unit>.d/` by the host adapter, so a separator, a traversal segment, a
// leading dash or a suffix other than `.conf` is refused before any filesystem call. The same
// rule is repeated in the host adapter and in the privileged helper; this copy is what makes the
// plan service refuse an unrepresentable name before a plan exists.
func ValidateDropinName(name string) error {
	if name == "" {
		return fmt.Errorf("a drop-in file name is required")
	}
	if len(name) > MaxDropinNameLength {
		return fmt.Errorf("a drop-in file name may be at most %d bytes", MaxDropinNameLength)
	}
	if strings.HasPrefix(name, "-") {
		return fmt.Errorf("a drop-in file name must not start with '-'")
	}
	if strings.Contains(name, "/") || strings.Contains(name, "\\") || strings.Contains(name, "..") ||
		strings.ContainsAny(name, " \t\r\n") {
		return fmt.Errorf("a drop-in file name must not contain a path, traversal or whitespace")
	}
	if !strings.HasSuffix(name, ".conf") || len(name) == len(".conf") {
		return fmt.Errorf("a drop-in file name must end in .conf")
	}
	for index, char := range name {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9':
		case index > 0 && (char == '.' || char == '_' || char == '-'):
		default:
			return fmt.Errorf("a drop-in file name contains an unsupported character %q", char)
		}
	}
	return nil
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
		operation, _ := ControlledOperationFor(taskType)
		declared := make(map[string]struct{}, len(step.ParameterNames))
		for _, name := range step.ParameterNames {
			declared[name] = struct{}{}
		}
		for _, required := range operation.RequiredParameterNames() {
			if _, found := declared[required]; !found {
				return fmt.Errorf("step %s must declare the %s parameter", step.StepID, required)
			}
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
