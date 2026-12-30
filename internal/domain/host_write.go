package domain

import "github.com/sagehou/FleetOps/internal/domain/contract"

// OperationPackageUpgrade is the batch operation shared with package planning.
const OperationPackageUpgrade = "package.upgrade"

// Host write permissions require an explicit Agent snapshot, even for an Agent
// owned by an administrator. Capability declarations never issue these grants.
const (
	PermissionDockerContainerWrite Permission = "docker.container.write"
	PermissionComposeServiceWrite  Permission = "compose.service.write"
	PermissionSystemdUnitWrite     Permission = "systemd.unit.write"
	PermissionSystemdDaemonReload  Permission = "systemd.daemon.reload"
	PermissionSystemdDropinWrite   Permission = "systemd.dropin.write"
	PermissionPackageUpgrade       Permission = "package.upgrade"
)

// HostWriteRequirement resolves a frozen step operation, never a task prefix.
// A false result refuses dispatch as a host write. It does not establish that
// an unknown operation is safe to run as a read.
func HostWriteRequirement(operation string) (Permission, AgentCapabilityKind, bool) {
	switch operation {
	case OperationDockerStart, OperationDockerStop, OperationDockerRestart:
		return PermissionDockerContainerWrite, contract.AgentCapabilityKindDockerLifecycle, true
	case OperationComposeStart, OperationComposeStop, OperationComposeRestart:
		return PermissionComposeServiceWrite, contract.AgentCapabilityKindDockerLifecycle, true
	case OperationSystemdStart, OperationSystemdStop, OperationSystemdRestart,
		OperationSystemdEnable, OperationSystemdDisable, OperationSystemdMask, OperationSystemdUnmask:
		return PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle, true
	case OperationSystemdDaemonReload:
		return PermissionSystemdDaemonReload, contract.AgentCapabilityKindSystemdLifecycle, true
	case OperationSystemdDropinApply:
		return PermissionSystemdDropinWrite, contract.AgentCapabilityKindSystemdLifecycle, true
	case OperationPackageUpgrade:
		return PermissionPackageUpgrade, contract.AgentCapabilityKindPackageUpgrade, true
	default:
		return "", "", false
	}
}

// IsHostWritePermission identifies grants excluded from legacy Agent resolution.
func IsHostWritePermission(p Permission) bool {
	return catalogueByPermission[p].HostWrite
}
