package domain_test

import (
	"reflect"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestHostWriteRequirements pins the host-write operation catalogue: the 15 controlled operations
// plus package.upgrade, their exact permission and capability mapping, and the refusal of aliases,
// prefixes, unknown values and backup operations.
func TestHostWriteRequirements(t *testing.T) {
	t.Parallel()

	permissionWires := []struct {
		permission domain.Permission
		wire       string
	}{
		{domain.PermissionDockerContainerWrite, "docker.container.write"},
		{domain.PermissionComposeServiceWrite, "compose.service.write"},
		{domain.PermissionSystemdUnitWrite, "systemd.unit.write"},
		{domain.PermissionSystemdDaemonReload, "systemd.daemon.reload"},
		{domain.PermissionSystemdDropinWrite, "systemd.dropin.write"},
		{domain.PermissionPackageUpgrade, "package.upgrade"},
	}
	hostWritePermissions := make(map[domain.Permission]struct{}, len(permissionWires))
	for _, item := range permissionWires {
		if got := string(item.permission); got != item.wire {
			t.Errorf("host-write permission wire value = %q, want %q", got, item.wire)
		}
		if !domain.IsKnownPermission(item.permission) {
			t.Errorf("host-write permission %q is not declared in the catalogue", item.permission)
		}
		if !domain.IsHostWritePermission(item.permission) {
			t.Errorf("IsHostWritePermission(%q) = false, want true", item.permission)
		}
		hostWritePermissions[item.permission] = struct{}{}
	}

	requirements := []struct {
		operation  string
		permission domain.Permission
		capability domain.AgentCapabilityKind
	}{
		{"docker.container.start", domain.PermissionDockerContainerWrite, contract.AgentCapabilityKindDockerLifecycle},
		{"docker.container.stop", domain.PermissionDockerContainerWrite, contract.AgentCapabilityKindDockerLifecycle},
		{"docker.container.restart", domain.PermissionDockerContainerWrite, contract.AgentCapabilityKindDockerLifecycle},
		{"compose.service.start", domain.PermissionComposeServiceWrite, contract.AgentCapabilityKindDockerLifecycle},
		{"compose.service.stop", domain.PermissionComposeServiceWrite, contract.AgentCapabilityKindDockerLifecycle},
		{"compose.service.restart", domain.PermissionComposeServiceWrite, contract.AgentCapabilityKindDockerLifecycle},
		{"systemd.unit.start", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.stop", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.restart", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.enable", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.disable", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.mask", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.unmask", domain.PermissionSystemdUnitWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.daemon.reload", domain.PermissionSystemdDaemonReload, contract.AgentCapabilityKindSystemdLifecycle},
		{"systemd.unit.dropin.apply", domain.PermissionSystemdDropinWrite, contract.AgentCapabilityKindSystemdLifecycle},
		{"package.upgrade", domain.PermissionPackageUpgrade, contract.AgentCapabilityKindPackageUpgrade},
	}
	expected := make(map[string]bool, len(requirements))
	for _, item := range requirements {
		if expected[item.operation] {
			t.Fatalf("duplicate operation %q", item.operation)
		}
		expected[item.operation] = true
		permission, capability, ok := domain.HostWriteRequirement(item.operation)
		if !ok || permission != item.permission || capability != item.capability {
			t.Errorf("HostWriteRequirement(%q) = (%q, %q, %t), want (%q, %q, true)",
				item.operation, permission, capability, ok, item.permission, item.capability)
		}
	}
	delete(expected, domain.OperationPackageUpgrade)
	for _, operation := range domain.ControlledOperations() {
		if !expected[operation.Name] {
			t.Errorf("unexpected or duplicate controlled operation %q", operation.Name)
		}
		delete(expected, operation.Name)
	}
	if len(expected) != 0 {
		t.Errorf("missing controlled operations %v", expected)
	}

	negativeOperations := []string{
		"", " docker.container.start", "docker.container.start ", "Docker.Container.Start",
		"docker.restart", "compose.restart", "systemd.restart", "systemd.unit", "systemd.unit.start.extra",
		"systemd.unit.dropin", "systemd.daemon.restart", "package", "package.upgrade.extra",
		"backup", "backup.snapshot", "backup.restore", "resources.read", "tasks.operate", "plans.create",
	}
	for _, operation := range negativeOperations {
		permission, capability, ok := domain.HostWriteRequirement(operation)
		if ok || permission != "" || capability != "" {
			t.Errorf("HostWriteRequirement(%q) = (%q, %q, %t), want zero values and false",
				operation, permission, capability, ok)
		}
	}

	declaredHostWrites := 0
	for _, definition := range domain.PermissionCatalogue {
		_, wantHostWrite := hostWritePermissions[definition.Permission]
		if got := domain.IsHostWritePermission(definition.Permission); got != wantHostWrite {
			t.Errorf("IsHostWritePermission(%q) = %t, want %t", definition.Permission, got, wantHostWrite)
		}
		if wantHostWrite {
			declaredHostWrites++
		}
	}
	if declaredHostWrites != len(hostWritePermissions) {
		t.Errorf("permission catalogue declares %d host-write permissions, want %d",
			declaredHostWrites, len(hostWritePermissions))
	}

	negativePermissions := []domain.Permission{
		"", "docker.container.write.extra", "systemd.unit.dropin.write", "systemd.daemon.write",
		"package.upgrades", "resources.read", "tasks.operate", "Docker.Container.Write", " docker.container.write",
	}
	for _, permission := range negativePermissions {
		if domain.IsHostWritePermission(permission) {
			t.Errorf("IsHostWritePermission(%q) = true, want false", permission)
		}
	}
}

// TestHostWritePermissionCeiling pins the preset role ceiling, the inability of capabilities,
// read permissions and cancellation permissions to derive host-write permission, and the
// legacy/registration AgentEffectivePermissions path that filters host-write grants.
func TestHostWritePermissionCeiling(t *testing.T) {
	t.Parallel()

	hostWrites := []domain.Permission{
		domain.PermissionDockerContainerWrite,
		domain.PermissionComposeServiceWrite,
		domain.PermissionSystemdUnitWrite,
		domain.PermissionSystemdDaemonReload,
		domain.PermissionSystemdDropinWrite,
		domain.PermissionPackageUpgrade,
	}

	for _, role := range []domain.Role{domain.RoleOwner, domain.RoleAdmin} {
		effective := domain.EffectivePermissions(role, nil)
		for _, permission := range hostWrites {
			if !domain.RoleAllows(role, permission) {
				t.Errorf("role %s must hold host-write permission %s", role, permission)
			}
			if !domain.HasPermission(effective, permission) {
				t.Errorf("role %s effective permissions must include %s", role, permission)
			}
		}
	}
	for _, role := range []domain.Role{domain.RoleOperator, domain.RoleViewer} {
		effective := domain.EffectivePermissions(role, nil)
		for _, permission := range hostWrites {
			if domain.RoleAllows(role, permission) {
				t.Errorf("role %s must not hold host-write permission %s", role, permission)
			}
			if domain.HasPermission(effective, permission) {
				t.Errorf("role %s effective permissions must not include %s", role, permission)
			}
		}
	}

	for _, kind := range contract.AgentCapabilityKindValues {
		for _, permission := range domain.AgentCapabilityPermissions(kind) {
			if domain.IsHostWritePermission(permission) {
				t.Errorf("capability %s derives host-write permission %s", kind, permission)
			}
		}
	}

	owner := domain.PermissionsForRole(domain.RoleOwner)
	readAndCancel := []domain.Permission{
		domain.PermissionResourcesRead,
		domain.PermissionTasksOperate,
		domain.PermissionPlansCreate,
		domain.PermissionPlansApprove,
	}
	fromReadAndCancel := domain.AgentEffectivePermissions(owner, readAndCancel, contract.AgentCapabilityKindValues)
	for _, permission := range hostWrites {
		if domain.HasPermission(fromReadAndCancel, permission) {
			t.Errorf("read/cancel permissions or capabilities derived host-write permission %s", permission)
		}
	}

	legacyGrant := domain.UnionPermissions(hostWrites, []domain.Permission{domain.PermissionResourcesRead, domain.PermissionTasksOperate})
	legacy := domain.AgentEffectivePermissions(owner, legacyGrant, []domain.AgentCapabilityKind{
		contract.AgentCapabilityKindDockerLifecycle,
		contract.AgentCapabilityKindSystemdLifecycle,
		contract.AgentCapabilityKindPackageUpgrade,
	})
	wantLegacy := []domain.Permission{
		domain.PermissionResourcesRead,
		domain.PermissionTasksOperate,
	}
	if !reflect.DeepEqual(legacy, wantLegacy) {
		t.Errorf("legacy Agent effective permissions = %v, want %v", legacy, wantLegacy)
	}

	limitedOwner := []domain.Permission{
		domain.PermissionResourcesRead,
		domain.PermissionDockerContainerWrite,
	}
	limitedGrant := []domain.Permission{
		domain.PermissionDockerContainerWrite,
		domain.PermissionComposeServiceWrite,
		domain.PermissionResourcesRead,
		domain.PermissionTasksOperate,
	}
	limited := domain.AgentEffectivePermissions(limitedOwner, limitedGrant, nil)
	wantLimited := []domain.Permission{domain.PermissionResourcesRead}
	if !reflect.DeepEqual(limited, wantLimited) {
		t.Errorf("owner-bounded Agent effective permissions = %v, want %v", limited, wantLimited)
	}

	empty := domain.AgentEffectivePermissions(owner, []domain.Permission{}, nil)
	if len(empty) != 0 {
		t.Errorf("explicit empty Agent grant = %v, want empty", empty)
	}

	registered := domain.AgentEffectivePermissions(owner, nil, contract.AgentCapabilityKindValues)
	for _, permission := range hostWrites {
		if domain.HasPermission(registered, permission) {
			t.Errorf("registration snapshot derived host-write permission %s", permission)
		}
	}
	if !domain.HasPermission(registered, domain.PermissionResourcesRead) {
		t.Errorf("registration snapshot lost resources.read: %v", registered)
	}
}
