package domain_test

import (
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestPermissionCatalogueMatchesDocumentedMatrix keeps docs/RBAC.md generated from the same
// catalogue the authorizer uses. A permission or preset change without a docs update fails here.
func TestPermissionCatalogueMatchesDocumentedMatrix(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../docs/RBAC.md")
	if err != nil {
		t.Fatalf("read docs/RBAC.md: %v", err)
	}
	const begin = "<!-- BEGIN PERMISSION MATRIX -->"
	const end = "<!-- END PERMISSION MATRIX -->"
	body := string(raw)
	start := strings.Index(body, begin)
	stop := strings.Index(body, end)
	if start < 0 || stop < 0 || stop <= start {
		t.Fatalf("docs/RBAC.md is missing the permission matrix markers")
	}
	documented := strings.TrimSpace(body[start+len(begin) : stop])
	generated := strings.TrimSpace(domain.PermissionMatrixMarkdown())
	if documented != generated {
		t.Errorf("documented permission matrix is stale\n--- documented ---\n%s\n--- generated ---\n%s", documented, generated)
	}
}

// TestPresetRoleMatrix pins the four preset roles' meaningful distinctions.
func TestPresetRoleMatrix(t *testing.T) {
	t.Parallel()

	if !domain.RoleAllows(domain.RoleViewer, domain.PermissionNodesRead) {
		t.Error("Viewer must read nodes")
	}
	if domain.RoleAllows(domain.RoleViewer, domain.PermissionFleetOperate) {
		t.Error("Viewer must not operate the fleet")
	}
	if domain.RoleAllows(domain.RoleViewer, domain.PermissionEvidenceExport) {
		t.Error("Viewer must never export evidence")
	}
	if !domain.RoleAllows(domain.RoleOperator, domain.PermissionEvidenceExport) {
		t.Error("Operator must be allowed to export permitted task evidence")
	}
	if domain.RoleAllows(domain.RoleOperator, domain.PermissionPoliciesManage) {
		t.Error("Operator must not manage collection policy")
	}
	if !domain.RoleAllows(domain.RoleAdmin, domain.PermissionPoliciesManage) {
		t.Error("Admin must manage collection policy inside the instance scope")
	}
	for _, definition := range domain.PermissionCatalogue {
		if !domain.RoleAllows(domain.RoleOwner, definition.Permission) {
			t.Errorf("Owner must hold every declared permission, missing %s", definition.Permission)
		}
		if !domain.RoleAllows(domain.RoleAdmin, definition.Permission) {
			t.Errorf("Admin must hold every declared permission, missing %s", definition.Permission)
		}
		if !domain.IsKnownPermission(definition.Permission) {
			t.Errorf("catalogue permission %s is not known", definition.Permission)
		}
		if string(definition.Permission) != definition.Resource+"."+definition.Action {
			t.Errorf("permission %s does not match resource %q and action %q", definition.Permission, definition.Resource, definition.Action)
		}
	}
}

// TestCustomRoleNoEscalation covers the union rule and the no-escalation check.
func TestCustomRoleNoEscalation(t *testing.T) {
	t.Parallel()

	role := domain.CustomRole{
		ID:          "11111111-1111-4111-8111-111111111111",
		Name:        "audit-reader",
		Permissions: []domain.Permission{domain.PermissionAuditRead},
	}
	if err := domain.ValidateCustomRole(role); err != nil {
		t.Fatalf("valid custom role was refused: %v", err)
	}
	if !domain.PermissionsSubset(role.Permissions, []domain.Permission{domain.PermissionAuditRead, domain.PermissionNodesRead}) {
		t.Error("a subset must be accepted")
	}
	if domain.PermissionsSubset([]domain.Permission{domain.PermissionUsersManage}, role.Permissions) {
		t.Error("a role must not grant a permission outside the caller's set")
	}
	invalid := role
	invalid.Permissions = []domain.Permission{domain.Permission("not.a.permission")}
	if err := domain.ValidateCustomRole(invalid); err == nil {
		t.Error("an undeclared permission must be refused")
	}
	reserved := role
	reserved.Name = "owner"
	if err := domain.ValidateCustomRole(reserved); err == nil {
		t.Error("a reserved preset role name must be refused")
	}
	union := domain.EffectivePermissions(domain.RoleViewer, []domain.Permission{domain.PermissionAuditRead})
	if !domain.HasPermission(union, domain.PermissionNodesRead) || !domain.HasPermission(union, domain.PermissionAuditRead) {
		t.Errorf("effective permissions must union the role and custom grant, got %v", union)
	}
}

// TestAgentPermissionCeiling proves the Agent set is an intersection, not a union.
func TestAgentPermissionCeiling(t *testing.T) {
	t.Parallel()

	owner := []domain.Permission{
		domain.PermissionFleetRead,
		domain.PermissionNodesRead,
		domain.PermissionTelemetryRead,
		domain.PermissionNodesMetricsRead,
	}
	granted := []domain.Permission{domain.PermissionAuditRead, domain.PermissionTelemetryRead}
	effective := domain.AgentEffectivePermissions(owner, granted, []domain.AgentCapabilityKind{
		contract.AgentCapabilityKindInventory,
		contract.AgentCapabilityKindMetrics,
	})
	want := []domain.Permission{
		domain.PermissionFleetRead,
		domain.PermissionNodesMetricsRead,
		domain.PermissionNodesRead,
		domain.PermissionTelemetryRead,
	}
	if !reflect.DeepEqual(effective, want) {
		t.Errorf("effective Agent permissions = %v, want %v", effective, want)
	}
	if domain.HasPermission(effective, domain.PermissionAuditRead) {
		t.Error("an Agent must not gain a permission its owner does not hold")
	}
	if domain.HasPermission(effective, domain.PermissionResourcesRead) {
		t.Error("a capability must not gain a permission its owner does not hold")
	}
}

// TestScopeProjectsNestedGroups covers the projection a paginated list uses.
func TestScopeProjectsNestedGroups(t *testing.T) {
	t.Parallel()

	parent := domain.ResourceScope{Type: domain.ScopeType("node_group"), ID: "group-parent"}
	child := domain.ResourceScope{Type: domain.ScopeType("node_group"), ID: "group-child"}
	grant := domain.NodeScopeProjects([]domain.ResourceScope{parent, child})
	childID := domain.NodeGroupID("group-child")
	if !grant.AllowsNode("node-in-child", &childID) {
		t.Error("an expanded child-group scope must cover a node in that group")
	}
	otherID := domain.NodeGroupID("group-other")
	if grant.AllowsNode("node-in-other", &otherID) {
		t.Error("an unrelated group must not be covered")
	}
	if grant.AllowsNode("node-no-group", nil) {
		t.Error("a scoped grant must not cover an ungrouped node")
	}
	instance := domain.NodeScopeProjects([]domain.ResourceScope{domain.InstanceScope()})
	if !instance.Unrestricted {
		t.Error("instance scope must be unrestricted")
	}
	empty := domain.NodeScopeProjects(nil)
	if !empty.Empty() {
		t.Error("no scope must project to no visible nodes")
	}
}

// TestViewerCannotExportEvidence pins the explicit Viewer restriction.
func TestViewerCannotExportEvidence(t *testing.T) {
	t.Parallel()

	if domain.RoleAllows(domain.RoleViewer, domain.PermissionEvidenceExport) {
		t.Error("Viewer must not hold evidence.export")
	}
	if !domain.RoleAllows(domain.RoleViewer, domain.PermissionEvidenceRead) {
		t.Error("Viewer must still read evidence metadata")
	}
}
