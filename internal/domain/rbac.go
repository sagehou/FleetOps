package domain

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Role-based access control, resource scopes and Agent permission ceilings (Issue #31).
//
// The permission catalogue is the single declaration of every capability the Control Plane
// checks. A handler or service must reference a declared Permission constant; it must not build
// a permission string from request data or compare roles directly. The preset role matrix, the
// generated documentation table and the negative authorization tests all read from the same
// catalogue, so documentation cannot silently drift from enforcement.
//
// Two rules from the product baseline shape the model:
//
//   - Effective permissions are the union of every matching grant inside the subject's allowed
//     resource scope. There is no implicit Deny in this implementation. A missing permission is
//     simply absent; a resource outside the resolved scope is refused separately.
//   - An Agent's effective permission set cannot exceed its owning user's current effective
//     permissions. Agent grants are snapshots: increasing the owning user's permissions does not
//     widen an existing Agent grant, while reducing them narrows it on the next request.

// Permission is a stable capability name checked server-side.
//
// It is a dotted machine value, never a localized label. The wire value is defined exactly once
// in PermissionCatalogue below.
type Permission string

// Baseline permissions used by the authentication and account-administration surface (#8).
const (
	PermissionUsersManage   Permission = "users.manage"
	PermissionOIDCManage    Permission = "oidc.manage"
	PermissionSessionsAdmin Permission = "sessions.admin"
	PermissionFleetRead     Permission = "fleet.read"
	PermissionFleetOperate  Permission = "fleet.operate"
	PermissionEvidenceRead  Permission = "evidence.read"
)

// Permissions added by the full RBAC model (#31).
const (
	PermissionUsersRead         Permission = "users.read"
	PermissionRolesManage       Permission = "roles.manage"
	PermissionAuditRead         Permission = "audit.read"
	PermissionNodesRead         Permission = "nodes.read"
	PermissionNodesWrite        Permission = "nodes.write"
	PermissionNodesOperate      Permission = "nodes.operate"
	PermissionNodesMetricsRead  Permission = "nodes.metrics.read"
	PermissionNodeGroupsRead    Permission = "node_groups.read"
	PermissionNodeGroupsManage  Permission = "node_groups.manage"
	PermissionAgentsRead        Permission = "agents.read"
	PermissionAgentsManage      Permission = "agents.manage"
	PermissionTelemetryRead     Permission = "telemetry.read"
	PermissionEventsRead        Permission = "events.read"
	PermissionPoliciesRead      Permission = "policies.read"
	PermissionPoliciesManage    Permission = "policies.manage"
	PermissionNotificationsRead Permission = "notifications.read"
	PermissionEvidenceExport    Permission = "evidence.export"
	PermissionTasksRead         Permission = "tasks.read"
	PermissionTasksOperate      Permission = "tasks.operate"
	PermissionPlansRead         Permission = "plans.read"
	PermissionPlansCreate       Permission = "plans.create"
	PermissionPlansApprove      Permission = "plans.approve"
	PermissionResourcesRead     Permission = "resources.read"
	PermissionGraphRead         Permission = "graph.read"
	PermissionLogsRead          Permission = "logs.read"
	PermissionMCPRead           Permission = "mcp.read"
	PermissionSkillsRead        Permission = "skills.read"
	PermissionSkillsManage      Permission = "skills.manage"
)

// PermissionDefinition describes one permission and the preset roles that hold it.
//
// Resource and Action are the two axes the permission name is made from. Keeping them explicit
// lets a reviewer see the matrix without parsing strings, and lets the generated documentation
// table group capabilities by the object they protect.
type PermissionDefinition struct {
	Permission  Permission
	Resource    string
	Action      string
	Description string
	Presets     []Role
	HostWrite   bool
}

// PermissionCatalogue is the complete, ordered permission declaration.
//
// The order is the documentation order. Adding a permission is additive: append an entry and
// grant it to the intended presets; an existing role does not gain it implicitly.
var PermissionCatalogue = []PermissionDefinition{
	{Permission: PermissionUsersRead, Resource: "users", Action: "read", Description: "List accounts and inspect their role and scope grants", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionUsersManage, Resource: "users", Action: "manage", Description: "Create, update, disable and reset accounts", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionRolesManage, Resource: "roles", Action: "manage", Description: "Create and assign custom roles without exceeding the caller's own permissions", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionSessionsAdmin, Resource: "sessions", Action: "admin", Description: "Inspect and revoke another account's sessions", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionOIDCManage, Resource: "oidc", Action: "manage", Description: "Configure optional external identity providers", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionAuditRead, Resource: "audit", Action: "read", Description: "Read the append-only security audit log", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionFleetRead, Resource: "fleet", Action: "read", Description: "Read fleet inventory and status across the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionFleetOperate, Resource: "fleet", Action: "operate", Description: "Change fleet lifecycle and metadata inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionNodesRead, Resource: "nodes", Action: "read", Description: "Read nodes inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionNodesWrite, Resource: "nodes", Action: "write", Description: "Create and edit node metadata inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionNodesOperate, Resource: "nodes", Action: "operate", Description: "Apply node lifecycle transitions inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionNodesMetricsRead, Resource: "nodes", Action: "metrics.read", Description: "Read metric history, separately from inventory visibility", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionNodeGroupsRead, Resource: "node_groups", Action: "read", Description: "Read node groups used for scope and policy inheritance", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionNodeGroupsManage, Resource: "node_groups", Action: "manage", Description: "Create, edit and archive node groups", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionAgentsRead, Resource: "agents", Action: "read", Description: "Read Agent identities and their effective scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionAgentsManage, Resource: "agents", Action: "manage", Description: "Issue enrollments, revoke Agents and narrow Agent grants", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionTelemetryRead, Resource: "telemetry", Action: "read", Description: "Read collected telemetry inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionEventsRead, Resource: "events", Action: "read", Description: "Read fleet events inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionPoliciesRead, Resource: "policies", Action: "read", Description: "Read collection policy and the effective policy of a node", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionPoliciesManage, Resource: "policies", Action: "manage", Description: "Create and revise collection policy revisions", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionNotificationsRead, Resource: "notifications", Action: "read", Description: "Read notification delivery state and attempts", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionEvidenceRead, Resource: "evidence", Action: "read", Description: "Read evidence export metadata and manifests", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionEvidenceExport, Resource: "evidence", Action: "export", Description: "Export evidence packages; Viewer is never allowed", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionTasksRead, Resource: "tasks", Action: "read", Description: "Read durable tasks and their progress", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionTasksOperate, Resource: "tasks", Action: "operate", Description: "Cancel and control durable tasks", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionPlansRead, Resource: "plans", Action: "read", Description: "Read Dry Run plans, impact snapshots and approvals", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionPlansCreate, Resource: "plans", Action: "create", Description: "Create a side-effect-free Dry Run plan", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionPlansApprove, Resource: "plans", Action: "approve", Description: "Approve or reject a fingerprinted plan", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionResourcesRead, Resource: "resources", Action: "read", Description: "Read resource graph entities and their provenance", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionGraphRead, Resource: "graph", Action: "read", Description: "Read a relationship only when both endpoints are visible", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionLogsRead, Resource: "logs", Action: "read", Description: "Read node log excerpts inside the granted scope", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator}},
	{Permission: PermissionMCPRead, Resource: "mcp", Action: "read", Description: "Use the read-only MCP tools and resources", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionSkillsRead, Resource: "skills", Action: "read", Description: "Read and invoke instance-level Skill guidance within the caller's permissions", Presets: []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}},
	{Permission: PermissionSkillsManage, Resource: "skills", Action: "manage", Description: "Install, update, pin and uninstall instance-level Skills", Presets: []Role{RoleOwner, RoleAdmin}},
	{Permission: PermissionDockerContainerWrite, Resource: "docker.container", Action: "write", Description: "Start, stop or restart a container", Presets: []Role{RoleOwner, RoleAdmin}, HostWrite: true},
	{Permission: PermissionComposeServiceWrite, Resource: "compose.service", Action: "write", Description: "Start, stop or restart a Compose service", Presets: []Role{RoleOwner, RoleAdmin}, HostWrite: true},
	{Permission: PermissionSystemdUnitWrite, Resource: "systemd.unit", Action: "write", Description: "Change the lifecycle or enablement of a systemd unit", Presets: []Role{RoleOwner, RoleAdmin}, HostWrite: true},
	{Permission: PermissionSystemdDaemonReload, Resource: "systemd.daemon", Action: "reload", Description: "Reload the systemd manager configuration", Presets: []Role{RoleOwner, RoleAdmin}, HostWrite: true},
	{Permission: PermissionSystemdDropinWrite, Resource: "systemd.dropin", Action: "write", Description: "Apply an approved systemd drop-in", Presets: []Role{RoleOwner, RoleAdmin}, HostWrite: true},
	{Permission: PermissionPackageUpgrade, Resource: "package", Action: "upgrade", Description: "Upgrade an approved package batch", Presets: []Role{RoleOwner, RoleAdmin}, HostWrite: true},
}

// catalogueByPermission is the validated lookup built once at init.
var catalogueByPermission = buildCatalogueLookup()

func buildCatalogueLookup() map[Permission]PermissionDefinition {
	lookup := make(map[Permission]PermissionDefinition, len(PermissionCatalogue))
	for _, definition := range PermissionCatalogue {
		if definition.Permission == "" {
			panic("rbac: permission catalogue contains an empty permission")
		}
		if _, exists := lookup[definition.Permission]; exists {
			panic(fmt.Sprintf("rbac: duplicate permission %q", definition.Permission))
		}
		if definition.Resource == "" || definition.Action == "" {
			panic(fmt.Sprintf("rbac: permission %q has no resource or action", definition.Permission))
		}
		lookup[definition.Permission] = definition
	}
	return lookup
}

// permissionsByRole is the baseline preset matrix derived from the catalogue.
var permissionsByRole = buildRolePermissions()

func buildRolePermissions() map[Role][]Permission {
	roles := []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer}
	matrix := make(map[Role][]Permission, len(roles))
	for _, role := range roles {
		matrix[role] = []Permission{}
	}
	for _, definition := range PermissionCatalogue {
		for _, role := range definition.Presets {
			if _, known := matrix[role]; !known {
				panic(fmt.Sprintf("rbac: permission %q grants unknown role %q", definition.Permission, role))
			}
			matrix[role] = append(matrix[role], definition.Permission)
		}
	}
	for role := range matrix {
		sort.Slice(matrix[role], func(i, j int) bool { return matrix[role][i] < matrix[role][j] })
	}
	return matrix
}

// IsKnownPermission reports whether the value is declared in the catalogue.
func IsKnownPermission(permission Permission) bool {
	_, ok := catalogueByPermission[permission]
	return ok
}

// PermissionsForRole returns a copy of the role's permissions, so a caller cannot mutate the
// matrix by appending to the returned slice.
func PermissionsForRole(role Role) []Permission {
	permissions, ok := permissionsByRole[role]
	if !ok {
		return nil
	}
	return append([]Permission(nil), permissions...)
}

// RoleAllows reports whether the preset role grants the permission.
func RoleAllows(role Role, permission Permission) bool {
	for _, candidate := range permissionsByRole[role] {
		if candidate == permission {
			return true
		}
	}
	return false
}

// IsKnownRole reports whether the value is a declared preset role.
func IsKnownRole(role Role) bool {
	_, ok := permissionsByRole[role]
	return ok
}

// PermissionSet is an unsorted membership set used while grants are combined.
type PermissionSet map[Permission]struct{}

// NewPermissionSet builds a set from the supplied permissions.
func NewPermissionSet(permissions ...Permission) PermissionSet {
	set := make(PermissionSet, len(permissions))
	for _, permission := range permissions {
		if permission != "" {
			set[permission] = struct{}{}
		}
	}
	return set
}

// Add inserts one permission.
func (s PermissionSet) Add(permission Permission) {
	if permission != "" {
		s[permission] = struct{}{}
	}
}

// Has reports membership.
func (s PermissionSet) Has(permission Permission) bool {
	_, ok := s[permission]
	return ok
}

// Sorted returns the set as a deterministic slice.
func (s PermissionSet) Sorted() []Permission {
	out := make([]Permission, 0, len(s))
	for permission := range s {
		out = append(out, permission)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// HasPermission reports whether the slice contains the permission.
func HasPermission(permissions []Permission, permission Permission) bool {
	for _, candidate := range permissions {
		if candidate == permission {
			return true
		}
	}
	return false
}

// UnionPermissions returns the union of the supplied permission sets, sorted.
func UnionPermissions(groups ...[]Permission) []Permission {
	set := NewPermissionSet()
	for _, group := range groups {
		for _, permission := range group {
			set.Add(permission)
		}
	}
	return set.Sorted()
}

// IntersectPermissions returns the intersection of two permission sets, sorted.
func IntersectPermissions(left, right []Permission) []Permission {
	rightSet := NewPermissionSet(right...)
	result := NewPermissionSet()
	for _, permission := range left {
		if rightSet.Has(permission) {
			result.Add(permission)
		}
	}
	return result.Sorted()
}

// PermissionsSubset reports whether every permission in subset is present in superset. It is the
// no-escalation rule for custom roles and Agent grants.
func PermissionsSubset(subset, superset []Permission) bool {
	allowed := NewPermissionSet(superset...)
	for _, permission := range subset {
		if !allowed.Has(permission) {
			return false
		}
	}
	return true
}

// EffectivePermissions combines the preset role with any custom-role permissions.
//
// The result is a union, not a deny: a role grant is never silently narrowed because another
// source is absent. Resource scope is applied separately by the caller.
func EffectivePermissions(role Role, custom []Permission) []Permission {
	return UnionPermissions(PermissionsForRole(role), custom)
}

// PermissionMatrixMarkdown renders the catalogue as the table embedded in docs/RBAC.md.
//
// The documentation test compares this output byte-for-byte with the table between the
// PERMISSION MATRIX markers, so a permission or preset change cannot leave the docs stale.
func PermissionMatrixMarkdown() string {
	var builder strings.Builder
	builder.WriteString("| Permission | Owner | Admin | Operator | Viewer |\n")
	builder.WriteString("|---|---|---|---|---|\n")
	for _, definition := range PermissionCatalogue {
		builder.WriteString("| `")
		builder.WriteString(string(definition.Permission))
		builder.WriteString("` | ")
		for index, role := range []Role{RoleOwner, RoleAdmin, RoleOperator, RoleViewer} {
			if index > 0 {
				builder.WriteString(" | ")
			}
			if RoleAllows(role, definition.Permission) {
				builder.WriteString("yes")
			} else {
				builder.WriteString("no")
			}
		}
		builder.WriteString(" |\n")
	}
	return builder.String()
}

// CustomRoleID is the stable identity of a custom role.
type CustomRoleID = string

// CustomRole is a user-defined permission set. Resource scope is deliberately absent: scope is
// carried by the account or Agent assignment, so the same custom role can be granted in several
// scopes without duplicating the permission list.
type CustomRole struct {
	ID          CustomRoleID
	Name        string
	Description string
	Permissions []Permission
	CreatedAt   Timestamp
	UpdatedAt   Timestamp
	CreatedBy   UserID
	ArchivedAt  *Timestamp
}

// ValidateCustomRole rejects a role that cannot be enforced safely.
func ValidateCustomRole(role CustomRole) error {
	if role.ID == "" {
		return errors.New("custom role id is required")
	}
	if err := ValidateRoleName(role.Name); err != nil {
		return err
	}
	if len(role.Permissions) == 0 {
		return errors.New("a custom role must declare at least one permission")
	}
	if len(role.Permissions) > len(PermissionCatalogue) {
		return errors.New("a custom role declares more permissions than the catalogue")
	}
	seen := NewPermissionSet()
	for _, permission := range role.Permissions {
		if !IsKnownPermission(permission) {
			return fmt.Errorf("unknown permission %q", permission)
		}
		if seen.Has(permission) {
			return fmt.Errorf("duplicate permission %q", permission)
		}
		seen.Add(permission)
	}
	return nil
}

// ValidateRoleName applies the custom-role name rule: lowercase, stable and never one of the
// preset role names that are persisted in user_roles.
func ValidateRoleName(name string) error {
	if name == "" {
		return errors.New("role name is required")
	}
	if strings.TrimSpace(name) != name {
		return errors.New("role name must not start or end with whitespace")
	}
	if n := len(name); n < 2 || n > 64 {
		return fmt.Errorf("role name must be 2-64 characters, got %d", n)
	}
	if IsKnownRole(Role(name)) {
		return fmt.Errorf("role name %q is reserved for a preset role", name)
	}
	for index, char := range name {
		ok := (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' || char == '_'
		if !ok {
			return fmt.Errorf("role name contains an unsupported character at position %d", index)
		}
	}
	first := name[0]
	if (first < 'a' || first > 'z') && (first < '0' || first > '9') {
		return errors.New("role name must start with a lowercase letter or digit")
	}
	return nil
}

// HasInstanceScope reports whether any grant covers the whole instance.
func HasInstanceScope(scopes []ResourceScope) bool {
	for _, scope := range scopes {
		if scope.Type == contract.ScopeTypeInstance {
			return true
		}
	}
	return false
}

// NodeScopeGrant is the node-readable projection of a resource-scope list.
//
// It is what a list query needs: either the caller is instance-wide, or it names concrete nodes
// and node groups. A resource scope grants no node visibility by itself; #40 keeps the
// node-to-resource mapping and resolves it before calling a node listing.
type NodeScopeGrant struct {
	Unrestricted bool
	NodeIDs      []NodeID
	GroupIDs     []NodeGroupID
}

// NodeScopeProjects scopes into the node allowlist used by list queries and per-object checks.
// The output is deterministic and de-duplicated.
func NodeScopeProjects(scopes []ResourceScope) NodeScopeGrant {
	if HasInstanceScope(scopes) {
		return NodeScopeGrant{Unrestricted: true}
	}
	nodes := make(map[NodeID]struct{})
	groups := make(map[NodeGroupID]struct{})
	for _, scope := range scopes {
		switch scope.Type {
		case contract.ScopeTypeNode:
			if scope.ID != "" {
				nodes[scope.ID] = struct{}{}
			}
		case contract.ScopeTypeNodeGroup:
			if scope.ID != "" {
				groups[scope.ID] = struct{}{}
			}
		default:
			// Instance is handled above. A resource or unknown scope does not identify a node.
		}
	}
	grant := NodeScopeGrant{
		NodeIDs:  make([]NodeID, 0, len(nodes)),
		GroupIDs: make([]NodeGroupID, 0, len(groups)),
	}
	for nodeID := range nodes {
		grant.NodeIDs = append(grant.NodeIDs, nodeID)
	}
	for groupID := range groups {
		grant.GroupIDs = append(grant.GroupIDs, groupID)
	}
	sort.Slice(grant.NodeIDs, func(i, j int) bool { return grant.NodeIDs[i] < grant.NodeIDs[j] })
	sort.Slice(grant.GroupIDs, func(i, j int) bool { return grant.GroupIDs[i] < grant.GroupIDs[j] })
	return grant
}

// AllowsNode reports whether the grant covers a node whose direct group is groupID.
func (g NodeScopeGrant) AllowsNode(nodeID NodeID, groupID *NodeGroupID) bool {
	if g.Unrestricted {
		return true
	}
	for _, allowed := range g.NodeIDs {
		if allowed == nodeID {
			return true
		}
	}
	if groupID != nil {
		for _, allowed := range g.GroupIDs {
			if allowed == *groupID {
				return true
			}
		}
	}
	return false
}

// Empty reports whether the grant can see no node at all.
func (g NodeScopeGrant) Empty() bool {
	return !g.Unrestricted && len(g.NodeIDs) == 0 && len(g.GroupIDs) == 0
}

// ScopeCoversNode reports whether the resource scopes cover one node. groupID is the node's
// direct group as stored on the node; nested-group expansion is performed by the authentication
// service before this check, so a parent-group grant is represented by every descendant group.
func ScopeCoversNode(scopes []ResourceScope, nodeID NodeID, groupID *NodeGroupID) bool {
	return NodeScopeProjects(scopes).AllowsNode(nodeID, groupID)
}

// IntersectScopes returns the scopes allowed by both the granted set and the ceiling.
//
// An instance ceiling does not widen a narrow grant; a narrow ceiling always narrows an instance
// grant. An empty input yields no scope, which is the fail-closed answer.
func IntersectScopes(granted, ceiling []ResourceScope) []ResourceScope {
	if len(granted) == 0 || len(ceiling) == 0 {
		return nil
	}
	ceilingInstance := HasInstanceScope(ceiling)
	grantedInstance := HasInstanceScope(granted)
	switch {
	case ceilingInstance && grantedInstance:
		return []ResourceScope{InstanceScope()}
	case ceilingInstance:
		return append([]ResourceScope(nil), granted...)
	case grantedInstance:
		return append([]ResourceScope(nil), ceiling...)
	}
	allowed := make([]ResourceScope, 0, len(granted))
	seen := make(map[ResourceScope]struct{}, len(granted))
	for _, candidate := range granted {
		for _, ceilingScope := range ceiling {
			if candidate.Type == ceilingScope.Type && candidate.ID == ceilingScope.ID {
				if _, exists := seen[candidate]; !exists {
					seen[candidate] = struct{}{}
					allowed = append(allowed, candidate)
				}
				break
			}
		}
	}
	sort.Slice(allowed, func(i, j int) bool {
		if allowed[i].Type != allowed[j].Type {
			return allowed[i].Type < allowed[j].Type
		}
		return allowed[i].ID < allowed[j].ID
	})
	return allowed
}

// AgentCapabilityPermissions maps an Agent capability family to the human permissions it can
// exercise. The Agent ceiling intersects this set with the owning user's permissions, so a
// capability never becomes a permission the owner does not hold.
func AgentCapabilityPermissions(kind AgentCapabilityKind) []Permission {
	switch kind {
	case contract.AgentCapabilityKindInventory:
		return []Permission{PermissionFleetRead, PermissionMCPRead, PermissionNodesRead, PermissionResourcesRead}
	case contract.AgentCapabilityKindMetrics:
		return []Permission{PermissionMCPRead, PermissionTelemetryRead, PermissionNodesMetricsRead}
	case contract.AgentCapabilityKindEvents:
		return []Permission{PermissionEventsRead, PermissionMCPRead}
	case contract.AgentCapabilityKindConfigSnapshot:
		return []Permission{PermissionMCPRead, PermissionPoliciesRead}
	case contract.AgentCapabilityKindLogQuery, contract.AgentCapabilityKindLogStream:
		return []Permission{PermissionLogsRead, PermissionMCPRead}
	case contract.AgentCapabilityKindDockerDiscovery, contract.AgentCapabilityKindDockerLifecycle,
		contract.AgentCapabilityKindComposeDiscovery, contract.AgentCapabilityKindSystemdDiscovery,
		contract.AgentCapabilityKindSystemdLifecycle, contract.AgentCapabilityKindPackageDiscovery,
		contract.AgentCapabilityKindPackageUpgrade, contract.AgentCapabilityKindBackupOrchestration:
		return []Permission{PermissionResourcesRead}
	default:
		return nil
	}
}

// AgentEffectivePermissions derives enrollment and pre-snapshot permissions.
// Neither a capability nor a residual grant row without a snapshot marker can
// establish host write authority. Explicit snapshots use IntersectPermissions.
func AgentEffectivePermissions(owner, granted []Permission, capabilities []AgentCapabilityKind) []Permission {
	candidate := NewPermissionSet(granted...)
	for _, kind := range capabilities {
		for _, permission := range AgentCapabilityPermissions(kind) {
			candidate.Add(permission)
		}
	}
	for permission := range candidate {
		if IsHostWritePermission(permission) {
			delete(candidate, permission)
		}
	}
	return IntersectPermissions(candidate.Sorted(), owner)
}

// AgentEffectiveScopes narrows the Agent's granted scopes by the owning user's current scopes.
func AgentEffectiveScopes(granted, owner []ResourceScope) []ResourceScope {
	return IntersectScopes(granted, owner)
}
