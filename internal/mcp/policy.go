package mcp

import (
	"context"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// MetricGroupAccess checks current direct membership for group-scoped reads.
// It does not return node metadata or require general inventory access.
type MetricGroupAccess interface {
	MetricGroupAllows(context.Context, app.Actor, domain.NodeID) (bool, error)
}

// PermissionAuthorizer is the production authorization port for the read-only MCP surface.
//
// It makes the same decision a REST route makes: the actor must hold the mapped permission and
// the target must be inside the actor's resolved resource scope. The MCP server calls it before
// touching the application service, and the application service authorizes again, so hiding a
// tool from the catalogue is never mistaken for authorization.
//
// Agent actors arrive with their effective permission set already intersected with the owning
// user's ceiling by the Agent authenticator. An Agent whose owner was disabled or whose grant was
// reduced therefore fails here on the next call with no cache to clear.
type PermissionAuthorizer struct {
	// Denials records a redacted audit event for a refusal. Nil is allowed in tests and in an
	// adapter that records at a different layer; a non-nil error is returned as an internal
	// failure rather than silently allowing the call.
	Denials app.DenialRecorder
	// MetricGroups is optional. Without it unresolved group grants deny access.
	MetricGroups MetricGroupAccess
}

var _ Authorizer = (*PermissionAuthorizer)(nil)

// Authorize implements Authorizer.
func (a *PermissionAuthorizer) Authorize(ctx context.Context, actor app.Actor, target Target) (Decision, error) {
	permission, known := permissionForAction(target.Action)
	if !known {
		return a.refuse(ctx, actor, target, "unknown_action")
	}
	if actor.Principal.Kind != contract.PrincipalKindUser && actor.Principal.Kind != contract.PrincipalKindAgent {
		return a.refuse(ctx, actor, target, "principal_not_authorized")
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent && actor.OwningUserID == nil {
		return a.refuse(ctx, actor, target, "agent_owner_missing")
	}
	if !actor.Can(domain.PermissionMCPRead) {
		return a.refuse(ctx, actor, target, "mcp_read_not_granted")
	}
	if !actor.Can(permission) {
		return a.refuse(ctx, actor, target, "permission_not_granted")
	}
	if target.Action == ActionListRelationships && !actor.Can(domain.PermissionResourcesRead) {
		// The graph service requires both graph.read and resources.read: an edge is only
		// visible when the caller may read its endpoints. Asking here keeps the catalogue
		// and the service from disagreeing about who can list relationships.
		return a.refuse(ctx, actor, target, "permission_not_granted")
	}
	switch target.Action {
	case ActionListNodes, ActionListResources, ActionListRelationships, ActionListDrifts, ActionQueryLogs:
		if target.NodeID == nil {
			// The catalogue question: may this caller see the tool or the template at all?
			// A concrete call carries the node id and is checked again below.
			if actor.NodeScope().Empty() {
				return a.refuse(ctx, actor, target, "scope_not_granted")
			}
			return Decision{Allowed: true}, nil
		}
		if !domain.ScopeCoversNode(actor.Scopes, *target.NodeID, target.NodeGroupID) {
			return a.refuse(ctx, actor, target, "scope_not_granted")
		}
	case ActionReadNode, ActionReadNodeMetrics:
		if target.NodeID == nil {
			// A nil target is the catalogue question: may this caller see the tool or the
			// node template at all? It is not a read grant. A caller with no node scope
			// sees nothing, and every concrete call carries the node id and is checked
			// again below and by the application service.
			if actor.NodeScope().Empty() {
				return a.refuse(ctx, actor, target, "scope_not_granted")
			}
			return Decision{Allowed: true}, nil
		}
		if target.Action == ActionReadNodeMetrics {
			// Direct calls carry only the node ID. Never use an asserted
			// group as proof of membership or let a stale group survive a move.
			if actor.Principal.ID == "" || *target.NodeID == "" ||
				(actor.Principal.IsAgent() && (actor.OwningUserID == nil || *actor.OwningUserID == "")) {
				return a.refuse(ctx, actor, target, "principal_not_authorized")
			}
			scope := actor.NodeScope()
			if scope.AllowsNode(*target.NodeID, nil) {
				break
			}
			if len(scope.GroupIDs) > 0 && a.MetricGroups != nil {
				allowed, err := a.MetricGroups.MetricGroupAllows(ctx, actor, *target.NodeID)
				if err != nil {
					return a.refuse(ctx, actor, target, "scope_lookup_failed")
				}
				if allowed {
					break
				}
			}
			return a.refuse(ctx, actor, target, "scope_not_granted")
		}
		if !domain.ScopeCoversNode(actor.Scopes, *target.NodeID, target.NodeGroupID) {
			return a.refuse(ctx, actor, target, "scope_not_granted")
		}
	case ActionListTasks, ActionReadTask, ActionOperateTask, ActionReadPlan:
		// The task and plan engines own the per-object decision: they know the targets and
		// apply the Agent lease rule. This layer answers the catalogue question and rejects
		// a caller that holds no resource scope at all; a concrete object is authorized
		// again by the application service on every call.
		if target.TaskID == nil && target.NodeID == nil && actor.NodeScope().Empty() {
			return a.refuse(ctx, actor, target, "scope_not_granted")
		}
	case ActionPlanOperation, ActionRestartService, ActionRestartContainer, ActionExecuteOperation:
		if target.NodeID == nil {
			if actor.NodeScope().Empty() {
				return a.refuse(ctx, actor, target, "scope_not_granted")
			}
			return Decision{Allowed: true}, nil
		}
		if !domain.ScopeCoversNode(actor.Scopes, *target.NodeID, target.NodeGroupID) {
			return a.refuse(ctx, actor, target, "scope_not_granted")
		}
	case ActionListPolicies, ActionReadPolicy:
		// Collection policy is instance configuration. The policy service requires the
		// management permission and the instance-wide scope for both reads; this layer asks
		// for the permission, so a deployment that later narrows policy reads has one place
		// to change.
	case ActionListSkills, ActionInvokeSkill,
		ActionCreateExportPreauthorization, ActionListExportPreauthorizations,
		ActionRevokeExportPreauthorization, ActionStartEvidenceExport, ActionReadEvidenceExport,
		ActionCancelEvidenceExport, ActionDownloadEvidenceExport:
		// Skill guidance is instance-level and export is fleet-scoped. The services re-check
		// declared permissions, the Agent capability ceiling, preauthorizations and every
		// concrete Resource on each call; this layer only refuses a caller with no scope at all.
		if !actor.HasInstanceScope() && actor.NodeScope().Empty() {
			return a.refuse(ctx, actor, target, "scope_not_granted")
		}
	default:
		return a.refuse(ctx, actor, target, "unknown_action")
	}
	return Decision{Allowed: true}, nil
}

// permissionForAction maps one MCP action to the single permission it requires.
func permissionForAction(action Action) (domain.Permission, bool) {
	switch action {
	case ActionListNodes, ActionReadNode:
		return domain.PermissionNodesRead, true
	case ActionReadNodeMetrics:
		return domain.PermissionNodesMetricsRead, true
	case ActionListTasks, ActionReadTask:
		return domain.PermissionTasksRead, true
	case ActionOperateTask, ActionExecuteOperation:
		return domain.PermissionTasksOperate, true
	case ActionPlanOperation, ActionRestartService, ActionRestartContainer:
		return domain.PermissionPlansCreate, true
	case ActionReadPlan:
		return domain.PermissionPlansRead, true
	case ActionListResources:
		return domain.PermissionResourcesRead, true
	case ActionListRelationships:
		return domain.PermissionGraphRead, true
	case ActionListPolicies, ActionReadPolicy:
		// The policy service's read methods require the management permission and the
		// instance-wide scope, so the catalogue asks for the same permission. Advertising a
		// policies.read tool that the service then refuses would make the catalogue lie.
		return domain.PermissionPoliciesManage, true
	case ActionListDrifts:
		return domain.PermissionResourcesRead, true
	case ActionQueryLogs:
		return domain.PermissionLogsRead, true
	case ActionListSkills, ActionInvokeSkill:
		return domain.PermissionSkillsRead, true
	case ActionCreateExportPreauthorization, ActionListExportPreauthorizations,
		ActionRevokeExportPreauthorization, ActionStartEvidenceExport, ActionReadEvidenceExport,
		ActionCancelEvidenceExport, ActionDownloadEvidenceExport:
		return domain.PermissionEvidenceExport, true
	default:
		return "", false
	}
}

// refuse returns a denial and, when configured, records it.
func (a *PermissionAuthorizer) refuse(ctx context.Context, actor app.Actor, target Target, reason string) (Decision, error) {
	if a.Denials != nil {
		scopes := make([]domain.ResourceScope, 0, 3)
		if target.NodeID != nil {
			scopes = append(scopes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: *target.NodeID})
		}
		if target.NodeGroupID != nil {
			scopes = append(scopes, domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: *target.NodeGroupID})
		}
		if target.ResourceID != nil {
			scopes = append(scopes, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: *target.ResourceID})
		}
		if err := a.Denials.RecordDenial(ctx, actor, scopes, reason); err != nil {
			return Decision{Allowed: false, Reason: reason}, err
		}
	}
	return deny(reason), nil
}
