package mcp

import (
	"context"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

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
	switch target.Action {
	case ActionListNodes:
		if actor.NodeScope().Empty() {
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
		if !domain.ScopeCoversNode(actor.Scopes, *target.NodeID, target.NodeGroupID) {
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
	case ActionReadTask, ActionOperateTask:
		// The task engine owns the per-task decision: it knows the task targets and applies
		// the Agent lease rule. This layer answers the catalogue question and rejects a caller
		// that holds no resource scope at all; a concrete task is authorized again by
		// app.TaskService on every call.
		if target.TaskID == nil && actor.NodeScope().Empty() {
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
	case ActionPlanOperation, ActionRestartService, ActionRestartContainer:
		return domain.PermissionPlansCreate, true
	case ActionExecuteOperation:
		return domain.PermissionTasksOperate, true
	case ActionReadTask:
		return domain.PermissionTasksRead, true
	case ActionOperateTask:
		return domain.PermissionTasksOperate, true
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
