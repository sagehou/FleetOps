package mcp_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

type matrixMetricGroups map[domain.NodeID]domain.NodeGroupID

func (groups matrixMetricGroups) MetricGroupAllows(_ context.Context, actor app.Actor, nodeID domain.NodeID) (bool, error) {
	groupID, found := groups[nodeID]
	return found && actor.NodeScope().AllowsNode(nodeID, &groupID), nil
}

// TestMCPPermissionAuthorizerEnforcesMatrix covers the production MCP authorizer: a permission
// alone is not enough, the target must also be inside the resolved scope.
func TestMCPPermissionAuthorizerEnforcesMatrix(t *testing.T) {
	t.Parallel()

	nodeID := "node-a"
	otherNodeID := "node-b"
	groupID := domain.NodeGroupID("group-a")
	viewer := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-viewer"},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
	}
	unscopedViewer := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-unscoped"},
		Role:      domain.RoleViewer,
	}
	operator := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-operator"},
		Role:      domain.RoleOperator,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: groupID}},
	}
	groupNode := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-group"},
		Role:      domain.RoleViewer,
		Scopes:    []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: groupID}},
	}
	agentOfViewer := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID:   ptrTo(domain.UserID("user-viewer")),
		Permissions:    []domain.Permission{domain.PermissionMCPRead, domain.PermissionNodesRead},
		Capabilities:   []domain.AgentCapabilityKind{contract.AgentCapabilityKindInventory},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
	}
	agentWithoutOwner := app.Actor{
		Principal:      domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-2"},
		Permissions:    []domain.Permission{domain.PermissionMCPRead, domain.PermissionNodesRead},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
	}
	authorizer := &mcp.PermissionAuthorizer{MetricGroups: matrixMetricGroups{nodeID: groupID}}
	cases := []struct {
		name   string
		actor  app.Actor
		target mcp.Target
		allow  bool
		reason string
	}{
		{
			name:   "viewer lists visible nodes",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionListNodes},
			allow:  true,
		},
		{
			name:   "viewer reads visible node",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &nodeID},
			allow:  true,
		},
		{
			name:   "viewer can advertise the node template",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionReadNode},
			allow:  true,
		},
		{
			name:   "viewer without metrics permission hides the metrics tool",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionReadNodeMetrics},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "unscoped viewer sees no node template",
			actor:  unscopedViewer,
			target: mcp.Target{Action: mcp.ActionReadNode},
			allow:  false,
			reason: "scope_not_granted",
		},
		{
			name:   "viewer cannot read another node",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &otherNodeID},
			allow:  false,
			reason: "scope_not_granted",
		},
		{
			name:   "viewer cannot read metrics",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &nodeID},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "operator reads metrics",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &nodeID},
			allow:  true,
		},
		{
			name:   "current membership confirms the supplied group",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &nodeID, NodeGroupID: &groupID},
			allow:  true,
		},
		{
			name:   "asserted group cannot grant another node",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &otherNodeID, NodeGroupID: &groupID},
			allow:  false,
			reason: "scope_not_granted",
		},
		{
			name:   "group scope covers its node",
			actor:  groupNode,
			target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &nodeID, NodeGroupID: &groupID},
			allow:  true,
		},
		{
			name:   "operator may plan a controlled operation on a covered node",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionPlanOperation, NodeID: &nodeID, NodeGroupID: &groupID},
			allow:  true,
		},
		{
			name:   "operator may execute an approved operation on a covered node",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionExecuteOperation, NodeID: &nodeID, NodeGroupID: &groupID},
			allow:  true,
		},
		{
			name:   "operator may plan a systemd restart",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionRestartService, NodeID: &nodeID, NodeGroupID: &groupID},
			allow:  true,
		},
		{
			name:   "viewer cannot plan a controlled operation",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionPlanOperation, NodeID: &nodeID},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "viewer cannot execute an approved operation",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionExecuteOperation, NodeID: &nodeID},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "an operation plan is scoped to the node",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionPlanOperation, NodeID: &otherNodeID},
			allow:  false,
			reason: "scope_not_granted",
		},
		{
			name:   "agent inherits owner read permission",
			actor:  agentOfViewer,
			target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &nodeID},
			allow:  true,
		},
		{
			name:   "agent cannot exceed owner metrics permission",
			actor:  agentOfViewer,
			target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &nodeID},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "viewer reads tasks inside the granted scope",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionReadTask, TaskID: ptrTo("task-1")},
			allow:  true,
		},
		{
			name:   "viewer cannot cancel tasks",
			actor:  viewer,
			target: mcp.Target{Action: mcp.ActionOperateTask, TaskID: ptrTo("task-1")},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "operator cancels tasks",
			actor:  operator,
			target: mcp.Target{Action: mcp.ActionOperateTask, TaskID: ptrTo("task-1")},
			allow:  true,
		},
		{
			name:   "unscoped viewer sees no task catalogue",
			actor:  unscopedViewer,
			target: mcp.Target{Action: mcp.ActionReadTask},
			allow:  false,
			reason: "scope_not_granted",
		},
		{
			name:   "agent without task permission is refused",
			actor:  agentOfViewer,
			target: mcp.Target{Action: mcp.ActionReadTask, TaskID: ptrTo("task-1")},
			allow:  false,
			reason: "permission_not_granted",
		},
		{
			name:   "agent without owning user is refused",
			actor:  agentWithoutOwner,
			target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &nodeID},
			allow:  false,
			reason: "agent_owner_missing",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			decision, err := authorizer.Authorize(context.Background(), testCase.actor, testCase.target)
			if err != nil {
				t.Fatalf("Authorize: %v", err)
			}
			if decision.Allowed != testCase.allow {
				t.Fatalf("allowed = %v, want %v (reason %q)", decision.Allowed, testCase.allow, decision.Reason)
			}
			if testCase.reason != "" && decision.Reason != testCase.reason {
				t.Errorf("reason = %q, want %q", decision.Reason, testCase.reason)
			}
		})
	}
}
