package mcpapi

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// unwiredNodes satisfies the NodeService interface for wiring tests that never read a node.
type unwiredNodes struct{ app.NodeService }

// unusedSessions satisfies the session authenticator for a wiring test.
type unusedSessions struct{}

// Authenticate implements the session port.
func (unusedSessions) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return app.AuthContext{}, errors.New("no session is used in this test")
}

// humanActor builds a human caller with the given scopes.
func humanActor(role domain.Role, scopes ...domain.ResourceScope) app.Actor {
	return app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"},
		Role:      role,
		Scopes:    scopes,
	}
}

// agentActor builds an Agent bound to one node.
func agentActor(nodeID string) app.Actor {
	owner := domain.UserID("user-1")
	return app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID: &owner,
		Scopes:       []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}},
	}
}

// TestAuthorizerProjection proves the baseline authorization projection allows visibility
// only where the actor's role and scopes justify it, and that every allow still defers the
// concrete node decision to the application service.
func TestAuthorizerProjection(t *testing.T) {
	t.Parallel()

	ownNode := domain.NodeID("node-1")
	otherNode := domain.NodeID("node-2")
	instanceScoped := humanActor(domain.RoleOwner, domain.InstanceScope())
	nodeScoped := humanActor(domain.RoleViewer, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: string(ownNode)})
	groupScoped := humanActor(domain.RoleViewer, domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: "group-1"})
	roleOnly := humanActor(domain.RoleViewer)
	agent := agentActor(string(ownNode))
	authorizer := Authorizer{}

	cases := []struct {
		name   string
		actor  app.Actor
		target mcp.Target
		want   bool
	}{
		{name: "instance lists", actor: instanceScoped, target: mcp.Target{Action: mcp.ActionListNodes}, want: true},
		{name: "instance reads any node", actor: instanceScoped, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &otherNode}, want: true},
		{name: "instance sees the template", actor: instanceScoped, target: mcp.Target{Action: mcp.ActionReadNode}, want: true},
		{name: "node scope lists", actor: nodeScoped, target: mcp.Target{Action: mcp.ActionListNodes}, want: true},
		{name: "node scope reads its node", actor: nodeScoped, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &ownNode}, want: true},
		{name: "node scope cannot read another node", actor: nodeScoped, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &otherNode}, want: false},
		{name: "metrics use the same node scope", actor: nodeScoped, target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &otherNode}, want: false},
		{name: "group scope defers membership", actor: groupScoped, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &otherNode}, want: true},
		{name: "role without a scope cannot read a node", actor: roleOnly, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &ownNode}, want: false},
		{name: "role without a scope can list its empty fleet", actor: roleOnly, target: mcp.Target{Action: mcp.ActionListNodes}, want: true},
		{name: "agent reads its own node", actor: agent, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &ownNode}, want: true},
		{name: "agent cannot read another node", actor: agent, target: mcp.Target{Action: mcp.ActionReadNode, NodeID: &otherNode}, want: false},
		{name: "anonymous is denied", actor: app.Actor{}, target: mcp.Target{Action: mcp.ActionListNodes}, want: false},
		{name: "unknown action is denied", actor: instanceScoped, target: mcp.Target{Action: mcp.Action("nodes.delete")}, want: false},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			decision, err := authorizer.Authorize(context.Background(), testCase.actor, testCase.target)
			if err != nil {
				t.Fatalf("Authorize: %v", err)
			}
			if decision.Allowed != testCase.want {
				t.Errorf("allowed = %v, want %v (reason %q)", decision.Allowed, testCase.want, decision.Reason)
			}
			if !decision.Allowed && decision.Reason == "" {
				t.Error("a denial carries no stable reason code")
			}
		})
	}
}

// TestNewRequiresNodeService proves the assembly refuses a surface with no read path.
func TestNewRequiresNodeService(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{Sessions: unusedSessions{}}); err == nil {
		t.Fatal("New accepted a nil NodeService")
	}
}

// TestNewWiresTheTransport proves the assembly returns a mounted endpoint for a complete
// configuration.
func TestNewWiresTheTransport(t *testing.T) {
	t.Parallel()

	handler, err := New(Config{
		Nodes:    unwiredNodes{},
		Sessions: unusedSessions{},
		Info:     mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if handler == nil {
		t.Fatal("New returned no handler")
	}
}
