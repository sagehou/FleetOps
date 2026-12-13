package mcpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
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
	nodeScoped := humanActor(domain.RoleViewer, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: ownNode})
	viewerInstance := humanActor(domain.RoleViewer, domain.InstanceScope())
	groupScoped := humanActor(domain.RoleViewer, domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: "group-1"})
	roleOnly := humanActor(domain.RoleViewer)
	agent := agentActor(ownNode)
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
		{name: "owner reads metrics", actor: instanceScoped, target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &ownNode}, want: true},
		{name: "viewer without metrics permission is denied", actor: viewerInstance, target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &ownNode}, want: false},
		{name: "agent has no metrics permission", actor: agent, target: mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &ownNode}, want: false},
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

// viewerNodes is a NodeService stand-in with two active nodes.
type viewerNodes struct {
	app.NodeService
	nodes []domain.Node
}

// ListNodes returns both nodes; the application service normally applies the actor scope.
func (n viewerNodes) ListNodes(context.Context, app.Actor, app.NodeFilter, app.PageRequest) (app.ListResult[domain.Node], error) {
	return app.ListResult[domain.Node]{Items: n.nodes}, nil
}

// GetNode returns one stored node.
func (n viewerNodes) GetNode(_ context.Context, _ app.Actor, id domain.NodeID) (domain.Node, error) {
	for _, node := range n.nodes {
		if node.ID == id {
			return node, nil
		}
	}
	return domain.Node{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
}

// viewerSessions authenticates one viewer scoped to node-a only.
type viewerSessions struct{}

// Authenticate returns the viewer's account for every token.
func (viewerSessions) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return app.AuthContext{User: domain.User{
		ID:       domain.UserID("viewer-1"),
		Username: "viewer",
		Role:     domain.RoleViewer,
		Scopes:   []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-a"}},
	}}, nil
}

// mcpPost sends one MCP request with the viewer's session cookie.
func mcpPost(t *testing.T, server *httptest.Server, body string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: "viewer-session"})
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	payload, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	var envelope map[string]any
	if err := json.Unmarshal(payload, &envelope); err != nil {
		t.Fatalf("decode response %q: %v", payload, err)
	}
	return response.StatusCode, envelope
}

// TestViewerWithoutMetricsPermissionIsDenied proves metrics are a separate authorization
// action: a viewer may see a node it is scoped to but cannot call the metrics tool, and a
// node outside its scope is refused by resources/read as well.
func TestViewerWithoutMetricsPermissionIsDenied(t *testing.T) {
	t.Parallel()

	nodeA, err := domain.HydrateNode("node-a", contract.NodeStatusActive, "Node A")
	if err != nil {
		t.Fatalf("hydrate node-a: %v", err)
	}
	nodeB, err := domain.HydrateNode("node-b", contract.NodeStatusActive, "Node B")
	if err != nil {
		t.Fatalf("hydrate node-b: %v", err)
	}
	handler, err := New(Config{
		Nodes:    viewerNodes{nodes: []domain.Node{*nodeA, *nodeB}},
		Sessions: viewerSessions{},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()

	status, envelope := mcpPost(t, server, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, map[string]string{
		"Mcp-Method":           "tools/list",
		"MCP-Protocol-Version": "2026-07-28",
	})
	if status != http.StatusOK {
		t.Fatalf("tools/list status = %d (%+v)", status, envelope)
	}
	result, _ := envelope["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("viewer catalogue has %d tools, want 2", len(tools))
	}
	for _, entry := range tools {
		tool, _ := entry.(map[string]any)
		if tool["name"] == "fleetops_get_node_metrics" {
			t.Fatal("the metrics tool leaked into a viewer's catalogue")
		}
	}

	status, envelope = mcpPost(t, server, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"fleetops_get_node_metrics","arguments":{"node_id":"node-a"}}}`, map[string]string{
		"Mcp-Method":           "tools/call",
		"Mcp-Name":             "fleetops_get_node_metrics",
		"MCP-Protocol-Version": "2026-07-28",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("metrics tools/call status = %d, want 400", status)
	}
	rpcError, _ := envelope["error"].(map[string]any)
	if rpcError["code"] != float64(-32602) {
		t.Errorf("metrics tools/call error = %v, want -32602", rpcError["code"])
	}

	status, envelope = mcpPost(t, server, `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"fleetops://nodes/node-b"}}`, map[string]string{
		"Mcp-Method":           "resources/read",
		"Mcp-Name":             "fleetops://nodes/node-b",
		"MCP-Protocol-Version": "2026-07-28",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("out-of-scope resources/read status = %d, want 400", status)
	}
	rpcError, _ = envelope["error"].(map[string]any)
	if rpcError["code"] != float64(-32602) {
		t.Errorf("out-of-scope resources/read error = %v, want -32602", rpcError["code"])
	}

	status, envelope = mcpPost(t, server, `{"jsonrpc":"2.0","id":4,"method":"resources/read","params":{"uri":"fleetops://nodes/node-a"}}`, map[string]string{
		"Mcp-Method":           "resources/read",
		"Mcp-Name":             "fleetops://nodes/node-a",
		"MCP-Protocol-Version": "2026-07-28",
	})
	if status != http.StatusOK {
		t.Fatalf("in-scope resources/read status = %d (%+v)", status, envelope)
	}
}
