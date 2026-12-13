package mcpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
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

// denialRecord is one refusal captured from the production authorizer.
type denialRecord struct {
	target []domain.ResourceScope
	reason string
}

// denialRecorder captures authorizer refusals for a wiring assertion.
type denialRecorder struct {
	mu      sync.Mutex
	denials []denialRecord
}

// RecordDenial implements app.DenialRecorder.
func (r *denialRecorder) RecordDenial(_ context.Context, _ app.Actor, target []domain.ResourceScope, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.denials = append(r.denials, denialRecord{
		target: append([]domain.ResourceScope(nil), target...),
		reason: reason,
	})
	return nil
}

// countReason returns how many refusals carried the stable reason.
func (r *denialRecorder) countReason(reason string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, denial := range r.denials {
		if denial.reason == reason {
			count++
		}
	}
	return count
}

// hasTargetReason reports whether a refusal named the target scope and reason.
func (r *denialRecorder) hasTargetReason(scopeType domain.ScopeType, id, reason string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, denial := range r.denials {
		if denial.reason != reason {
			continue
		}
		for _, scope := range denial.target {
			if scope.Type == scopeType && scope.ID == id {
				return true
			}
		}
	}
	return false
}

// restrictedSessions authenticates one viewer with an explicit permission set.
type restrictedSessions struct{ permissions []domain.Permission }

// Authenticate implements the session port.
func (s restrictedSessions) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return app.AuthContext{User: domain.User{
		ID:          domain.UserID("restricted-1"),
		Username:    "restricted",
		Role:        domain.RoleViewer,
		Permissions: s.permissions,
		Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-a"}},
	}}, nil
}

// TestPermissionAuthorizerIsWired proves the product assembly constructs the RBAC
// authorizer, not a catalogue-only projection: a caller without mcp.read sees no tool, every
// concrete read is refused, and the refusal reaches the shared denial recorder.
func TestPermissionAuthorizerIsWired(t *testing.T) {
	t.Parallel()

	nodeA, err := domain.HydrateNode("node-a", contract.NodeStatusActive, "Node A")
	if err != nil {
		t.Fatalf("hydrate node-a: %v", err)
	}
	recorder := &denialRecorder{}
	handler, err := New(Config{
		Nodes:    viewerNodes{nodes: []domain.Node{*nodeA}},
		Sessions: restrictedSessions{permissions: []domain.Permission{domain.PermissionNodesRead}},
		Denials:  recorder,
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
	if tools, _ := result["tools"].([]any); len(tools) != 0 {
		t.Fatalf("a caller without mcp.read saw %d tools, want 0", len(tools))
	}

	status, envelope = mcpPost(t, server, `{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"fleetops://nodes/node-a"}}`, map[string]string{
		"Mcp-Method":           "resources/read",
		"Mcp-Name":             "fleetops://nodes/node-a",
		"MCP-Protocol-Version": "2026-07-28",
	})
	if status != http.StatusBadRequest {
		t.Fatalf("resources/read status = %d, want 400 (%+v)", status, envelope)
	}
	rpcError, _ := envelope["error"].(map[string]any)
	if rpcError["code"] != float64(-32602) {
		t.Errorf("resources/read error = %v, want -32602", rpcError["code"])
	}
	if count := recorder.countReason("mcp_read_not_granted"); count == 0 {
		t.Fatal("the missing mcp.read refusal did not reach the denial recorder")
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
	recorder := &denialRecorder{}
	handler, err := New(Config{
		Nodes:    viewerNodes{nodes: []domain.Node{*nodeA, *nodeB}},
		Sessions: viewerSessions{},
		Denials:  recorder,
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

	metricsDenials := recorder.countReason("permission_not_granted")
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
	if after := recorder.countReason("permission_not_granted"); after <= metricsDenials {
		t.Error("the metrics refusal did not reach the denial recorder")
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
	if !recorder.hasTargetReason(contract.ScopeTypeNode, "node-b", "scope_not_granted") {
		t.Error("the out-of-scope refusal did not name the target node in the denial recorder")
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

// taskViewStub satisfies the Task Engine requirement for an authorization test; the denial
// happens before this service is reached.
type taskViewStub struct{ app.TaskService }

// TestTaskMethodsRecordAuthzDenied proves the Tasks extension goes through the same RBAC
// authorizer and denial recorder as the node tools.
func TestTaskMethodsRecordAuthzDenied(t *testing.T) {
	t.Parallel()

	recorder := &denialRecorder{}
	handler, err := New(Config{
		Nodes:    unwiredNodes{},
		Tasks:    taskViewStub{},
		Sessions: restrictedSessions{permissions: []domain.Permission{domain.PermissionMCPRead}},
		Denials:  recorder,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()

	body := `{"jsonrpc":"2.0","id":1,"method":"tasks/get","params":{"taskId":"task-1","_meta":{"io.modelcontextprotocol/clientCapabilities":{"extensions":{"io.modelcontextprotocol/tasks":{}}}}}}`
	status, envelope := mcpPost(t, server, body, map[string]string{
		"Mcp-Method":           "tasks/get",
		"Mcp-Name":             "task-1",
		"MCP-Protocol-Version": "2026-07-28",
	})
	if status != http.StatusForbidden {
		t.Fatalf("tasks/get status = %d, want 403 (%+v)", status, envelope)
	}
	if reason := recorder.countReason("permission_not_granted"); reason == 0 {
		t.Fatal("the tasks refusal did not reach the denial recorder")
	}
}
