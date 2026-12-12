package mcp_test

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// These fixtures build the read-only surface around fakes so the protocol and
// authorization behaviour is testable without a database, a network or a clock.

// actorFor builds an authenticated actor for a principal kind and id.
//
// An Agent actor carries its owning user, because the permission ceiling of an Agent is
// defined by that user: the surface refuses an Agent actor without one, so a fixture that
// omitted it would be testing an actor the transport may never produce.
func actorFor(kind contract.PrincipalKind, id string) app.Actor {
	actor := app.Actor{
		Principal: domain.Principal{Kind: kind, ID: id},
		Transport: domain.TransportMCP,
		RequestID: domain.RequestID("req-" + id),
	}
	if kind == contract.PrincipalKindAgent {
		actor.OwningUserID = ptrTo(domain.UserID("user-owner-of-" + id))
	}
	return actor
}

// fakeAuthorizer answers from a fixed matrix and records every question it was asked.
//
// The recording matters as much as the answer: a test can assert that a denied call was
// never even attempted against the data layer, which is the difference between "filtered"
// and "authorized".
type fakeAuthorizer struct {
	// allowed maps an action to the node IDs it is granted for. A nil slice with the action
	// present means "instance-wide", matching how a principal is granted a whole class.
	allowed map[mcp.Action][]string
	// err forces every decision to fail, to test the fail-closed path.
	err error
	// calls records the actions asked for, in order.
	calls []mcp.Action
}

// Authorize implements mcp.Authorizer.
func (f *fakeAuthorizer) Authorize(_ context.Context, _ app.Actor, target mcp.Target) (mcp.Decision, error) {
	f.calls = append(f.calls, target.Action)
	if f.err != nil {
		return mcp.Decision{}, f.err
	}
	grants, ok := f.allowed[target.Action]
	if !ok {
		return mcp.Decision{Allowed: false, Reason: "no_grant"}, nil
	}
	if target.NodeID == nil {
		return mcp.Decision{Allowed: true}, nil
	}
	for _, granted := range grants {
		if granted == "*" || granted == string(*target.NodeID) {
			return mcp.Decision{Allowed: true}, nil
		}
	}
	return mcp.Decision{Allowed: false, Reason: "scope_not_granted"}, nil
}

// sawAction reports whether the authorizer was asked about an action.
func (f *fakeAuthorizer) sawAction(action mcp.Action) bool {
	for _, seen := range f.calls {
		if seen == action {
			return true
		}
	}
	return false
}

// fakeNodeService is an app.NodeService stand-in for the read path.
//
// It implements the whole interface so it can be assigned to app.Services.Nodes; every
// mutating method fails the test if it is ever called, which proves the read-only surface
// never reaches a write path.
type fakeNodeService struct {
	t     *testing.T
	nodes []domain.Node
	// denied makes GetNode report a permission failure, to test the service-level denial.
	denied map[domain.NodeID]bool
	// readCalls counts GetNode calls so a test can prove a denied call never read.
	readCalls []domain.NodeID
	listCalls int
}

func newFakeNodeService(t *testing.T, nodes ...domain.Node) *fakeNodeService {
	t.Helper()
	return &fakeNodeService{t: t, nodes: nodes, denied: map[domain.NodeID]bool{}}
}

// ListNodes returns the stored nodes, applying only the documented filters.
func (f *fakeNodeService) ListNodes(_ context.Context, _ app.Actor, filter app.NodeFilter, page app.PageRequest) (app.ListResult[domain.Node], error) {
	f.listCalls++
	limit := page.Limit
	if limit <= 0 {
		limit = len(f.nodes)
	}
	matched := make([]domain.Node, 0, len(f.nodes))
	for _, node := range f.nodes {
		if !matchesStatus(node, filter.Statuses) {
			continue
		}
		if filter.NodeGroupID != nil {
			if node.NodeGroupID == nil || *node.NodeGroupID != *filter.NodeGroupID {
				continue
			}
		}
		if filter.Query != "" && !strings.Contains(strings.ToLower(node.DisplayName), strings.ToLower(filter.Query)) {
			continue
		}
		matched = append(matched, node)
	}
	meta := app.Page{Limit: limit}
	hasMore := len(matched) > limit
	if hasMore {
		matched = matched[:limit]
	}
	meta.HasMore = hasMore
	return app.ListResult[domain.Node]{Items: matched, Page: meta}, nil
}

// matchesStatus applies the status filter.
func matchesStatus(node domain.Node, statuses []domain.NodeStatus) bool {
	if len(statuses) == 0 {
		return true
	}
	for _, status := range statuses {
		if node.Status() == status {
			return true
		}
	}
	return false
}

// GetNode returns one stored node.
func (f *fakeNodeService) GetNode(_ context.Context, _ app.Actor, id domain.NodeID) (domain.Node, error) {
	f.readCalls = append(f.readCalls, id)
	if f.denied[id] {
		return domain.Node{}, errors.New("permission denied by the application service")
	}
	for _, node := range f.nodes {
		if node.ID == id {
			return node, nil
		}
	}
	return domain.Node{}, errors.New("node not found")
}

// The remaining methods belong to the write surface, which this adapter must never reach.

func (f *fakeNodeService) CreateNode(context.Context, app.Actor, app.NodeCreateInput) (app.IdempotentResult[domain.Node], error) {
	f.t.Fatal("CreateNode must not be reachable from the read-only surface")
	return app.IdempotentResult[domain.Node]{}, nil
}

func (f *fakeNodeService) UpdateNodeMetadata(context.Context, app.Actor, domain.NodeID, app.NodeMetadataPatch) (domain.Node, error) {
	f.t.Fatal("UpdateNodeMetadata must not be reachable from the read-only surface")
	return domain.Node{}, nil
}

func (f *fakeNodeService) TransitionNode(context.Context, app.Actor, domain.NodeID, string, string) (domain.Node, error) {
	f.t.Fatal("TransitionNode must not be reachable from the read-only surface")
	return domain.Node{}, nil
}

func (f *fakeNodeService) RetireNode(context.Context, app.Actor, domain.NodeID, string) error {
	f.t.Fatal("RetireNode must not be reachable from the read-only surface")
	return nil
}

// fakeMetrics answers metric reads from a fixed history.
type fakeMetrics struct {
	query  mcp.MetricQuery
	result mcp.NodeMetrics
	err    error
}

// ReadNodeMetrics implements mcp.NodeMetricsReader.
func (f *fakeMetrics) ReadNodeMetrics(_ context.Context, _ app.Actor, query mcp.MetricQuery) (mcp.NodeMetrics, error) {
	f.query = query
	if f.err != nil {
		return mcp.NodeMetrics{}, f.err
	}
	return f.result, nil
}

// testNode builds a hydrated node in a declared lifecycle state.
func testNode(t *testing.T, id string, status contract.NodeStatus, displayName string) domain.Node {
	t.Helper()
	node, err := domain.HydrateNode(domain.NodeID(id), status, displayName)
	if err != nil {
		t.Fatalf("hydrate node %s: %v", id, err)
	}
	node.AgentRegistered = true
	node.Hostname = id + ".example.test"
	node.UpdatedAt = time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC)
	node.CreatedAt = time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	return *node
}

// newServer builds a server around the fakes.
func newServer(t *testing.T, authorizer mcp.Authorizer, nodes *fakeNodeService, metrics mcp.NodeMetricsReader) *mcp.Server {
	t.Helper()
	server, err := mcp.NewServer(mcp.Config{
		Services:   app.Services{Nodes: nodes},
		Authorizer: authorizer,
		Metrics:    metrics,
		Info:       mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	return server
}

// request builds a Call with the required 2026-07-28 routing metadata.
func request(actor app.Actor, method, name string, params any) mcp.Call {
	body := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
	}
	if params != nil {
		body["params"] = params
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		panic(err)
	}
	return mcp.Call{
		Actor:           actor,
		ProtocolVersion: "2026-07-28",
		Method:          method,
		Name:            name,
		Body:            encoded,
	}
}

// callTool builds a tools/call request whose routing name matches the body.
func callTool(actor app.Actor, toolName string, arguments map[string]any) mcp.Call {
	return request(actor, "tools/call", toolName, map[string]any{
		"name":      toolName,
		"arguments": arguments,
	})
}

// decodeResult renders a reply body as a generic map for assertions.
func decodeResult(t *testing.T, reply mcp.Reply) map[string]any {
	t.Helper()
	if reply.Body == nil {
		t.Fatal("reply has no body")
	}
	encoded, err := json.Marshal(reply.Body)
	if err != nil {
		t.Fatalf("marshal reply: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal reply: %v", err)
	}
	return decoded
}

// resultOf returns the `result` object of a successful reply.
func resultOf(t *testing.T, reply mcp.Reply) map[string]any {
	t.Helper()
	if reply.Status != 200 {
		t.Fatalf("status = %d, want 200 (body %+v)", reply.Status, reply.Body)
	}
	decoded := decodeResult(t, reply)
	result, ok := decoded["result"].(map[string]any)
	if !ok {
		t.Fatalf("reply has no result object: %+v", decoded)
	}
	return result
}

// errorOf returns the JSON-RPC error object of a rejected reply.
func errorOf(t *testing.T, reply mcp.Reply) map[string]any {
	t.Helper()
	decoded := decodeResult(t, reply)
	rpcError, ok := decoded["error"].(map[string]any)
	if !ok {
		t.Fatalf("reply has no error object: %+v", decoded)
	}
	return rpcError
}

// toolsOf returns the advertised tool names in order.
func toolsOf(t *testing.T, result map[string]any) []string {
	t.Helper()
	raw, ok := result["tools"].([]any)
	if !ok {
		t.Fatalf("result has no tools array: %+v", result)
	}
	names := make([]string, 0, len(raw))
	for _, entry := range raw {
		tool, ok := entry.(map[string]any)
		if !ok {
			t.Fatalf("tool entry is not an object: %+v", entry)
		}
		name, ok := tool["name"].(string)
		if !ok {
			t.Fatalf("tool entry has no name: %+v", tool)
		}
		names = append(names, name)
	}
	return names
}

// ptrTo returns a pointer to value, for the optional fields of a generated DTO.
func ptrTo[T any](value T) *T {
	return &value
}

// sortedCopy returns a sorted copy of names.
func sortedCopy(names []string) []string {
	out := append([]string(nil), names...)
	sort.Strings(out)
	return out
}
