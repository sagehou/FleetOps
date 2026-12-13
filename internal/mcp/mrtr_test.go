package mcp_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// MRTR protocol tests.

// TestMRTRReturnsInputRequiredThenCompletes is the happy path: one missing non-sensitive
// argument, one elicitation, then the same call with the answer.
func TestMRTRReturnsInputRequiredThenCompletes(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	first := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), nil, "")))
	if first["resultType"] != "input_required" {
		t.Fatalf("resultType = %v, want input_required", first["resultType"])
	}
	inputRequests, ok := first["inputRequests"].(map[string]any)
	if !ok {
		t.Fatalf("inputRequests = %v", first["inputRequests"])
	}
	request, ok := inputRequests["node_id"].(map[string]any)
	if !ok {
		t.Fatalf("node_id input request = %v", inputRequests["node_id"])
	}
	if request["method"] != "elicitation/create" {
		t.Errorf("input request method = %v, want elicitation/create", request["method"])
	}
	state, _ := first["requestState"].(string)
	if state == "" {
		t.Fatal("input_required result carried no requestState")
	}
	if len(nodes.readCalls) != 0 {
		t.Fatalf("the tool read a node before the input was answered: %v", nodes.readCalls)
	}

	answer := map[string]any{
		"node_id": map[string]any{"action": "accept", "content": map[string]any{"node_id": "n1"}},
	}
	second := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), answer, state)))
	structured, ok := second["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("retry result has no structuredContent: %v", second)
	}
	if structured["id"] != "n1" {
		t.Errorf("structuredContent.id = %v, want n1", structured["id"])
	}
	if len(nodes.readCalls) != 1 || nodes.readCalls[0] != "n1" {
		t.Errorf("read calls = %v, want one read of n1", nodes.readCalls)
	}
}

// TestMRTRRequiresElicitationCapability proves the fallback is the ordinary validation error,
// not a question the client cannot display.
func TestMRTRRequiresElicitationCapability(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), callTool(actor, mcp.ToolGetNodeStatus, map[string]any{}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := errorOf(t, reply)["code"]; code != float64(-32602) {
		t.Errorf("error code = %v, want -32602", code)
	}
	if len(nodes.readCalls) != 0 {
		t.Errorf("an unanswerable call read a node: %v", nodes.readCalls)
	}
}

// TestMRTRDeclineDoesNotExecute proves a declined input never reaches the tool.
func TestMRTRDeclineDoesNotExecute(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	first := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), nil, "")))
	state := first["requestState"].(string)
	decline := map[string]any{"node_id": map[string]any{"action": "decline"}}
	second := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), decline, state)))
	if second["isError"] != true {
		t.Errorf("a declined input did not return an error result: %v", second)
	}
	if len(nodes.readCalls) != 0 {
		t.Errorf("a declined input reached the tool: %v", nodes.readCalls)
	}
}

// TestMRTRRejectsTamperedState covers the signature check.
func TestMRTRRejectsTamperedState(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	first := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), nil, "")))
	state := first["requestState"].(string)
	replacement := byte('A')
	if state[len(state)-1] == replacement {
		replacement = 'B'
	}
	tampered := state[:len(state)-1] + string(replacement)
	answer := map[string]any{"node_id": map[string]any{"action": "accept", "content": map[string]any{"node_id": "n1"}}}
	reply := server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), answer, tampered))
	if reply.Status != 400 {
		t.Fatalf("tampered state status = %d, want 400", reply.Status)
	}
	if len(nodes.readCalls) != 0 {
		t.Errorf("a tampered state reached the tool: %v", nodes.readCalls)
	}
}

// TestMRTRRejectsAnotherActor covers the caller binding.
func TestMRTRRejectsAnotherActor(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}, nodes, nil)
	owner := actorFor(contract.PrincipalKindAgent, "agent-1")
	other := actorFor(contract.PrincipalKindAgent, "agent-2")

	first := resultOf(t, server.Handle(context.Background(), mrtrCall(owner, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), nil, "")))
	state := first["requestState"].(string)
	answer := map[string]any{"node_id": map[string]any{"action": "accept", "content": map[string]any{"node_id": "n1"}}}
	reply := server.Handle(context.Background(), mrtrCall(other, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), answer, state))
	if reply.Status != 400 {
		t.Fatalf("foreign state status = %d, want 400", reply.Status)
	}
}

// TestMRTRRejectsExpiredState covers the bounded lifetime.
func TestMRTRRejectsExpiredState(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)
	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server, err := mcp.NewServer(mcp.Config{
		Services:   app.Services{Nodes: nodes},
		Authorizer: &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}},
		Now:        func() time.Time { return clock },
		Info:       mcp.ServerInfo{Name: "fleetops", Version: "test"},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")
	first := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), nil, "")))
	state := first["requestState"].(string)
	clock = clock.Add(11 * time.Minute)
	answer := map[string]any{"node_id": map[string]any{"action": "accept", "content": map[string]any{"node_id": "n1"}}}
	reply := server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), answer, state))
	if reply.Status != 400 {
		t.Fatalf("expired state status = %d, want 400", reply.Status)
	}
}

// TestMRTRStateIsBoundToTheOriginalArguments covers the retry contract: the client re-sends the
// same arguments, so a different argument set is a different request.
func TestMRTRStateIsBoundToTheOriginalArguments(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	first := resultOf(t, server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus, map[string]any{}, elicitationCapability(), nil, "")))
	state := first["requestState"].(string)
	answer := map[string]any{"node_id": map[string]any{"action": "accept", "content": map[string]any{"node_id": "n1"}}}
	reply := server.Handle(context.Background(), mrtrCall(actor, mcp.ToolGetNodeStatus,
		map[string]any{"node_id": "n1"}, elicitationCapability(), answer, state))
	if reply.Status != 400 {
		t.Fatalf("changed-arguments status = %d, want 400", reply.Status)
	}
}
