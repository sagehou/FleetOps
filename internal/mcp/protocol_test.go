package mcp_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Protocol conformance for the 2026-07-28 stateless profile.
//
// These tests pin the wire behaviour Issue #34 will build on: one POST per request, no
// session, required routing headers validated against the body, and a documented error for
// every rejection. They deliberately avoid HTTP so the transport adapter can be tested
// separately without this package losing its coverage.

// TestStatelessSurfaceRejectsUnsupportedRevision proves the core serves exactly one
// revision and refuses the compatibility revision instead of negotiating down.
func TestStatelessSurfaceRejectsUnsupportedRevision(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	cases := []struct {
		name     string
		version  string
		wantCode int
	}{
		{name: "missing header", version: "", wantCode: -32020},
		{name: "unknown revision", version: "2024-11-05", wantCode: -32022},
		{name: "compatibility adapter revision", version: "2025-11-25", wantCode: -32022},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			call := request(actor, "tools/list", "", nil)
			call.ProtocolVersion = testCase.version
			reply := server.Handle(context.Background(), call)
			if reply.Status != 400 {
				t.Fatalf("status = %d, want 400", reply.Status)
			}
			rpcError := errorOf(t, reply)
			if code := int(rpcError["code"].(float64)); code != testCase.wantCode {
				t.Errorf("error code = %d, want %d", code, testCase.wantCode)
			}
		})
	}
	// No revision check may reach the authorization or data layer.
	if len(authorizer.calls) != 0 {
		t.Errorf("authorizer was consulted %d time(s) for a rejected revision", len(authorizer.calls))
	}
}

// TestDiscoveryPublishesNoSession is the "no protocol session" invariant, stated as an
// assertion: the discovery result advertises one revision, one transport, no deprecated
// capability and no session identifier.
func TestDiscoveryPublishesNoSession(t *testing.T) {
	t.Parallel()

	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{}}, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), request(actor, "server/discover", "", map[string]any{
		"client_info":         map[string]any{"name": "conformance-client", "version": "1.0.0"},
		"client_capabilities": map[string]any{"tools": true},
	})))

	if _, present := result["session_id"]; present {
		t.Error("discover result carries a session_id; the 2026-07-28 core is stateless")
	}
	if _, present := result["sessionId"]; present {
		t.Error("discover result carries a sessionId; the 2026-07-28 core is stateless")
	}
	if got := result["resultType"]; got != "complete" {
		t.Errorf("resultType = %v, want complete", got)
	}

	revisions, ok := result["supported_revisions"].([]any)
	if !ok || len(revisions) != 1 || revisions[0] != "2026-07-28" {
		t.Errorf("supported_revisions = %v, want exactly [2026-07-28]", result["supported_revisions"])
	}
	transports, ok := result["transports"].([]any)
	if !ok || len(transports) != 1 || transports[0] != "streamable_http" {
		t.Errorf("transports = %v, want exactly [streamable_http]", result["transports"])
	}

	capabilities, ok := result["capabilities"].(map[string]any)
	if !ok {
		t.Fatalf("capabilities is not an object: %v", result["capabilities"])
	}
	// A capability this server does not serve must not be advertised: a client that reads
	// `completions` here would call `completion/complete` and receive -32601.
	for _, forbidden := range []string{"logging", "sampling", "roots", "completions", "prompts", "extensions"} {
		if _, present := capabilities[forbidden]; present {
			t.Errorf("capabilities advertises %q, which this surface does not serve", forbidden)
		}
	}
	if _, present := capabilities["tools"]; !present {
		t.Error("capabilities does not advertise tools")
	}
	if _, present := capabilities["resources"]; !present {
		t.Error("capabilities does not advertise resources")
	}
	// The contract pins this to `true` (`const: true` in mcp.yaml). The `subscriptions/listen`
	// method is still #36's, and that gap is documented rather than contradicted here: an
	// implementation PR may not overturn a frozen contract on its own.
	if result["subscription_leases_supported"] != true {
		t.Errorf("subscription_leases_supported = %v, want true as the contract pins it", result["subscription_leases_supported"])
	}

	// `request_metadata` is required by the contract, and its rejection codes are what a
	// client pre-validates against.
	metadata, ok := result["request_metadata"].(map[string]any)
	if !ok {
		t.Fatalf("request_metadata is missing or not an object: %v", result["request_metadata"])
	}
	if metadata["protocol_revision"] != "2026-07-28" {
		t.Errorf("request_metadata.protocol_revision = %v", metadata["protocol_revision"])
	}
	if metadata["method"] != "server/discover" {
		t.Errorf("request_metadata.method = %v", metadata["method"])
	}
	codes, ok := metadata["rejection_codes"].([]any)
	if !ok || len(codes) == 0 {
		t.Fatalf("request_metadata.rejection_codes = %v, want a non-empty list", metadata["rejection_codes"])
	}
	for _, code := range codes {
		text, ok := code.(string)
		if !ok {
			t.Fatalf("rejection code is not a string: %v", code)
		}
		known := false
		for _, candidate := range contract.MCPRequestRejectionCodeValues {
			if string(candidate) == text {
				known = true
				break
			}
		}
		if !known {
			t.Errorf("rejection code %q is not in the contract vocabulary", text)
		}
	}

	// The contract field and the pinned-schema spelling must never disagree.
	versions, ok := result["supportedVersions"].([]any)
	if !ok || len(versions) != len(revisions) || versions[0] != revisions[0] {
		t.Errorf("supportedVersions = %v, supported_revisions = %v; they must agree", result["supportedVersions"], result["supported_revisions"])
	}
}

// TestDiscoverRequiresContractMembers proves the required members of
// `McpServerDiscoverRequest` are enforced rather than defaulted.
func TestDiscoverRequiresContractMembers(t *testing.T) {
	t.Parallel()

	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{}}, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	cases := []struct {
		name   string
		params map[string]any
	}{
		{name: "no params", params: nil},
		{name: "missing client_info", params: map[string]any{"client_capabilities": map[string]any{}}},
		{name: "missing client_capabilities", params: map[string]any{"client_info": map[string]any{"name": "c", "version": "1"}}},
		{name: "client_info without version", params: map[string]any{
			"client_info":         map[string]any{"name": "c"},
			"client_capabilities": map[string]any{},
		}},
		{name: "unknown field", params: map[string]any{
			"client_info":         map[string]any{"name": "c", "version": "1"},
			"client_capabilities": map[string]any{},
			"preferences":         map[string]any{"protocolVersion": "2026-07-28"},
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			reply := server.Handle(context.Background(), request(actor, "server/discover", "", testCase.params))
			if reply.Status != 400 {
				t.Fatalf("status = %d, want 400", reply.Status)
			}
			if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
				t.Errorf("error code = %d, want -32602 (invalid params)", code)
			}
		})
	}
}

// TestDiscoveryRejectsPreferredCompatibilityRevision proves the core does not pretend to
// serve a revision it does not implement when a client asks for it explicitly.
func TestDiscoveryRejectsPreferredCompatibilityRevision(t *testing.T) {
	t.Parallel()

	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{}}, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), request(actor, "server/discover", "", map[string]any{
		"client_info":                 map[string]any{"name": "old-client", "version": "0.9.0"},
		"client_capabilities":         map[string]any{},
		"preferred_protocol_revision": "2025-11-25",
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := int(errorOf(t, reply)["code"].(float64)); code != -32022 {
		t.Errorf("error code = %d, want -32022 (unsupported protocol version)", code)
	}
}

// TestHeaderBodyMismatchIsRejected is the routing-integrity test: a proxy may route on
// `Mcp-Method` while the server executes the body, so the two must agree.
func TestHeaderBodyMismatchIsRejected(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	call := request(actor, "tools/list", "", nil)
	call.Method = "tools/call"
	reply := server.Handle(context.Background(), call)

	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	rpcError := errorOf(t, reply)
	if code := int(rpcError["code"].(float64)); code != -32020 {
		t.Errorf("error code = %d, want -32020 (header mismatch)", code)
	}
	problem, ok := rpcError["data"].(map[string]any)
	if !ok {
		t.Fatalf("error carries no problem document: %+v", rpcError)
	}
	if got := problem["code"]; got != "validation_failed" {
		t.Errorf("problem code = %v, want validation_failed", got)
	}
	if len(authorizer.calls) != 0 {
		t.Errorf("authorizer was consulted for a mismatched request")
	}
}

// TestMissingRoutingMethodIsRejected proves an unimplemented or absent method never reaches
// a handler, and that the rejection names the method rather than a capability.
func TestMissingRoutingMethodIsRejected(t *testing.T) {
	t.Parallel()

	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	t.Run("absent header", func(t *testing.T) {
		call := request(actor, "tools/list", "", nil)
		call.Method = ""
		reply := server.Handle(context.Background(), call)
		if reply.Status != 400 {
			t.Fatalf("status = %d, want 400", reply.Status)
		}
		if code := int(errorOf(t, reply)["code"].(float64)); code != -32020 {
			t.Errorf("error code = %d, want -32020", code)
		}
	})

	t.Run("unimplemented method", func(t *testing.T) {
		// `subscriptions/listen` belongs to #36. It must be refused rather than answered
		// with an empty stream, which is what a client would otherwise believe.
		call := request(actor, "subscriptions/listen", "", nil)
		reply := server.Handle(context.Background(), call)
		if reply.Status != 404 {
			t.Fatalf("status = %d, want 404", reply.Status)
		}
		if code := int(errorOf(t, reply)["code"].(float64)); code != -32601 {
			t.Errorf("error code = %d, want -32601 (method not found)", code)
		}
	})

	t.Run("deprecated HTTP+SSE style method", func(t *testing.T) {
		call := request(actor, "resources/subscribe", "", map[string]any{"uri": "fleetops://nodes/n1"})
		reply := server.Handle(context.Background(), call)
		if reply.Status != 404 {
			t.Fatalf("status = %d, want 404", reply.Status)
		}
	})
}

// TestUnauthenticatedCallIsRejected proves the surface never invents an identity: a call
// without a principal is refused before any other work.
func TestUnauthenticatedCallIsRejected(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)

	reply := server.Handle(context.Background(), request(app.Actor{}, "tools/list", "", nil))
	if reply.Status != 401 {
		t.Fatalf("status = %d, want 401", reply.Status)
	}
	problem := errorOf(t, reply)["data"].(map[string]any)
	if got := problem["code"]; got != "unauthenticated" {
		t.Errorf("problem code = %v, want unauthenticated", got)
	}
	if len(authorizer.calls) != 0 {
		t.Errorf("authorizer was consulted for an unauthenticated call")
	}
}

// TestMalformedBodiesAreRejected covers the parse paths a stateless endpoint must survive.
func TestMalformedBodiesAreRejected(t *testing.T) {
	t.Parallel()

	server := newServer(t, &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	cases := []struct {
		name     string
		body     string
		wantCode int
	}{
		{name: "empty body", body: "", wantCode: -32700},
		{name: "not JSON", body: "{", wantCode: -32700},
		{name: "two messages", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list"}{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, wantCode: -32700},
		{name: "wrong jsonrpc", body: `{"jsonrpc":"1.0","id":1,"method":"tools/list"}`, wantCode: -32600},
		{name: "unknown top-level field", body: `{"jsonrpc":"2.0","id":1,"method":"tools/list","session":"abc"}`, wantCode: -32700},
		{name: "missing id", body: `{"jsonrpc":"2.0","method":"tools/list"}`, wantCode: -32600},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			call := request(actor, "tools/list", "", nil)
			call.Body = []byte(testCase.body)
			reply := server.Handle(context.Background(), call)
			if reply.Status != 400 {
				t.Fatalf("status = %d, want 400", reply.Status)
			}
			if code := int(errorOf(t, reply)["code"].(float64)); code != testCase.wantCode {
				t.Errorf("error code = %d, want %d", code, testCase.wantCode)
			}
		})
	}
}

// TestToolNameHeaderMustMatchBody covers the `Mcp-Name` rules, including the Base64
// sentinel form the transport permits for values that are not header-safe.
func TestToolNameHeaderMustMatchBody(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"*"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "node one")), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	t.Run("encoded header matches plain body value", func(t *testing.T) {
		call := callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "n1"})
		call.Name = "=?base64?" + base64.StdEncoding.EncodeToString([]byte("fleetops_get_node_status")) + "?="
		if reply := server.Handle(context.Background(), call); reply.Status != 200 {
			t.Fatalf("status = %d, want 200 (body %+v)", reply.Status, reply.Body)
		}
	})

	t.Run("header disagrees with body", func(t *testing.T) {
		call := callTool(actor, "fleetops_list_nodes", nil)
		call.Name = "fleetops_get_node_status"
		reply := server.Handle(context.Background(), call)
		if reply.Status != 400 {
			t.Fatalf("status = %d, want 400", reply.Status)
		}
		if code := int(errorOf(t, reply)["code"].(float64)); code != -32020 {
			t.Errorf("error code = %d, want -32020", code)
		}
	})

	t.Run("missing name header for a named method", func(t *testing.T) {
		call := callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "n1"})
		call.Name = ""
		reply := server.Handle(context.Background(), call)
		if reply.Status != 400 {
			t.Fatalf("status = %d, want 400", reply.Status)
		}
		if code := int(errorOf(t, reply)["code"].(float64)); code != -32020 {
			t.Errorf("error code = %d, want -32020", code)
		}
	})

	t.Run("malformed base64 sentinel", func(t *testing.T) {
		call := callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "n1"})
		call.Name = "=?base64?not-valid-base64!?="
		reply := server.Handle(context.Background(), call)
		if reply.Status != 400 {
			t.Fatalf("status = %d, want 400", reply.Status)
		}
		if code := int(errorOf(t, reply)["code"].(float64)); code != -32020 {
			t.Errorf("error code = %d, want -32020", code)
		}
	})
}

// TestToolsListIsForeignToState proves tools/list is a pure function of the caller's current
// grants: no cursor, no cached list and no residue from an earlier call.
func TestToolsListIsForeignToState(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	first := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil))))

	// The grant is reduced between the two calls, exactly as a permission reduction would be.
	authorizer.allowed = map[mcp.Action][]string{mcp.ActionListNodes: {"*"}, mcp.ActionReadNode: {"*"}}
	second := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil))))

	if len(first) != 1 || first[0] != "fleetops_list_nodes" {
		t.Errorf("first tools/list = %v, want only fleetops_list_nodes", first)
	}
	if len(second) != 2 {
		t.Errorf("second tools/list = %v, want the newly granted tool as well", second)
	}

	// ... and the reduction is immediately visible in the other direction.
	authorizer.allowed = map[mcp.Action][]string{}
	third := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil))))
	if len(third) != 0 {
		t.Errorf("third tools/list = %v, want an empty catalogue after revocation", third)
	}
}

// TestEveryCatalogueToolHasAHandler is the conformance check between what the server
// advertises and what it can actually execute.
func TestEveryCatalogueToolHasAHandler(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes:       {"*"},
		mcp.ActionReadNode:        {"*"},
		mcp.ActionReadNodeMetrics: {"*"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "node one")), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	names := toolsOf(t, resultOf(t, server.Handle(context.Background(), request(actor, "tools/list", "", nil))))
	want := []string{"fleetops_get_node_metrics", "fleetops_get_node_status", "fleetops_list_nodes"}
	if got := sortedCopy(names); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("tools/list = %v, want %v", got, want)
	}

	// Every advertised tool must be callable, not just listed: a catalogue entry without a
	// handler is the failure mode that makes a client's tool picker lie. Each tool is called
	// with its own minimal valid arguments, because an undeclared argument is itself a
	// rejection the surface must make.
	arguments := map[string]map[string]any{
		"fleetops_list_nodes":       {},
		"fleetops_get_node_status":  {"node_id": "n1"},
		"fleetops_get_node_metrics": {"node_id": "n1"},
	}
	for _, name := range names {
		reply := server.Handle(context.Background(), callTool(actor, name, arguments[name]))
		if reply.Status != 200 {
			t.Errorf("%s: status = %d, want 200 (body %+v)", name, reply.Status, reply.Body)
			continue
		}
		if name == "fleetops_get_node_metrics" && resultOf(t, reply)["isError"] != true {
			// The metric port is deliberately nil here; the call must still be dispatched and
			// answer with a stable dependency result rather than "unknown tool".
			t.Errorf("%s: isError = false, want true while the metric port is unwired", name)
		}
	}
}

// TestToolResultShapeFollowsTheContract pins the result envelope: a text block, structured
// content, `resultType` and no protocol-level change on a tool-level failure.
func TestToolResultShapeFollowsTheContract(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"*"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "node one")), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "n1"})))
	if got := result["resultType"]; got != "complete" {
		t.Errorf("resultType = %v, want complete", got)
	}
	content, ok := result["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("content = %v, want at least one block", result["content"])
	}
	block := content[0].(map[string]any)
	if block["type"] != "text" {
		t.Errorf("content block type = %v, want text", block["type"])
	}
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("structuredContent is not an object: %v", result["structuredContent"])
	}
	if structured["id"] != "n1" {
		t.Errorf("structuredContent.id = %v, want n1", structured["id"])
	}
	if _, present := result["isError"]; present {
		t.Errorf("a successful call must not set isError")
	}
}

// TestUnknownToolIsAProtocolError distinguishes an unknown name, which is a protocol error,
// from a failure inside an authorized call, which is a tool result.
func TestUnknownToolIsAProtocolError(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), callTool(actor, "fleetops_delete_node", map[string]any{"node_id": "n1"}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
		t.Errorf("error code = %d, want -32602 (invalid params)", code)
	}
}

// TestResourceURIRoundTripAndStrictParsing pins the resource identity rule: one URI
// addresses exactly one node, and a URI that could address two objects is refused.
func TestResourceURIRoundTripAndStrictParsing(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "node one")), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	t.Run("round trip", func(t *testing.T) {
		reply := server.Handle(context.Background(), request(actor, "resources/read", "fleetops://nodes/n1", map[string]any{"uri": "fleetops://nodes/n1"}))
		result := resultOf(t, reply)
		contents, ok := result["contents"].([]any)
		if !ok || len(contents) != 1 {
			t.Fatalf("contents = %v, want exactly one block", result["contents"])
		}
		block := contents[0].(map[string]any)
		if block["uri"] != "fleetops://nodes/n1" {
			t.Errorf("contents uri = %v, want fleetops://nodes/n1", block["uri"])
		}
		var node map[string]any
		if err := json.Unmarshal([]byte(block["text"].(string)), &node); err != nil {
			t.Fatalf("resource text is not JSON: %v", err)
		}
		if node["id"] != "n1" {
			t.Errorf("resource node id = %v, want n1", node["id"])
		}
	})

	// Spelled differently, same resource: empty segments and scheme case normalize per
	// RFC 3986, and both must resolve to the one node rather than to a second identity.
	for _, uri := range []string{"fleetops://nodes/n1/", "fleetops://nodes//n1", "FLEETOPS://nodes/n1"} {
		t.Run("normalizes "+uri, func(t *testing.T) {
			reply := server.Handle(context.Background(), request(actor, "resources/read", uri, map[string]any{"uri": uri}))
			contents := resultOf(t, reply)["contents"].([]any)
			block := contents[0].(map[string]any)
			if block["uri"] != "fleetops://nodes/n1" {
				t.Errorf("contents uri = %v, want the canonical fleetops://nodes/n1", block["uri"])
			}
		})
	}

	rejected := []string{
		"file:///etc/passwd",
		"https://example.com/nodes/n1",
		"fleetops://agents/n1",
		"fleetops://nodes/n1/extra",
		"fleetops://nodes/n1?scope=all",
		"fleetops://nodes/n1#frag",
		"fleetops://someone@nodes/n1",
	}
	for _, uri := range rejected {
		t.Run("rejects "+uri, func(t *testing.T) {
			reply := server.Handle(context.Background(), request(actor, "resources/read", uri, map[string]any{"uri": uri}))
			if reply.Status == 200 {
				t.Fatalf("status = 200, want a rejection for %q", uri)
			}
		})
	}
}

// TestListResourcesAndTemplatesFollowPermissions pins the catalogue shape and its filtering.
func TestListResourcesAndTemplatesFollowPermissions(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}, mcp.ActionReadNode: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	resources := resultOf(t, server.Handle(context.Background(), request(actor, "resources/list", "", nil)))
	items, ok := resources["resources"].([]any)
	if !ok || len(items) != 1 {
		t.Fatalf("resources = %v, want exactly the collection resource", resources["resources"])
	}
	if items[0].(map[string]any)["uri"] != "fleetops://nodes" {
		t.Errorf("collection uri = %v, want fleetops://nodes", items[0].(map[string]any)["uri"])
	}

	templates := resultOf(t, server.Handle(context.Background(), request(actor, "resources/templates/list", "", nil)))
	templateItems, ok := templates["resourceTemplates"].([]any)
	if !ok || len(templateItems) != 1 {
		t.Fatalf("resourceTemplates = %v, want exactly the node template", templates["resourceTemplates"])
	}
	if got := templateItems[0].(map[string]any)["uriTemplate"]; got != "fleetops://nodes/{nodeId}" {
		t.Errorf("uriTemplate = %v, want fleetops://nodes/{nodeId}", got)
	}

	// A cursor is refused rather than ignored: this list returns one page, and silently
	// ignoring a cursor would make a client believe it had paged a catalogue.
	reply := server.Handle(context.Background(), request(actor, "resources/list", "", map[string]any{"cursor": "abc"}))
	if reply.Status != 400 {
		t.Errorf("status with cursor = %d, want 400", reply.Status)
	}
}

// TestResultFieldSetsFollowThePinnedSchema pins exactly which 2026-07-28 result fields each
// method returns.
//
// The check is two-sided on purpose. A missing `ttlMs` on a `CacheableResult` breaks the
// schema contract; an extra `ttlMs` on a `CallToolResult` invents a caching contract the
// schema does not define. Checking only "if present, it must be private" passes for both
// bugs, which is how the documentation and the code drifted apart before.
func TestResultFieldSetsFollowThePinnedSchema(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes:       {"*"},
		mcp.ActionReadNode:        {"*"},
		mcp.ActionReadNodeMetrics: {"*"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "node one")), &fakeMetrics{})
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	// cacheable results extend CacheableResult in the pinned schema; CallToolResult does not.
	cases := []struct {
		method    string
		call      mcp.Call
		cacheable bool
	}{
		{
			method: "server/discover",
			call: request(actor, "server/discover", "", map[string]any{
				"client_info":         map[string]any{"name": "c", "version": "1"},
				"client_capabilities": map[string]any{},
			}),
			cacheable: true,
		},
		{method: "tools/list", call: request(actor, "tools/list", "", nil), cacheable: true},
		{method: "resources/list", call: request(actor, "resources/list", "", nil), cacheable: true},
		{method: "resources/templates/list", call: request(actor, "resources/templates/list", "", nil), cacheable: true},
		{
			method:    "resources/read",
			call:      request(actor, "resources/read", "fleetops://nodes/n1", map[string]any{"uri": "fleetops://nodes/n1"}),
			cacheable: true,
		},
		{method: "tools/call", call: callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "n1"})},
	}

	for _, testCase := range cases {
		result := resultOf(t, server.Handle(context.Background(), testCase.call))
		if result["resultType"] != "complete" {
			t.Errorf("%s: resultType = %v, want complete", testCase.method, result["resultType"])
		}
		ttl, hasTTL := result["ttlMs"]
		cacheScope, hasCacheScope := result["cacheScope"]
		if !testCase.cacheable {
			if hasTTL || hasCacheScope {
				t.Errorf("%s: result carries ttlMs/cacheScope but CallToolResult is not a CacheableResult", testCase.method)
			}
			continue
		}
		if !hasTTL || ttl != float64(0) {
			t.Errorf("%s: ttlMs = %v (present %t), want 0: a permission-filtered result must not be cached", testCase.method, ttl, hasTTL)
		}
		if !hasCacheScope || cacheScope != "private" {
			t.Errorf("%s: cacheScope = %v (present %t), want private: a shared cache must not reuse it", testCase.method, cacheScope, hasCacheScope)
		}
	}
}

// TestAdvertisedResourcesAreReadable is the catalogue-integrity check: every URI
// `resources/list` publishes must be readable by the same caller.
//
// A listed resource that answers "unknown resource" is a broken surface, and no amount of
// correct error handling makes it usable by a client that only speaks resources.
func TestAdvertisedResourcesAreReadable(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"*"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "node one")), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	list := resultOf(t, server.Handle(context.Background(), request(actor, "resources/list", "", nil)))
	items, ok := list["resources"].([]any)
	if !ok || len(items) == 0 {
		t.Fatalf("resources/list published nothing to verify: %v", list["resources"])
	}
	for _, entry := range items {
		resource := entry.(map[string]any)
		uri, ok := resource["uri"].(string)
		if !ok {
			t.Fatalf("advertised resource has no uri: %v", resource)
		}
		reply := server.Handle(context.Background(), request(actor, "resources/read", uri, map[string]any{"uri": uri}))
		if reply.Status != 200 {
			t.Errorf("advertised resource %q is not readable: status %d (%+v)", uri, reply.Status, reply.Body)
			continue
		}
		result := resultOf(t, reply)
		contents, ok := result["contents"].([]any)
		if !ok || len(contents) != 1 {
			t.Errorf("%q: contents = %v, want exactly one block", uri, result["contents"])
			continue
		}
		block := contents[0].(map[string]any)
		if block["uri"] != uri {
			t.Errorf("%q: contents echoed uri %v, want the canonical %q", uri, block["uri"], uri)
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(block["text"].(string)), &payload); err != nil {
			t.Errorf("%q: contents text is not JSON: %v", uri, err)
		}
	}
}

// TestCollectionResourceReturnsBoundedVisiblePage pins the collection read: a page of nodes,
// filtered, bounded, and never the whole fleet in one response.
func TestCollectionResourceReturnsBoundedVisiblePage(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"n1"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t, testNode(t, "n1", "one"), testNode(t, "n2", "two")), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), request(actor, "resources/read", "fleetops://nodes", map[string]any{"uri": "fleetops://nodes"})))
	block := result["contents"].([]any)[0].(map[string]any)
	var payload map[string]any
	if err := json.Unmarshal([]byte(block["text"].(string)), &payload); err != nil {
		t.Fatalf("collection text is not JSON: %v", err)
	}
	items, ok := payload["items"].([]any)
	if !ok {
		t.Fatalf("collection payload has no items: %v", payload)
	}
	// n2 is listable but not readable, so it must not appear in the collection.
	if len(items) != 1 {
		t.Fatalf("collection returned %d node(s), want 1 after per-node filtering", len(items))
	}
	if items[0].(map[string]any)["id"] != "n1" {
		t.Errorf("collection returned %v, want n1", items[0].(map[string]any)["id"])
	}
	page, ok := payload["page"].(map[string]any)
	if !ok {
		t.Fatalf("collection payload has no page envelope: %v", payload)
	}
	if page["limit"] != float64(20) {
		t.Errorf("collection page limit = %v, want the default page size", page["limit"])
	}
}

// TestNoResultLeaksSecretsOrSession is a guard against the two leaks that would matter most:
// a session identifier re-appearing, and a secret-looking field reaching a client.
func TestNoResultLeaksSecretsOrSession(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"*"},
	}}
	node := testNode(t, "n1", "node one")
	server := newServer(t, authorizer, newFakeNodeService(t, node), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), callTool(actor, "fleetops_get_node_status", map[string]any{"node_id": "n1"}))
	encoded, err := json.Marshal(reply.Body)
	if err != nil {
		t.Fatalf("marshal reply: %v", err)
	}
	lowered := strings.ToLower(string(encoded))
	// Literal tokens only. A credential-shaped literal must never appear here: the
	// check is that a *result* carries none of these names, not that the test holds a secret.
	for _, forbidden := range []string{"session_id", "sessionid", "mcpsession", "private_key", "access_token", "client_secret", "machine_id_hash", "dsn"} {
		if strings.Contains(lowered, forbidden) {
			t.Errorf("tool result contains %q: %s", forbidden, lowered)
		}
	}
}

// TestRateLimitedCallIsRefusedBeforeWork proves the limiter short-circuits the request.
func TestRateLimitedCallIsRefusedBeforeWork(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	nodes := newFakeNodeService(t, testNode(t, "n1", "node one"))
	server, err := mcp.NewServer(mcp.Config{
		Services:    app.Services{Nodes: nodes},
		Authorizer:  authorizer,
		RateLimiter: fakeLimiter{decision: mcp.LimitDecision{Allowed: false, RetryAfterSeconds: 30}},
	})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}

	reply := server.Handle(context.Background(), request(actorFor(contract.PrincipalKindAgent, "agent-1"), "tools/list", "", nil))
	if reply.Status != 429 {
		t.Fatalf("status = %d, want 429", reply.Status)
	}
	problem := errorOf(t, reply)["data"].(map[string]any)
	if problem["code"] != "rate_limited" {
		t.Errorf("problem code = %v, want rate_limited", problem["code"])
	}
	if problem["retry_after_seconds"] != float64(30) {
		t.Errorf("retry_after_seconds = %v, want 30", problem["retry_after_seconds"])
	}
	if nodes.listCalls != 0 || len(authorizer.calls) != 0 {
		t.Errorf("a rate-limited call reached the data or authorization layer")
	}
}

// fakeLimiter is a RateLimiter with a fixed verdict.
type fakeLimiter struct {
	decision mcp.LimitDecision
	err      error
}

// Allow implements mcp.RateLimiter.
func (f fakeLimiter) Allow(context.Context, app.Actor, mcp.RateClass) (mcp.LimitDecision, error) {
	return f.decision, f.err
}

// TestMetricsGrantIsIndependentOfNodeRead is the permission-separation check: telemetry
// visibility is its own action, so a role that reads inventory is not silently given metric
// history, and the reverse holds too.
func TestMetricsGrantIsIndependentOfNodeRead(t *testing.T) {
	t.Parallel()

	readOnly := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}
	readOnlyServer := newServer(t, readOnly, newFakeNodeService(t), nil)
	for _, name := range toolsOf(t, resultOf(t, readOnlyServer.Handle(context.Background(), request(actorFor(contract.PrincipalKindAgent, "a1"), "tools/list", "", nil)))) {
		if name == "fleetops_get_node_metrics" {
			t.Errorf("a node-read-only caller was offered fleetops_get_node_metrics")
		}
	}

	metricsOnly := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNodeMetrics: {"*"}}}
	metricsOnlyServer := newServer(t, metricsOnly, newFakeNodeService(t), &fakeMetrics{})
	names := toolsOf(t, resultOf(t, metricsOnlyServer.Handle(context.Background(), request(actorFor(contract.PrincipalKindAgent, "a1"), "tools/list", "", nil))))
	if len(names) != 1 || names[0] != "fleetops_get_node_metrics" {
		t.Errorf("tools = %v, want only fleetops_get_node_metrics for a metric-only caller", names)
	}
}

// TestTenantScopedNodeIDsStayUnreadableAcrossActors is the cross-tenant case, expressed with
// two actors and one node.
func TestTenantScopedNodeIDsStayUnreadableAcrossActors(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "shared-node", "shared"))
	owner := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"shared-node"}}}
	server := newServer(t, owner, nodes, nil)

	allowed := server.Handle(context.Background(), callTool(actorFor(contract.PrincipalKindUser, "user-a"), "fleetops_get_node_status", map[string]any{"node_id": "shared-node"}))
	if resultOf(t, allowed)["isError"] == true {
		t.Fatalf("the granted caller was refused")
	}

	stranger := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"other-node"}}}
	otherServer := newServer(t, stranger, nodes, nil)
	refused := otherServer.Handle(context.Background(), callTool(actorFor(contract.PrincipalKindUser, "user-b"), "fleetops_get_node_status", map[string]any{"node_id": "shared-node"}))

	result := resultOf(t, refused)
	if result["isError"] != true {
		t.Fatalf("a caller without a grant was allowed to read the node")
	}
	problem := result["fleetops_problem"].(map[string]any)
	if problem["code"] != "permission_denied" {
		t.Errorf("problem code = %v, want permission_denied", problem["code"])
	}
	// The refusal must not disclose whether the node exists: the data layer must not have
	// been reached at all.
	for _, id := range nodes.readCalls {
		if id == "shared-node" && len(nodes.readCalls) > 1 {
			t.Errorf("a denied read reached the data layer")
		}
	}
}

// TestDomainScopedResourcesUseDomainIDs asserts the surface addresses nodes by their domain
// identity rather than by a display value, so a rename cannot change a URI.
func TestDomainScopedResourcesUseDomainIDs(t *testing.T) {
	t.Parallel()

	node := testNode(t, "0b8f6f0e-0000-4000-8000-000000000001", "renamed later")
	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"0b8f6f0e-0000-4000-8000-000000000001"}}}
	server := newServer(t, authorizer, newFakeNodeService(t, node), nil)

	result := resultOf(t, server.Handle(context.Background(), request(
		actorFor(contract.PrincipalKindAgent, "a1"),
		"resources/read",
		"fleetops://nodes/0b8f6f0e-0000-4000-8000-000000000001",
		map[string]any{"uri": "fleetops://nodes/0b8f6f0e-0000-4000-8000-000000000001"},
	)))
	contents := result["contents"].([]any)
	block := contents[0].(map[string]any)
	if block["uri"] != "fleetops://nodes/0b8f6f0e-0000-4000-8000-000000000001" {
		t.Errorf("resource uri = %v, want the stable identifier", block["uri"])
	}
}
