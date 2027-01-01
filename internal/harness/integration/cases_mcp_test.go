package integration

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/harness/mcpclient"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// TestMCPProductTransport is the Issue #34 acceptance: the real Control Plane binary serves
// the stateless 2026-07-28 endpoint and the isolated 2025-11-25 compatibility adapter over
// real HTTP, with a real browser session and a real enrolled Agent identity.
//
// The case deliberately uses the published conformance vocabulary rather than inventing a
// second one: 2026 requests carry MCP-Protocol-Version, Mcp-Method and Mcp-Name; the 2025
// profile keeps its initialize handshake and Mcp-Session-Id; HTTP+SSE is refused.
func TestMCPProductTransport(t *testing.T) {
	c := newCase(t, "product-transport", "mcp", "#34", "mcp.1",
		"the real Control Plane serves the stateless 2026-07-28 endpoint and the isolated 2025-11-25 adapter over real HTTP")

	binaries := binariesDir()
	if binaries == "" {
		c.Skip("the product MCP transport needs FLEETOPS_HARNESS_BINARIES; run make integration")
	}

	ctx, cancel := timeoutContext(t, 4*time.Minute)
	defer cancel()

	topo := startTopology(ctx, t, topology.Options{BinariesDir: binaries})
	topo.AppendControlPlaneArgs(
		"-secure-cookies=false",
		"-mcp-max-body-bytes", "4096",
		"-mcp-listen-keepalive", "200ms",
		"-mcp-listen-max-lifetime", "15s",
		"-mcp-listen-idle", "10s",
	)
	if err := topo.StartControlPlane(ctx); err != nil {
		c.Fail("start the real Control Plane: %v", err)
	}
	controlPlaneURL := topo.ControlPlaneURL()
	if err := waitForHTTPStatus(ctx, controlPlaneURL+"/api/v1/health/live", 20*time.Second); err != nil {
		c.Fail("Control Plane did not become live: %v", err)
	}

	browser := bootstrapOwnerSession(ctx, t, c, topo, controlPlaneURL)
	c.Step("setup, native login and MFA issued an owner session")

	node := createMCPNode(ctx, c, browser, "mcp-owned", "mcp-node-owned")
	otherNode := createMCPNode(ctx, c, browser, "mcp-outsider", "mcp-node-outsider")
	agentID, agentKey := enrollMCPAgent(ctx, t, c, topo, browser, node.ID, binaries, controlPlaneURL)
	c.Step("enrolled the real Agent %s on node %s", agentID, node.ID)

	session := newSessionMCPProbe(browser, controlPlaneURL)
	signed := newSignedMCPProbe(agentID, agentKey, controlPlaneURL)
	endpoint := strings.TrimRight(controlPlaneURL, "/") + "/mcp"

	// The shared harness client speaks the same profile a feature test would use.
	ownerClient, err := mcpclient.New(mcpclient.Options{
		Endpoint:   endpoint,
		Revision:   mcpclient.Revision2026,
		HTTPClient: browser.client,
		Timeout:    15 * time.Second,
	})
	if err != nil {
		c.Fail("create the shared 2026 MCP client: %v", err)
	}
	if err := ownerClient.Discover(ctx); err != nil {
		c.Fail("server/discover through the shared client: %v", err)
	}
	if _, err := ownerClient.ListTools(ctx); err != nil {
		c.Fail("tools/list through the shared client: %v", err)
	}
	if _, err := ownerClient.ListResources(ctx); err != nil {
		c.Fail("resources/list through the shared client: %v", err)
	}
	if _, err := ownerClient.ReadResource(ctx, "fleetops://nodes"); err != nil {
		c.Fail("resources/read through the shared client: %v", err)
	}
	agentClient, err := mcpclient.New(mcpclient.Options{
		Endpoint: endpoint,
		Revision: mcpclient.Revision2026,
		AgentID:  agentID,
		Signer: func(request *http.Request, body []byte) error {
			return identity.SignRequest(agentKey, request, body, time.Now())
		},
		Timeout: 15 * time.Second,
	})
	if err != nil {
		c.Fail("create the shared signed Agent client: %v", err)
	}
	agentTools, err := agentClient.ListTools(ctx)
	if err != nil {
		c.Fail("the signed Agent tools/list through the shared client: %v", err)
	}
	// The enrolled Agent's capabilities include inventory and metrics, so its effective
	// permission set includes nodes.metrics.read. Human-only discovery tools are hidden
	// from an Agent catalogue because #10/#18/#40 refuse an Agent on those reads. The
	// owning user's ceiling still applies, and the RBAC authorizer re-checks every call.
	agentNames := make(map[string]bool, len(agentTools))
	for _, tool := range agentTools {
		agentNames[tool.Name] = true
	}
	for _, required := range []string{"fleetops_list_nodes", "fleetops_get_node_status", "fleetops_get_node_metrics"} {
		c.Require(agentNames[required], "the shared Agent client did not see %s (catalogue: %v)", required, agentNames)
	}
	for _, forbidden := range []string{"fleetops_list_resources", "fleetops_list_relationships", "fleetops_list_drifts", "fleetops_query_logs", "fleetops_list_policies"} {
		c.Require(!agentNames[forbidden], "the Agent catalogue advertised the human-only tool %s", forbidden)
	}
	c.Step("the shared harness client completed discovery, tool and resource reads")

	// --- 2026-07-28: stateless discovery and routing metadata ----------------
	discover := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 1, "server/discover", map[string]any{
		"client_info":         map[string]any{"name": "fleetops-harness", "version": "1.0.0"},
		"client_capabilities": map[string]any{"tools": true},
	}), mcpHeaders(mock.MCPRevision2026, "server/discover", ""))
	c.Require(discover.status == http.StatusOK,
		"server/discover: status = %d, want 200 (body: %s)", discover.status, truncateForReport(string(discover.payload), 300))
	c.Require(discover.header.Get(mock.HeaderSessionID) == "",
		"server/discover returned Mcp-Session-Id; the 2026-07-28 profile is stateless")
	discoverResult := mcpResultMap(c, decodeMCPEnvelope(c, discover, "server/discover"), "server/discover")
	c.Require(discoverResult["protocol_revision"] == mock.MCPRevision2026,
		"server/discover protocol_revision = %v, want %s", discoverResult["protocol_revision"], mock.MCPRevision2026)
	revisions, _ := discoverResult["supported_revisions"].([]any)
	c.Require(len(revisions) == 1 && revisions[0] == mock.MCPRevision2026,
		"server/discover supported_revisions = %v, want exactly [%s]", discoverResult["supported_revisions"], mock.MCPRevision2026)
	c.Step("server/discover advertised %s without creating a protocol session", mock.MCPRevision2026)

	tools := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 2, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(tools.status == http.StatusOK,
		"tools/list: status = %d, want 200 (body: %s)", tools.status, truncateForReport(string(tools.payload), 300))
	c.Require(tools.header.Get(mock.HeaderSessionID) == "", "tools/list returned Mcp-Session-Id on the stateless profile")
	toolsResult := mcpResultMap(c, decodeMCPEnvelope(c, tools, "tools/list"), "tools/list")
	toolItems, _ := toolsResult["tools"].([]any)
	c.Require(len(toolItems) >= 9, "tools/list returned %d tools, want at least the reads, task fallbacks and operation tools", len(toolItems))
	for _, required := range []string{
		"fleetops_list_nodes", "fleetops_get_node_status", "fleetops_get_node_metrics",
		"fleetops_get_task", "fleetops_cancel_task",
		"fleetops_plan_action", "fleetops_restart_service", "fleetops_restart_container",
		"fleetops_execute_approved_action",
		"fleetops_list_resources", "fleetops_list_relationships", "fleetops_get_plan",
	} {
		found := false
		for _, entry := range toolItems {
			tool, _ := entry.(map[string]any)
			if tool["name"] == required {
				found = true
				break
			}
		}
		c.Require(found, "tools/list did not advertise %s", required)
	}
	c.Step("tools/list returned the reads, task fallbacks, operation tools and Issue #35 discovery tools")

	listCall := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 3, "tools/call", map[string]any{
		"name": "fleetops_list_nodes", "arguments": map[string]any{},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_list_nodes"))
	c.Require(listCall.status == http.StatusOK,
		"tools/call fleetops_list_nodes: status = %d, want 200", listCall.status)
	listResult := mcpResultMap(c, decodeMCPEnvelope(c, listCall, "tools/call list"), "tools/call list")
	c.Require(listResult["isError"] != true, "fleetops_list_nodes returned an error result: %v", listResult)
	listing, _ := listResult["structuredContent"].(map[string]any)
	listItems, _ := listing["items"].([]any)
	c.Require(len(listItems) >= 2, "the owner's node list returned %d items, want at least 2", len(listItems))
	c.Step("tools/call fleetops_list_nodes returned %d visible nodes", len(listItems))

	resources := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 4, "resources/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "resources/list", ""))
	c.Require(resources.status == http.StatusOK, "resources/list: status = %d, want 200", resources.status)
	resourcesResult := mcpResultMap(c, decodeMCPEnvelope(c, resources, "resources/list"), "resources/list")
	resourceItems, _ := resourcesResult["resources"].([]any)
	c.Require(len(resourceItems) == 1, "resources/list returned %d resources, want 1", len(resourceItems))
	firstResource, _ := resourceItems[0].(map[string]any)
	c.Require(firstResource["uri"] == "fleetops://nodes", "the collection resource URI = %v", firstResource["uri"])

	collection := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 5, "resources/read", map[string]any{
		"uri": "fleetops://nodes",
	}), mcpHeaders(mock.MCPRevision2026, "resources/read", "fleetops://nodes"))
	c.Require(collection.status == http.StatusOK, "resources/read collection: status = %d, want 200", collection.status)
	collectionResult := mcpResultMap(c, decodeMCPEnvelope(c, collection, "resources/read collection"), "resources/read collection")
	contents, _ := collectionResult["contents"].([]any)
	c.Require(len(contents) == 1, "the collection read returned %d content blocks, want 1", len(contents))
	content, _ := contents[0].(map[string]any)
	text, _ := content["text"].(string)
	var page map[string]any
	if err := json.Unmarshal([]byte(text), &page); err != nil {
		c.Fail("the collection resource is not a JSON document: %v", err)
	}
	pageItems, _ := page["items"].([]any)
	c.Require(len(pageItems) >= 2, "the collection resource returned %d nodes, want at least 2", len(pageItems))

	nodeURI := "fleetops://nodes/" + string(node.ID)
	nodeRead := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 6, "resources/read", map[string]any{
		"uri": nodeURI,
	}), mcpHeaders(mock.MCPRevision2026, "resources/read", nodeURI))
	c.Require(nodeRead.status == http.StatusOK, "resources/read node: status = %d, want 200", nodeRead.status)
	nodeResult := mcpResultMap(c, decodeMCPEnvelope(c, nodeRead, "resources/read node"), "resources/read node")
	nodeContents, _ := nodeResult["contents"].([]any)
	c.Require(len(nodeContents) == 1, "the node read returned %d content blocks, want 1", len(nodeContents))
	c.Step("resources/list and resources/read served the collection and one node")

	// --- transport rejections ------------------------------------------------
	anonymous := newAnonymousMCPProbe(controlPlaneURL)
	unauthenticated := anonymous.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 7, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(unauthenticated.status == http.StatusUnauthorized,
		"an unauthenticated request returned %d, want 401", unauthenticated.status)
	unauthenticatedEnvelope := decodeMCPEnvelope(c, unauthenticated, "unauthenticated request")
	c.Require(string(unauthenticatedEnvelope.Code) == "unauthenticated",
		"an unauthenticated request returned code %q", unauthenticatedEnvelope.Code)

	mixed := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 7, "tools/list", map[string]any{}),
		mergeHeaders(mcpHeaders(mock.MCPRevision2026, "tools/list", ""), map[string]string{"Authorization": "Bearer synthetic"}))
	c.Require(mixed.status == http.StatusUnauthorized,
		"a cookie plus Authorization request returned %d, want 401", mixed.status)
	mixedEnvelope := decodeMCPEnvelope(c, mixed, "mixed credential request")
	c.Require(string(mixedEnvelope.Code) == "unauthenticated",
		"a mixed credential request returned code %q", mixedEnvelope.Code)
	mixedDelete := session.do(ctx, http.MethodDelete, "/mcp", "",
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025, "Authorization": "Bearer synthetic"})
	c.Require(mixedDelete.status == http.StatusUnauthorized,
		"a mixed credential DELETE returned %d, want 401", mixedDelete.status)
	c.Step("mixed credentials were refused on MCP POST and DELETE")

	// Human REST accepts only the browser session cookie; a Bearer header or a mixed
	// cookie plus Authorization header is refused even with a valid browser session.
	restRequest, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(controlPlaneURL, "/")+"/api/v1/nodes", nil)
	if err != nil {
		c.Fail("build human REST mixed-credential request: %v", err)
	}
	restRequest.Header.Set("Authorization", "Bearer synthetic")
	restResponse, err := browser.client.Do(restRequest)
	if err != nil {
		c.Fail("send human REST mixed-credential request: %v", err)
	}
	restPayload, readErr := io.ReadAll(io.LimitReader(restResponse.Body, 1<<20))
	_ = restResponse.Body.Close()
	c.Require(readErr == nil && restResponse.StatusCode == http.StatusUnauthorized,
		"a human REST request with a session cookie plus Authorization returned %d, want 401", restResponse.StatusCode)
	var restProblem generated.Problem
	c.Require(json.Unmarshal(restPayload, &restProblem) == nil && string(restProblem.Code) == "session_expired",
		"a human REST mixed-credential request returned %s, want session_expired", truncateForReport(string(restPayload), 300))
	c.Step("human REST refused a mixed session and Authorization credential")

	missingMethod := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 8, "tools/list", map[string]any{}),
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2026})
	c.Require(missingMethod.status == http.StatusBadRequest, "a missing Mcp-Method returned %d, want 400", missingMethod.status)
	missingMethodEnvelope := decodeMCPEnvelope(c, missingMethod, "missing Mcp-Method")
	c.Require(string(missingMethodEnvelope.Code) == "mcp_method_missing",
		"a missing Mcp-Method returned code %q", missingMethodEnvelope.Code)

	missingName := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 9, "tools/call", map[string]any{
		"name": "fleetops_get_node_status", "arguments": map[string]any{"node_id": string(node.ID)},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", ""))
	c.Require(missingName.status == http.StatusBadRequest, "a missing Mcp-Name returned %d, want 400", missingName.status)
	missingNameEnvelope := decodeMCPEnvelope(c, missingName, "missing Mcp-Name")
	c.Require(string(missingNameEnvelope.Code) == "mcp_name_invalid",
		"a missing Mcp-Name returned code %q", missingNameEnvelope.Code)

	sessionHeader := mcpHeaders(mock.MCPRevision2026, "tools/list", "")
	sessionHeader[mock.HeaderSessionID] = "session-from-the-2025-adapter"
	leakedSession := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 10, "tools/list", map[string]any{}), sessionHeader)
	c.Require(leakedSession.status == http.StatusBadRequest, "a 2026 request with Mcp-Session-Id returned %d, want 400", leakedSession.status)
	leakedSessionEnvelope := decodeMCPEnvelope(c, leakedSession, "2026 request with Mcp-Session-Id")
	c.Require(string(leakedSessionEnvelope.Code) == "mcp_method_unsupported",
		"a 2026 request with Mcp-Session-Id returned code %q", leakedSessionEnvelope.Code)

	wrongVersion := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 11, "tools/list", map[string]any{}),
		mcpHeaders("2023-01-01", "tools/list", ""))
	c.Require(wrongVersion.status == http.StatusBadRequest, "an unsupported revision returned %d, want 400", wrongVersion.status)
	wrongVersionEnvelope := decodeMCPEnvelope(c, wrongVersion, "unsupported revision")
	c.Require(string(wrongVersionEnvelope.Code) == "version_unsupported",
		"an unsupported revision returned code %q", wrongVersionEnvelope.Code)

	unknownMethod := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 12, "resources/subscribe", map[string]any{"uri": "fleetops://nodes"}),
		mcpHeaders(mock.MCPRevision2026, "resources/subscribe", ""))
	c.Require(unknownMethod.status == http.StatusNotFound, "an unknown method returned %d, want 404", unknownMethod.status)
	unknownMethodEnvelope := decodeMCPEnvelope(c, unknownMethod, "unknown method")
	c.Require(unknownMethodEnvelope.Error != nil && unknownMethodEnvelope.Error.Code == -32601,
		"an unknown method returned %+v, want JSON-RPC -32601", unknownMethodEnvelope.Error)

	oversized := session.do(ctx, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":13,"method":"tools/list","params":{"pad":"`+
		strings.Repeat("x", 5000)+`"}}`, mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(oversized.status == http.StatusRequestEntityTooLarge, "an oversized request returned %d, want 413", oversized.status)
	oversizedEnvelope := decodeMCPEnvelope(c, oversized, "oversized request")
	c.Require(string(oversizedEnvelope.Code) == "payload_too_large",
		"an oversized request returned code %q", oversizedEnvelope.Code)

	originHeaders := mcpHeaders(mock.MCPRevision2026, "tools/list", "")
	originHeaders["Origin"] = "http://evil.example"
	badOrigin := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 14, "tools/list", map[string]any{}), originHeaders)
	c.Require(badOrigin.status == http.StatusForbidden, "a foreign Origin returned %d, want 403", badOrigin.status)
	badOriginEnvelope := decodeMCPEnvelope(c, badOrigin, "foreign Origin")
	c.Require(string(badOriginEnvelope.Code) == "origin_rejected",
		"a foreign Origin returned code %q", badOriginEnvelope.Code)

	malformed := session.do(ctx, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":15,"method":"tools/list"`,
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(malformed.status == http.StatusBadRequest, "a malformed body returned %d, want 400", malformed.status)
	malformedEnvelope := decodeMCPEnvelope(c, malformed, "malformed body")
	c.Require(malformedEnvelope.Error != nil && malformedEnvelope.Error.Code == -32700,
		"a malformed body returned %+v, want JSON-RPC -32700", malformedEnvelope.Error)

	legacyGET := session.do(ctx, http.MethodGet, "/mcp", "", nil)
	c.Require(legacyGET.status == http.StatusMethodNotAllowed, "GET /mcp returned %d, want 405", legacyGET.status)
	legacySSE := session.do(ctx, http.MethodGet, "/sse", "", nil)
	c.Require(legacySSE.status == http.StatusMethodNotAllowed, "GET /sse returned %d, want 405", legacySSE.status)
	c.Step("unauthenticated, metadata, version, size, origin, method and legacy-transport rejections are stable")

	// --- 2025-11-25: isolated compatibility profile --------------------------
	initialize := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 20, "initialize", map[string]any{
		"protocolVersion": mock.MCPRevision2025,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "fleetops-harness-2025", "version": "1.0.0"},
	}), map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025})
	c.Require(initialize.status == http.StatusOK, "2025 initialize returned %d, want 200", initialize.status)
	compatibilitySession := initialize.header.Get(mock.HeaderSessionID)
	c.Require(compatibilitySession != "", "2025 initialize did not open a compatibility session")
	initializeResult := mcpResultMap(c, decodeMCPEnvelope(c, initialize, "2025 initialize"), "2025 initialize")
	c.Require(initializeResult["protocolVersion"] == mock.MCPRevision2025,
		"2025 initialize negotiated %v, want %s", initializeResult["protocolVersion"], mock.MCPRevision2025)

	compatibilityTools := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 21, "tools/list", map[string]any{}),
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025, mock.HeaderSessionID: compatibilitySession})
	c.Require(compatibilityTools.status == http.StatusOK,
		"2025 tools/list returned %d, want 200 (body: %s)", compatibilityTools.status, truncateForReport(string(compatibilityTools.payload), 300))
	compatibilityToolsResult := mcpResultMap(c, decodeMCPEnvelope(c, compatibilityTools, "2025 tools/list"), "2025 tools/list")
	compatibilityToolItems, _ := compatibilityToolsResult["tools"].([]any)
	c.Require(len(compatibilityToolItems) >= 9, "2025 tools/list returned %d tools, want at least the reads, task fallbacks and operation tools", len(compatibilityToolItems))
	for _, required := range []string{
		"fleetops_list_nodes", "fleetops_get_node_status", "fleetops_get_node_metrics",
		"fleetops_get_task", "fleetops_cancel_task",
		"fleetops_plan_action", "fleetops_execute_approved_action",
		"fleetops_list_resources", "fleetops_get_plan",
	} {
		found := false
		for _, entry := range compatibilityToolItems {
			tool, _ := entry.(map[string]any)
			if tool["name"] == required {
				found = true
				break
			}
		}
		c.Require(found, "2025 tools/list did not advertise %s", required)
	}

	withoutSession := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 22, "tools/list", map[string]any{}),
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025})
	c.Require(withoutSession.status == http.StatusBadRequest,
		"2025 tools/list without a session returned %d, want 400", withoutSession.status)
	withoutSessionEnvelope := decodeMCPEnvelope(c, withoutSession, "2025 tools/list without a session")
	c.Require(string(withoutSessionEnvelope.Code) == "mcp_method_unsupported",
		"2025 tools/list without a session returned code %q", withoutSessionEnvelope.Code)

	discoverOnCompatibility := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 23, "server/discover", map[string]any{}),
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025, mock.HeaderSessionID: compatibilitySession})
	c.Require(discoverOnCompatibility.status == http.StatusNotFound,
		"server/discover on the 2025 profile returned %d, want 404", discoverOnCompatibility.status)
	discoverOnCompatibilityEnvelope := decodeMCPEnvelope(c, discoverOnCompatibility, "2025 server/discover")
	c.Require(discoverOnCompatibilityEnvelope.Error != nil && discoverOnCompatibilityEnvelope.Error.Code == -32601,
		"server/discover on the 2025 profile returned %+v, want -32601", discoverOnCompatibilityEnvelope.Error)

	exerciseMetricHistory(ctx, t, c, controlPlaneURL, agentID, agentKey, node.ID, otherNode.ID, session, signed, compatibilitySession)

	terminate := session.do(ctx, http.MethodDelete, "/mcp", "",
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025, mock.HeaderSessionID: compatibilitySession})
	c.Require(terminate.status == http.StatusNoContent, "DELETE of a 2025 session returned %d, want 204", terminate.status)
	afterTerminate := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 24, "tools/list", map[string]any{}),
		map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025, mock.HeaderSessionID: compatibilitySession})
	c.Require(afterTerminate.status == http.StatusBadRequest,
		"a terminated 2025 session returned %d, want 400", afterTerminate.status)
	c.Step("the 2025-11-25 handshake, session requirement, 2026-method refusal and termination are isolated")

	// --- Agent identity and server-side re-authorization ---------------------
	c.Step("the signed Agent saw only the tools its resolved permissions allow")

	agentList := signed.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 31, "tools/call", map[string]any{
		"name": "fleetops_list_nodes", "arguments": map[string]any{},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_list_nodes"))
	c.Require(agentList.status == http.StatusOK, "the Agent list call returned %d, want 200", agentList.status)
	agentListResult := mcpResultMap(c, decodeMCPEnvelope(c, agentList, "Agent list call"), "Agent list call")
	c.Require(agentListResult["isError"] != true, "the Agent list call was denied: %v", agentListResult)
	agentListContent, _ := agentListResult["structuredContent"].(map[string]any)
	agentListItems, _ := agentListContent["items"].([]any)
	c.Require(len(agentListItems) == 1, "the Agent list returned %d nodes, want its own node only", len(agentListItems))
	if len(agentListItems) == 1 {
		item, _ := agentListItems[0].(map[string]any)
		c.Require(item["id"] == string(node.ID), "the Agent list returned node %v, want %v", item["id"], node.ID)
	}

	agentOther := signed.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 32, "tools/call", map[string]any{
		"name": "fleetops_get_node_status", "arguments": map[string]any{"node_id": string(otherNode.ID)},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_get_node_status"))
	c.Require(agentOther.status == http.StatusOK, "the Agent out-of-scope call returned %d, want 200", agentOther.status)
	agentOtherResult := mcpResultMap(c, decodeMCPEnvelope(c, agentOther, "Agent out-of-scope call"), "Agent out-of-scope call")
	c.Require(agentOtherResult["isError"] == true, "the Agent read another node: %v", agentOtherResult)
	agentOtherProblem, _ := agentOtherResult["fleetops_problem"].(map[string]any)
	c.Require(agentOtherProblem["code"] == "permission_denied",
		"the Agent out-of-scope call reported %v, want permission_denied", agentOtherProblem["code"])

	unknownNode := uuid.NewString()
	agentUnknown := signed.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 33, "tools/call", map[string]any{
		"name": "fleetops_get_node_status", "arguments": map[string]any{"node_id": unknownNode},
	}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_get_node_status"))
	c.Require(agentUnknown.status == http.StatusOK, "the Agent unknown-node call returned %d, want 200", agentUnknown.status)
	agentUnknownResult := mcpResultMap(c, decodeMCPEnvelope(c, agentUnknown, "Agent unknown node"), "Agent unknown node")
	agentUnknownProblem, _ := agentUnknownResult["fleetops_problem"].(map[string]any)
	c.Require(agentUnknownProblem["code"] == "permission_denied",
		"an unknown node and an unauthorized node must look identical, got %v", agentUnknownProblem["code"])

	agentResource := signed.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 34, "resources/read", map[string]any{
		"uri": "fleetops://nodes/" + string(otherNode.ID),
	}), mcpHeaders(mock.MCPRevision2026, "resources/read", "fleetops://nodes/"+string(otherNode.ID)))
	c.Require(agentResource.status == http.StatusBadRequest, "the Agent out-of-scope resource read returned %d, want 400", agentResource.status)
	agentResourceEnvelope := decodeMCPEnvelope(c, agentResource, "Agent out-of-scope resource")
	c.Require(agentResourceEnvelope.Error != nil && agentResourceEnvelope.Error.Code == -32602,
		"the Agent out-of-scope resource returned %+v, want -32602", agentResourceEnvelope.Error)
	c.Step("a signed Agent lists only its own node; every other node read is re-authorized and denied")

	// --- #21: capability grant -> MCP plan -> approval -> MCP execute -> task -----------------
	//
	// The host side is simulated: CI has no systemd or Docker daemon, so this proves the
	// product pipeline and the capability gate, not a real service-manager mutation. The Agent
	// claim/result calls use the real signed Agent transport and the real Task Engine.
	operationStart := time.Now()
	unitResourceID := resourceid.Unit(domain.NodeID(node.ID), "nginx.service")
	inventory := generated.InventoryReport{
		BatchID:         generated.BatchID(uuid.NewString()),
		NodeID:          node.ID,
		AgentIdentityID: generated.AgentIdentityID(agentID),
		CollectedAt:     time.Now().UTC(),
		Resources: []generated.Resource{{
			ID:          generated.ResourceID(unitResourceID),
			Kind:        generated.ResourceKindSystemdUnit,
			NodeID:      &node.ID,
			DisplayName: "nginx.service",
			Visibility:  generated.ResourceVisibilityActive,
		}},
	}
	status, raw := signedAgentREST(ctx, t, controlPlaneURL, agentID, agentKey, "/api/v1/agent/inventory", inventory)
	c.Require(status == http.StatusOK, "the signed Agent inventory report returned %d, want 200 (body %s)",
		status, problemText(raw))

	heartbeat := generated.HeartbeatRequest{
		AgentID:        generated.AgentIdentityID(agentID),
		SentAt:         time.Now().UTC(),
		AgentVersion:   "mcp-harness",
		ConfigRevision: 0,
	}
	status, raw = signedAgentREST(ctx, t, controlPlaneURL, agentID, agentKey, "/api/v1/agent/heartbeat", heartbeat)
	c.Require(status == http.StatusOK, "the signed Agent heartbeat returned %d, want 200 (body %s)",
		status, problemText(raw))

	grant := generated.AgentCapabilityGrant{Capabilities: []generated.AgentCapabilityGrantItem{
		{Kind: generated.AgentCapabilityKindInventory},
		{Kind: generated.AgentCapabilityKindMetrics},
		{Kind: generated.AgentCapabilityKindEvents},
		{Kind: generated.AgentCapabilityKindConfigSnapshot},
		{Kind: generated.AgentCapabilityKindSystemdLifecycle},
	}}
	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/agents/"+agentID+"/capabilities", grant, "")
	c.Require(err == nil && status == http.StatusOK,
		"granting systemd_lifecycle returned status=%d err=%v (body %s)", status, err, problemText(raw))

	approveRestart := func(id int, suffix string) (string, string, string) {
		planCall := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, id, "tools/call", map[string]any{
			"name": "fleetops_plan_action",
			"arguments": map[string]any{
				"operation":       "systemd.unit.restart",
				"node_id":         node.ID,
				"targets":         []string{unitResourceID},
				"idempotency_key": "op-plan-" + suffix,
			},
		}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_plan_action"))
		c.Require(planCall.status == http.StatusOK, "MCP plan_action returned %d (body %s)",
			planCall.status, truncateForReport(string(planCall.payload), 300))
		planResult := mcpResultMap(c, decodeMCPEnvelope(c, planCall, "MCP plan_action"), "MCP plan_action")
		c.Require(planResult["isError"] != true, "MCP plan_action returned an error: %v", planResult)
		planView, _ := planResult["structuredContent"].(map[string]any)
		planID, _ := planView["plan_id"].(string)
		planFingerprint, _ := planView["fingerprint"].(string)
		c.Require(planID != "" && planFingerprint != "", "MCP plan_action returned no plan id/fingerprint: %v", planView)
		c.Require(planView["requires_approval"] == true, "MCP plan_action did not require approval: %v", planView)

		decisionReason := "approved by the MCP operation acceptance case"
		approval := generated.ApprovalDecision{
			Decision:            "approve",
			StepUpMethod:        generated.StepUpMethodTOTP,
			Reason:              &decisionReason,
			ExpectedFingerprint: &planFingerprint,
		}
		status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/plans/"+planID+"/approval", approval, "")
		var refusal generated.Problem
		c.Require(err == nil && status == http.StatusForbidden && json.Unmarshal(raw, &refusal) == nil &&
			string(refusal.Code) == "step_up_required", "recovery session accepted a TOTP claim or returned an unexpected refusal: %d", status)
		approval.StepUpMethod = generated.StepUpMethodRecoveryCode
		status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/plans/"+planID+"/approval", approval, "")
		c.Require(err == nil && status == http.StatusOK,
			"REST plan approval returned status=%d err=%v (body %s)", status, err, problemText(raw))

		executeCall := session.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, id+1, "tools/call", map[string]any{
			"name": "fleetops_execute_approved_action",
			"arguments": map[string]any{
				"plan_id":          planID,
				"plan_fingerprint": planFingerprint,
				"idempotency_key":  "op-exec-" + suffix,
			},
		}), mcpHeaders(mock.MCPRevision2026, "tools/call", "fleetops_execute_approved_action"))
		c.Require(executeCall.status == http.StatusOK, "MCP execute_approved_action returned %d (body %s)",
			executeCall.status, truncateForReport(string(executeCall.payload), 300))
		executeResult := mcpResultMap(c, decodeMCPEnvelope(c, executeCall, "MCP execute_approved_action"), "MCP execute_approved_action")
		c.Require(executeResult["isError"] != true, "MCP execute_approved_action returned an error: %v", executeResult)
		taskView, _ := executeResult["structuredContent"].(map[string]any)
		taskID, _ := taskView["task_id"].(string)
		c.Require(taskID != "", "MCP execute_approved_action returned no task id: %v", taskView)
		return planID, planFingerprint, taskID
	}
	planID, planFingerprint, taskID := approveRestart(50, "case")

	wrongKey, err := (identity.MLDSA65Provider{}).Generate()
	if err != nil {
		c.Fail("generate a wrong-signature key: %v", err)
	}
	exerciseSignedTaskLoop(ctx, t, c, topo, browser, agentID, planID, planFingerprint, taskID, agentKey, wrongKey, grant)
	status, raw, err = browser.do(ctx, http.MethodGet, "/api/v1/tasks/"+taskID, nil, "")
	c.Require(err == nil && status == http.StatusOK,
		"reading the executed task returned status=%d err=%v (body %s)", status, err, problemText(raw))
	var readback generated.Task
	if err := json.Unmarshal(raw, &readback); err != nil {
		c.Fail("decode the executed task readback: %v", err)
	}
	c.Require(readback.Status == generated.TaskStatusSucceeded,
		"the executed task is %s, want succeeded", readback.Status)
	c.Require(len(readback.Steps) == 1 && readback.Steps[0].Status == generated.StepStatusSucceeded,
		"the executed task steps are %+v, want one succeeded step", readback.Steps)
	c.Require(readback.Steps[0].ResultSummary["observed_state"] == "active",
		"the completed step did not preserve the observed unit state")
	c.Step("capability grant -> MCP plan -> REST approval -> MCP execute -> signed Agent claim/result -> task readback completed in %s",
		time.Since(operationStart).Round(time.Millisecond))

	listenBody := func(id int) string {
		return mcpRequestBody(t, id, "subscriptions/listen", map[string]any{
			"notifications": map[string]any{
				"resourcesListChanged":  true,
				"resourceSubscriptions": []string{"fleetops://nodes"},
			},
		})
	}
	ownerStream, err := session.listen(ctx, listenBody(40), mcpHeaders(mock.MCPRevision2026, "subscriptions/listen", ""))
	if err != nil {
		c.Fail("open the owner listen stream: %v", err)
	}
	ownerAck, isKeepAlive, err := ownerStream.nextMessage(ctx)
	if err != nil {
		c.Fail("read the owner listen acknowledgement: %v", err)
	}
	if isKeepAlive {
		c.Fail("the first owner listen frame was a keep-alive")
	}
	c.Require(ownerAck.Method == mcp.NotificationSubscriptionsAcknowledged,
		"the first listen notification = %q, want the acknowledgement", ownerAck.Method)
	ownerMeta, _ := ownerAck.Params["_meta"].(map[string]any)
	c.Require(ownerMeta[mcp.SubscriptionIDMetaKey] == float64(40),
		"the listen acknowledgement subscriptionId = %v, want 40", ownerMeta[mcp.SubscriptionIDMetaKey])
	ownerStream.close()

	reconnected, err := session.listen(ctx, listenBody(41), mcpHeaders(mock.MCPRevision2026, "subscriptions/listen", ""))
	if err != nil {
		c.Fail("reconnect the owner listen stream: %v", err)
	}
	reconnectedAck, isKeepAlive, err := reconnected.nextMessage(ctx)
	if err != nil {
		c.Fail("read the reconnected acknowledgement: %v", err)
	}
	if isKeepAlive {
		c.Fail("the first reconnected frame was a keep-alive")
	}
	c.Require(reconnectedAck.Method == mcp.NotificationSubscriptionsAcknowledged,
		"the reconnected first notification = %q, want the acknowledgement", reconnectedAck.Method)
	reconnectedMeta, _ := reconnectedAck.Params["_meta"].(map[string]any)
	c.Require(reconnectedMeta[mcp.SubscriptionIDMetaKey] == float64(41),
		"the reconnected subscriptionId = %v, want 41", reconnectedMeta[mcp.SubscriptionIDMetaKey])
	reconnected.close()
	c.Step("subscriptions/listen established, acknowledged and reconnected with a new request id")
	exerciseListenCredential(ctx, t, c, browser, signed, agentID, controlPlaneURL, generated.AgentCredentialKindStaticToken, 71, listenBody(71))
	exerciseListenCredential(ctx, t, c, browser, signed, agentID, controlPlaneURL, generated.AgentCredentialKindOauthClient, 72, listenBody(72))

	lostPlan, lostFingerprint, lostID := approveRestart(54, "lost-response")
	c.Require(lostID != taskID, "response loss case reused the completed task")
	exerciseLostTaskResponses(ctx, t, c, topo, agentID, lostPlan, lostFingerprint, lostID, agentKey)

	exerciseGrantWithdrawal(ctx, c, topo, browser, agentID, agentKey, approveRestart)

	_, _, heldID := approveRestart(52, "revoke")
	c.Require(heldID != taskID && heldID != lostID, "revocation reused a completed task")
	checkRevokedClaim := holdSignedTask(ctx, t, c, topo, browser, agentID, heldID, agentKey)

	agentStream, err := signed.listen(ctx, listenBody(42), mcpHeaders(mock.MCPRevision2026, "subscriptions/listen", ""))
	if err != nil {
		c.Fail("open the Agent listen stream: %v", err)
	}
	agentAck, isKeepAlive, err := agentStream.nextMessage(ctx)
	if err != nil {
		c.Fail("read the Agent listen acknowledgement: %v", err)
	}
	if isKeepAlive {
		c.Fail("the first Agent listen frame was a keep-alive")
	}
	c.Require(agentAck.Method == mcp.NotificationSubscriptionsAcknowledged,
		"the Agent listen first notification = %q", agentAck.Method)
	seenKeepAlive := false
	for !seenKeepAlive {
		_, isKeepAlive, err = agentStream.nextMessage(ctx)
		if err != nil {
			c.Fail("read an Agent listen keep-alive: %v", err)
		}
		seenKeepAlive = isKeepAlive
	}
	c.Step("the Agent listen stream stayed open through a keep-alive")

	forged := newSignedMCPProbe(agentID, wrongKey, controlPlaneURL)
	forgedRequest := forged.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 35, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(forgedRequest.status == http.StatusUnauthorized,
		"a request signed by another key returned %d, want 401", forgedRequest.status)

	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/agents/"+agentID+"/revoke",
		generated.AgentRevocationRequest{ReasonCode: "harness_revocation"}, "mcp-revoke-agent")
	if err != nil || status != http.StatusOK {
		c.Fail("revoke the enrolled Agent: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	closed := false
	for !closed {
		message, isKeepAlive, readErr := agentStream.nextMessage(ctx)
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				c.Fail("the Agent listen stream closed abruptly instead of sending the graceful result")
			}
			c.Fail("read the Agent listen close result: %v", readErr)
		}
		if isKeepAlive {
			continue
		}
		if message.Result != nil {
			closeMeta, _ := message.Result["_meta"].(map[string]any)
			c.Require(closeMeta[mcp.SubscriptionIDMetaKey] == float64(42),
				"the listen close subscriptionId = %v, want 42", closeMeta[mcp.SubscriptionIDMetaKey])
			closed = true
		}
	}
	agentStream.close()
	c.Step("revoking the Agent ended its listen stream with the graceful result")
	checkRevokedClaim()

	revoked := signed.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 36, "tools/list", map[string]any{}),
		mcpHeaders(mock.MCPRevision2026, "tools/list", ""))
	c.Require(revoked.status == http.StatusUnauthorized,
		"a revoked Agent returned %d, want 401 on the next request", revoked.status)
	c.Step("an Agent identity is re-authenticated on every request; revocation takes effect immediately")

	c.Pass()
}

func mergeHeaders(base, extra map[string]string) map[string]string {
	merged := make(map[string]string, len(base)+len(extra))
	for key, value := range base {
		merged[key] = value
	}
	for key, value := range extra {
		merged[key] = value
	}
	return merged
}
