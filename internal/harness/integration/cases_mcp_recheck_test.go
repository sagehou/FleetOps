package integration

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// exerciseMCPRecheck keeps the same browser identity and compatibility session
// while narrowing the persisted scope behind two previously successful reads.
func exerciseMCPRecheck(t *testing.T, c *caseRecorder) {
	binaries := binariesDir()
	if binaries == "" {
		c.Skip("the MCP scope check requires FLEETOPS_HARNESS_BINARIES")
	}
	ctx, cancel := timeoutContext(t, 2*time.Minute)
	defer cancel()
	topo := startTopology(ctx, t, topology.Options{BinariesDir: binaries})
	topo.AppendControlPlaneArgs("-secure-cookies=false")
	c.NoError(topo.StartControlPlane(ctx), "start the Control Plane")
	base := topo.ControlPlaneURL()
	c.NoError(waitForHTTPStatus(ctx, base+"/api/v1/health/live", 20*time.Second), "wait for the Control Plane")
	browser := bootstrapOwnerSession(ctx, t, c, topo, base)
	const removedName = "mcp-recheck-removed"
	removed := string(createMCPNode(ctx, c, browser, removedName, "recheck-first").ID)
	kept := string(createMCPNode(ctx, c, browser, "mcp-recheck-kept", "recheck-second").ID)
	db, err := newSQLiteProbe(filepath.Join(topo.ControlPlaneDataDir(), "fleetops.db"))
	c.NoError(err, "open the disposable scope fixture")
	defer func() { _ = db.close() }()
	var owner string
	c.NoError(db.db.QueryRowContext(ctx, "SELECT id FROM users WHERE username = 'owner'").Scan(&owner), "find the logged-in owner")

	client := newSessionMCPProbe(browser, base)
	initResponse := client.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, 1, "initialize", map[string]any{
		"protocolVersion": mock.MCPRevision2025,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "scope-recheck", "version": "1.0"},
	}), map[string]string{mock.HeaderProtocolRev: mock.MCPRevision2025})
	session := initResponse.header.Get(mock.HeaderSessionID)
	c.Require(initResponse.status == http.StatusOK && session != "", "compatibility initialization failed")
	shared.report.Redactor().Register(session)
	requestID := 1
	request := func(version, method, name string, params map[string]any, want int) mcpEnvelope {
		t.Helper()
		requestID++
		headers := mcpHeaders(version, method, name)
		if version == mock.MCPRevision2025 {
			headers = map[string]string{mock.HeaderProtocolRev: version, mock.HeaderSessionID: session}
		}
		response := client.do(ctx, http.MethodPost, "/mcp", mcpRequestBody(t, requestID, method, params), headers)
		c.Require(response.status == want, "%s %s returned %d, want %d", version, method, response.status, want)
		if version == mock.MCPRevision2026 {
			c.Require(response.header.Get(mock.HeaderSessionID) == "", "stateless request opened a session")
		}
		if want != http.StatusOK {
			c.Require(!strings.Contains(string(response.payload), removedName), "error disclosed a node name")
		}
		return decodeMCPEnvelope(c, response, method)
	}
	const tool = "fleetops_get_node_status"
	const collection = "fleetops://nodes"
	uri := collection + "/" + removed
	status := func(version, id string) map[string]any {
		result := request(version, "tools/call", tool, map[string]any{
			"name": tool, "arguments": map[string]any{"node_id": id},
		}, http.StatusOK)
		return mcpResultMap(c, result, tool)
	}
	read := func(version, resource string) string {
		result := request(version, "resources/read", resource, map[string]any{"uri": resource}, http.StatusOK)
		contents, _ := mcpResultMap(c, result, "resource")["contents"].([]any)
		c.Require(len(contents) == 1, "%s expected one resource", version)
		block, _ := contents[0].(map[string]any)
		value, _ := block["text"].(string)
		return value
	}
	checkNode := func(version, id string) {
		result := status(version, id)
		node, _ := result["structuredContent"].(map[string]any)
		c.Require(result["isError"] != true && node["id"] == id, "%s expected readable node status", version)
		var resource struct {
			ID string `json:"id"`
		}
		c.NoError(json.Unmarshal([]byte(read(version, collection+"/"+id)), &resource), "decode node resource")
		c.Require(resource.ID == id, "%s read a different node", version)
	}
	versions := []string{mock.MCPRevision2026, mock.MCPRevision2025}
	for _, version := range versions {
		list := request(version, "tools/list", "", map[string]any{}, http.StatusOK)
		items, _ := mcpResultMap(c, list, "tools")["tools"].([]any)
		found := false
		for _, item := range items {
			entry, _ := item.(map[string]any)
			if entry["name"] == tool {
				found = true
			}
		}
		c.Require(found, "%s did not advertise the node status tool", version)
		checkNode(version, removed)
		page := read(version, collection)
		c.Require(strings.Contains(page, kept) && strings.Contains(page, removed), "%s initial collection missing nodes", version)
		c.Step("%s discovered and called the status tool and read the node and collection", version)
	}

	const listen = "subscriptions/listen"
	filter := map[string]any{"notifications": map[string]any{"resourceSubscriptions": []string{uri}}}
	requestID++
	stream, err := client.listen(ctx, mcpRequestBody(t, requestID, listen, filter), mcpHeaders(mock.MCPRevision2026, listen, ""))
	c.NoError(err, "open the authorized subscription")
	ack, _, err := stream.nextMessage(ctx)
	stream.close()
	c.NoError(err, "read the subscription acknowledgement")
	accepted, _ := ack.Params["notifications"].(map[string]any)
	uris, _ := accepted["resourceSubscriptions"].([]any)
	c.Require(ack.Method == mcp.NotificationSubscriptionsAcknowledged && len(uris) == 1 && uris[0] == uri,
		"the authorized resource subscription was not acknowledged")

	// The public user patch has no scope field. Change one fixture row atomically
	// and let the running product resolve each subsequent request normally.
	update, err := db.db.ExecContext(ctx, `UPDATE user_scopes SET scope_type = 'node', scope_id = ?
		WHERE user_id = ? AND scope_type = 'instance'`, kept, owner)
	c.NoError(err, "narrow the disposable account scope")
	changed, err := update.RowsAffected()
	c.NoError(err, "check the changed scope count")
	c.Require(changed == 1, "expected a single instance grant")
	c.Step("narrowed the stored grant without replacing the browser or compatibility session")

	denials := func() int {
		count, err := db.count(ctx, `SELECT COUNT(*) FROM audit_events
			WHERE action = 'authz.denied' AND outcome = 'denied' AND transport = 'mcp'
			  AND actor_kind = 'user' AND actor_id = ? AND sensitivity = 'sensitive'
			  AND redaction_profile = 'standard' AND credential_fingerprint = ''
			  AND json_array_length(target) = 1 AND json_extract(target, '$[0].scope_type') = 'node'
			  AND json_extract(target, '$[0].scope_id') = ?
			  AND json_extract(detail, '$.reason') = 'scope_not_granted'
			  AND NOT EXISTS (SELECT 1 FROM json_each(audit_events.detail) WHERE key <> 'reason')`, owner, removed)
		c.NoError(err, "inspect redacted MCP denials")
		return count
	}
	for _, version := range versions {
		before := denials()
		result := status(version, removed)
		problem, _ := result["fleetops_problem"].(map[string]any)
		encoded, err := json.Marshal(result)
		c.NoError(err, "encode the denied tool result")
		c.Require(result["isError"] == true && problem["code"] == "permission_denied" && !strings.Contains(string(encoded), removedName),
			"%s reused the earlier status grant", version)
		c.Require(denials() == before+1, "%s missing tool denial audit", version)
		before = denials()
		rejected := request(version, "resources/read", uri, map[string]any{"uri": uri}, http.StatusBadRequest)
		c.Require(rejected.Error != nil && rejected.Error.Code == -32602 && len(rejected.Result) == 0,
			"%s did not reject the previously read resource", version)
		c.Require(denials() == before+1, "%s missing resource denial audit", version)
		page := read(version, collection)
		c.Require(strings.Contains(page, kept) && !strings.Contains(page, removed) && !strings.Contains(page, removedName),
			"%s collection did not reflect the narrower grant", version)
		const listTool = "fleetops_list_nodes"
		list := request(version, "tools/call", listTool, map[string]any{
			"name": listTool, "arguments": map[string]any{},
		}, http.StatusOK)
		listed, _ := mcpResultMap(c, list, listTool)["structuredContent"].(map[string]any)
		items, _ := listed["items"].([]any)
		c.Require(len(items) == 1, "%s expected one listed node", version)
		item, _ := items[0].(map[string]any)
		c.Require(item["id"] == kept, "%s listed the wrong node", version)
		checkNode(version, kept)
		c.Step("%s denied the former tool and resource, audited both, and returned only the retained node", version)
	}
	before := denials()
	rejected := request(mock.MCPRevision2026, listen, "", filter, http.StatusBadRequest)
	c.Require(rejected.Error != nil && rejected.Error.Code == -32602 && denials() == before+1, "missing subscription refusal or audit")
	before = denials()
	unsupported := request(mock.MCPRevision2025, listen, "", filter, http.StatusNotFound)
	c.Require(unsupported.Error != nil && unsupported.Error.Code == -32601 && denials() == before, "compatibility profile accepted a 2026 subscription")
	c.Step("2026 rejected and audited the removed subscription while 2025 rejected the unsupported method")
}
