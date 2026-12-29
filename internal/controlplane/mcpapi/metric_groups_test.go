package mcpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type metricSessions struct{ user domain.User }

func (s metricSessions) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	return app.AuthContext{User: s.user}, nil
}

type metricGroupProbe struct {
	calls int
	err   error
}

func (p *metricGroupProbe) MetricGroupAllows(context.Context, app.Actor, domain.NodeID) (bool, error) {
	p.calls++
	return true, p.err
}

func TestMetricGroupAuthorization(t *testing.T) {
	ctx := context.Background()
	nodeID := "node-a"
	groupID := "group-a"
	target := mcp.Target{Action: mcp.ActionReadNodeMetrics, NodeID: &nodeID}
	actor := app.Actor{
		Principal:   domain.Principal{Kind: contract.PrincipalKindUser, ID: "user"},
		Permissions: []domain.Permission{domain.PermissionMCPRead, domain.PermissionNodesMetricsRead},
		Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: groupID}},
	}
	recorder := &denialRecorder{}
	auth := &mcp.PermissionAuthorizer{Denials: recorder}
	check := func(a app.Actor, request mcp.Target, want bool) {
		t.Helper()
		d, err := auth.Authorize(ctx, a, request)
		if err != nil || d.Allowed != want {
			t.Fatalf("decision=%+v error=%v want allowed=%t", d, err, want)
		}
	}
	check(actor, target, false)
	asserted := target
	asserted.NodeGroupID = &groupID
	check(actor, asserted, false)
	probe := &metricGroupProbe{err: errors.New("lookup unavailable")}
	auth.MetricGroups = probe
	for _, permissions := range [][]domain.Permission{{domain.PermissionMCPRead}, {domain.PermissionNodesMetricsRead}} {
		restricted := actor
		restricted.Permissions = permissions
		check(restricted, target, false)
	}
	invalid := actor
	invalid.Principal.Kind = contract.PrincipalKindAgent
	check(invalid, target, false)
	invalid = actor
	invalid.Principal.ID = ""
	check(invalid, target, false)
	for _, scope := range []domain.ResourceScope{domain.InstanceScope(), {Type: contract.ScopeTypeNode, ID: nodeID}} {
		direct := actor
		direct.Scopes = []domain.ResourceScope{scope}
		check(direct, target, true)
	}
	if probe.calls != 0 {
		t.Fatal("group lookup ran without a valid group-scoped request")
	}
	check(actor, target, false)
	if !recorder.hasTargetReason(contract.ScopeTypeNode, nodeID, "scope_lookup_failed") {
		t.Fatal("missing audited group lookup failure")
	}
	probe.err = nil
	check(actor, target, true)
	check(actor, mcp.Target{Action: mcp.ActionReadNode, NodeID: &nodeID}, false)
	if probe.calls != 2 {
		t.Fatalf("membership reads = %d, want 2", probe.calls)
	}
}

func TestMetricGroupHTTPRead(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path: filepath.Join(dir, "fleetops.db"), BackupDirectory: filepath.Join(dir, "backups"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const (
		nodeID  = "82222222-2222-2222-2222-222222222222"
		agentID = "83333333-3333-3333-3333-333333333333"
		userID  = "81111111-1111-1111-1111-111111111111"
	)
	now := time.Now().UTC().Add(-time.Minute)
	group, err := domain.NewNodeGroup("94444444-4444-4444-8444-444444444444", "metrics", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatal(err)
	}
	node, err := domain.NewNode(nodeID, "history", now)
	if err != nil {
		t.Fatal(err)
	}
	node.NodeGroupID = &group.ID
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatal(err)
	}
	if err := store.Users().CreateUser(ctx, persistence.UserAccount{ID: userID, Username: "reader"}); err != nil {
		t.Fatal(err)
	}
	identity, err := domain.NewAgentIdentity(agentID, nodeID, "fingerprint", contract.AgentKeyAlgorithmMLDsaX65, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Agents().CreateAgentIdentity(ctx, *identity, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Telemetry().ApplyMetricBatch(ctx, domain.MetricBatch{
		BatchID: "history", AgentID: agentID, NodeID: nodeID, Tier: contract.UploadTierNormal,
		Samples: []domain.MetricSample{{
			SampleID: "one", SeriesKey: "system.load", SampledAt: now,
			Kind: contract.MetricKindGauge, Unit: contract.MetricUnitCount, Value: 7,
		}},
	}, now); err != nil {
		t.Fatal(err)
	}
	service, err := telemetry.New(telemetry.Config{Repository: store.Telemetry()})
	if err != nil {
		t.Fatal(err)
	}
	recorder := &denialRecorder{}
	handler, err := New(Config{
		Nodes: unwiredNodes{}, Denials: recorder, MetricGroups: service,
		Metrics: MetricReader{History: telemetry.History{Source: store}},
		Sessions: metricSessions{user: domain.User{
			ID: userID, Username: "reader", Role: domain.RoleViewer,
			Permissions: []domain.Permission{domain.PermissionMCPRead, domain.PermissionNodesMetricsRead},
			Scopes:      []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: group.ID}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	call := func(id string) map[string]any {
		t.Helper()
		status, envelope := mcpPost(t, server,
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleetops_get_node_metrics","arguments":{"node_id":"`+id+`"}}}`,
			map[string]string{"Mcp-Method": "tools/call", "Mcp-Name": mcp.ToolGetNodeMetrics, "MCP-Protocol-Version": "2026-07-28"})
		result, ok := envelope["result"].(map[string]any)
		if status != http.StatusOK || !ok {
			t.Fatalf("metric HTTP response %d, expected tool result", status)
		}
		return result
	}
	content, _ := call(nodeID)["structuredContent"].(map[string]any)
	points, _ := content["points"].([]any)
	if len(points) != 1 {
		t.Fatalf("group returned %d samples, want one", len(points))
	}
	point, _ := points[0].(map[string]any)
	if point["value"] != float64(7) {
		t.Fatal("group sample value mismatch")
	}
	node.NodeGroupID = nil
	if err := store.Nodes().UpdateNode(ctx, *node); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{nodeID, "85555555-5555-5555-8555-555555555555"} {
		result := call(id)
		problem, _ := result["fleetops_problem"].(map[string]any)
		if result["isError"] != true || result["structuredContent"] != nil || problem["code"] != "permission_denied" ||
			!recorder.hasTargetReason(contract.ScopeTypeNode, id, "scope_not_granted") {
			t.Fatal("expected a non-enumerating audited refusal")
		}
	}
}
