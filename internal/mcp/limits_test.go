package mcp_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// Response bounds, argument strictness and pagination.
//
// These are the behaviours that keep one authorized caller from turning a read-only surface
// into either a fleet-wide dump or a context blow-up, so each has a test rather than only a
// comment.

// TestOversizedResultIsRejectedNotTruncated proves the size limit refuses instead of cutting
// a document short.
//
// A truncated list is indistinguishable from a complete one, so a client cannot tell that it
// is missing rows. The limit therefore produces a stable `payload_too_large` failure with a
// recovery hint, and never a shorter page with a success flag.
func TestOversizedResultIsRejectedNotTruncated(t *testing.T) {
	t.Parallel()

	// A metric window with many long series keys is the realistic way to blow the budget: the
	// point count is already capped, so key width is what decides the encoded size.
	points := make([]mcp.MetricPoint, 0, 500)
	sampledAt := time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 500; i++ {
		points = append(points, mcp.MetricPoint{
			SeriesKey: "series." + strings.Repeat("k", 180) + "." + strings.Repeat("v", 20),
			Kind:      "gauge",
			Unit:      "percent",
			Value:     float64(i),
			SampledAt: sampledAt,
		})
	}
	metrics := &fakeMetrics{result: mcp.NodeMetrics{
		NodeID: "n1",
		From:   sampledAt.Add(-time.Hour),
		To:     sampledAt,
		Points: points,
	}}
	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNodeMetrics: {"*"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), metrics)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), callTool(actor, "fleetops_get_node_metrics", map[string]any{"node_id": "n1"}))
	if reply.Status != 200 {
		// The oversized result travels as a tool-level failure, not a protocol error.
		t.Fatalf("status = %d, want 200 with isError set (body %+v)", reply.Status, reply.Body)
	}
	result := resultOf(t, reply)
	if result["isError"] != true {
		t.Fatalf("a result above the size limit was returned as a success")
	}
	if _, present := result["structuredContent"]; present {
		t.Errorf("the oversized result still carries structuredContent, so it was not refused")
	}
	problem, ok := result["fleetops_problem"].(map[string]any)
	if !ok {
		t.Fatalf("refusal carries no problem document: %+v", result)
	}
	if problem["code"] != "payload_too_large" {
		t.Errorf("problem code = %v, want payload_too_large", problem["code"])
	}
	if problem["recovery"] != "fix_request" {
		t.Errorf("recovery = %v, want fix_request so the caller narrows the request", problem["recovery"])
	}
	if problem["request_id"] == "" || problem["request_id"] == nil {
		t.Errorf("the refusal carries no request correlation identifier")
	}
}

// TestUnknownArgumentIsRejected proves the advertised closed schema is enforced.
//
// Silently ignoring an undeclared argument is the dangerous direction: a caller that
// misspells a filter would receive the unfiltered fleet believing it had narrowed it.
func TestUnknownArgumentIsRejected(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: {"*"}}}
	nodes := newFakeNodeService(t, testNode(t, "n1", "one"))
	server := newServer(t, authorizer, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), callTool(actor, "fleetops_list_nodes", map[string]any{
		"status": []any{"active"},
		"querry": "typo",
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
		t.Errorf("error code = %d, want -32602", code)
	}
	if nodes.listCalls != 0 {
		t.Errorf("a rejected call still reached the data layer")
	}
}

// TestPaginationIsForwardedAndClamped pins the three pagination behaviours: the caller's
// cursor reaches the application service unchanged, a page reports whether more exists, and
// an oversized limit is clamped with the applied size reported back.
func TestPaginationIsForwardedAndClamped(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: {"*"},
		mcp.ActionReadNode:  {"*"},
	}}
	nodes := newFakeNodeService(t,
		testNode(t, "n1", "one"),
		testNode(t, "n2", "two"),
		testNode(t, "n3", "three"),
	)
	server := newServer(t, authorizer, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	// An oversized limit is clamped, not refused, and the applied size is visible.
	clamped := resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_list_nodes", map[string]any{"limit": 500})))
	page := clamped["structuredContent"].(map[string]any)["page"].(map[string]any)
	if page["limit"] != float64(50) {
		t.Errorf("page.limit = %v, want the 50 maximum applied", page["limit"])
	}
	if nodes.lastPage.Limit != 50 {
		t.Errorf("the service was asked for %d, want the clamped 50", nodes.lastPage.Limit)
	}

	// A page shorter than the fleet reports that more exists, so a client continues instead of
	// concluding the fleet ends here.
	first := resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_list_nodes", map[string]any{"limit": 2})))
	firstPage := first["structuredContent"].(map[string]any)["page"].(map[string]any)
	if firstPage["has_more"] != true {
		t.Errorf("has_more = %v, want true when the fleet is larger than the page", firstPage["has_more"])
	}

	// The cursor is opaque, but it must reach the application service: dropping it would
	// silently restart the caller at page one forever.
	server.Handle(context.Background(), callTool(actor, "fleetops_list_nodes", map[string]any{"cursor": "opaque-cursor"}))
	if nodes.lastPage.Cursor != "opaque-cursor" {
		t.Errorf("the service received cursor %q, want the caller's cursor forwarded unchanged", nodes.lastPage.Cursor)
	}

	// A limit below the minimum is rejected rather than silently corrected.
	reply := server.Handle(context.Background(), callTool(actor, "fleetops_list_nodes", map[string]any{"limit": 0}))
	if reply.Status != 400 {
		t.Errorf("status with limit=0 = %d, want 400", reply.Status)
	}
}

// TestMetricReadSuccessPath pins the one path no other test reaches: a wired reader, a valid
// window, a returned series page and the summary a text-only client renders.
func TestMetricReadSuccessPath(t *testing.T) {
	t.Parallel()

	sampledAt := time.Date(2026, 12, 12, 9, 30, 0, 0, time.UTC)
	metrics := &fakeMetrics{result: mcp.NodeMetrics{
		NodeID: "n1",
		From:   sampledAt.Add(-time.Hour),
		To:     sampledAt,
		Points: []mcp.MetricPoint{
			{SeriesKey: "cpu.utilization", Kind: "gauge", Unit: "percent", Value: 12.5, SampledAt: sampledAt},
			{SeriesKey: "load.1m", Kind: "gauge", Unit: "count", Value: 0.7, SampledAt: sampledAt},
		},
	}}
	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNodeMetrics: {"n1"}}}
	server := newServer(t, authorizer, newFakeNodeService(t), metrics)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	result := resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_get_node_metrics", map[string]any{
		"node_id":    "n1",
		"from":       sampledAt.Add(-time.Hour).Format(time.RFC3339),
		"to":         sampledAt.Format(time.RFC3339),
		"categories": []any{"cpu"},
		"limit":      10,
	})))

	if result["isError"] == true {
		t.Fatalf("a valid metric read failed: %+v", result["fleetops_problem"])
	}
	structured, ok := result["structuredContent"].(map[string]any)
	if !ok {
		t.Fatalf("structuredContent is not an object: %v", result["structuredContent"])
	}
	points, ok := structured["points"].([]any)
	if !ok || len(points) != 2 {
		t.Fatalf("points = %v, want the two returned observations", structured["points"])
	}
	if structured["node_id"] != "n1" {
		t.Errorf("node_id = %v, want n1", structured["node_id"])
	}
	// The window the caller asked for is the window that was read.
	if metrics.query.Limit != 10 {
		t.Errorf("query limit = %d, want the caller's 10", metrics.query.Limit)
	}
	if metrics.query.Categories[0] != contract.MetricCategory("cpu") {
		t.Errorf("query categories = %v, want [cpu]", metrics.query.Categories)
	}
	content := result["content"].([]any)[0].(map[string]any)
	if text, _ := content["text"].(string); !strings.Contains(text, "2 metric point(s)") || !strings.Contains(text, "node n1") {
		t.Errorf("summary text = %q, want the point count and node id", text)
	}
}

// TestMetricWindowDefaultsToTheGivenEndpoint pins the default-window derivation.
//
// With only `to` given, the window is the hour before `to`. Deriving it from *now* instead
// serves a range the caller never asked for, and does it silently.
func TestMetricWindowDefaultsToTheGivenEndpoint(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNodeMetrics: {"n1"}}}
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	end := time.Date(2026, 12, 10, 6, 0, 0, 0, time.UTC)
	t.Run("to only", func(t *testing.T) {
		metrics := &fakeMetrics{result: mcp.NodeMetrics{NodeID: "n1"}}
		server := newServer(t, authorizer, newFakeNodeService(t), metrics)
		resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_get_node_metrics", map[string]any{
			"node_id": "n1",
			"to":      end.Format(time.RFC3339),
		})))
		if !metrics.query.To.Equal(end) {
			t.Errorf("query.to = %s, want the caller's %s", metrics.query.To, end)
		}
		if got := metrics.query.To.Sub(metrics.query.From); got != time.Hour {
			t.Errorf("window = %s, want one hour before `to`", got)
		}
		if !metrics.query.From.Equal(end.Add(-time.Hour)) {
			t.Errorf("query.from = %s, want %s", metrics.query.From, end.Add(-time.Hour))
		}
	})

	t.Run("from only", func(t *testing.T) {
		metrics := &fakeMetrics{result: mcp.NodeMetrics{NodeID: "n1"}}
		server := newServer(t, authorizer, newFakeNodeService(t), metrics)
		start := end.Add(-30 * time.Minute)
		resultOf(t, server.Handle(context.Background(), callTool(actor, "fleetops_get_node_metrics", map[string]any{
			"node_id": "n1",
			"from":    start.Format(time.RFC3339),
		})))
		if !metrics.query.From.Equal(start) {
			t.Errorf("query.from = %s, want the caller's %s", metrics.query.From, start)
		}
		if !metrics.query.To.After(metrics.query.From) {
			t.Errorf("query.to = %s, want a window that ends after it starts", metrics.query.To)
		}
	})

	rejects := map[string]map[string]any{
		"reversed range": {
			"node_id": "n1",
			"from":    end.Format(time.RFC3339),
			"to":      end.Add(-time.Hour).Format(time.RFC3339),
		},
		"range beyond the 24h limit": {
			"node_id": "n1",
			"from":    end.Add(-48 * time.Hour).Format(time.RFC3339),
			"to":      end.Format(time.RFC3339),
		},
		"non-UTC timestamp": {
			"node_id": "n1",
			"from":    "2026-12-10T06:00:00+02:00",
			"to":      end.Format(time.RFC3339),
		},
		"undeclared category": {
			"node_id":    "n1",
			"categories": []any{"not_a_category"},
		},
	}
	for name, arguments := range rejects {
		server := newServer(t, authorizer, newFakeNodeService(t), &fakeMetrics{})
		reply := server.Handle(context.Background(), callTool(actor, "fleetops_get_node_metrics", arguments))
		if reply.Status != 400 {
			t.Errorf("%s: status = %d, want 400", name, reply.Status)
		}
	}
}

// TestResourceReadDenialIsIndistinguishableFromAbsence proves a refused read and an unknown
// node produce the same response, so a caller cannot use reads to enumerate the fleet.
func TestResourceReadDenialIsIndistinguishableFromAbsence(t *testing.T) {
	t.Parallel()

	nodes := newFakeNodeService(t, testNode(t, "n1", "one"))
	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"other"}}}
	server := newServer(t, authorizer, nodes, nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	denied := server.Handle(context.Background(), request(actor, "resources/read", "fleetops://nodes/n1", map[string]any{"uri": "fleetops://nodes/n1"}))

	grantsEverything := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionReadNode: {"*"}}}
	otherServer := newServer(t, grantsEverything, newFakeNodeService(t), nil)
	absent := otherServer.Handle(context.Background(), request(actor, "resources/read", "fleetops://nodes/missing", map[string]any{"uri": "fleetops://nodes/missing"}))

	if denied.Status != absent.Status {
		t.Fatalf("denied status %d, absent status %d; they must match", denied.Status, absent.Status)
	}
	if codeOf(t, denied) != codeOf(t, absent) {
		t.Errorf("denied code %d, absent code %d; they must match", codeOf(t, denied), codeOf(t, absent))
	}
	if len(nodes.readCalls) != 0 {
		t.Errorf("a denied read reached the data layer: %v", nodes.readCalls)
	}
}

// codeOf returns the JSON-RPC error code of a reply.
func codeOf(t *testing.T, reply mcp.Reply) int {
	t.Helper()
	return int(errorOf(t, reply)["code"].(float64))
}
