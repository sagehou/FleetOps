package mcp_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// listenStreamOf returns the stream plan of a listen reply, or fails the test.
func listenStreamOf(t *testing.T, reply mcp.Reply) *mcp.Stream {
	t.Helper()
	if reply.Stream == nil {
		t.Fatalf("reply has no stream plan (status %d, body %+v)", reply.Status, reply.Body)
	}
	return reply.Stream
}

// ackOf decodes the acknowledged notification for wire-level assertions.
func ackOf(t *testing.T, stream *mcp.Stream) map[string]any {
	t.Helper()
	encoded, err := json.Marshal(stream.Acknowledged)
	if err != nil {
		t.Fatalf("marshal acknowledgement: %v", err)
	}
	var ack map[string]any
	if err := json.Unmarshal(encoded, &ack); err != nil {
		t.Fatalf("unmarshal acknowledgement: %v", err)
	}
	return ack
}

// TestSubscriptionsListenBuildsAcknowledgedStream proves the core validates the filter,
// authorizes the subscribed resources and returns the acknowledged subset without any
// transport state.
func TestSubscriptionsListenBuildsAcknowledgedStream(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: nil,                  // instance-wide
		mcp.ActionReadNode:  {"node-1", "node-2"}, // two concrete nodes
	}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{
			"toolsListChanged":      true,
			"promptsListChanged":    true,
			"resourcesListChanged":  true,
			"resourceSubscriptions": []string{"fleetops://nodes", "fleetops://nodes/node-1", "fleetops://nodes/node-1/"},
		},
	}))
	if reply.Status != 200 {
		t.Fatalf("status = %d, want 200", reply.Status)
	}
	stream := listenStreamOf(t, reply)
	if !stream.Filters.ToolsListChanged {
		t.Error("toolsListChanged was not acknowledged")
	}
	if !stream.Filters.ResourcesListChanged {
		t.Error("resourcesListChanged was not acknowledged")
	}
	if stream.Filters.PromptsListChanged {
		t.Error("promptsListChanged was acknowledged although the prompt catalogue is static")
	}
	wantSubscriptions := []string{"fleetops://nodes", "fleetops://nodes/node-1"}
	if len(stream.Filters.ResourceSubscriptions) != len(wantSubscriptions) {
		t.Fatalf("resourceSubscriptions = %v, want %v", stream.Filters.ResourceSubscriptions, wantSubscriptions)
	}
	for index, want := range wantSubscriptions {
		if stream.Filters.ResourceSubscriptions[index] != want {
			t.Errorf("resourceSubscriptions[%d] = %q, want %q", index, stream.Filters.ResourceSubscriptions[index], want)
		}
	}

	ack := ackOf(t, stream)
	if ack["method"] != mcp.NotificationSubscriptionsAcknowledged {
		t.Errorf("acknowledgement method = %v", ack["method"])
	}
	params, _ := ack["params"].(map[string]any)
	meta, _ := params["_meta"].(map[string]any)
	if meta[mcp.SubscriptionIDMetaKey] != float64(1) {
		t.Errorf("subscriptionId = %v, want the request id 1", meta[mcp.SubscriptionIDMetaKey])
	}
	notifications, _ := params["notifications"].(map[string]any)
	if notifications["promptsListChanged"] != nil {
		t.Error("the acknowledgement promised promptsListChanged")
	}
	if notifications["resourcesListChanged"] != true {
		t.Error("the acknowledgement lost resourcesListChanged")
	}
}

// TestSubscriptionsListenRejectsUnknownFilterMember proves a filter member the schema does
// not define is rejected instead of silently ignored.
func TestSubscriptionsListenRejectsUnknownFilterMember(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: nil}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindUser, "user-1")

	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{"everythingChanged": true},
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
	if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
		t.Errorf("error code = %d, want -32602", code)
	}
}

// TestSubscriptionsListenRejectsUnauthorizedResource proves an unreadable resource is
// rejected before the stream opens, with the same error an unknown URI receives.
func TestSubscriptionsListenRejectsUnauthorizedResource(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionListNodes: nil,
		mcp.ActionReadNode:  {"node-1"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	for _, uri := range []string{"fleetops://nodes/node-2", "fleetops://nodes/does-not-exist", "https://example.com"} {
		reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
			"notifications": map[string]any{"resourceSubscriptions": []string{uri}},
		}))
		if reply.Status != 400 {
			t.Fatalf("%s: status = %d, want 400", uri, reply.Status)
		}
		if code := int(errorOf(t, reply)["code"].(float64)); code != -32602 {
			t.Errorf("%s: error code = %d, want -32602", uri, code)
		}
	}
}

// TestSubscriptionsListenOmitsUnavailableListFilter proves the acknowledgement is narrower
// than the request when the caller may not list resources.
func TestSubscriptionsListenOmitsUnavailableListFilter(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{
		mcp.ActionReadNode: {"node-1"},
	}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{
			"resourcesListChanged":  true,
			"resourceSubscriptions": []string{"fleetops://nodes/node-1"},
		},
	}))
	if reply.Status != 200 {
		t.Fatalf("status = %d, want 200", reply.Status)
	}
	stream := listenStreamOf(t, reply)
	if stream.Filters.ResourcesListChanged {
		t.Error("resourcesListChanged was acknowledged without list authorization")
	}
	if len(stream.Filters.ResourceSubscriptions) != 1 {
		t.Fatalf("resourceSubscriptions = %v, want the authorized node", stream.Filters.ResourceSubscriptions)
	}
}

// TestSubscriptionsListenRejectsTooManySubscriptions proves the contract's 128-subscription
// bound is enforced rather than silently truncated.
func TestSubscriptionsListenRejectsTooManySubscriptions(t *testing.T) {
	t.Parallel()

	authorizer := &fakeAuthorizer{allowed: map[mcp.Action][]string{mcp.ActionListNodes: nil}}
	server := newServer(t, authorizer, newFakeNodeService(t), nil)
	actor := actorFor(contract.PrincipalKindAgent, "agent-1")

	subscriptions := make([]string, 0, 129)
	subscriptions = append(subscriptions, "fleetops://nodes")
	for index := 0; index < 128; index++ {
		subscriptions = append(subscriptions, "fleetops://nodes/node-"+string(rune('a'+index%26)))
	}
	reply := server.Handle(context.Background(), request(actor, "subscriptions/listen", "", map[string]any{
		"notifications": map[string]any{"resourceSubscriptions": subscriptions},
	}))
	if reply.Status != 400 {
		t.Fatalf("status = %d, want 400", reply.Status)
	}
}

// TestListenEventFilter proves a producer cannot widen the acknowledged filter.
func TestListenEventFilter(t *testing.T) {
	t.Parallel()

	filter := mcp.NotificationFilter{
		ToolsListChanged:      true,
		ResourceSubscriptions: []string{"fleetops://nodes"},
	}
	if !filter.EventAllowed(mcp.NotificationToolsListChanged, nil) {
		t.Error("an acknowledged tools change was refused")
	}
	if filter.EventAllowed(mcp.NotificationPromptsListChanged, nil) {
		t.Error("an unacknowledged prompts change was allowed")
	}
	if filter.EventAllowed(mcp.NotificationResourcesListChanged, nil) {
		t.Error("an unacknowledged resource-list change was allowed")
	}
	if !filter.EventAllowed(mcp.NotificationResourcesUpdated, map[string]any{"uri": "fleetops://nodes"}) {
		t.Error("an acknowledged resource update was refused")
	}
	if filter.EventAllowed(mcp.NotificationResourcesUpdated, map[string]any{"uri": "fleetops://nodes/other"}) {
		t.Error("an update for an unsubscribed URI was allowed")
	}
	if filter.EventAllowed("notifications/unknown", nil) {
		t.Error("an unknown notification method was allowed")
	}
}
