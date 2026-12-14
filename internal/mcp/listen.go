package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
)

// The `subscriptions/listen` request and its response stream plan.
//
// The 2026-07-28 revision removes the old HTTP GET stream and replaces it with a POST request
// whose response is a long-lived SSE stream. The core validates the requested filter and
// authorizes every resource subscription; the transport (#34) owns the connection, the
// keep-alives, the lease and the graceful close. The notification *content* (Tasks, MRTR and
// progress producers) remains #36's: this file defines the channel, not what flows through it.
//
// The pinned schema is explicit about the wire shape:
//   - `notifications/subscriptions/acknowledged` is the first message carrying the
//     subscription ID and reports the subset the server agreed to honor;
//   - every notification carries `io.modelcontextprotocol/subscriptionId` in `_meta`;
//   - a graceful server-side close sends the JSON-RPC result for the listen request, also
//     carrying the same `_meta` key.
const (
	// SubscriptionIDMetaKey identifies the listen stream in every notification.
	SubscriptionIDMetaKey = "io.modelcontextprotocol/subscriptionId"
	// NotificationSubscriptionsAcknowledged is the first notification on a listen stream.
	NotificationSubscriptionsAcknowledged = "notifications/subscriptions/acknowledged"
	// NotificationResourcesUpdated reports one subscribed resource changed.
	NotificationResourcesUpdated = "notifications/resources/updated"
	// NotificationResourcesListChanged reports the visible resource list changed.
	NotificationResourcesListChanged = "notifications/resources/list_changed"
	// NotificationTasks reports one durable task changed state or progress. It is the
	// Tasks-extension notification from SEP-2663: the payload is a complete DetailedTask,
	// identical to what tasks/get would return, so a dropped notification is recovered by
	// the next poll.
	NotificationTasks = "notifications/tasks"
	// NotificationToolsListChanged reports the visible tool list changed.
	NotificationToolsListChanged = "notifications/tools/list_changed"
	// NotificationPromptsListChanged is accepted for completeness but never acknowledged:
	// the built-in prompt catalogue is static, so no prompt change is ever produced.
	NotificationPromptsListChanged = "notifications/prompts/list_changed"
)

// maxListenSubscriptions bounds one listen request. The contract's `SubscriptionLease`
// limits a stream to 128 subscriptions; a larger filter is rejected rather than truncated.
const maxListenSubscriptions = 128

// NotificationFilter is the subset of change notifications a caller requests.
//
// It mirrors the pinned `SubscriptionFilter`; every field is opt-in, and the server must not
// send a notification type the caller did not request.
type NotificationFilter struct {
	ToolsListChanged      bool     `json:"toolsListChanged,omitempty"`
	PromptsListChanged    bool     `json:"promptsListChanged,omitempty"`
	ResourcesListChanged  bool     `json:"resourcesListChanged,omitempty"`
	ResourceSubscriptions []string `json:"resourceSubscriptions,omitempty"`
	// TaskIDs names the tasks this stream observes through notifications/tasks. Every id was
	// authorized when the stream opened, and every event is re-authorized before delivery.
	TaskIDs []string `json:"taskIds,omitempty"`
}

// Stream is the plan for one `subscriptions/listen` response stream.
//
// The core performs validation and authorization and returns this plan; the transport writes
// the acknowledged notification, filters events by the accepted filter, emits keep-alives and
// closes gracefully. No per-stream state is kept here.
type Stream struct {
	// RequestID is the JSON-RPC id of the listen request. Every notification and the
	// graceful-close result carry it as `io.modelcontextprotocol/subscriptionId`.
	RequestID json.RawMessage
	// Acknowledged is the first notification the transport must write.
	Acknowledged Notification
	// Filters is the subset the server agreed to honor. It is never wider than the request.
	Filters NotificationFilter
}

// Notification is one server-to-client JSON-RPC notification on a stream.
type Notification struct {
	JSONRPC string         `json:"jsonrpc"`
	Method  string         `json:"method"`
	Params  map[string]any `json:"params,omitempty"`
}

// listenParams is the validated `subscriptions/listen` request.
type listenParams struct {
	// Notifications is decoded separately so unknown filter members are rejected.
	Notifications json.RawMessage `json:"notifications"`
	// Meta accepts the pinned per-request metadata object without interpreting it here.
	Meta json.RawMessage `json:"_meta,omitempty"`
}

// listenFilter is the requested notification filter.
type listenFilter struct {
	ToolsListChanged      bool     `json:"toolsListChanged"`
	PromptsListChanged    bool     `json:"promptsListChanged"`
	ResourcesListChanged  bool     `json:"resourcesListChanged"`
	ResourceSubscriptions []string `json:"resourceSubscriptions"`
	TaskIDs               []string `json:"taskIds"`
}

// listen builds the response-stream plan for one request.
func (s *Server) listen(ctx context.Context, actor app.Actor, request envelope) (any, *protocolFailure) {
	filter, failure := parseListenFilter(request.Params)
	if failure != nil {
		return nil, failure
	}

	accepted := NotificationFilter{}
	if filter.ToolsListChanged {
		// The tools capability exists, so the transport can carry a tools list change. The
		// producer is #36's; the channel promises only that the notification type is
		// accepted and filtered.
		accepted.ToolsListChanged = true
	}
	// Prompts are not advertised by this build, so a requested prompts filter is omitted
	// from the acknowledgement rather than promised and never delivered.
	if filter.ResourcesListChanged {
		decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionListNodes})
		if err != nil {
			return nil, internalFailure()
		}
		if decision.Allowed {
			accepted.ResourcesListChanged = true
		}
	}
	subscriptions, failure := s.authorizeListenResources(ctx, actor, filter.ResourceSubscriptions)
	if failure != nil {
		return nil, failure
	}
	accepted.ResourceSubscriptions = subscriptions
	taskIDs, failure := s.authorizeListenTasks(ctx, actor, request.Params, filter.TaskIDs)
	if failure != nil {
		return nil, failure
	}
	accepted.TaskIDs = taskIDs
	if len(accepted.ResourceSubscriptions)+len(accepted.TaskIDs) > maxListenSubscriptions {
		return nil, listenTooManySubscriptions()
	}

	return &Stream{
		RequestID:    request.ID,
		Filters:      accepted,
		Acknowledged: acknowledgedNotification(request.ID, accepted),
	}, nil
}

// parseListenFilter validates the filter shape and rejects unknown members.
func parseListenFilter(raw json.RawMessage) (listenFilter, *protocolFailure) {
	if len(raw) == 0 || string(raw) == "null" {
		return listenFilter{}, invalidParams("subscriptions/listen requires a notifications filter")
	}
	var params listenParams
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&params); err != nil {
		return listenFilter{}, invalidParams("params are not a valid subscriptions/listen request: " + err.Error())
	}
	// Reading the accepted metadata field keeps the decoder from treating it as unused; its
	// contents are not interpreted by this core.
	_ = params.Meta
	if len(params.Notifications) == 0 || string(params.Notifications) == "null" {
		return listenFilter{}, invalidParams("params.notifications is required")
	}
	var filter listenFilter
	filterDecoder := json.NewDecoder(bytes.NewReader(params.Notifications))
	filterDecoder.DisallowUnknownFields()
	if err := filterDecoder.Decode(&filter); err != nil {
		return listenFilter{}, invalidParams("the notifications filter is not valid: " + err.Error())
	}
	if len(filter.ResourceSubscriptions) > maxListenSubscriptions {
		return listenFilter{}, listenTooManySubscriptions()
	}
	if len(filter.TaskIDs) > maxListenSubscriptions {
		return listenFilter{}, listenTooManySubscriptions()
	}
	return filter, nil
}

// listenTooManySubscriptions is the shared bound rejection for both subscription kinds.
func listenTooManySubscriptions() *protocolFailure {
	failure := invalidParams(fmt.Sprintf("at most %d subscriptions are allowed", maxListenSubscriptions))
	failure.problem().InvalidParams = []generated.InvalidParam{{
		Name:     "notifications",
		Code:     invalidParamUnsupportedValue,
		Expected: ptr(fmt.Sprintf("at most %d subscriptions in total", maxListenSubscriptions)),
	}}
	return failure
}

// acknowledgedNotification builds the first notification on the stream.
func acknowledgedNotification(requestID json.RawMessage, filter NotificationFilter) Notification {
	accepted := map[string]any{}
	if filter.ToolsListChanged {
		accepted["toolsListChanged"] = true
	}
	if filter.ResourcesListChanged {
		accepted["resourcesListChanged"] = true
	}
	if len(filter.ResourceSubscriptions) > 0 {
		accepted["resourceSubscriptions"] = filter.ResourceSubscriptions
	}
	if len(filter.TaskIDs) > 0 {
		accepted["taskIds"] = filter.TaskIDs
	}
	return Notification{
		JSONRPC: jsonRPCVersion,
		Method:  NotificationSubscriptionsAcknowledged,
		Params: map[string]any{
			"_meta":         map[string]any{SubscriptionIDMetaKey: requestID},
			"notifications": accepted,
		},
	}
}

// authorizeListenResources validates and authorizes every requested resource URI.
//
// A subscription is a visibility grant, never an authorization: the URI must be readable by
// the caller now, and an unreadable, unknown or malformed URI produces the same rejection so
// the stream cannot be used to enumerate node identifiers. The returned list is canonical and
// de-duplicated.
func (s *Server) authorizeListenResources(ctx context.Context, actor app.Actor, requested []string) ([]string, *protocolFailure) {
	if len(requested) == 0 {
		return nil, nil
	}
	accepted := make([]string, 0, len(requested))
	seen := make(map[string]bool, len(requested))
	for _, raw := range requested {
		ref, err := parseResourceURI(raw)
		if err != nil {
			return nil, listenResourceRejected()
		}
		canonical := ref.canonicalURI()
		if seen[canonical] {
			continue
		}
		allowed, failure := s.listenTargetAllowed(ctx, actor, ref)
		if failure != nil {
			return nil, failure
		}
		if !allowed {
			return nil, listenResourceRejected()
		}
		seen[canonical] = true
		accepted = append(accepted, canonical)
	}
	return accepted, nil
}

// listenTargetAllowed asks the authorizer about one resource URI.
func (s *Server) listenTargetAllowed(ctx context.Context, actor app.Actor, ref resourceRef) (bool, *protocolFailure) {
	target := Target{Action: ActionListNodes}
	if !ref.isCollection() {
		target = Target{Action: ActionReadNode, NodeID: ptr(ref.NodeID)}
	}
	decision, err := s.authorizer.Authorize(ctx, actor, target)
	if err != nil {
		return false, internalFailure()
	}
	return decision.Allowed, nil
}

// listenResourceRejected is the single rejection shared by every unreadable subscription.
func listenResourceRejected() *protocolFailure {
	failure := invalidParams("one or more resourceSubscriptions are not available to this caller")
	failure.problem().InvalidParams = []generated.InvalidParam{{
		Name: "notifications.resourceSubscriptions",
		Code: invalidParamUnsupportedValue,
	}}
	return failure
}

// authorizeListenTasks validates and authorizes every requested task subscription.
//
// SEP-2663 makes task notifications an extension capability: a client that asks for them must
// declare `io.modelcontextprotocol/tasks` on this request, even though the listen method itself
// is core. The task engine decides the per-task rule, so a stream cannot be used to learn
// whether a task outside the caller's scope exists. A deployment without a Task Engine refuses
// the filter rather than promising notifications no producer can send.
func (s *Server) authorizeListenTasks(ctx context.Context, actor app.Actor, params json.RawMessage, requested []string) ([]string, *protocolFailure) {
	if len(requested) == 0 {
		return nil, nil
	}
	if failure := requireTasksExtension(params); failure != nil {
		return nil, failure
	}
	if s.services.Tasks == nil {
		return nil, listenTaskRejected()
	}
	accepted := make([]string, 0, len(requested))
	seen := make(map[string]bool, len(requested))
	for _, raw := range requested {
		id := strings.TrimSpace(raw)
		if id == "" || len(id) > maxTaskIDLength || seen[id] {
			if seen[id] {
				continue
			}
			return nil, listenTaskRejected()
		}
		taskID := id
		decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionReadTask, TaskID: &taskID})
		if err != nil {
			return nil, internalFailure()
		}
		if !decision.Allowed {
			return nil, listenTaskRejected()
		}
		if _, err := s.services.Tasks.GetTask(ctx, actor, taskID); err != nil {
			// A task the catalogue allows but the engine's resource scope refuses is the
			// same denial as tasks/get: record it before returning the indistinguishable
			// rejection, or an unauthorized subscriber would leave no audit trail.
			var authErr *app.AuthError
			if errors.As(err, &authErr) && authErr.Code == app.AuthCodePermissionDenied && s.denials != nil {
				_ = s.denials.RecordDenial(ctx, actor, nil, "task_scope_not_granted")
			}
			return nil, listenTaskRejected()
		}
		seen[id] = true
		accepted = append(accepted, id)
	}
	return accepted, nil
}

// listenTaskRejected is the single rejection for an unreadable task subscription.
func listenTaskRejected() *protocolFailure {
	failure := invalidParams("one or more taskIds are not available to this caller")
	failure.problem().InvalidParams = []generated.InvalidParam{{
		Name: "notifications.taskIds",
		Code: invalidParamUnsupportedValue,
	}}
	return failure
}

// EventAllowed reports whether one notification method may travel on this stream.
//
// The transport calls it for every source event, so a producer cannot widen the filter the
// client acknowledged. An unknown method is refused.
func (f NotificationFilter) EventAllowed(method string, params map[string]any) bool {
	switch method {
	case NotificationToolsListChanged:
		return f.ToolsListChanged
	case NotificationPromptsListChanged:
		return f.PromptsListChanged
	case NotificationResourcesListChanged:
		return f.ResourcesListChanged
	case NotificationResourcesUpdated:
		uri, _ := params["uri"].(string)
		for _, subscribed := range f.ResourceSubscriptions {
			if subscribed == uri {
				return true
			}
		}
		return false
	case NotificationTasks:
		taskID, _ := params["taskId"].(string)
		return f.TaskSubscribed(taskID)
	default:
		return false
	}
}

// TaskSubscribed reports whether the stream opted in to one task's status notifications.
func (f NotificationFilter) TaskSubscribed(taskID domain.TaskID) bool {
	for _, subscribed := range f.TaskIDs {
		if subscribed == taskID {
			return true
		}
	}
	return false
}
