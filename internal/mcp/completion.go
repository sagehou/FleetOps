package mcp

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Dynamic completion for prompt arguments, resource references and FleetOps tool arguments.
//
// Completion is advisory and bounded: it queries the same authorized services the formal call
// uses, filters every candidate through the same scope chain, caps the response and returns at
// most `limit+1` matches so it can say "there is more". It never authorizes: the formal prompt
// get, resource read or tool call revalidates the chosen value from scratch.
//
// The standard 2026-07-28 reference types are `ref/prompt` and `ref/resource`. FleetOps also
// accepts `ref/tool` for tool-argument enums; a client that does not send it simply gets no
// tool completion, which is the forward-compatible direction.

// Completion bounds. A model context is the consumer, so one response stays small.
const (
	defaultCompletionLimit = 20
	maxCompletionLimit     = 100
)

// completionParams is the `completion/complete` request.
type completionParams struct {
	Ref struct {
		Type string `json:"type"`
		Name string `json:"name"`
		URI  string `json:"uri"`
	} `json:"ref"`
	Argument struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	} `json:"argument"`
	Context struct {
		Arguments map[string]string `json:"arguments"`
	} `json:"context"`
	Limit int `json:"limit"`
}

// completionResult is the `completion/complete` result.
type completionResult struct {
	ResultType string           `json:"resultType"`
	Completion completionValues `json:"completion"`
}

// completionValues is the bounded candidate list.
type completionValues struct {
	Values  []string `json:"values"`
	HasMore bool     `json:"hasMore,omitempty"`
}

// complete implements `completion/complete`.
func (s *Server) complete(ctx context.Context, actor app.Actor, params json.RawMessage) (any, *protocolFailure) {
	var request completionParams
	if len(params) == 0 {
		return nil, invalidParams("completion params are required")
	}
	if err := json.Unmarshal(params, &request); err != nil {
		return nil, invalidParams("completion params are not a valid object")
	}
	if strings.TrimSpace(request.Argument.Name) == "" {
		return nil, invalidParams("argument.name is required")
	}
	limit := request.Limit
	if limit <= 0 {
		limit = defaultCompletionLimit
	}
	if limit > maxCompletionLimit {
		limit = maxCompletionLimit
	}

	var values []string
	var hasMore bool
	switch request.Ref.Type {
	case "ref/prompt":
		values, hasMore = s.completePromptArgument(ctx, actor, request, limit)
	case "ref/resource":
		values, hasMore = s.completeResourceArgument(ctx, actor, request, limit)
	case "ref/tool":
		values, hasMore = s.completeToolArgument(ctx, actor, request, limit)
	default:
		return nil, invalidParams("ref.type must be ref/prompt, ref/resource or ref/tool")
	}

	prefix := strings.ToLower(strings.TrimSpace(request.Argument.Value))
	matched := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(strings.ToLower(value), prefix) {
			continue
		}
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		matched = append(matched, value)
	}
	sort.Strings(matched)
	if len(matched) > limit {
		matched = matched[:limit]
		hasMore = true
	}
	if matched == nil {
		matched = []string{}
	}
	return completionResult{
		ResultType: resultTypeComplete,
		Completion: completionValues{Values: matched, HasMore: hasMore},
	}, nil
}

// completePromptArgument completes one declared prompt argument.
func (s *Server) completePromptArgument(ctx context.Context, actor app.Actor, request completionParams, limit int) ([]string, bool) {
	descriptor, ok := lookupPrompt(request.Ref.Name)
	if !ok || (descriptor.Available != nil && !descriptor.Available(s, actor)) {
		return nil, false
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: descriptor.Action})
	if err != nil || !decision.Allowed {
		return nil, false
	}
	declared := false
	for _, argument := range descriptor.Arguments {
		if argument.Name == request.Argument.Name {
			declared = true
			break
		}
	}
	if !declared {
		return nil, false
	}
	switch request.Argument.Name {
	case "node_id":
		return s.completeNodeIDs(ctx, actor, request.Argument.Value, limit)
	case "task_id":
		return s.completeTaskIDs(ctx, actor, request.Argument.Value, limit)
	case "kind":
		if descriptor.Name == PromptExplainDrift {
			return driftKindStrings(), false
		}
	case "focus":
		return []string{"status", "drift", "both"}, false
	case "resource_key":
		if nodeID := completionNodeID(request.Context.Arguments); nodeID != "" && s.services.Drift != nil {
			return s.completeDriftKeys(ctx, actor, nodeID, limit)
		}
	}
	return nil, false
}

// completeResourceArgument completes one reference within a resource template.
func (s *Server) completeResourceArgument(ctx context.Context, actor app.Actor, request completionParams, limit int) ([]string, bool) {
	uri := request.Ref.URI
	if !strings.HasPrefix(uri, resourceScheme+"://") {
		return nil, false
	}
	argument := request.Argument.Name
	if argument == "nodeId" || argument == "node_id" {
		return s.completeNodeIDs(ctx, actor, request.Argument.Value, limit)
	}
	if argument == "taskId" || argument == "task_id" {
		return s.completeTaskIDs(ctx, actor, request.Argument.Value, limit)
	}
	if argument == "policyId" || argument == "policy_id" {
		return s.completePolicyIDs(ctx, actor, request.Argument.Value, limit)
	}
	if argument == "kind" {
		switch {
		case strings.Contains(uri, "/"+resourceSubDrift):
			return driftKindStrings(), false
		case strings.Contains(uri, "/"+resourceSubResources):
			return enumStrings(contract.ResourceKindValues), false
		}
	}
	if argument == "name" {
		nodeID := completionNodeID(request.Context.Arguments)
		if nodeID == "" {
			return nil, false
		}
		return s.completeResourceNames(ctx, actor, nodeID, nil, limit)
	}
	if argument == "unit" || argument == "unitId" || argument == "container" || argument == "containerId" {
		nodeID := completionNodeID(request.Context.Arguments)
		if nodeID == "" {
			return nil, false
		}
		kind := contract.ResourceKindSystemdUnit
		if argument == "container" || argument == "containerId" {
			kind = contract.ResourceKindContainer
		}
		return s.completeResourceIDs(ctx, actor, nodeID, kind, limit)
	}
	if argument == "resource_key" || argument == "resourceKey" {
		nodeID := completionNodeID(request.Context.Arguments)
		if nodeID == "" || s.services.Drift == nil {
			return nil, false
		}
		return s.completeDriftKeys(ctx, actor, nodeID, limit)
	}
	return nil, false
}

// completeToolArgument completes one declared tool argument.
func (s *Server) completeToolArgument(ctx context.Context, actor app.Actor, request completionParams, limit int) ([]string, bool) {
	descriptor, ok := lookupTool(request.Ref.Name)
	if !ok || !s.toolAvailable(descriptor, actor) {
		return nil, false
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: descriptor.Action})
	if err != nil || !decision.Allowed {
		return nil, false
	}
	lowered := strings.ToLower(request.Argument.Name)
	switch lowered {
	case "node_id":
		return s.completeNodeIDs(ctx, actor, request.Argument.Value, limit)
	case "task_id":
		return s.completeTaskIDs(ctx, actor, request.Argument.Value, limit)
	case "policy_id":
		return s.completePolicyIDs(ctx, actor, request.Argument.Value, limit)
	}
	if descriptor.Name == ToolQueryLogs && lowered == "target" {
		nodeID := completionNodeID(request.Context.Arguments)
		if nodeID == "" {
			return nil, false
		}
		return s.completeResourceNames(ctx, actor, nodeID,
			[]domain.ResourceKind{contract.ResourceKindSystemdUnit, contract.ResourceKindContainer}, limit)
	}
	if descriptor.Name == ToolListDrifts && (lowered == "kinds") {
		return driftKindStrings(), false
	}
	return schemaEnumValues(descriptor.InputSchema, request.Argument.Name)
}

// completionNodeID reads a node identifier from MCP completion context arguments.
func completionNodeID(arguments map[string]string) string {
	if arguments == nil {
		return ""
	}
	for _, key := range []string{"nodeId", "node_id"} {
		if value := strings.TrimSpace(arguments[key]); value != "" {
			return value
		}
	}
	return ""
}

// completeNodeIDs returns the node identifiers the caller may read.
func (s *Server) completeNodeIDs(ctx context.Context, actor app.Actor, value string, limit int) ([]string, bool) {
	result, err := s.nodeService().ListNodes(ctx, actor, app.NodeFilter{Query: value}, newPageRequest(limit+1, ""))
	if err != nil {
		return nil, false
	}
	visible, err := s.authorizedNodes(ctx, actor, result.Items)
	if err != nil {
		return nil, false
	}
	values := make([]string, 0, len(visible))
	for _, node := range visible {
		values = append(values, node.ID)
	}
	return values, result.Page.HasMore || len(visible) > limit
}

// completeTaskIDs returns the durable task identifiers inside the caller's scope.
func (s *Server) completeTaskIDs(ctx context.Context, actor app.Actor, _ string, limit int) ([]string, bool) {
	if s.services.Tasks == nil {
		return nil, false
	}
	result, err := s.services.Tasks.ListTasks(ctx, actor, app.TaskFilter{}, newPageRequest(limit+1, ""))
	if err != nil {
		return nil, false
	}
	values := make([]string, 0, len(result.Items))
	for _, task := range result.Items {
		values = append(values, task.ID)
	}
	return values, result.Page.HasMore || len(result.Items) > limit
}

// completePolicyIDs returns the collection-policy identifiers the caller may read.
func (s *Server) completePolicyIDs(ctx context.Context, actor app.Actor, _ string, limit int) ([]string, bool) {
	if s.services.Policies == nil {
		return nil, false
	}
	result, err := s.services.Policies.ListCollectionPolicies(ctx, actor, app.FilterScope{}, newPageRequest(limit+1, ""))
	if err != nil {
		return nil, false
	}
	values := make([]string, 0, len(result.Items))
	for _, policy := range result.Items {
		values = append(values, policy.ID)
	}
	if len(values) > limit {
		values = values[:limit]
		return values, true
	}
	return values, result.Page.HasMore
}

// completeResourceIDs returns the stable Resource identities of one kind on one node.
func (s *Server) completeResourceIDs(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	kind domain.ResourceKind, limit int) ([]string, bool) {
	if s.services.Telemetry == nil {
		return nil, false
	}
	result, err := s.services.Telemetry.ListResources(ctx, actor,
		app.ResourceFilter{NodeID: &nodeID, Kinds: []domain.ResourceKind{kind}}, newPageRequest(limit+1, ""))
	if err != nil {
		return nil, false
	}
	values := make([]string, 0, len(result.Items))
	for _, resource := range result.Items {
		values = append(values, resource.ID)
	}
	return values, result.Page.HasMore || len(result.Items) > limit
}

// completeResourceNames returns collected resource display names for one node.
//
// A display name is metadata, not identity: the value is only a completion suggestion, and a
// formal read or log query revalidates the selected object and its scope.
func (s *Server) completeResourceNames(ctx context.Context, actor app.Actor, nodeID domain.NodeID,
	kinds []domain.ResourceKind, limit int) ([]string, bool) {
	if s.services.Telemetry == nil {
		return nil, false
	}
	result, err := s.services.Telemetry.ListResources(ctx, actor,
		app.ResourceFilter{NodeID: &nodeID, Kinds: kinds}, newPageRequest(limit+1, ""))
	if err != nil {
		return nil, false
	}
	values := make([]string, 0, len(result.Items))
	for _, resource := range result.Items {
		values = append(values, resource.DisplayName)
	}
	return values, result.Page.HasMore || len(result.Items) > limit
}

// completeDriftKeys returns the resource keys with current drift on one node.
func (s *Server) completeDriftKeys(ctx context.Context, actor app.Actor, nodeID domain.NodeID, limit int) ([]string, bool) {
	if s.services.Drift == nil {
		return nil, false
	}
	result, err := s.services.Drift.ListDrifts(ctx, actor,
		app.DriftFilter{NodeID: &nodeID}, newPageRequest(limit+1, ""))
	if err != nil {
		return nil, false
	}
	values := make([]string, 0, len(result.Items))
	for _, record := range result.Items {
		values = append(values, record.ResourceKey)
	}
	return values, result.Page.HasMore || len(result.Items) > limit
}

// schemaEnumValues extracts an enum from a declared tool argument schema.
//
// It accepts an enum on the property itself and an enum inside an array `items` schema, which
// are the two shapes the catalogue uses. An argument without an enum has no static candidates.
func schemaEnumValues(schema map[string]any, argument string) ([]string, bool) {
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		return nil, false
	}
	raw, ok := properties[argument]
	if !ok {
		return nil, false
	}
	property, ok := raw.(map[string]any)
	if !ok {
		return nil, false
	}
	if values, ok := stringEnum(property["enum"]); ok {
		return values, false
	}
	if items, ok := property["items"].(map[string]any); ok {
		if values, ok := stringEnum(items["enum"]); ok {
			return values, false
		}
	}
	return nil, false
}

// stringEnum converts a decoded schema enum into strings.
func stringEnum(raw any) ([]string, bool) {
	switch values := raw.(type) {
	case []string:
		return values, true
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			text, ok := value.(string)
			if !ok {
				return nil, false
			}
			out = append(out, text)
		}
		return out, true
	default:
		return nil, false
	}
}
