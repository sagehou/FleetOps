package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/drift"
)

// Tool names added by Issue #35. They are stable machine identifiers, never localized.
const (
	// ToolListResources lists collected host resources.
	ToolListResources = "fleetops_list_resources"
	// ToolListRelationships lists typed Resource Graph edges.
	ToolListRelationships = "fleetops_list_relationships"
	// ToolListPolicies lists collection-policy revisions.
	ToolListPolicies = "fleetops_list_policies"
	// ToolGetPolicy reads one collection-policy revision.
	ToolGetPolicy = "fleetops_get_policy"
	// ToolListDrifts lists configuration-drift records.
	ToolListDrifts = "fleetops_list_drifts"
	// ToolQueryLogs reads one bounded log excerpt.
	ToolQueryLogs = "fleetops_query_logs"
	// ToolListTasks lists durable tasks.
	ToolListTasks = "fleetops_list_tasks"
	// ToolGetPlan reads one Dry Run plan.
	ToolGetPlan = "fleetops_get_plan"
)

// listResourcesSchema declares the collected-resource filter.
func listResourcesSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"node_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   128,
				"description": "Only return resources observed on this node.",
			},
			"kinds": map[string]any{
				"type":     "array",
				"maxItems": len(contract.ResourceKindValues),
				"items":    map[string]any{"type": "string", "enum": enumStrings(contract.ResourceKindValues)},
			},
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     maxPageLimit,
				"default":     defaultPageLimit,
				"description": "Page size. Larger requests are clamped to the maximum.",
			},
			"cursor": map[string]any{
				"type":        "string",
				"maxLength":   512,
				"description": "Opaque cursor from the previous page. Must not be parsed.",
			},
		},
	}
}

// listRelationshipsSchema declares the Resource Graph edge filter.
func listRelationshipsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"types": map[string]any{
				"type":     "array",
				"maxItems": len(contract.RelationshipTypeValues),
				"items":    map[string]any{"type": "string", "enum": enumStrings(contract.RelationshipTypeValues)},
			},
			"sources": map[string]any{
				"type":     "array",
				"maxItems": len(contract.RelationshipSourceValues),
				"items":    map[string]any{"type": "string", "enum": enumStrings(contract.RelationshipSourceValues)},
			},
			"visibilities": map[string]any{
				"type":     "array",
				"maxItems": len(contract.ResourceVisibilityValues),
				"items":    map[string]any{"type": "string", "enum": enumStrings(contract.ResourceVisibilityValues)},
			},
			"node_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   128,
				"description": "Only return edges that touch this node.",
			},
			"from_resource_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"to_resource_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"include_removed": map[string]any{
				"type":        "boolean",
				"default":     false,
				"description": "Include historical edges whose stable identity is a tombstone.",
			},
			"limit": map[string]any{
				"type":    "integer",
				"minimum": 1,
				"maximum": maxPageLimit,
				"default": defaultPageLimit,
			},
			"cursor": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
		},
	}
}

// listPoliciesSchema declares the collection-policy filter.
func listPoliciesSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"scope": map[string]any{
				"type":        "string",
				"enum":        enumStrings(contract.CollectionPolicyScopeValues),
				"description": "Only return policies of this scope.",
			},
			"scope_id": map[string]any{
				"type":      "string",
				"maxLength": 128,
			},
			"limit": map[string]any{
				"type":    "integer",
				"minimum": 1,
				"maximum": maxPageLimit,
				"default": defaultPageLimit,
			},
			"cursor": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
		},
	}
}

// getPolicySchema declares the single-policy lookup.
func getPolicySchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"policy_id"},
		"properties": map[string]any{
			"policy_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
		},
	}
}

// driftKindStrings lists the declared fingerprint kinds.
func driftKindStrings() []string {
	kinds := drift.Kinds()
	texts := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		texts = append(texts, string(kind))
	}
	return texts
}

// listDriftsSchema declares the drift filter.
func listDriftsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"node_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"kinds": map[string]any{
				"type":     "array",
				"maxItems": len(drift.Kinds()),
				"items":    map[string]any{"type": "string", "enum": driftKindStrings()},
			},
			"states": map[string]any{
				"type":  "array",
				"items": map[string]any{"type": "string", "enum": []string{string(domain.DriftStateActive), string(domain.DriftStateCleared)}},
			},
			"classifications": map[string]any{
				"type": "array",
				"items": map[string]any{
					"type": "string",
					"enum": []string{string(drift.ClassificationExpected), string(drift.ClassificationUnplanned)},
				},
			},
			"resource_key": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
			"limit": map[string]any{
				"type":    "integer",
				"minimum": 1,
				"maximum": maxPageLimit,
				"default": defaultPageLimit,
			},
			"cursor": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
		},
	}
}

// queryLogsSchema declares one bounded log query.
func queryLogsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"node_id", "source"},
		"properties": map[string]any{
			"node_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"source": map[string]any{
				"type": "string",
				"enum": enumStrings(contract.LogSourceKindValues),
			},
			"target": map[string]any{
				"type":        "string",
				"maxLength":   256,
				"description": "Container id/name or journal unit. Required for docker and journal.",
			},
			"source_id": map[string]any{
				"type":        "string",
				"maxLength":   128,
				"description": "Registered file source identifier. Required for a file source.",
			},
			"lines": map[string]any{
				"type":    "integer",
				"minimum": 1,
				"maximum": domain.MaxLogLines,
			},
			"since": map[string]any{
				"type":   "string",
				"format": "date-time",
			},
			"until": map[string]any{
				"type":   "string",
				"format": "date-time",
			},
			"max_bytes": map[string]any{
				"type":    "integer",
				"minimum": domain.MinLogBytes,
				"maximum": domain.MaxLogBytes,
			},
		},
	}
}

// listTasksSchema declares the durable-task filter.
func listTasksSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"status": map[string]any{
				"type":     "array",
				"maxItems": len(contract.TaskStatusValues),
				"items":    map[string]any{"type": "string", "enum": enumStrings(contract.TaskStatusValues)},
			},
			"node_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
			"from": map[string]any{
				"type":   "string",
				"format": "date-time",
			},
			"to": map[string]any{
				"type":   "string",
				"format": "date-time",
			},
			"limit": map[string]any{
				"type":    "integer",
				"minimum": 1,
				"maximum": maxPageLimit,
				"default": defaultPageLimit,
			},
			"cursor": map[string]any{
				"type":      "string",
				"maxLength": 512,
			},
		},
	}
}

// getPlanSchema declares the single-plan lookup.
func getPlanSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"plan_id"},
		"properties": map[string]any{
			"plan_id": map[string]any{
				"type":      "string",
				"minLength": 1,
				"maxLength": 128,
			},
		},
	}
}

// toolListResources implements fleetops_list_resources.
func (s *Server) toolListResources(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Telemetry == nil {
		return dependencyUnavailableResult("collected resource inventory"), nil
	}
	filter := app.ResourceFilter{}
	nodeID, present, err := optionalStringArgument("node_id", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if present {
		filter.NodeID = ptr(domain.NodeID(nodeID))
		if decision, err := s.authorizeNode(ctx, actor, domain.NodeID(nodeID), nil, ActionListResources); err != nil {
			return nil, internalFailure()
		} else if !decision.Allowed {
			return deniedResult(), nil
		}
	}
	kinds, err := stringListArgument("kinds", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	for _, raw := range kinds {
		kind, err := contract.ParseResourceKind(raw)
		if err != nil {
			return nil, invalidParams("kinds contains an undeclared resource kind: " + raw)
		}
		filter.Kinds = append(filter.Kinds, kind)
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	result, err := s.services.Telemetry.ListResources(ctx, actor, filter, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(resourceListViewFor(result)), nil
}

// toolListRelationships implements fleetops_list_relationships.
func (s *Server) toolListRelationships(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.ResourceGraph == nil {
		return dependencyUnavailableResult("resource graph"), nil
	}
	filter := app.ResourceGraphFilter{}
	nodeID, present, err := optionalStringArgument("node_id", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if present {
		filter.NodeID = ptr(domain.NodeID(nodeID))
		if decision, err := s.authorizeNode(ctx, actor, domain.NodeID(nodeID), nil, ActionListRelationships); err != nil {
			return nil, internalFailure()
		} else if !decision.Allowed {
			return deniedResult(), nil
		}
	}
	if from, ok, err := optionalStringArgument("from_resource_id", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		filter.FromResourceID = ptr(domain.ResourceID(from))
	}
	if to, ok, err := optionalStringArgument("to_resource_id", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		filter.ToResourceID = ptr(domain.ResourceID(to))
	}
	if include, ok, err := optionalBoolArgument("include_removed", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		filter.IncludeRemoved = include
	}
	if values, err := stringListArgument("types", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			value, err := contract.ParseRelationshipType(raw)
			if err != nil {
				return nil, invalidParams("types contains an undeclared relationship type: " + raw)
			}
			filter.Types = append(filter.Types, value)
		}
	}
	if values, err := stringListArgument("sources", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			value, err := contract.ParseRelationshipSource(raw)
			if err != nil {
				return nil, invalidParams("sources contains an undeclared relationship source: " + raw)
			}
			filter.Sources = append(filter.Sources, value)
		}
	}
	if values, err := stringListArgument("visibilities", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			value, err := contract.ParseResourceVisibility(raw)
			if err != nil {
				return nil, invalidParams("visibilities contains an undeclared visibility: " + raw)
			}
			filter.Visibilities = append(filter.Visibilities, value)
		}
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	result, err := s.services.ResourceGraph.ListRelationships(ctx, actor, filter, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(relationshipListViewFor(result)), nil
}

// toolListPolicies implements fleetops_list_policies.
func (s *Server) toolListPolicies(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Policies == nil {
		return dependencyUnavailableResult("collection policy"), nil
	}
	filter := app.FilterScope{}
	if raw, ok, err := optionalStringArgument("scope", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		scope, err := contract.ParseCollectionPolicyScope(raw)
		if err != nil {
			return nil, invalidParams("scope is not a declared collection-policy scope: " + raw)
		}
		filter.Scope = &scope
	}
	if raw, ok, err := optionalStringArgument("scope_id", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		filter.ScopeID = &raw
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	result, err := s.services.Policies.ListCollectionPolicies(ctx, actor, filter, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(policyListViewFor(result)), nil
}

// toolGetPolicy implements fleetops_get_policy.
func (s *Server) toolGetPolicy(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Policies == nil {
		return dependencyUnavailableResult("collection policy"), nil
	}
	id, err := requiredStringArgument("policy_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	policy, err := s.services.Policies.GetCollectionPolicy(ctx, actor, id)
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(policyViewFor(policy)), nil
}

// toolListDrifts implements fleetops_list_drifts.
func (s *Server) toolListDrifts(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Drift == nil {
		return dependencyUnavailableResult("configuration drift"), nil
	}
	filter := app.DriftFilter{}
	nodeID, present, err := optionalStringArgument("node_id", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if present {
		filter.NodeID = ptr(domain.NodeID(nodeID))
		if decision, err := s.authorizeNode(ctx, actor, domain.NodeID(nodeID), nil, ActionListDrifts); err != nil {
			return nil, internalFailure()
		} else if !decision.Allowed {
			return deniedResult(), nil
		}
	}
	if raw, ok, err := optionalStringArgument("resource_key", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		filter.ResourceKey = raw
	}
	if values, err := stringListArgument("kinds", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			kind, err := drift.ParseKind(raw)
			if err != nil {
				return nil, invalidParams("kinds contains an undeclared drift kind: " + raw)
			}
			filter.Kinds = append(filter.Kinds, string(kind))
		}
	}
	if values, err := stringListArgument("states", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			state := domain.DriftState(raw)
			if !domain.IsKnownDriftState(state) {
				return nil, invalidParams("states contains an undeclared drift state: " + raw)
			}
			filter.States = append(filter.States, state)
		}
	}
	if values, err := stringListArgument("classifications", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			if !drift.Classification(raw).Valid() {
				return nil, invalidParams("classifications contains an undeclared drift classification: " + raw)
			}
			filter.Classifications = append(filter.Classifications, raw)
		}
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	result, err := s.services.Drift.ListDrifts(ctx, actor, filter, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(driftListViewFor(result)), nil
}

// toolQueryLogs implements fleetops_query_logs.
func (s *Server) toolQueryLogs(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Logs == nil {
		return dependencyUnavailableResult("node logs"), nil
	}
	nodeID, err := requiredNodeID(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if decision, err := s.authorizeNode(ctx, actor, nodeID, nil, ActionQueryLogs); err != nil {
		return nil, internalFailure()
	} else if !decision.Allowed {
		return deniedResult(), nil
	}
	sourceRaw, err := requiredStringArgument("source", arguments, 32)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	source, err := contract.ParseLogSourceKind(sourceRaw)
	if err != nil {
		return nil, invalidParams("source is not a declared log source kind: " + sourceRaw)
	}
	input := app.LogQueryInput{Source: source}
	if target, ok, err := optionalStringArgument("target", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		input.Target = target
	}
	if sourceID, ok, err := optionalStringArgument("source_id", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		input.SourceID = sourceID
	}
	if lines, ok, err := optionalIntArgument("lines", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		input.Lines = lines
	}
	if maxBytes, ok, err := optionalIntArgument("max_bytes", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		input.MaxBytes = maxBytes
	}
	since, present, err := optionalInstant("since", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if present {
		input.Since = &since
	}
	until, present, err := optionalInstant("until", arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if present {
		input.Until = &until
	}
	result, err := s.services.Logs.Query(ctx, actor, nodeID, input)
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(logQueryViewFor(result)), nil
}

// toolListTasks implements fleetops_list_tasks.
func (s *Server) toolListTasks(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Tasks == nil {
		return dependencyUnavailableResult("Task Engine"), nil
	}
	filter := app.TaskFilter{}
	if values, err := stringListArgument("status", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else {
		for _, raw := range values {
			status, err := contract.ParseTaskStatus(raw)
			if err != nil {
				return nil, invalidParams("status contains an undeclared task status: " + raw)
			}
			filter.Statuses = append(filter.Statuses, status)
		}
	}
	if nodeID, ok, err := optionalStringArgument("node_id", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if ok {
		filter.NodeID = ptr(domain.NodeID(nodeID))
	}
	if from, present, err := optionalInstant("from", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if present {
		filter.From = &from
	}
	if to, present, err := optionalInstant("to", arguments); err != nil {
		return nil, invalidParams(err.Error())
	} else if present {
		filter.To = &to
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	result, err := s.services.Tasks.ListTasks(ctx, actor, filter, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(taskListViewFor(result)), nil
}

// toolGetPlan implements fleetops_get_plan.
func (s *Server) toolGetPlan(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	if s.services.Plans == nil {
		return dependencyUnavailableResult("plan service"), nil
	}
	planID, err := requiredStringArgument("plan_id", arguments, 128)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: ActionReadPlan})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return deniedResult(), nil
	}
	plan, err := s.services.Plans.GetPlan(ctx, actor, domain.PlanID(planID))
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(planViewFor(plan)), nil
}

// requiredStringArgument reads a required bounded string argument.
func requiredStringArgument(name string, arguments map[string]any, maximum int) (string, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return "", errors.New(name + " is required")
	}
	value, err := stringValue(name, raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(value) == "" {
		return "", errors.New(name + " must not be empty")
	}
	if len(value) > maximum {
		return "", fmt.Errorf("%s must be at most %d characters", name, maximum)
	}
	return value, nil
}

// dependencyUnavailableResult reports a tool whose service is not wired.
//
// It is a tool result, not a protocol error: the tool is advertised only when the service is
// wired, so this is a defence for a deployment assembled by hand or a service removed at
// runtime. It never reads as "no data".
func dependencyUnavailableResult(name string) toolResult {
	return toolResult{
		ResultType: resultTypeComplete,
		Content: []textContent{{
			Type: "text",
			Text: name + " is unavailable in this deployment",
		}},
		IsError: true,
		Problem: newDependencyProblem(name),
	}
}
