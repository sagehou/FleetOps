package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Tools of the FleetOps MCP surface.
//
// The catalogue is fixed at build time. Read tools observe state; the two task tools control
// durable work through the same service REST uses, and they are advertised only when the Task
// Engine is wired. Annotations are advisory — the guarantee is the handler set plus server-side
// authorization in front of every call.

// toolDescriptor is a catalogue entry plus its presentation.
type toolDescriptor struct {
	Name        string
	Action      Action
	Title       string
	Description string
	InputSchema map[string]any
	Annotations toolAnnotations
	// RequiresApproval marks a tool whose execution needs an independent approval with
	// fresh MFA. MRTR is refused before it starts for such a tool: a client input response
	// is never approval authority. No tool declares it yet; #25/#43 own the first one.
	RequiresApproval bool
	// FleetOps is the advisory FleetOps metadata block. It describes risk, approval,
	// destructiveness, dry-run support, retry and impact scope, and never grants anything.
	FleetOps toolMetadata
	// Mutating declares whether a tools/call changes system state and therefore spends write
	// quota. A nil value is an undeclared tool: the runtime charges it as a write (the
	// conservative direction) and the catalogue conformance test fails, so a new tool cannot
	// silently hide in the read budget.
	Mutating *bool
}

// toolMetadata is the FleetOps extension on a tool annotation.
//
// The values are advisory. A client may use them to ask for confirmation or to explain a
// tool to a human; the server enforces the handler set, RBAC and the approval workflow.
type toolMetadata struct {
	Risk             domain.RiskLevel `json:"risk"`
	RequiresApproval bool             `json:"requires_approval"`
	Destructive      bool             `json:"destructive"`
	DryRunSupported  bool             `json:"dry_run_supported"`
	Retryable        bool             `json:"retryable"`
	ImpactScope      string           `json:"impact_scope"`
}

// readOnlyMetadata returns the extension block for a read tool.
func readOnlyMetadata(impactScope string) toolMetadata {
	return toolMetadata{
		Risk:            contract.RiskLevelLow,
		Retryable:       true,
		DryRunSupported: false,
		ImpactScope:     impactScope,
	}
}

// toolAnnotations mirrors the standard MCP 2026-07-28 annotations.
//
// `readOnlyHint` is true for every tool here, and `openWorldHint` is false: the domain is
// the FleetOps instance, so a tool never reaches beyond the fleet it manages.
type toolAnnotations struct {
	Title           string `json:"title"`
	ReadOnlyHint    bool   `json:"readOnlyHint"`
	DestructiveHint bool   `json:"destructiveHint"`
	IdempotentHint  bool   `json:"idempotentHint"`
	OpenWorldHint   bool   `json:"openWorldHint"`
}

// catalogue returns the tool descriptors in declaration order.
//
// The descriptions are English source text like the REST contract's field descriptions;
// they are not localized user-facing strings, because a tool description is consumed by a
// model, not rendered from a locale catalog.
func catalogue() []toolDescriptor {
	readTools := []toolDescriptor{
		{
			Name:   ToolListNodes,
			Action: ActionListNodes,
			Title:  "List nodes",
			Description: "List the FleetOps nodes this caller may read. Filters are applied in " +
				"addition to per-node authorization, never instead of it, so an empty page means " +
				"\"nothing visible\", not \"nothing granted\".",
			InputSchema: listNodesSchema(),
			Annotations: readOnlyAnnotations("List nodes"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolGetNodeStatus,
			Action: ActionReadNode,
			Title:  "Get node status",
			Description: "Return one node's lifecycle state, safe platform summary and clock-trust " +
				"metadata. Reported values are untrusted display data and never change authorization.",
			InputSchema: getNodeStatusSchema(),
			Annotations: readOnlyAnnotations("Get node status"),
			FleetOps:    readOnlyMetadata("node"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolGetNodeMetrics,
			Action: ActionReadNodeMetrics,
			Title:  "Get node metrics",
			Description: "Return bounded metric history for one node over a closed UTC window. " +
				"Points are downsampled and the result reports whether the window was truncated.",
			InputSchema: getNodeMetricsSchema(),
			Annotations: readOnlyAnnotations("Get node metrics"),
			FleetOps:    readOnlyMetadata("node"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolListResources,
			Action: ActionListResources,
			Title:  "List collected resources",
			Description: "List the systemd units, containers and Compose resources the caller may " +
				"read. Results are scope-filtered, size-bounded and marked untrusted.",
			InputSchema: listResourcesSchema(),
			Annotations: readOnlyAnnotations("List collected resources"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolListRelationships,
			Action: ActionListRelationships,
			Title:  "List resource relationships",
			Description: "List typed Resource Graph edges. Both endpoints must be inside the caller's " +
				"scope, so an edge to an invisible resource is omitted rather than redacted.",
			InputSchema: listRelationshipsSchema(),
			Annotations: readOnlyAnnotations("List resource relationships"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolListPolicies,
			Action: ActionListPolicies,
			Title:  "List collection policies",
			Description: "List collection-policy revisions. Policy is instance configuration and the " +
				"service requires the instance-wide scope.",
			InputSchema: listPoliciesSchema(),
			Annotations: readOnlyAnnotations("List collection policies"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolGetPolicy,
			Action: ActionReadPolicy,
			Title:  "Get collection policy",
			Description: "Read one collection-policy revision, including its sampling, upload and " +
				"anomaly settings.",
			InputSchema: getPolicySchema(),
			Annotations: readOnlyAnnotations("Get collection policy"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolListDrifts,
			Action: ActionListDrifts,
			Title:  "List configuration drift",
			Description: "List current configuration-drift records. The raw diff payload is omitted; " +
				"the digest and field count explain the change without replaying untrusted values.",
			InputSchema: listDriftsSchema(),
			Annotations: readOnlyAnnotations("List configuration drift"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolQueryLogs,
			Action: ActionQueryLogs,
			Title:  "Query node logs",
			Description: "Return one bounded, redacted log excerpt. Every line is marked untrusted " +
				"and carries no instructions, only observed content.",
			InputSchema: queryLogsSchema(),
			Annotations: readOnlyAnnotations("Query node logs"),
			FleetOps:    readOnlyMetadata("node"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolListTasks,
			Action: ActionListTasks,
			Title:  "List durable tasks",
			Description: "List the durable tasks inside the caller's scope. Progress is polling-" +
				"authoritative; a task subscription may coalesce updates to the latest state.",
			InputSchema: listTasksSchema(),
			Annotations: readOnlyAnnotations("List durable tasks"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolGetTask,
			Action: ActionReadTask,
			Title:  "Get durable task",
			Description: "Read one FleetOps durable task by its Task ID. The fallback for an MCP " +
				"client that does not implement the io.modelcontextprotocol/tasks extension; it " +
				"reads the same Task Engine and returns the same view as tasks/get.",
			InputSchema: getTaskSchema(),
			Annotations: readOnlyAnnotations("Get durable task"),
			FleetOps:    readOnlyMetadata("task"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolGetPlan,
			Action: ActionReadPlan,
			Title:  "Get Dry Run plan",
			Description: "Read one immutable plan, its risk, fingerprint and impact snapshot. " +
				"Parameter values are not stored and are never returned.",
			InputSchema: getPlanSchema(),
			Annotations: readOnlyAnnotations("Get Dry Run plan"),
			FleetOps:    readOnlyMetadata("fleet"),
			Mutating:    ptr(false),
		},
		{
			Name:   ToolCancelTask,
			Action: ActionOperateTask,
			Title:  "Cancel durable task",
			Description: "Request a cooperative cancellation of one FleetOps task. The task stops " +
				"at a safe checkpoint; this tool never retries an unknown outcome. The fallback " +
				"for a client without the Tasks extension.",
			InputSchema: cancelTaskSchema(),
			Annotations: toolAnnotations{
				Title:           "Cancel durable task",
				ReadOnlyHint:    false,
				DestructiveHint: true,
				IdempotentHint:  true,
				OpenWorldHint:   false,
			},
			FleetOps: toolMetadata{
				Risk:             contract.RiskLevelHigh,
				Destructive:      true,
				DryRunSupported:  false,
				Retryable:        true,
				ImpactScope:      "task",
				RequiresApproval: false,
			},
			Mutating: ptr(true),
		},
	}
	return append(append(append(readTools, operationCatalogue()...), skillCatalogue()...), exportCatalogue()...)
}

// readOnlyAnnotations returns the annotation set shared by every read-only tool.
func readOnlyAnnotations(title string) toolAnnotations {
	return toolAnnotations{
		Title: title,
		// Read-only and therefore not destructive. Idempotent because repeating the same
		// call returns the same observation of current state.
		ReadOnlyHint:    true,
		DestructiveHint: false,
		IdempotentHint:  true,
		OpenWorldHint:   false,
	}
}

// listNodesSchema declares the list filter.
//
// The schema is closed (`additionalProperties: false`) so an unknown argument is a client
// error the caller can see, not a silently ignored typo. The status enum is generated from
// the contract vocabulary, so the schema can never advertise a status the product dropped.
func listNodesSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties": map[string]any{
			"status": map[string]any{
				"type":        "array",
				"maxItems":    len(contract.NodeStatusValues),
				"items":       map[string]any{"type": "string", "enum": enumStrings(contract.NodeStatusValues)},
				"description": "Only return nodes in these lifecycle states.",
			},
			"node_group_id": map[string]any{
				"type":        "string",
				"description": "Only return nodes in this node group.",
			},
			"query": map[string]any{
				"type":        "string",
				"maxLength":   128,
				"description": "Case-insensitive substring match over display name and hostname.",
			},
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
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

// getNodeStatusSchema declares the single-node lookup.
func getNodeStatusSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"node_id"},
		"properties": map[string]any{
			"node_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   128,
				"description": "Stable Node identifier.",
			},
		},
	}
}

// getNodeMetricsSchema declares the metric window.
func getNodeMetricsSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"node_id"},
		"properties": map[string]any{
			"node_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   128,
				"description": "Stable Node identifier.",
			},
			"from": map[string]any{
				"type":        "string",
				"format":      "date-time",
				"description": "Window start as an RFC 3339 UTC instant. Defaults to one hour before `to`.",
			},
			"to": map[string]any{
				"type":        "string",
				"format":      "date-time",
				"description": "Window end as an RFC 3339 UTC instant. Defaults to now.",
			},
			"categories": map[string]any{
				"type":     "array",
				"maxItems": len(contract.MetricCategoryValues),
				"items": map[string]any{
					"type": "string",
					"enum": enumStrings(contract.MetricCategoryValues),
				},
				"description": "Restrict the read to these metric categories.",
			},
			"limit": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     maxMetricPoints,
				"default":     maxMetricPoints,
				"description": "Maximum number of returned points.",
			},
		},
	}
}

// getTaskSchema declares the fallback task read.
func getTaskSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"task_id"},
		"properties": map[string]any{
			"task_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   maxTaskIDLength,
				"description": "Stable FleetOps Task ID.",
			},
		},
	}
}

// cancelTaskSchema declares the fallback task cancellation.
func cancelTaskSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"task_id"},
		"properties": map[string]any{
			"task_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   maxTaskIDLength,
				"description": "Stable FleetOps Task ID.",
			},
			"reason_code": map[string]any{
				"type":        "string",
				"maxLength":   64,
				"description": "Stable machine reason code recorded in the cancellation ledger.",
			},
			"reason_note": map[string]any{
				"type":        "string",
				"maxLength":   maxTaskReasonLength,
				"description": "Optional operator note; never treated as approval.",
			},
		},
	}
}

// listToolsResult is a `tools/list` result.
type listToolsResult struct {
	ResultType string         `json:"resultType"`
	TTLMillis  int            `json:"ttlMs"`
	CacheScope string         `json:"cacheScope"`
	Tools      []toolWireItem `json:"tools"`
}

// toolWireItem is one advertised tool.
type toolWireItem struct {
	Name        string          `json:"name"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description"`
	InputSchema map[string]any  `json:"inputSchema"`
	Annotations toolAnnotations `json:"annotations"`
	// FleetOps advisory metadata. The `x-fleetops-*` fields are the flat wire spelling a
	// client can read without parsing a nested object; `fleetops` is the namespaced block.
	// Both are hints only and never authorize anything.
	FleetOps    toolMetadata `json:"fleetops"`
	Risk        string       `json:"x-fleetops-risk,omitempty"`
	Approval    string       `json:"x-fleetops-approval,omitempty"`
	Destructive bool         `json:"x-fleetops-destructive,omitempty"`
	DryRun      bool         `json:"x-fleetops-dry-run,omitempty"`
	Retryable   bool         `json:"x-fleetops-retryable,omitempty"`
	ImpactScope string       `json:"x-fleetops-impact-scope,omitempty"`
}

// toolAvailable reports whether this deployment wired the service a tool reads.
//
// A catalogue entry whose data source is absent is hidden rather than advertised and then
// answered with a dependency error: an empty tool picker is an honest statement about this
// deployment, a permanently failing tool is not.
func (s *Server) toolAvailable(descriptor toolDescriptor, actor app.Actor) bool {
	if actor.Principal.IsAgent() {
		switch descriptor.Name {
		case ToolListResources, ToolListRelationships, ToolListDrifts, ToolQueryLogs,
			ToolListPolicies, ToolGetPolicy, ToolCreateExportPreauthorization,
			ToolListExportPreauthorizations, ToolRevokeExportPreauthorization:
			// These services deliberately treat discovery output as human-readable only
			// (#10/#18/#40). Hiding the tool from an Agent is the honest catalogue answer;
			// the service still enforces the same rule if the name is called directly.
			return false
		}
	}
	if actor.Principal.IsHuman() {
		switch descriptor.Name {
		case ToolCreateExportPreauthorization, ToolListExportPreauthorizations,
			ToolRevokeExportPreauthorization:
			if actor.Role != domain.RoleOwner && actor.Role != domain.RoleAdmin {
				return false
			}
		}
	}
	switch descriptor.Name {
	case ToolGetTask, ToolCancelTask:
		return s.services.Tasks != nil || s.services.EvidenceExports != nil
	case ToolListTasks:
		return s.services.Tasks != nil
	case ToolListResources:
		return s.services.Telemetry != nil
	case ToolListRelationships:
		return s.services.ResourceGraph != nil
	case ToolListPolicies, ToolGetPolicy:
		return s.services.Policies != nil
	case ToolListDrifts:
		return s.services.Drift != nil
	case ToolQueryLogs:
		return s.services.Logs != nil
	case ToolGetPlan:
		return s.services.Plans != nil
	case ToolListSkills, ToolInvokeSkill:
		return s.services.Skills != nil
	case ToolCreateExportPreauthorization, ToolListExportPreauthorizations,
		ToolRevokeExportPreauthorization, ToolStartEvidenceExport, ToolGetEvidenceExport,
		ToolCancelEvidenceExport, ToolDownloadEvidenceExport:
		return s.services.EvidenceExports != nil
	default:
		return true
	}
}

// listTools returns the tools this caller may see.
//
// The list is filtered per caller and re-checked on every request. An entry appears only
// when the Authorizer allows its action, so a reader that loses a grant stops seeing the
// tool on its next request even though tools/list carries no state.
func (s *Server) listTools(ctx context.Context, actor app.Actor) (any, *protocolFailure) {
	descriptors := catalogue()
	entries := make([]toolWireItem, 0, len(descriptors))
	for _, descriptor := range descriptors {
		if !s.toolAvailable(descriptor, actor) {
			// Do not advertise a capability this deployment cannot serve to this identity.
			continue
		}
		decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: descriptor.Action})
		if err != nil {
			failure := internalFailure()
			return nil, failure
		}
		if !decision.Allowed {
			continue
		}
		approval := "not_required"
		if descriptor.FleetOps.RequiresApproval || descriptor.RequiresApproval {
			approval = "required"
		}
		entries = append(entries, toolWireItem{
			Name:        descriptor.Name,
			Title:       descriptor.Title,
			Description: descriptor.Description,
			InputSchema: descriptor.InputSchema,
			Annotations: descriptor.Annotations,
			FleetOps:    descriptor.FleetOps,
			Risk:        string(descriptor.FleetOps.Risk),
			Approval:    approval,
			Destructive: descriptor.FleetOps.Destructive,
			DryRun:      descriptor.FleetOps.DryRunSupported,
			Retryable:   descriptor.FleetOps.Retryable,
			ImpactScope: descriptor.FleetOps.ImpactScope,
		})
	}
	return listToolsResult{
		ResultType: resultTypeComplete,
		TTLMillis:  listTTLMillis,
		CacheScope: cacheScopePrivate,
		Tools:      entries,
	}, nil
}

// callTool executes one tool.
//
// An unknown or invisible tool name is a protocol-level `Invalid params`, matching the MCP
// contract for "unknown tool". A failure *inside* an authorized call is a tool result with
// `isError` set, so the model can read the stable error code and correct itself instead of
// losing the turn.
func (s *Server) callTool(ctx context.Context, actor app.Actor, name string, params json.RawMessage) (any, *protocolFailure) {
	descriptor, ok := lookupTool(name)
	if !ok || !s.toolAvailable(descriptor, actor) {
		failure := unknownTool(name)
		return nil, failure
	}

	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: descriptor.Action})
	if err != nil {
		failure := internalFailure()
		return nil, failure
	}
	if !decision.Allowed {
		// Invisible tools and unknown tools are both refused as invalid params, so the
		// existence of a tool this caller cannot use is not disclosed by a different
		// error code.
		failure := unknownTool(name)
		return nil, failure
	}

	call, err := decodeToolCall(params)
	if err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}
	arguments, mrtrResult, failure := s.resolveToolInput(ctx, actor, descriptor, call)
	if failure != nil {
		return nil, failure
	}
	if mrtrResult != nil {
		return mrtrResult, nil
	}
	if err := rejectUnknownArguments(descriptor.Name, arguments); err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}
	if err := validateArguments(descriptor.InputSchema, arguments); err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}

	switch descriptor.Name {
	case ToolListNodes:
		return s.toolListNodes(ctx, actor, arguments)
	case ToolGetNodeStatus:
		return s.toolGetNodeStatus(ctx, actor, arguments)
	case ToolGetNodeMetrics:
		return s.toolGetNodeMetrics(ctx, actor, arguments)
	case ToolListResources:
		return s.toolListResources(ctx, actor, arguments)
	case ToolListRelationships:
		return s.toolListRelationships(ctx, actor, arguments)
	case ToolListPolicies:
		return s.toolListPolicies(ctx, actor, arguments)
	case ToolGetPolicy:
		return s.toolGetPolicy(ctx, actor, arguments)
	case ToolListDrifts:
		return s.toolListDrifts(ctx, actor, arguments)
	case ToolQueryLogs:
		return s.toolQueryLogs(ctx, actor, arguments)
	case ToolListTasks:
		return s.toolListTasks(ctx, actor, arguments)
	case ToolGetTask:
		return s.toolGetTask(ctx, actor, arguments)
	case ToolGetPlan:
		return s.toolGetPlan(ctx, actor, arguments)
	case ToolCancelTask:
		return s.toolCancelTask(ctx, actor, arguments)
	case ToolCreateExportPreauthorization:
		return s.toolCreateExportPreauthorization(ctx, actor, arguments)
	case ToolListExportPreauthorizations:
		return s.toolListExportPreauthorizations(ctx, actor, arguments)
	case ToolRevokeExportPreauthorization:
		return s.toolRevokeExportPreauthorization(ctx, actor, arguments)
	case ToolStartEvidenceExport:
		return s.toolStartEvidenceExport(ctx, actor, arguments)
	case ToolGetEvidenceExport:
		return s.toolGetEvidenceExport(ctx, actor, arguments)
	case ToolCancelEvidenceExport:
		return s.toolCancelEvidenceExport(ctx, actor, arguments)
	case ToolDownloadEvidenceExport:
		return s.toolDownloadEvidenceExport(ctx, actor, arguments)
	case ToolPlanAction:
		return s.toolPlanAction(ctx, actor, arguments)
	case ToolRestartService:
		return s.toolRestartService(ctx, actor, arguments)
	case ToolRestartContainer:
		return s.toolRestartContainer(ctx, actor, arguments)
	case ToolExecuteApprovedAction:
		return s.toolExecuteApprovedAction(ctx, actor, arguments)
	case ToolListSkills:
		return s.toolListSkills(ctx, actor, arguments)
	case ToolInvokeSkill:
		return s.toolInvokeSkill(ctx, actor, arguments)
	default:
		// Unreachable while the catalogue and this switch are in sync; a conformance test
		// asserts that they are.
		failure := unknownTool(name)
		return nil, failure
	}
}

// declaredArguments is the argument set of each tool, checked at runtime.
//
// It mirrors the `properties` of the advertised `inputSchema`; a conformance test asserts the
// two agree, so a schema and its handler cannot drift into accepting different arguments.
var declaredArguments = map[string][]string{
	ToolListNodes:                    {"status", "node_group_id", "query", "limit", "cursor"},
	ToolGetNodeStatus:                {"node_id"},
	ToolGetNodeMetrics:               {"node_id", "from", "to", "categories", "limit"},
	ToolListResources:                {"node_id", "kinds", "limit", "cursor"},
	ToolListRelationships:            {"types", "sources", "visibilities", "node_id", "from_resource_id", "to_resource_id", "include_removed", "limit", "cursor"},
	ToolListPolicies:                 {"scope", "scope_id", "limit", "cursor"},
	ToolGetPolicy:                    {"policy_id"},
	ToolListDrifts:                   {"node_id", "kinds", "states", "classifications", "resource_key", "limit", "cursor"},
	ToolQueryLogs:                    {"node_id", "source", "target", "source_id", "lines", "since", "until", "max_bytes"},
	ToolListTasks:                    {"status", "node_id", "from", "to", "limit", "cursor"},
	ToolGetTask:                      {"task_id"},
	ToolGetPlan:                      {"plan_id"},
	ToolCancelTask:                   {"task_id", "reason_code", "reason_note"},
	ToolCreateExportPreauthorization: {"agent_id", "scope", "categories", "expires_at", "validity_days", "allow_unscanned", "note"},
	ToolListExportPreauthorizations:  {"agent_id", "status", "limit", "cursor"},
	ToolRevokeExportPreauthorization: {"preauthorization_id", "reason"},
	ToolStartEvidenceExport:          {"task_id", "categories", "attachments", "format", "idempotency_key"},
	ToolGetEvidenceExport:            {"export_id"},
	ToolCancelEvidenceExport:         {"export_id", "reason"},
	ToolDownloadEvidenceExport:       {"export_id"},
	ToolPlanAction:                   {"operation", "node_id", "targets", "idempotency_key"},
	ToolRestartService:               {"node_id", "unit_name", "idempotency_key"},
	ToolRestartContainer:             {"node_id", "container_id", "idempotency_key"},
	ToolExecuteApprovedAction:        {"plan_id", "plan_fingerprint", "idempotency_key"},
	ToolListSkills:                   {"limit", "cursor"},
	ToolInvokeSkill:                  {"name", "scope", "scope_key", "parameters"},
}

// rejectUnknownArguments refuses an argument the tool does not declare.
//
// Silently ignoring an unknown argument is the dangerous direction: a caller that misspells
// a filter believes it narrowed the result when it received the unfiltered fleet. The
// advertised schema already says `additionalProperties: false`, so the server must enforce
// exactly what it advertises.
func rejectUnknownArguments(toolName string, arguments map[string]any) error {
	declared := declaredArguments[toolName]
	for name := range arguments {
		known := false
		for _, candidate := range declared {
			if candidate == name {
				known = true
				break
			}
		}
		if !known {
			return errors.New("argument " + name + " is not declared by " + toolName)
		}
	}
	return nil
}

// lookupTool finds a catalogue descriptor by name.
func lookupTool(name string) (toolDescriptor, bool) {
	for _, descriptor := range catalogue() {
		if descriptor.Name == name {
			return descriptor, true
		}
	}
	return toolDescriptor{}, false
}

// unknownTool is the protocol error for a tool that does not exist or is not visible.
func unknownTool(name string) *protocolFailure {
	failure := invalidParams(fmt.Sprintf("tool %q is not available to this caller", name))
	if failure.problem() != nil {
		failure.problem().InvalidParams = []generated.InvalidParam{{
			Name: "name",
			Code: invalidParamUnsupportedValue,
		}}
	}
	return failure
}

// toolCallParams is the tools/call request after envelope decoding.
type toolCallParams struct {
	Name           string                     `json:"name"`
	Arguments      map[string]any             `json:"arguments"`
	InputResponses map[string]json.RawMessage `json:"inputResponses"`
	RequestState   string                     `json:"requestState"`
	Meta           json.RawMessage            `json:"_meta"`
}

// decodeToolCall reads the tool call and its MRTR fields.
//
// A missing `arguments` is an empty set. A non-object is rejected: MCP requires tool
// arguments to be a JSON object, and accepting anything else would make argument validation
// the tool's problem instead of the wire layer's. Unknown members are tolerated because the
// protocol adds per-request metadata; the declared arguments are checked separately.
func decodeToolCall(params json.RawMessage) (toolCallParams, error) {
	var call toolCallParams
	if len(params) == 0 || string(params) == "null" {
		return call, errors.New("params are required")
	}
	if err := json.Unmarshal(params, &call); err != nil {
		return toolCallParams{}, fmt.Errorf("params are not a valid tool call: %w", err)
	}
	if call.Arguments == nil {
		call.Arguments = map[string]any{}
	}
	return call, nil
}

// toolListNodes implements fleetops_list_nodes.
func (s *Server) toolListNodes(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	filters, err := parseNodeFilters(arguments)
	if err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}
	limit, cursor, err := pageArguments(arguments)
	if err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}

	result, err := s.nodeService().ListNodes(ctx, actor, filters.Filter, newPageRequest(limit, cursor))
	if err != nil {
		return serviceFailure(err), nil
	}

	visible, err := s.authorizedNodes(ctx, actor, result.Items)
	if err != nil {
		return serviceFailure(err), nil
	}

	// Re-filtering by visibility can empty a page while `has_more` is still true: the next
	// page may hold nodes this caller can see. Reporting that honestly is what lets a
	// client continue instead of concluding the fleet is empty.
	list := NodeListView{Items: make([]NodeView, 0, len(visible)), Page: toPageView(result.Page)}
	for _, node := range visible {
		list.Items = append(list.Items, toNodeView(node))
	}
	return boundedResult(list), nil
}

// toolGetNodeStatus implements fleetops_get_node_status.
func (s *Server) toolGetNodeStatus(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	nodeID, err := requiredNodeID(arguments)
	if err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}

	decision, err := s.authorizeNode(ctx, actor, nodeID, nil, ActionReadNode)
	if err != nil {
		return serviceFailure(err), nil
	}
	if !decision.Allowed {
		return deniedResult(), nil
	}

	node, err := s.nodeService().GetNode(ctx, actor, nodeID)
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(toNodeStatusView(node)), nil
}

// toolGetNodeMetrics implements fleetops_get_node_metrics.
func (s *Server) toolGetNodeMetrics(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	nodeID, err := requiredNodeID(arguments)
	if err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}

	decision, err := s.authorizeNode(ctx, actor, nodeID, nil, ActionReadNodeMetrics)
	if err != nil {
		return serviceFailure(err), nil
	}
	if !decision.Allowed {
		return deniedResult(), nil
	}

	if s.metrics == nil {
		// The data source is owned by #10/#35 and is not merged yet. Reporting the gap as a
		// stable result is better than returning an empty series, which would read as
		// "this node reported no metrics".
		return toolResult{
			ResultType: resultTypeComplete,
			Content: []textContent{{
				Type: "text",
				Text: "node metrics are unavailable in this deployment: the metric query port is not wired",
			}},
			IsError: true,
			Problem: newDependencyProblem("node metric query"),
		}, nil
	}

	query, err := parseMetricQuery(arguments, nowUTC())
	if err != nil {
		failure := invalidParams(err.Error())
		return nil, failure
	}
	query.NodeID = nodeID

	metrics, err := s.metrics.ReadNodeMetrics(ctx, actor, query)
	if err != nil {
		return serviceFailure(err), nil
	}
	return boundedResult(metrics), nil
}

// pageArguments reads the shared pagination arguments.
//
// A limit above the maximum is clamped, because asking for "as much as fits" is a legitimate
// request that the surface can honour partially and report honestly. A limit below one is
// rejected instead: zero or negative is not a page size, and silently serving a default would
// answer a question the caller did not ask.
func pageArguments(arguments map[string]any) (int, string, error) {
	limit, cursor := 0, ""
	if raw, ok := arguments["limit"]; ok && raw != nil {
		value, err := numberValue("limit", raw)
		if err != nil {
			return 0, "", err
		}
		if value < 1 {
			return 0, "", errors.New("limit must be at least 1")
		}
		limit = value
	}
	if raw, ok := arguments["cursor"]; ok && raw != nil {
		value, err := stringValue("cursor", raw)
		if err != nil {
			return 0, "", err
		}
		cursor = value
	}
	return limit, cursor, nil
}

// requiredNodeID reads the mandatory node identifier argument.
func requiredNodeID(arguments map[string]any) (domain.NodeID, error) {
	raw, ok := arguments["node_id"]
	if !ok || raw == nil {
		return "", errors.New("node_id is required")
	}
	value, err := stringValue("node_id", raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(value) == "" {
		return "", errors.New("node_id must not be empty")
	}
	return value, nil
}

// toolGetTask implements the fallback task read.
func (s *Server) toolGetTask(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	taskID, err := requiredTaskID(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.taskService() == nil && s.services.EvidenceExports == nil {
		return failureResult(contract.ErrorCodeDependencyUnavailable,
			"the Task Engine is not wired in this deployment", "contact_owner"), nil
	}
	readAction := ActionReadTask
	if s.taskService() == nil && s.services.EvidenceExports != nil {
		readAction = ActionReadEvidenceExport
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: readAction, TaskID: &taskID})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return deniedResult(), nil
	}
	if s.taskService() == nil {
		job, exportErr := s.services.EvidenceExports.GetExport(ctx, actor, taskID)
		if exportErr != nil {
			return exportFailureResult(exportErr), nil
		}
		return boundedResult(exportTaskViewFor(job)), nil
	}
	task, err := s.taskService().GetTask(ctx, actor, taskID)
	if err != nil {
		if s.services.EvidenceExports != nil && isTaskNotFound(err) {
			job, exportErr := s.services.EvidenceExports.GetExport(ctx, actor, taskID)
			if exportErr == nil {
				return boundedResult(exportTaskViewFor(job)), nil
			}
			return exportFailureResult(exportErr), nil
		}
		return s.taskServiceFailure(ctx, actor, err), nil
	}
	return boundedResult(taskViewFor(task)), nil
}

// toolCancelTask implements the fallback task cancellation.
func (s *Server) toolCancelTask(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	taskID, err := requiredTaskID(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.taskService() == nil && s.services.EvidenceExports == nil {
		return failureResult(contract.ErrorCodeDependencyUnavailable,
			"the Task Engine is not wired in this deployment", "contact_owner"), nil
	}
	operateAction := ActionOperateTask
	if s.taskService() == nil && s.services.EvidenceExports != nil {
		operateAction = ActionCancelEvidenceExport
	}
	decision, err := s.authorizer.Authorize(ctx, actor, Target{Action: operateAction, TaskID: &taskID})
	if err != nil {
		return nil, internalFailure()
	}
	if !decision.Allowed {
		return deniedResult(), nil
	}
	reasonCode, err := optionalTaskString("reason_code", arguments, 64)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if reasonCode == "" {
		reasonCode = "mcp_cancel"
	}
	reasonNote, err := optionalTaskString("reason_note", arguments, maxTaskReasonLength)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.taskService() == nil {
		job, exportErr := s.services.EvidenceExports.CancelExport(ctx, actor,
			taskID, reasonCode)
		if exportErr != nil {
			if isTaskNotCancellable(exportErr) {
				return s.exportTaskResult(ctx, actor, taskID), nil
			}
			return exportFailureResult(exportErr), nil
		}
		return boundedResult(exportTaskViewFor(job)), nil
	}
	result, err := s.taskService().CancelTask(ctx, actor, taskID, app.CancellationReason{
		Code: reasonCode,
		Note: reasonNote,
	})
	if err != nil {
		if s.services.EvidenceExports != nil && isTaskNotFound(err) {
			job, exportErr := s.services.EvidenceExports.CancelExport(ctx, actor,
				taskID, reasonCode)
			if exportErr != nil {
				if isTaskNotCancellable(exportErr) {
					return s.exportTaskResult(ctx, actor, taskID), nil
				}
				return exportFailureResult(exportErr), nil
			}
			return boundedResult(exportTaskViewFor(job)), nil
		}
		if isTaskNotCancellable(err) {
			task, getErr := s.taskService().GetTask(ctx, actor, taskID)
			if getErr == nil {
				return boundedResult(taskViewFor(task)), nil
			}
		}
		return s.taskServiceFailure(ctx, actor, err), nil
	}
	// A cancellation changes the task's observable state. Drop the cached body after the
	// service commits, so the next read cannot serve the pre-cancellation view.
	s.InvalidateResource(taskURI(taskID))
	return boundedResult(taskViewFor(result.Task)), nil
}

// exportTaskResult reads a settled export after a no-op cancellation acknowledgement.
func (s *Server) exportTaskResult(ctx context.Context, actor app.Actor, taskID domain.TaskID) any {
	job, err := s.services.EvidenceExports.GetExport(ctx, actor, taskID)
	if err != nil {
		return exportFailureResult(err)
	}
	return boundedResult(exportTaskViewFor(job))
}

// taskServiceFailure records a task-scope denial and returns the shared tool error result.
func (s *Server) taskServiceFailure(ctx context.Context, actor app.Actor, err error) any {
	var authErr *app.AuthError
	if errors.As(err, &authErr) && contract.ErrorCode(authErr.Code) == contract.ErrorCodePermissionDenied && s.denials != nil {
		_ = s.denials.RecordDenial(ctx, actor, nil, "task_scope_not_granted")
	}
	return serviceFailure(err)
}

// requiredTaskID reads the mandatory task identifier argument.
func requiredTaskID(arguments map[string]any) (domain.TaskID, error) {
	raw, ok := arguments["task_id"]
	if !ok || raw == nil {
		return "", errors.New("task_id is required")
	}
	value, err := stringValue("task_id", raw)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(value) == "" {
		return "", errors.New("task_id must not be empty")
	}
	if len(value) > maxTaskIDLength {
		return "", fmt.Errorf("task_id must be at most %d characters", maxTaskIDLength)
	}
	return value, nil
}

// optionalTaskString reads one bounded optional string argument.
func optionalTaskString(name string, arguments map[string]any, maximum int) (string, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return "", nil
	}
	value, err := stringValue(name, raw)
	if err != nil {
		return "", err
	}
	if len(value) > maximum {
		return "", fmt.Errorf("%s must be at most %d characters", name, maximum)
	}
	return value, nil
}

// nowUTC returns the current instant in UTC.
//
// Every timestamp this surface emits goes through it, so a surfaced instant is always UTC
// and never a local offset.
func nowUTC() time.Time {
	return time.Now().UTC()
}
