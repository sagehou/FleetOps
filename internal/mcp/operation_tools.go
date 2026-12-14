package mcp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// Controlled operation tools (Issue #21).
//
// The four tools are adapters over app.OperationService, the same service REST reaches through
// POST /api/v1/plans and POST /api/v1/tasks. Planning is a Dry Run: it creates an immutable,
// fingerprinted plan and never changes a host. Execution accepts only an approved plan and binds
// it to at most one task. There is no approval tool: MFA step-up and human approval cannot be
// delegated to a model, so an assistant can propose and submit but never approve its own work.

// Tool names of the controlled operation surface.
const (
	ToolPlanAction            = "fleetops_plan_action"
	ToolRestartService        = "fleetops_restart_service"
	ToolRestartContainer      = "fleetops_restart_container"
	ToolExecuteApprovedAction = "fleetops_execute_approved_action"
)

// operationCatalogue returns the write-side tool descriptors.
func operationCatalogue() []toolDescriptor {
	return []toolDescriptor{
		{
			Name:   ToolPlanAction,
			Action: ActionPlanOperation,
			Title:  "Plan a controlled operation",
			Description: "Create an immutable Dry Run plan for one allowlisted Docker, Compose or " +
				"systemd lifecycle operation against observed resources on one node. This tool " +
				"changes no host state. A medium-or-higher plan must be approved by a human with " +
				"fresh MFA, then submitted with fleetops_execute_approved_action.",
			InputSchema: planActionSchema(),
			Annotations: writeAnnotations("Plan a controlled operation", false, false),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelLow,
				DryRunSupported: true,
				Retryable:       false,
				ImpactScope:     "fleet",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolRestartService,
			Action: ActionRestartService,
			Title:  "Plan a systemd service restart",
			Description: "Create a Dry Run plan to restart one registered systemd unit. This tool " +
				"does not execute the restart and cannot approve the plan; use " +
				"fleetops_execute_approved_action after a human approves it.",
			InputSchema: restartServiceSchema(),
			Annotations: writeAnnotations("Plan a systemd service restart", false, false),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelMedium,
				DryRunSupported: true,
				Retryable:       false,
				ImpactScope:     "node",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolRestartContainer,
			Action: ActionRestartContainer,
			Title:  "Plan a container restart",
			Description: "Create a Dry Run plan to restart one observed Docker container. This tool " +
				"does not execute the restart and cannot approve the plan; use " +
				"fleetops_execute_approved_action after a human approves it.",
			InputSchema: restartContainerSchema(),
			Annotations: writeAnnotations("Plan a container restart", false, false),
			FleetOps: toolMetadata{
				Risk:            contract.RiskLevelMedium,
				DryRunSupported: true,
				Retryable:       false,
				ImpactScope:     "node",
			},
			Mutating: ptr(true),
		},
		{
			Name:   ToolExecuteApprovedAction,
			Action: ActionExecuteOperation,
			Title:  "Execute an approved operation plan",
			Description: "Bind an already approved, unexpired, fingerprinted operation plan to its " +
				"single execution task. A plan awaiting approval is refused; this tool never " +
				"approves and never retries an uncertain operation.",
			InputSchema: executeApprovedActionSchema(),
			Annotations: writeAnnotations("Execute an approved operation plan", true, true),
			FleetOps: toolMetadata{
				Risk:             contract.RiskLevelHigh,
				RequiresApproval: true,
				Destructive:      true,
				DryRunSupported:  false,
				Retryable:        false,
				ImpactScope:      "node",
			},
			Mutating: ptr(true),
		},
	}
}

// writeAnnotations describes a state-changing tool.
//
// `readOnlyHint` is false even for the planning tools because they persist a plan. Only the
// execution tool is marked destructive: it is the one that can change a host. `openWorldHint` is
// false because every target is inside the FleetOps instance.
func writeAnnotations(title string, destructive, idempotent bool) toolAnnotations {
	return toolAnnotations{
		Title:           title,
		ReadOnlyHint:    false,
		DestructiveHint: destructive,
		IdempotentHint:  idempotent,
		OpenWorldHint:   false,
	}
}

// planActionSchema declares the generic controlled-operation plan.
func planActionSchema() map[string]any {
	operations := make([]string, 0, len(domain.ControlledOperations()))
	for _, operation := range domain.ControlledOperations() {
		operations = append(operations, operation.Name)
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"operation", "node_id", "targets"},
		"properties": map[string]any{
			"operation": map[string]any{
				"type":        "string",
				"enum":        operations,
				"description": "One operation from the fixed controlled-operation catalogue.",
			},
			"node_id": map[string]any{
				"type":        "string",
				"minLength":   1,
				"maxLength":   128,
				"description": "Node the targets were observed on.",
			},
			"targets": map[string]any{
				"type":        "array",
				"minItems":    1,
				"maxItems":    10,
				"items":       map[string]any{"type": "string", "minLength": 1, "maxLength": 128},
				"description": "Stable Resource IDs of observed containers, Compose services or units.",
			},
			"idempotency_key": idempotencyKeySchema(),
		},
	}
}

// restartServiceSchema declares the systemd restart convenience tool.
func restartServiceSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"node_id", "unit_name"},
		"properties": map[string]any{
			"node_id": map[string]any{
				"type": "string", "minLength": 1, "maxLength": 128,
				"description": "Node the unit was observed on.",
			},
			"unit_name": map[string]any{
				"type": "string", "minLength": 1, "maxLength": 256,
				"description": "Registered unit name, for example nginx.service.",
			},
			"idempotency_key": idempotencyKeySchema(),
		},
	}
}

// restartContainerSchema declares the container restart convenience tool.
func restartContainerSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"node_id", "container_id"},
		"properties": map[string]any{
			"node_id": map[string]any{
				"type": "string", "minLength": 1, "maxLength": 128,
				"description": "Node the container was observed on.",
			},
			"container_id": map[string]any{
				"type": "string", "minLength": 1, "maxLength": 128,
				"description": "Docker container identifier as reported by discovery.",
			},
			"idempotency_key": idempotencyKeySchema(),
		},
	}
}

// executeApprovedActionSchema declares the execution-binding tool.
func executeApprovedActionSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"plan_id", "plan_fingerprint"},
		"properties": map[string]any{
			"plan_id": map[string]any{
				"type": "string", "minLength": 1, "maxLength": 128,
				"description": "Immutable plan identifier.",
			},
			"plan_fingerprint": map[string]any{
				"type": "string", "minLength": 1, "maxLength": 128,
				"description": "The fingerprint the approver saw; a mismatch is refused.",
			},
			"idempotency_key": idempotencyKeySchema(),
		},
	}
}

// idempotencyKeySchema declares the optional creation key.
func idempotencyKeySchema() map[string]any {
	return map[string]any{
		"type":        "string",
		"minLength":   8,
		"maxLength":   128,
		"description": "Optional caller key; a replay with the same content returns the original plan.",
	}
}

// toolPlanAction implements fleetops_plan_action.
func (s *Server) toolPlanAction(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	operationRaw, err := requiredArgument(arguments, "operation")
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	operation, ok := domain.ControlledOperationFor(operationRaw)
	if !ok {
		return nil, invalidParams("operation is not in the controlled operation catalogue")
	}
	nodeID, err := requiredNodeID(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	targetIDs, err := requiredStringArray(arguments, "targets", 1, 10)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	idempotencyKey, err := optionalArgument(arguments, "idempotency_key")
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.services.Operations == nil {
		return dependencyResult("controlled operation service"), nil
	}
	targets := make([]domain.ResourceScope, 0, len(targetIDs))
	for _, id := range targetIDs {
		targets = append(targets, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: id})
	}
	result, err := s.services.Operations.PlanAction(ctx, actor, app.ActionPlanInput{
		Operation:      operation.Name,
		NodeID:         nodeID,
		Targets:        targets,
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return serviceFailure(err), nil
	}
	// A plan creation (or an idempotent replay) changes the plan body. Invalidate it so a
	// subsequent resource read observes the committed revision.
	s.InvalidateResource(resourceRef{Kind: resourceKindPlan, ID: result.Value.ID}.canonicalURI())
	return boundedResult(newOperationPlanView(result.Value, nodeID)), nil
}

// toolRestartService implements fleetops_restart_service.
func (s *Server) toolRestartService(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	return s.planNamedRestart(ctx, actor, arguments, "unit_name", domain.OperationSystemdRestart)
}

// toolRestartContainer implements fleetops_restart_container.
func (s *Server) toolRestartContainer(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	return s.planNamedRestart(ctx, actor, arguments, "container_id", domain.OperationDockerRestart)
}

// planNamedRestart plans the named convenience operation.
func (s *Server) planNamedRestart(ctx context.Context, actor app.Actor, arguments map[string]any, field, operation string) (any, *protocolFailure) {
	nodeID, err := requiredNodeID(arguments)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	name, err := requiredArgument(arguments, field)
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	idempotencyKey, err := optionalArgument(arguments, "idempotency_key")
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.services.Operations == nil {
		return dependencyResult("controlled operation service"), nil
	}
	var targetID domain.ResourceID
	if operation == domain.OperationSystemdRestart {
		targetID = resourceid.Unit(nodeID, name)
	} else {
		targetID = resourceid.Container(nodeID, name)
	}
	result, err := s.services.Operations.PlanAction(ctx, actor, app.ActionPlanInput{
		Operation: operation,
		NodeID:    nodeID,
		Targets: []domain.ResourceScope{{
			Type: contract.ScopeTypeResource,
			ID:   targetID,
		}},
		IdempotencyKey: idempotencyKey,
	})
	if err != nil {
		return serviceFailure(err), nil
	}
	// A plan creation (or an idempotent replay) changes the plan body. Invalidate it so a
	// subsequent resource read observes the committed revision.
	s.InvalidateResource(resourceRef{Kind: resourceKindPlan, ID: result.Value.ID}.canonicalURI())
	return boundedResult(newOperationPlanView(result.Value, nodeID)), nil
}

// toolExecuteApprovedAction implements fleetops_execute_approved_action.
func (s *Server) toolExecuteApprovedAction(ctx context.Context, actor app.Actor, arguments map[string]any) (any, *protocolFailure) {
	planID, err := requiredArgument(arguments, "plan_id")
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	fingerprint, err := requiredArgument(arguments, "plan_fingerprint")
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	idempotencyKey, err := optionalArgument(arguments, "idempotency_key")
	if err != nil {
		return nil, invalidParams(err.Error())
	}
	if s.services.Operations == nil {
		return dependencyResult("controlled operation service"), nil
	}
	result, err := s.services.Operations.ExecuteApprovedAction(ctx, actor,
		planID, fingerprint, idempotencyKey)
	if err != nil {
		return serviceFailure(err), nil
	}
	// The plan moved from approved to executing and a task now exists. Drop both cached
	// bodies after the service commits, so a resource read cannot serve the pre-execution view.
	s.InvalidateResource(resourceRef{Kind: resourceKindPlan, ID: planID}.canonicalURI())
	s.InvalidateResource(taskURI(result.Value.ID))
	return boundedResult(newOperationTaskView(result.Value)), nil
}

// operationPlanView is the tool-facing projection of a plan.
//
// It carries identifiers, risk, the fingerprint and the target scopes, never parameter values or
// a rendered command. A client can display the plan and pass the fingerprint back for approval
// or execution; it cannot reconstruct a different operation from the view.
type operationPlanView struct {
	PlanID           string              `json:"plan_id"`
	Operation        string              `json:"operation"`
	NodeID           string              `json:"node_id"`
	Status           string              `json:"status"`
	Risk             string              `json:"risk"`
	Fingerprint      string              `json:"fingerprint"`
	RequiresApproval bool                `json:"requires_approval"`
	ExpiresAt        time.Time           `json:"expires_at"`
	ApprovalID       *string             `json:"approval_id,omitempty"`
	Targets          []operationTarget   `json:"targets"`
	Steps            []operationStepView `json:"steps"`
	NextAction       string              `json:"next_action"`
}

// operationTarget is one immutable target scope in a plan view.
type operationTarget struct {
	ScopeType string `json:"scope_type"`
	ScopeID   string `json:"scope_id,omitempty"`
}

// operationStepView is one plan step without its parameter values.
type operationStepView struct {
	StepID         string   `json:"step_id"`
	Operation      string   `json:"operation"`
	DependsOn      []string `json:"depends_on,omitempty"`
	ParametersHash string   `json:"parameters_hash"`
	Reversible     bool     `json:"reversible"`
}

// operationPlanView maps a domain plan onto the tool projection.
func newOperationPlanView(plan domain.Plan, nodeID domain.NodeID) operationPlanView {
	view := operationPlanView{
		PlanID:           plan.ID,
		Operation:        plan.TaskType,
		NodeID:           nodeID,
		Status:           string(plan.Status()),
		Risk:             string(plan.Risk),
		Fingerprint:      plan.Fingerprint,
		RequiresApproval: plan.RequiresApproval,
		ExpiresAt:        plan.ExpiresAt.UTC(),
		Targets:          make([]operationTarget, 0, len(plan.Targets)),
		Steps:            make([]operationStepView, 0, len(plan.Steps)),
	}
	if plan.ApprovalID != nil {
		approvalID := *plan.ApprovalID
		view.ApprovalID = &approvalID
	}
	for _, target := range plan.Targets {
		view.Targets = append(view.Targets, operationTarget{ScopeType: string(target.Type), ScopeID: target.ID})
	}
	for _, step := range plan.Steps {
		view.Steps = append(view.Steps, operationStepView{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			ParametersHash: step.ParametersHash,
			Reversible:     step.Reversible,
		})
	}
	switch {
	case plan.Status() == contract.PlanStatusApproved:
		view.NextAction = "call fleetops_execute_approved_action with the plan fingerprint"
	case plan.RequiresApproval:
		view.NextAction = "a human with plans.approve and fresh MFA must approve this plan, then call fleetops_execute_approved_action"
	default:
		view.NextAction = "the plan is no longer executable; create a new plan"
	}
	return view
}

// operationTaskView is the tool-facing projection of a created task.
type operationTaskView struct {
	TaskID          string     `json:"task_id"`
	Operation       string     `json:"operation"`
	Status          string     `json:"status"`
	Risk            string     `json:"risk"`
	PlanID          *string    `json:"plan_id,omitempty"`
	PlanFingerprint *string    `json:"plan_fingerprint,omitempty"`
	ApprovalID      *string    `json:"approval_id,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       *time.Time `json:"expires_at,omitempty"`
	Steps           []string   `json:"steps"`
}

// operationTaskView maps a domain task onto the tool projection.
func newOperationTaskView(task domain.Task) operationTaskView {
	view := operationTaskView{
		TaskID:    task.ID,
		Operation: task.Type,
		Status:    string(task.Status()),
		Risk:      string(task.Risk),
		CreatedAt: task.CreatedAt.UTC(),
		Steps:     make([]string, 0, len(task.Steps)),
	}
	if task.PlanID != nil {
		planID := *task.PlanID
		view.PlanID = &planID
	}
	if task.PlanFingerprint != "" {
		fingerprint := task.PlanFingerprint
		view.PlanFingerprint = &fingerprint
	}
	if task.ApprovalID != nil {
		approvalID := *task.ApprovalID
		view.ApprovalID = &approvalID
	}
	if task.ExpiresAt != nil {
		expires := task.ExpiresAt.UTC()
		view.ExpiresAt = &expires
	}
	for _, step := range task.Steps {
		view.Steps = append(view.Steps, step.StepID)
	}
	return view
}

// dependencyResult reports an unwired operation service without pretending it succeeded.
func dependencyResult(missing string) toolResult {
	return toolResult{
		ResultType: resultTypeComplete,
		Content: []textContent{{
			Type: "text",
			Text: missing + " is unavailable in this deployment: the operation pipeline is not wired",
		}},
		IsError: true,
		Problem: newDependencyProblem(missing),
	}
}

// requiredArgument reads one mandatory non-empty string argument.
func requiredArgument(arguments map[string]any, name string) (string, error) {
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
	return strings.TrimSpace(value), nil
}

// optionalArgument reads an optional non-empty string argument.
func optionalArgument(arguments map[string]any, name string) (string, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return "", nil
	}
	value, err := stringValue(name, raw)
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	if len(value) < 8 || len(value) > 128 {
		return "", errors.New(name + " must be between 8 and 128 characters")
	}
	return value, nil
}

// requiredStringArray reads a bounded array of non-empty strings.
func requiredStringArray(arguments map[string]any, name string, minimum, maximum int) ([]string, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return nil, errors.New(name + " is required")
	}
	items, ok := raw.([]any)
	if !ok {
		return nil, errors.New(name + " must be an array of strings")
	}
	if len(items) < minimum || len(items) > maximum {
		return nil, fmt.Errorf("%s must contain between %d and %d entries", name, minimum, maximum)
	}
	values := make([]string, 0, len(items))
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		value, err := stringValue(name, item)
		if err != nil {
			return nil, err
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return nil, errors.New(name + " must not contain an empty value")
		}
		if _, duplicate := seen[value]; duplicate {
			continue
		}
		seen[value] = struct{}{}
		values = append(values, value)
	}
	if len(values) == 0 {
		return nil, errors.New(name + " must contain at least one value")
	}
	return values, nil
}
