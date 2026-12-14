// Package operations implements the controlled Docker and systemd lifecycle service (#21).
//
// The service is deliberately thin. It validates one allowlisted operation, resolves the exact
// observed resources it names, builds an immutable plan through the same PlanService REST uses and
// binds that plan to a single task through the same TaskService. It never executes a host command
// and never approves a plan: an MCP caller can propose and submit, but a human decision with fresh
// MFA remains the only way a medium-or-higher plan becomes executable.
package operations

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Limits of one batch operation.
const (
	// MaxTargets bounds one controllable batch. The Task contract allows 500 targets, but a
	// lifecycle batch is executed one step at a time by a single Agent; a batch must stay inside
	// the Task Engine's 30-minute attempt ceiling even when every step consumes its full timeout.
	MaxTargets = domain.MaxControlledPlanTargets
	// MaxNodeHeartbeatAge bounds how stale a node's last heartbeat may be before execution is
	// refused. A running Agent claims the task and renews a lease, so this check is the earlier,
	// explainable refusal rather than the only one.
	MaxNodeHeartbeatAge = 10 * time.Minute
)

// Config wires the service.
type Config struct {
	// Store is the persistence surface used to resolve observed resources and nodes. Required.
	Store persistence.Store
	// Plans is the plan/task application service. Required.
	Plans app.PlanService
	// Clock supplies the online check instant. Zero uses the system clock.
	Clock domain.Clock
	// Denials records a redacted audit event when a target node is outside the caller's scope.
	// Nil is allowed in tests; a non-nil error is logged, never allowed to turn a denial into a
	// success.
	Denials app.DenialRecorder
	// Logger receives operational lines without target secrets.
	Logger *slog.Logger
}

// Service implements app.OperationService.
type Service struct {
	store   persistence.Store
	plans   app.PlanService
	clock   domain.Clock
	denials app.DenialRecorder
	logger  *slog.Logger
}

var _ app.OperationService = (*Service)(nil)

// New validates the configuration.
func New(cfg Config) (*Service, error) {
	switch {
	case cfg.Store == nil:
		return nil, errors.New("operations: store is required")
	case cfg.Plans == nil:
		return nil, errors.New("operations: the plan service is required")
	}
	if cfg.Clock == nil {
		cfg.Clock = domain.SystemClock{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{store: cfg.Store, plans: cfg.Plans, clock: cfg.Clock, denials: cfg.Denials, logger: cfg.Logger}, nil
}

// PlanAction creates the immutable Dry Run plan for one operation.
func (s *Service) PlanAction(ctx context.Context, actor app.Actor, input app.ActionPlanInput) (app.IdempotentResult[domain.Plan], error) {
	if !actor.Can(domain.PermissionPlansCreate) {
		s.recordDenial(ctx, actor, "", "permission_not_granted")
		return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot create operation plans")
	}
	operation, ok := domain.ControlledOperationFor(input.Operation)
	if !ok {
		return app.IdempotentResult[domain.Plan]{}, validationError("operation",
			"the operation is not in the controlled operation catalogue")
	}
	if operation.Name == domain.OperationSystemdDropinApply {
		return app.IdempotentResult[domain.Plan]{}, validationError("operation",
			"the drop-in operation requires its content-bound planning service, not a resource-only action")
	}
	nodeID := strings.TrimSpace(input.NodeID)
	if nodeID == "" {
		return app.IdempotentResult[domain.Plan]{}, validationError("node_id", "a node id is required")
	}
	if len(input.Targets) == 0 {
		return app.IdempotentResult[domain.Plan]{}, validationError("targets",
			"the operation must target at least one observed resource")
	}
	if len(input.Targets) > MaxTargets {
		return app.IdempotentResult[domain.Plan]{}, validationError("targets",
			fmt.Sprintf("one operation batch may target at most %d resources", MaxTargets))
	}

	node, err := s.store.Nodes().GetNode(ctx, nodeID)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, mapStoreError(err)
	}
	if err := validateNodeForPlanning(node); err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	if !s.scopeCoversNode(actor, node.ID, node.NodeGroupID) {
		s.recordDenial(ctx, actor, node.ID, "scope_not_granted")
		return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the node is outside the caller's resource scope")
	}

	targets, err := s.resolveTargets(ctx, node, operation, input.Targets)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}

	planTargets := make([]domain.ResourceScope, 0, len(targets)+1)
	planTargets = append(planTargets, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: node.ID})
	planTargets = append(planTargets, targets...)

	steps := make([]app.PlanStepInput, 0, len(targets))
	for index, target := range targets {
		step := app.PlanStepInput{
			StepID:        fmt.Sprintf("target-%d", index+1),
			Operation:     operation.Name,
			FailurePolicy: contract.TaskStepFailurePolicyStopDependents,
			Parameters:    map[string]any{domain.OperationParameterResourceID: target.ID},
		}
		if index > 0 {
			// A chain rather than independent steps is the failure fuse: the first failed step
			// stops every dependent one, so a batch never keeps mutating after an unexpected
			// refusal. It also bounds execution to one step at a time without a second scheduler.
			step.DependsOn = []string{fmt.Sprintf("target-%d", index)}
		}
		steps = append(steps, step)
	}

	result, err := s.plans.CreatePlan(ctx, actor, app.PlanInput{
		TaskType:       operation.Name,
		Targets:        planTargets,
		Steps:          steps,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
	})
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	s.logger.Info("operation plan created",
		slog.String("plan_id", result.Value.ID),
		slog.String("operation", operation.Name),
		slog.String("node_id", node.ID),
		slog.Int("targets", len(targets)),
	)
	return result, nil
}

// ExecuteApprovedAction binds an approved operation plan to its single task.
func (s *Service) ExecuteApprovedAction(ctx context.Context, actor app.Actor, planID domain.PlanID, expectedFingerprint string, idempotencyKey string) (app.IdempotentResult[domain.Task], error) {
	if !actor.Can(domain.PermissionTasksOperate) {
		s.recordDenial(ctx, actor, "", "permission_not_granted")
		return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot execute durable tasks")
	}
	planID = strings.TrimSpace(planID)
	if planID == "" {
		return app.IdempotentResult[domain.Task]{}, validationError("plan_id", "a plan id is required")
	}
	plan, err := s.plans.GetPlan(ctx, actor, planID)
	if err != nil {
		var authErr *app.AuthError
		if errors.As(err, &authErr) && authErr.Code == app.AuthCodePermissionDenied {
			s.recordDenial(ctx, actor, "", "scope_not_granted")
		}
		return app.IdempotentResult[domain.Task]{}, err
	}
	if _, ok := domain.ControlledOperationFor(plan.TaskType); !ok {
		return app.IdempotentResult[domain.Task]{}, app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the plan is not a controlled operation")
	}
	expectedFingerprint = strings.TrimSpace(expectedFingerprint)
	if expectedFingerprint == "" {
		return app.IdempotentResult[domain.Task]{}, validationError("plan_fingerprint",
			"the plan fingerprint is required to execute an approved action")
	}
	if plan.TaskID == nil {
		// A plan already bound to its task must replay instead of being re-evaluated: a retry is
		// how a caller learns the original task ID after a lost response, and an offline node
		// must not turn that replay into an execution refusal.
		if err := s.requireOnlineTargets(ctx, plan); err != nil {
			return app.IdempotentResult[domain.Task]{}, err
		}
	}
	return s.plans.SubmitTask(ctx, actor, planID, expectedFingerprint, strings.TrimSpace(idempotencyKey))
}

// resolveTargets validates every requested resource and returns a deterministic target order.
func (s *Service) resolveTargets(ctx context.Context, node domain.Node, operation domain.ControlledOperation, requested []domain.ResourceScope) ([]domain.ResourceScope, error) {
	seen := make(map[domain.ResourceID]struct{}, len(requested))
	resolved := make([]domain.ResourceScope, 0, len(requested))
	for index, candidate := range requested {
		field := fmt.Sprintf("targets[%d]", index)
		if candidate.Type != contract.ScopeTypeResource {
			return nil, validationError(field, "an operation target must be a resource scope")
		}
		id := strings.TrimSpace(candidate.ID)
		if id == "" {
			return nil, validationError(field, "a resource id is required")
		}
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		resource, err := s.store.Telemetry().GetResource(ctx, id)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				return nil, app.NewAuthError(app.AuthCodeNotFound, "one operation target was not observed on this node")
			}
			return nil, mapStoreError(err)
		}
		if resource.NodeID == nil || *resource.NodeID != node.ID {
			return nil, app.NewAuthError(app.AuthCodePermissionDenied,
				"one operation target belongs to a different node")
		}
		if resource.Kind != operation.TargetKind {
			return nil, validationError(field, fmt.Sprintf("%s targets a %s resource, not a %s",
				operation.Name, resource.Kind, operation.TargetKind))
		}
		if operation.ProtectedTargetsAreRefused || resource.Kind == contract.ResourceKindComposeService {
			if reason := domain.ControlledTargetBlockReason(resource); reason != "" {
				code := app.AuthCodePermissionDenied
				if reason == "compose_service_not_managed" {
					code = app.AuthCodePlanNotExecutable
				}
				return nil, app.NewAuthError(code, "the operation target is blocked by policy: "+reason)
			}
		}
		if operationRequiresManagedUnit(operation.Name) {
			management, managementErr := s.store.SystemdAdmin().UnitManagement(ctx, node.ID, resource.ID)
			if managementErr != nil {
				return nil, mapStoreError(managementErr)
			}
			if management.State != domain.DiscoveryStateManaged {
				return nil, app.NewAuthError(app.AuthCodePlanNotExecutable,
					"the unit is not adopted as managed; adopt it before an administrative operation")
			}
		}
		resolved = append(resolved, domain.ResourceScope{Type: contract.ScopeTypeResource, ID: id})
	}
	if len(resolved) == 0 {
		return nil, validationError("targets", "the operation must target at least one resource")
	}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].ID < resolved[j].ID })
	return resolved, nil
}

// requireOnlineTargets refuses execution when a target node is not currently operable.
func (s *Service) requireOnlineTargets(ctx context.Context, plan domain.Plan) error {
	now := s.clock.Now()
	nodes := make(map[domain.NodeID]struct{}, 2)
	for _, target := range plan.Targets {
		switch target.Type {
		case contract.ScopeTypeNode:
			nodes[target.ID] = struct{}{}
		case contract.ScopeTypeNodeGroup, contract.ScopeTypeInstance:
			return app.NewAuthError(app.AuthCodePlanNotExecutable,
				"a lifecycle operation plan must name a concrete node")
		case contract.ScopeTypeResource:
			resource, err := s.store.Telemetry().GetResource(ctx, target.ID)
			if err != nil {
				return app.NewAuthError(app.AuthCodeNotFound, "one operation target is no longer observed")
			}
			if resource.NodeID == nil {
				return app.NewAuthError(app.AuthCodePlanNotExecutable, "one operation target has no node")
			}
			nodes[*resource.NodeID] = struct{}{}
		default:
			return app.NewAuthError(app.AuthCodePlanNotExecutable, "the plan contains an unknown target scope")
		}
	}
	if len(nodes) != 1 {
		return app.NewAuthError(app.AuthCodePlanNotExecutable,
			"a lifecycle operation plan must target exactly one node")
	}
	for nodeID := range nodes {
		node, err := s.store.Nodes().GetNode(ctx, nodeID)
		if err != nil {
			return mapStoreError(err)
		}
		if node.Status() != contract.NodeStatusActive && node.Status() != contract.NodeStatusDegraded {
			return app.NewAuthError(app.AuthCodeDependencyUnavailable,
				"the target node is not online; the operation cannot be executed")
		}
		if node.LastHeartbeatAt == nil {
			return app.NewAuthError(app.AuthCodeDependencyUnavailable,
				"the target node has never reported a heartbeat; online state is unknown, so the operation is refused")
		}
		if now.Sub(*node.LastHeartbeatAt) > MaxNodeHeartbeatAge {
			return app.NewAuthError(app.AuthCodeDependencyUnavailable,
				"the target node has not reported a recent heartbeat; the operation cannot be executed")
		}
	}
	return nil
}

// validateNodeForPlanning refuses a node that cannot receive work.
func validateNodeForPlanning(node domain.Node) error {
	switch node.Status() {
	case contract.NodeStatusActive, contract.NodeStatusDegraded, contract.NodeStatusUnreachable:
		return nil
	case contract.NodeStatusPending:
		return app.NewAuthError(app.AuthCodePlanNotExecutable,
			"the node has not enrolled an Agent yet")
	case contract.NodeStatusDisabled:
		return app.NewAuthError(app.AuthCodePlanNotExecutable, "the node is disabled")
	case contract.NodeStatusRetired:
		return app.NewAuthError(app.AuthCodePlanNotExecutable, "the node is retired")
	default:
		return app.NewAuthError(app.AuthCodePlanNotExecutable, "the node is not in a plannable state")
	}
}

// scopeCoversNode reports whether the actor's resolved scopes include the node.
func (s *Service) scopeCoversNode(actor app.Actor, nodeID domain.NodeID, groupID *domain.NodeGroupID) bool {
	if actor.HasInstanceScope() {
		return true
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return false
	}
	return scope.AllowsNode(nodeID, groupID)
}

// recordDenial appends a redacted refusal when the deployment configured a recorder.
func (s *Service) recordDenial(ctx context.Context, actor app.Actor, nodeID domain.NodeID, reason string) {
	if s.denials == nil {
		return
	}
	var targets []domain.ResourceScope
	if nodeID != "" {
		targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: nodeID}}
	}
	if err := s.denials.RecordDenial(ctx, actor, targets, reason); err != nil {
		s.logger.Warn("operation denial audit failed", "reason", reason, "error", err.Error())
	}
}

// operationRequiresManagedUnit reports whether an operation is part of the #54 administrative
// surface. The #21 start/stop/restart path keeps its existing contract; enabling, disabling,
// masking or reconfiguring a unit requires the operator's adoption decision first.
func operationRequiresManagedUnit(operation string) bool {
	switch operation {
	case domain.OperationSystemdEnable, domain.OperationSystemdDisable,
		domain.OperationSystemdMask, domain.OperationSystemdUnmask,
		domain.OperationSystemdDaemonReload, domain.OperationSystemdDropinApply:
		return true
	default:
		return false
	}
}

// validationError renders a field-scoped validation failure.
func validationError(field, detail string) *app.AuthError {
	err := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	err.Field = field
	return err
}

// mapStoreError maps a storage failure onto a stable problem code.
func mapStoreError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, "the requested record was not found")
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, "the record changed while the request was applied; retry")
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, "the stored record is not usable")
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable, "the database is busy; retry")
	default:
		return err
	}
}
