// Package packages implements the Control Plane read and plan-generation surface for Linux
// package updates (Issue #24).
//
// The Agent detects updates and reports a versioned event; ingestion projects the current state
// in the same transaction. This service reads that projection under the caller's scope and turns
// it into a #25 plan. It never runs a package manager, never refreshes metadata and never
// approves a plan: a high-risk upgrade still needs the normal human decision with fresh MFA.
//
// The frozen contract publishes no package-update REST route yet. Adding one here would fork a
// contract Issue #3 owns, so the service is the single implementation a future REST or MCP
// adapter calls, exactly as #18's resource read-back and #22's drift read are service-only until
// their route lands.
package packages

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	corepackages "github.com/sagehou/FleetOps/internal/packages"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// DefaultMaxSnapshotAge bounds how old a detection may be before it can authorize a plan.
//
// The Agent's local cadence is six hours. A day allows a missed cycle or a temporarily offline
// node to recover, while refusing a week-old package list that would approve versions the host
// may no longer offer.
const DefaultMaxSnapshotAge = 24 * time.Hour

// Config configures the package-update service.
type Config struct {
	// Store is the persistence surface. Required.
	Store persistence.Store
	// Plans is the #25 plan service. Required.
	Plans app.PlanService
	// Clock supplies the plan instant. Zero uses the system clock.
	Clock domain.Clock
	// MaxSnapshotAge bounds snapshot age. Zero uses DefaultMaxSnapshotAge; a negative value
	// disables the freshness check and is reserved for tests that exercise another rule.
	MaxSnapshotAge time.Duration
	// Denials records a redacted audit event when a node is outside the caller's scope.
	Denials app.DenialRecorder
	// Logger receives operational lines without package payloads.
	Logger *slog.Logger
}

// Service implements app.PackageService.
type Service struct {
	store          persistence.Store
	plans          app.PlanService
	clock          domain.Clock
	maxSnapshotAge time.Duration
	denials        app.DenialRecorder
	logger         *slog.Logger
}

var _ app.PackageService = (*Service)(nil)

// New validates the configuration.
func New(config Config) (*Service, error) {
	if config.Store == nil {
		return nil, errors.New("packages: store is required")
	}
	if config.Plans == nil {
		return nil, errors.New("packages: the plan service is required")
	}
	if config.Clock == nil {
		config.Clock = domain.SystemClock{}
	}
	maxAge := config.MaxSnapshotAge
	if maxAge == 0 {
		maxAge = DefaultMaxSnapshotAge
	}
	if config.Logger == nil {
		config.Logger = slog.New(slog.DiscardHandler)
	}
	// The task claim validates declared parameter names; register the package step's closed set
	// before any plan created by this service can be submitted.
	corepackages.RegisterTaskSchema()
	return &Service{
		store:          config.Store,
		plans:          config.Plans,
		clock:          config.Clock,
		maxSnapshotAge: maxAge,
		denials:        config.Denials,
		logger:         config.Logger,
	}, nil
}

// GetPackageUpdates returns the current state after human read authorization.
func (s *Service) GetPackageUpdates(ctx context.Context, actor app.Actor, nodeID domain.NodeID) (domain.PackageUpdateState, error) {
	if actor.Principal.IsAgent() || actor.Principal.ID == "" {
		// Detection output is read by humans. An Agent already has its own local observation;
		// giving it a second read path would add an authorization edge with no consumer.
		return domain.PackageUpdateState{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"package updates are read by a human principal")
	}
	if !actor.Can(domain.PermissionResourcesRead) {
		return domain.PackageUpdateState{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot read package updates")
	}
	node, err := s.loadNode(ctx, actor, nodeID)
	if err != nil {
		return domain.PackageUpdateState{}, err
	}
	state, err := s.store.Packages().GetPackageUpdateState(ctx, node.ID)
	if err != nil {
		return domain.PackageUpdateState{}, mapStoreError(err, "package update state")
	}
	return state, nil
}

// CreateUpgradePlan converts the current snapshot into one immutable package plan.
func (s *Service) CreateUpgradePlan(ctx context.Context, actor app.Actor, input app.PackagePlanInput) (app.IdempotentResult[domain.Plan], error) {
	if !actor.Can(domain.PermissionPlansCreate) {
		return app.IdempotentResult[domain.Plan]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the account cannot create package plans")
	}
	node, err := s.loadNode(ctx, actor, input.NodeID)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	now := s.clock.Now().UTC()
	if node.ID == "" {
		return app.IdempotentResult[domain.Plan]{}, validationError("node_id", "a node id is required")
	}
	state, err := s.store.Packages().GetPackageUpdateState(ctx, node.ID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.IdempotentResult[domain.Plan]{}, preconditionError(
				"the node has no package update snapshot; wait for the next detection cycle")
		}
		return app.IdempotentResult[domain.Plan]{}, mapStoreError(err, "package update state")
	}
	if s.maxSnapshotAge > 0 && now.Sub(state.CollectedAt) > s.maxSnapshotAge {
		return app.IdempotentResult[domain.Plan]{}, preconditionError(
			"the package update snapshot is too old to authorize a plan; wait for a fresh detection")
	}
	if state.CollectedAt.After(now.Add(5 * time.Minute)) {
		return app.IdempotentResult[domain.Plan]{}, preconditionError(
			"the package update snapshot is in the future; check the Agent clock")
	}

	upgrade, err := corepackages.BuildUpgradePlan(node.ID, state, corepackages.UpgradeOptions{
		SecurityOnly: input.SecurityOnly,
		PackageNames: input.PackageNames,
	}, now)
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, mapBuildError(err)
	}
	// The plan's resource targets are authorized by #25's scope check, which resolves each target
	// to its node. The package row must already be in the current inventory: a target nobody
	// observed cannot be approved or executed.
	for _, target := range upgrade.Targets {
		if target.Type != contract.ScopeTypeResource {
			continue
		}
		resource, resourceErr := s.store.Telemetry().GetResource(ctx, target.ID)
		if resourceErr != nil {
			if errors.Is(resourceErr, persistence.ErrNotFound) {
				return app.IdempotentResult[domain.Plan]{}, preconditionError(
					"a package target is not in the current inventory; wait for the next inventory snapshot")
			}
			return app.IdempotentResult[domain.Plan]{}, mapStoreError(resourceErr, "package resource")
		}
		if resource.NodeID == nil || *resource.NodeID != node.ID {
			return app.IdempotentResult[domain.Plan]{}, preconditionError(
				"a package target belongs to a different node")
		}
	}

	steps := make([]app.PlanStepInput, 0, len(upgrade.Steps))
	for _, step := range upgrade.Steps {
		steps = append(steps, app.PlanStepInput{
			StepID:        step.StepID,
			Operation:     step.Operation,
			DependsOn:     append([]string(nil), step.DependsOn...),
			FailurePolicy: step.FailurePolicy,
			Parameters:    step.Parameters,
		})
	}
	result, err := s.plans.CreatePlan(ctx, actor, app.PlanInput{
		TaskType:       upgrade.TaskType,
		Targets:        upgrade.Targets,
		Steps:          steps,
		IdempotencyKey: strings.TrimSpace(input.IdempotencyKey),
		Impact:         &upgrade.Impact,
	})
	if err != nil {
		return app.IdempotentResult[domain.Plan]{}, err
	}
	s.logger.Info("package upgrade plan created",
		slog.String("plan_id", result.Value.ID),
		slog.String("node_id", node.ID),
		slog.String("manager", upgrade.Summary.Manager),
		slog.Int("updates", upgrade.Summary.UpdateCount),
		slog.Int("security", upgrade.Summary.SecurityCount),
		slog.Bool("reboot_required", upgrade.Summary.RebootRequired),
	)
	return result, nil
}

// loadNode resolves a node and enforces the caller's node scope.
func (s *Service) loadNode(ctx context.Context, actor app.Actor, nodeID domain.NodeID) (domain.Node, error) {
	trimmed := strings.TrimSpace(nodeID)
	if trimmed == "" {
		return domain.Node{}, validationError("node_id", "a node id is required")
	}
	node, err := s.store.Nodes().GetNode(ctx, trimmed)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return domain.Node{}, app.NewAuthError(app.AuthCodeNotFound, "the node was not found")
		}
		return domain.Node{}, mapStoreError(err, "node")
	}
	scope := actor.NodeScope()
	if scope.Empty() || !scope.AllowsNode(node.ID, node.NodeGroupID) {
		if s.denials != nil {
			if denyErr := s.denials.RecordDenial(ctx, actor,
				[]domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: node.ID}},
				"scope_not_granted"); denyErr != nil {
				s.logger.Warn("record package scope denial", slog.String("error", denyErr.Error()))
			}
		}
		return domain.Node{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the node is outside the caller's resource scope")
	}
	return node, nil
}

// mapBuildError maps a plan-builder refusal onto a stable problem code.
func mapBuildError(err error) error {
	switch {
	case errors.Is(err, corepackages.ErrUnsupportedDistribution):
		return preconditionError("the distribution is detected but not supported for upgrades")
	case errors.Is(err, corepackages.ErrPackageStateUnavailable):
		return preconditionError("package update detection is not available on this node")
	case errors.Is(err, corepackages.ErrNoUpdates):
		return app.NewAuthError(app.AuthCodeValidationFailed, "no package updates match the request")
	case errors.Is(err, corepackages.ErrTooManyUpdates):
		return preconditionError("too many package updates for one plan; select a smaller set")
	case errors.Is(err, corepackages.ErrUnknownPackage):
		return app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	default:
		return app.NewAuthError(app.AuthCodeValidationFailed, err.Error())
	}
}

// mapStoreError maps a storage failure onto a stable problem code.
func mapStoreError(err error, subject string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, persistence.ErrNotFound):
		return app.NewAuthError(app.AuthCodeNotFound, fmt.Sprintf("the %s was not found", subject))
	case errors.Is(err, persistence.ErrConflict):
		return app.NewAuthError(app.AuthCodeConflict, fmt.Sprintf("the %s changed; retry", subject))
	case errors.Is(err, persistence.ErrInvalidRecord):
		return app.NewAuthError(app.AuthCodeValidationFailed, fmt.Sprintf("the %s is not storable", subject))
	case errors.Is(err, persistence.ErrBusy):
		return app.NewAuthError(app.AuthCodeDependencyUnavailable,
			"the database is busy; retry after the writer releases the lock")
	default:
		return err
	}
}

// validationError builds a validation problem.
func validationError(field, detail string) error {
	return app.NewAuthError(app.AuthCodeValidationFailed, field+": "+detail)
}

// preconditionError builds a precondition problem.
func preconditionError(detail string) error {
	return app.NewAuthError(app.AuthCodePreconditionFailed, detail)
}
