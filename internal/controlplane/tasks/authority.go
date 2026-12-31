package tasks

import (
	"context"
	"errors"
	"slices"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/authsvc"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func currentPrincipal(ctx context.Context, repos persistence.Repositories, principal domain.Principal) (app.Actor, error) {
	switch principal.Kind {
	case contract.PrincipalKindUser:
		return authsvc.CurrentUserGrants(ctx, repos, principal.ID)
	case contract.PrincipalKindAgent:
		identity, err := repos.Agents().GetAgentIdentity(ctx, principal.ID)
		if err == nil {
			var actor app.Actor
			actor, err = agents.CurrentAgentGrants(ctx, repos, identity)
			if err == nil {
				return actor, nil
			}
		}
		if !errors.Is(err, agents.ErrInvalidToken) && !errors.Is(err, persistence.ErrNotFound) {
			return app.Actor{}, err
		}
	default:
		return app.Actor{}, app.NewAuthError(app.AuthCodePermissionDenied, "unsupported task principal")
	}
	return app.Actor{}, app.NewAuthError(app.AuthCodePermissionDenied, "the task principal is unavailable")
}

// Plans and tasks share one operation policy, including while calculating
// revocation. Never infer an operation from a capability or task prefix.
func holdsOperation(actor app.Actor, taskType, operation string) bool {
	permission, capability, known := domain.HostWriteRequirement(operation)
	if !known || operation != taskType || !actor.Can(permission) {
		return false
	}
	return actor.Principal.Kind != contract.PrincipalKindAgent ||
		(actor.GrantsResolved && slices.Contains(actor.Capabilities, capability))
}

func holdsStepPermissions(actor app.Actor, task domain.Task) bool {
	for _, step := range task.Steps {
		if !holdsOperation(actor, task.Type, step.Operation) {
			return false
		}
	}
	return len(task.Steps) != 0
}

// A request may lose authority while waiting on preflight checks or the writer.
// Conversely, a subsequent grant must not widen the request being processed.
func checkSubmission(ctx context.Context, repos persistence.Repositories, actor app.Actor, plan persistence.StoredPlan) error {
	current, err := currentPrincipal(ctx, repos, actor.Principal)
	if err != nil {
		return err
	}
	if actor.Principal.Kind == contract.PrincipalKindAgent && !actor.SameAgentGrants(current) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the submitting Agent's grants changed")
	}
	scope, err := frozenScope(ctx, repos, plan.Impact)
	if err != nil {
		return err
	}
	for _, caller := range []app.Actor{actor, current} {
		if err := requireOperate(caller); err != nil {
			return err
		}
		if len(plan.Steps) == 0 {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the plan has no authorized operation")
		}
		for _, step := range plan.Steps {
			if !holdsOperation(caller, plan.TaskType, step.Operation) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the plan requires an operation grant")
			}
		}
		if !scope.allows(ctx, repos, caller, plan.Targets) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the plan exceeds the submitter's scope")
		}
	}
	return nil
}

// All duplicate paths, including a lost insert race, use the same current
// authorization and reload the original task in the same SQLite transaction.
func (s *Service) replaySubmission(ctx context.Context, actor app.Actor, plan persistence.StoredPlan, id domain.TaskID) (app.IdempotentResult[domain.Task], error) {
	var result domain.Task
	err := s.tx.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := checkSubmission(ctx, repos, actor, plan); err != nil {
			return err
		}
		task, err := repos.Tasks().GetTask(ctx, id)
		if err != nil {
			return err
		}
		if task.PlanID == nil || *task.PlanID != plan.ID || task.PlanFingerprint != plan.Fingerprint {
			return persistence.ErrConflict
		}
		result = task
		return nil
	})
	if err != nil {
		return app.IdempotentResult[domain.Task]{}, mapStoreError(err)
	}
	return app.IdempotentResult[domain.Task]{Value: result, Replayed: true}, nil
}

// Check the creator independently from the executing Agent. Matching one
// target is enough to find a candidate, but never authorizes a mixed batch.
func checkTaskPrincipals(ctx context.Context, repos persistence.Repositories, task domain.Task, executor app.Actor) error {
	creator, err := currentPrincipal(ctx, repos, task.CreatedBy)
	if err != nil {
		return err
	}
	if err := requireOperate(creator); err != nil {
		return err
	}
	// CurrentAgentGrants already intersects the stored snapshot with the
	// active owner's current permissions. It never infers host writes.
	if !holdsStepPermissions(creator, task) || !holdsStepPermissions(executor, task) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the task requires an operation grant")
	}
	scope, err := taskImpactScope(ctx, repos, task)
	if err != nil {
		return err
	}
	if len(task.Targets) == 0 || !scope.allows(ctx, repos, creator, task.Targets) ||
		!scope.allows(ctx, repos, executor, task.Targets) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the task exceeds current scope")
	}
	return nil
}
