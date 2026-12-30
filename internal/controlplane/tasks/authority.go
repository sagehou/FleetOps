package tasks

import (
	"context"
	"errors"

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
	for _, caller := range []app.Actor{actor, current} {
		if err := requireOperate(caller); err != nil {
			return err
		}
		if !coversTargets(ctx, repos, caller, plan.Targets) {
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
	if len(task.Targets) == 0 || !coversTargets(ctx, repos, creator, task.Targets) ||
		!coversTargets(ctx, repos, executor, task.Targets) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the task exceeds current scope")
	}
	return nil
}
