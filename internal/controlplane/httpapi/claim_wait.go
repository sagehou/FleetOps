package httpapi

import (
	"context"
	"net/http"
	"slices"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// pollClaim keeps waiting outside the Task Engine's transactions. Re-read the
// durable queue even if no notification arrives. Never replay the signed body.
//
// Only an explicit non-empty declaration can wait. The first ClaimTask call
// still runs for an empty declaration so the service authorizes the caller
// before returning the immediate empty result; nil is never treated as "all".
func (s *Server) pollClaim(r *http.Request, actor app.Actor, input app.ClaimInput) (app.TaskClaim, error) {
	ctx := r.Context()
	select {
	case <-ctx.Done():
		return app.TaskClaim{}, ctx.Err()
	case <-s.cfg.ClaimShutdown:
		return app.TaskClaim{}, context.Canceled
	default:
	}
	deadline := time.Now().Add(time.Duration(input.WaitSeconds) * time.Second)
	wait := input.WaitSeconds > 0 && len(input.SupportedCapabilities) > 0
	input.WaitSeconds = 0
	claim, err := s.cfg.Tasks.ClaimTask(ctx, actor, input)
	if err != nil || claim.Task != nil || claim.HeldLeaseUnsupported || !wait {
		return claim, err
	}
	if s.cfg.AgentRefresh == nil {
		return app.TaskClaim{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "agent grant refresh unavailable")
	}

	refreshCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	for {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return claim, nil
		}
		timer := time.NewTimer(min(time.Second, remaining))
		select {
		case <-ctx.Done():
			timer.Stop()
			return app.TaskClaim{}, ctx.Err()
		case <-s.cfg.ClaimShutdown:
			timer.Stop()
			return app.TaskClaim{}, context.Canceled
		case <-timer.C:
		}
		if !time.Now().Before(deadline) {
			return claim, nil
		}

		fresh, err := s.cfg.AgentRefresh(refreshCtx, actor.Principal.ID)
		if !time.Now().Before(deadline) && ctx.Err() == nil {
			return claim, nil
		}
		if err != nil {
			return app.TaskClaim{}, err
		}
		if !sameClaimGrants(actor, fresh) {
			return app.TaskClaim{}, app.NewAuthError(app.AuthCodePermissionDenied, "agent grants changed during claim")
		}
		if err := s.checkWriteFreeze(r); err != nil {
			return app.TaskClaim{}, err
		}
		// Refresh may have taken the rest of the wait or raced shutdown.
		select {
		case <-ctx.Done():
			return app.TaskClaim{}, ctx.Err()
		case <-s.cfg.ClaimShutdown:
			return app.TaskClaim{}, context.Canceled
		default:
		}
		if !time.Now().Before(deadline) {
			return claim, nil
		}
		fresh.Transport = actor.Transport
		claim, err = s.cfg.Tasks.ClaimTask(ctx, fresh, input)
		if err != nil || claim.Task != nil || claim.HeldLeaseUnsupported {
			return claim, err
		}
	}
}

// Even a broader snapshot requires a new signed request. Task-specific scope,
// integrity, capability and lease checks remain in ClaimTask.
func sameClaimGrants(original, fresh app.Actor) bool {
	return original.GrantsResolved && fresh.GrantsResolved &&
		original.Principal.Kind == contract.PrincipalKindAgent && fresh.Principal.Kind == original.Principal.Kind &&
		original.Principal.ID != "" && fresh.Principal.ID == original.Principal.ID &&
		original.OwningUserID != nil && fresh.OwningUserID != nil &&
		*original.OwningUserID != "" && *original.OwningUserID == *fresh.OwningUserID &&
		slices.Equal(original.Permissions, fresh.Permissions) &&
		slices.Equal(original.Scopes, fresh.Scopes) &&
		slices.Equal(original.Capabilities, fresh.Capabilities)
}
