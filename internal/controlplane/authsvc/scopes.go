package authsvc

import (
	"context"
	"encoding/json"
	"slices"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/grantwrite"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// UserScopes reads the revision and the unexpanded scope in one snapshot.
func (s *Service) UserScopes(ctx context.Context, actx app.AuthContext, id domain.UserID) (app.UserScopeSnapshot, error) {
	if err := app.RequirePermission(actx, domain.PermissionUsersManage); err != nil {
		return app.UserScopeSnapshot{}, err
	}
	var result app.UserScopeSnapshot
	err := s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		_, user, err := s.managedAccount(ctx, repos, actx, id, domain.PermissionUsersManage)
		if err != nil {
			return err
		}
		version, err := repos.RBAC().UserScopeVersion(ctx, id)
		if err != nil {
			return err
		}
		result = app.UserScopeSnapshot{UserID: id, Version: version, Scopes: append([]domain.ResourceScope{}, user.Scopes...)}
		return nil
	})
	if err != nil {
		return app.UserScopeSnapshot{}, mapStoreError(err)
	}
	return result, nil
}

// ReplaceUserScopes changes only the target account's explicit resource grants.
func (s *Service) ReplaceUserScopes(ctx context.Context, actx app.AuthContext, id domain.UserID, scopes []domain.ResourceScope, expected int64, key string) (app.IdempotentResult[app.UserScopeSnapshot], error) {
	var result app.IdempotentResult[app.UserScopeSnapshot]
	if err := app.RequirePermission(actx, domain.PermissionUsersManage); err != nil {
		return result, err
	}
	if id == actx.User.ID {
		return result, app.NewAuthError(app.AuthCodePermissionDenied, "an account cannot change its own scope")
	}
	if scopes == nil || expected < 1 {
		return result, app.NewAuthError(app.AuthCodeValidationFailed, "provide scopes and a positive revision")
	}
	if err := grantwrite.ValidateKey(key); err != nil {
		return result, err
	}
	if err := grantwrite.ValidateScopes(scopes); err != nil {
		return result, err
	}
	request, err := grantwrite.New(actx.User.ID, "user.scopes/"+id, key, expected, nil, scopes)
	if err != nil {
		return result, err
	}
	ctx = grantwrite.WithChangeID(ctx, newID())
	err = s.cfg.ChangeGrantsTx.Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		result = app.IdempotentResult[app.UserScopeSnapshot]{}
		caller, target, err := s.managedAccount(ctx, repos, actx, id, domain.PermissionUsersManage)
		if err != nil {
			return err
		}
		if target.Status != domain.UserStatusActive {
			return app.NewAuthError(app.AuthCodeConflict, "an inactive account cannot receive grants")
		}
		if !domain.HasInstanceScope(scopes) {
			if err := preserveInstanceOwner(caller, target); err != nil {
				return err
			}
		}
		if len(scopes) != 0 && (!domain.PermissionsSubset(target.Permissions, caller.Permissions) ||
			!domain.PermissionsSubset(target.Permissions, actx.Actor(domain.TransportWeb).Permissions)) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the target permissions exceed the administrator's permissions")
		}
		current, err := resolveEffectiveScopes(ctx, repos, caller.Scopes)
		if err != nil {
			return err
		}
		for _, ceiling := range [][]domain.ResourceScope{actx.Scopes(), current} {
			covered, err := scopeCoversTarget(ctx, repos, ceiling, scopes)
			if err != nil {
				return err
			}
			if !covered {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the requested scopes exceed the administrator's scope")
			}
		}
		if err := grantwrite.ValidateTargets(ctx, repos, scopes); err != nil {
			return err
		}
		before, err := repos.RBAC().UserScopeVersion(ctx, id)
		if err != nil {
			return err
		}
		raw, err := request.Lookup(ctx, repos, before)
		if err != nil {
			return err
		}
		if raw != "" {
			var saved app.UserScopeSnapshot
			if err := json.Unmarshal([]byte(raw), &saved); err != nil || saved.UserID != id || saved.Version <= expected || saved.Version > before ||
				!slices.Equal(saved.Scopes, request.Scopes) {
				return persistence.ErrCorrupt
			}
			result = app.IdempotentResult[app.UserScopeSnapshot]{Value: saved, Replayed: true}
			return nil
		}
		if err := repos.Auth().SetScopes(ctx, id, request.Scopes); err != nil {
			return err
		}
		after, err := repos.RBAC().UserScopeVersion(ctx, id)
		if err != nil {
			return err
		}
		result.Value = app.UserScopeSnapshot{UserID: id, Version: after, Scopes: request.Scopes}
		response, err := json.Marshal(result.Value)
		if err != nil {
			return err
		}
		record := request.IdempotencyRecord
		record.Response, record.CreatedAt = string(response), s.now()
		if err := repos.Auth().PutIdempotency(ctx, record); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionUserUpdated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent, map[string]any{
				"grant_change_id": grantwrite.ChangeID(ctx), "reason_code": "user_scopes_replaced",
				"user_id": id, "scope_count": len(scopes), "version_before": before, "version_after": after,
			})
	})
	if err != nil {
		return app.IdempotentResult[app.UserScopeSnapshot]{}, mapStoreError(err)
	}
	return result, nil
}
