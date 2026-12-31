package agents

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/grantwrite"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// SetGrants replaces only the supplied parts of an Agent snapshot.
func (s *Service) SetGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput) (app.CapabilityView, error) {
	if actor.Principal.Kind != contract.PrincipalKindUser {
		return app.CapabilityView{}, app.NewAuthError(app.AuthCodePermissionDenied, "a human manager is required")
	}
	if input.IdempotencyKey != "" {
		return app.CapabilityView{}, validationError("expected_version", "keyed changes require a grant version")
	}
	if _, err := s.replaceGrants(ctx, actor, id, input, nil); err != nil {
		return app.CapabilityView{}, err
	}
	return s.ListCapabilities(ctx, actor, id)
}

// ReplaceGrants is the versioned management operation. Only the legacy
// internal SetGrants method may omit both the revision and replay key.
func (s *Service) ReplaceGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput, expected int64) (app.IdempotentResult[app.GrantSnapshot], error) {
	if actor.Principal.Kind != contract.PrincipalKindUser {
		return app.IdempotentResult[app.GrantSnapshot]{}, app.NewAuthError(app.AuthCodePermissionDenied, "a human manager is required")
	}
	if expected < 1 {
		return app.IdempotentResult[app.GrantSnapshot]{}, validationError("expected_version", "a positive version is required")
	}
	if err := grantwrite.ValidateKey(input.IdempotencyKey); err != nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, err
	}
	record, err := grantwrite.New(actor.Principal.ID, "agent.grants/"+id, input.IdempotencyKey, expected, input.Permissions, input.Scopes)
	if err != nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, err
	}
	input.Scopes = record.Scopes
	return s.replaceGrants(ctx, actor, id, input, &record)
}

func (s *Service) replaceGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput, request *grantwrite.Request) (app.IdempotentResult[app.GrantSnapshot], error) {
	var result app.IdempotentResult[app.GrantSnapshot]
	if err := requireOperate(actor); err != nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, err
	}
	agent, err := s.GetAgent(ctx, actor, id)
	if err != nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, err
	}
	if agent.Status() == contract.AgentIdentityStatusRevoked {
		return app.IdempotentResult[app.GrantSnapshot]{}, app.NewAuthError(app.AuthCodeConflict, "a revoked Agent cannot receive grants")
	}
	if input.Permissions == nil && input.Scopes == nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, validationError("grants", "provide permissions or scopes")
	}
	requested := domain.UnionPermissions(input.Permissions)
	if len(requested) != len(input.Permissions) {
		return app.IdempotentResult[app.GrantSnapshot]{}, validationError("permissions", "duplicate permission")
	}
	for _, permission := range requested {
		if !domain.IsKnownPermission(permission) {
			return app.IdempotentResult[app.GrantSnapshot]{}, validationError("permissions", "the grant contains an undeclared permission")
		}
	}
	callerPermissions := actor.Permissions
	if callerPermissions == nil {
		callerPermissions = domain.PermissionsForRole(actor.Role)
	}
	if !domain.PermissionsSubset(requested, callerPermissions) {
		return app.IdempotentResult[app.GrantSnapshot]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent grant contains a permission the caller does not hold")
	}
	scopes := input.Scopes
	if err := grantwrite.ValidateScopes(scopes); err != nil {
		return result, err
	}
	callerCovers, err := scopesWithin(ctx, s.store, actor.Scopes, scopes)
	if err != nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, err
	}
	if !callerCovers {
		return app.IdempotentResult[app.GrantSnapshot]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent scope exceeds the caller's resource scope")
	}
	now := s.now()
	if s.tasks == nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "task authorization check unavailable")
	}
	changeID, err := s.newID()
	if err != nil {
		return result, err
	}
	ctx = grantwrite.WithChangeID(ctx, changeID)
	err = persistence.GrantChangeTx(s.tasks.ChangeGrantsTx).Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		result = app.IdempotentResult[app.GrantSnapshot]{}
		before, _, err := repos.RBAC().AgentGrantVersion(ctx, id)
		if err != nil {
			return err
		}
		previous, err := repos.RBAC().ListAgentScopeGrants(ctx, id)
		if err != nil {
			return err
		}
		// An omitted permission set must not become a new explicit snapshot,
		// especially for a legacy identity with residual permission rows.
		permissions := requested
		if input.Permissions == nil {
			fresh, err := repos.Agents().GetAgentIdentity(ctx, id)
			if err != nil {
				return err
			}
			current, err := agentAuthorization(ctx, repos, fresh)
			if errors.Is(err, ErrInvalidToken) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the owner is no longer active")
			}
			if err != nil {
				return err
			}
			permissions = current.permissions
		}
		if !domain.PermissionsSubset(permissions, callerPermissions) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the preserved grant exceeds the caller's permissions")
		}
		allowed, err := scopesWithin(ctx, repos, actor.Scopes, previous)
		if err != nil {
			return err
		}
		if !allowed {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the existing scope exceeds the caller's scope")
		}
		effectiveScopes := scopes
		if scopes == nil {
			effectiveScopes = previous
		}
		if err := verifyGrantChange(ctx, repos, actor, agent, permissions, effectiveScopes, previous); err != nil {
			return err
		}
		if err := grantwrite.ValidateTargets(ctx, repos, effectiveScopes); err != nil {
			return err
		}
		if request != nil {
			raw, err := request.Lookup(ctx, repos, before)
			if err != nil {
				return err
			}
			if raw != "" {
				var saved app.GrantSnapshot
				if err := json.Unmarshal([]byte(raw), &saved); err != nil || saved.Version <= request.Expected || saved.Version > before {
					return persistence.ErrCorrupt
				}
				// An omitted field may have changed since the original write.
				// Check the stored response too before exposing its old contents.
				if err := checkStoredPermissions(ctx, repos, actor, saved.Permissions); err != nil {
					return err
				}
				if err := verifyGrantChange(ctx, repos, actor, agent, requested, saved.Scopes, previous); err != nil {
					return err
				}
				visible, err := scopesWithin(ctx, repos, actor.Scopes, saved.Scopes)
				if err != nil {
					return err
				}
				if saved.AgentID != id || !visible || !domain.PermissionsSubset(saved.Permissions, callerPermissions) {
					return app.NewAuthError(app.AuthCodePermissionDenied, "the saved response exceeds current authority")
				}
				result = app.IdempotentResult[app.GrantSnapshot]{Value: saved, Replayed: true}
				return nil
			}
		}
		if input.Permissions != nil {
			if err := repos.RBAC().SetAgentPermissionGrants(ctx, id, permissions, actor.Principal.ID, now); err != nil {
				return err
			}
		}
		if scopes != nil {
			if err := repos.RBAC().SetAgentScopeGrants(ctx, id, scopes, actor.Principal.ID, now); err != nil {
				return err
			}
		}
		after, scopeExplicit, err := repos.RBAC().AgentGrantVersion(ctx, id)
		if err != nil {
			return err
		}
		result.Value, err = readSnapshot(ctx, repos, actor, id, after, scopeExplicit, effectiveScopes)
		if err != nil {
			return err
		}
		permissions = result.Value.Permissions
		if err := s.appendGrantsAudit(ctx, repos, actor, agent, permissions, effectiveScopes, before, after); err != nil {
			return err
		}
		if request == nil {
			return nil
		}
		response, err := json.Marshal(result.Value)
		if err != nil {
			return err
		}
		record := request.IdempotencyRecord
		record.Response, record.CreatedAt = string(response), now
		return repos.Auth().PutIdempotency(ctx, record)
	})
	if err != nil {
		return app.IdempotentResult[app.GrantSnapshot]{}, mapStoreError(err)
	}
	return result, nil
}

// Stored permissions can include a dormant read permission the owner no
// longer holds. Showing it requires manager authority. Leaving it unchanged
// does not grant it to the Agent, which still intersects with its owner.
func checkStoredPermissions(ctx context.Context, repos persistence.Repositories, actor app.Actor, stored []domain.Permission) error {
	current, _, err := owningUserGrants(ctx, repos, actor.Principal.ID)
	if err != nil {
		return err
	}
	for _, permission := range stored {
		if !actor.Can(permission) || !domain.HasPermission(current, permission) {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the snapshot exceeds the manager's permissions")
		}
	}
	return nil
}

// AgentGrants returns stored ceilings and markers, never a derived permission
// set or an enrollment fallback. The existing capability view reports effective grants.
func (s *Service) AgentGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID) (app.GrantSnapshot, error) {
	var result app.GrantSnapshot
	if actor.Principal.Kind != contract.PrincipalKindUser {
		return result, app.NewAuthError(app.AuthCodePermissionDenied, "a human manager is required")
	}
	if err := requireOperate(actor); err != nil {
		return result, err
	}
	agent, err := s.GetAgent(ctx, actor, id)
	if err != nil {
		return result, err
	}
	err = s.store.ReadTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		scopes, err := repos.RBAC().ListAgentScopeGrants(ctx, id)
		if err != nil {
			return err
		}
		visible, err := scopesWithin(ctx, repos, actor.Scopes, scopes)
		if err != nil {
			return err
		}
		if !visible {
			return app.NewAuthError(app.AuthCodePermissionDenied, "the grant exceeds the manager's scope")
		}
		if err := verifyGrantChange(ctx, repos, actor, agent, nil, nil, scopes); err != nil {
			return err
		}
		version, marked, err := repos.RBAC().AgentGrantVersion(ctx, id)
		if err != nil {
			return err
		}
		result, err = readSnapshot(ctx, repos, actor, id, version, marked, scopes)
		return err
	})
	if err != nil {
		return app.GrantSnapshot{}, mapStoreError(err)
	}
	return result, nil
}

func readSnapshot(ctx context.Context, repos persistence.Repositories, actor app.Actor, id domain.AgentIdentityID, version int64, marked bool, scopes []domain.ResourceScope) (app.GrantSnapshot, error) {
	explicit, err := repos.RBAC().AgentPermissionSnapshotExists(ctx, id)
	if err != nil {
		return app.GrantSnapshot{}, err
	}
	result := app.GrantSnapshot{
		AgentID: id, Version: version, PermissionsExplicit: explicit, ScopesExplicit: marked,
		Permissions: []domain.Permission{}, Scopes: append([]domain.ResourceScope{}, scopes...),
	}
	if explicit {
		stored, err := repos.RBAC().ListAgentPermissionGrants(ctx, id)
		if err != nil {
			return app.GrantSnapshot{}, err
		}
		if err := checkStoredPermissions(ctx, repos, actor, stored); err != nil {
			return app.GrantSnapshot{}, err
		}
		result.Permissions = append(result.Permissions, stored...)
	}
	return result, nil
}
