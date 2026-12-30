package agents

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// GrantSnapshot contains only the stored ceilings. Never include capability
// constraints, enrollment secrets or the request key in a replay record.
type GrantSnapshot struct {
	AgentID             domain.AgentIdentityID
	Version             int64
	PermissionsExplicit bool
	ScopesExplicit      bool
	Permissions         []domain.Permission
	Scopes              []domain.ResourceScope
}

type grantRequest struct {
	persistence.IdempotencyRecord
	expected int64
}

func grantRecord(user domain.UserID, id domain.AgentIdentityID, input app.AgentGrantInput, expected int64) (grantRequest, error) {
	// Keep nil distinct from [] and sort copies, leaving caller memory intact.
	permissions := slices.Clone(input.Permissions)
	slices.Sort(permissions)
	scopes := slices.Clone(input.Scopes)
	slices.SortFunc(scopes, func(a, b domain.ResourceScope) int {
		if a.Type != b.Type {
			return strings.Compare(string(a.Type), string(b.Type))
		}
		return strings.Compare(a.ID, b.ID)
	})
	raw, err := json.Marshal(struct {
		Version     int64
		Permissions []domain.Permission
		Scopes      []domain.ResourceScope
	}{expected, permissions, scopes})
	if err != nil {
		return grantRequest{}, err
	}
	key := sha256.Sum256([]byte(input.IdempotencyKey))
	body := sha256.Sum256(raw)
	return grantRequest{
		expected: expected,
		IdempotencyRecord: persistence.IdempotencyRecord{
			UserID: user, Endpoint: "agent.grants/" + id, StatusCode: 200,
			KeyHash: hex.EncodeToString(key[:]), BodyHash: hex.EncodeToString(body[:]),
		},
	}, nil
}

// lookup runs after authorization and before mutation under the same writer.
// A durable replay takes precedence over a now-stale expected revision.
func (r *grantRequest) lookup(ctx context.Context, repos persistence.Repositories, version int64) (*GrantSnapshot, error) {
	saved, err := repos.Auth().GetIdempotency(ctx, r.UserID, r.Endpoint, r.KeyHash)
	if errors.Is(err, persistence.ErrNotFound) {
		if version != r.expected {
			return nil, app.NewAuthError(app.AuthCodeConflict, "the grant revision changed")
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if saved.BodyHash != r.BodyHash {
		return nil, app.NewAuthError(app.AuthCodeIdempotencyConflict, "the grant key was used with different content")
	}
	var snapshot GrantSnapshot
	if err := json.Unmarshal([]byte(saved.Response), &snapshot); err != nil || snapshot.Version <= r.expected || snapshot.Version > version {
		return nil, persistence.ErrCorrupt
	}
	return &snapshot, nil
}

// SetGrants replaces only the supplied parts of an Agent snapshot.
func (s *Service) SetGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput) (app.CapabilityView, error) {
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
func (s *Service) ReplaceGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput, expected int64) (app.IdempotentResult[GrantSnapshot], error) {
	if actor.Principal.Kind != contract.PrincipalKindUser {
		return app.IdempotentResult[GrantSnapshot]{}, app.NewAuthError(app.AuthCodePermissionDenied, "a human manager is required")
	}
	if expected < 1 {
		return app.IdempotentResult[GrantSnapshot]{}, validationError("expected_version", "a positive version is required")
	}
	if err := validateIdempotencyKey(input.IdempotencyKey); err != nil {
		return app.IdempotentResult[GrantSnapshot]{}, err
	}
	record, err := grantRecord(actor.Principal.ID, id, input, expected)
	if err != nil {
		return app.IdempotentResult[GrantSnapshot]{}, err
	}
	return s.replaceGrants(ctx, actor, id, input, &record)
}

func (s *Service) replaceGrants(ctx context.Context, actor app.Actor, id domain.AgentIdentityID, input app.AgentGrantInput, request *grantRequest) (app.IdempotentResult[GrantSnapshot], error) {
	var result app.IdempotentResult[GrantSnapshot]
	if err := requireOperate(actor); err != nil {
		return app.IdempotentResult[GrantSnapshot]{}, err
	}
	agent, err := s.GetAgent(ctx, actor, id)
	if err != nil {
		return app.IdempotentResult[GrantSnapshot]{}, err
	}
	if agent.Status() == contract.AgentIdentityStatusRevoked {
		return app.IdempotentResult[GrantSnapshot]{}, app.NewAuthError(app.AuthCodeConflict, "a revoked Agent cannot receive grants")
	}
	if input.Permissions == nil && input.Scopes == nil {
		return app.IdempotentResult[GrantSnapshot]{}, validationError("grants", "provide permissions or scopes")
	}
	requested := domain.UnionPermissions(input.Permissions)
	if len(requested) != len(input.Permissions) {
		return app.IdempotentResult[GrantSnapshot]{}, validationError("permissions", "duplicate permission")
	}
	for _, permission := range requested {
		if !domain.IsKnownPermission(permission) {
			return app.IdempotentResult[GrantSnapshot]{}, validationError("permissions", "the grant contains an undeclared permission")
		}
	}
	callerPermissions := actor.Permissions
	if callerPermissions == nil {
		callerPermissions = domain.PermissionsForRole(actor.Role)
	}
	if !domain.PermissionsSubset(requested, callerPermissions) {
		return app.IdempotentResult[GrantSnapshot]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent grant contains a permission the caller does not hold")
	}
	scopes := input.Scopes
	seen := make(map[domain.ResourceScope]bool, len(scopes))
	for _, scope := range scopes {
		if seen[scope] {
			return app.IdempotentResult[GrantSnapshot]{}, validationError("scopes", "duplicate scope")
		}
		seen[scope] = true
		if _, scopeErr := domain.NewResourceScope(scope.Type, scope.ID); scopeErr != nil {
			return app.IdempotentResult[GrantSnapshot]{}, validationError("scopes", scopeErr.Error())
		}
	}
	callerCovers, err := scopesWithin(ctx, s.store, actor.Scopes, scopes)
	if err != nil {
		return app.IdempotentResult[GrantSnapshot]{}, err
	}
	if !callerCovers {
		return app.IdempotentResult[GrantSnapshot]{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"the Agent scope exceeds the caller's resource scope")
	}
	now := s.now()
	if s.tasks == nil {
		return app.IdempotentResult[GrantSnapshot]{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "task authorization check unavailable")
	}
	err = persistence.GrantChangeTx(s.tasks.ChangeGrantsTx).Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		result = app.IdempotentResult[GrantSnapshot]{}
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
		if err := validateGrantTargets(ctx, repos, scopes); err != nil {
			return err
		}
		if request != nil {
			saved, err := request.lookup(ctx, repos, before)
			if err != nil {
				return err
			}
			if saved != nil {
				// An omitted field may have changed since the original write.
				// Check the stored response too before exposing its old contents.
				if err := verifyGrantChange(ctx, repos, actor, agent, saved.Permissions, saved.Scopes, previous); err != nil {
					return err
				}
				visible, err := scopesWithin(ctx, repos, actor.Scopes, saved.Scopes)
				if err != nil {
					return err
				}
				if saved.AgentID != id || !visible || !domain.PermissionsSubset(saved.Permissions, callerPermissions) {
					return app.NewAuthError(app.AuthCodePermissionDenied, "the saved response exceeds current authority")
				}
				result = app.IdempotentResult[GrantSnapshot]{Value: *saved, Replayed: true}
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
		if err := s.appendGrantsAudit(ctx, repos, actor, agent, permissions, effectiveScopes, before, after); err != nil {
			return err
		}
		if request == nil {
			return nil
		}
		explicit, err := repos.RBAC().AgentPermissionSnapshotExists(ctx, id)
		if err != nil {
			return err
		}
		result.Value = GrantSnapshot{
			AgentID: id, Version: after, PermissionsExplicit: explicit, ScopesExplicit: scopeExplicit,
			Permissions: []domain.Permission{}, Scopes: append([]domain.ResourceScope{}, effectiveScopes...),
		}
		if explicit {
			stored, err := repos.RBAC().ListAgentPermissionGrants(ctx, id)
			if err != nil {
				return err
			}
			if !domain.PermissionsSubset(stored, permissions) {
				return app.NewAuthError(app.AuthCodePermissionDenied, "the stored snapshot exceeds the owner's permissions")
			}
			result.Value.Permissions = append(result.Value.Permissions, stored...)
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
		return app.IdempotentResult[GrantSnapshot]{}, mapStoreError(err)
	}
	return result, nil
}

func validateGrantTargets(ctx context.Context, repos persistence.Repositories, scopes []domain.ResourceScope) error {
	for _, scope := range scopes {
		var err error
		switch scope.Type {
		case contract.ScopeTypeInstance:
			continue
		case contract.ScopeTypeNode:
			_, err = repos.Nodes().GetNode(ctx, scope.ID)
		case contract.ScopeTypeNodeGroup:
			_, err = repos.NodeGroups().GetNodeGroup(ctx, scope.ID)
		case contract.ScopeTypeResource:
			_, err = repos.Telemetry().GetResource(ctx, scope.ID)
		default:
			return validationError("scopes", "unknown scope type")
		}
		if errors.Is(err, persistence.ErrNotFound) {
			return validationError("scopes", "unknown target")
		}
		if err != nil {
			return err
		}
	}
	return nil
}
