package agents

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// AuthenticateAgentRequest verifies the ML-DSA-65 signature on one Agent request and
// returns the Agent principal the telemetry and configuration services expect.
//
// The identity, key and status come from the Control Plane store, never from the request:
// an Agent can name its own id in a header, but it cannot choose its node, its owning user
// or its lifecycle state. A replayed request is refused through a bounded in-memory nonce
// window; #30 replaces that with the shared revocation-aware verifier when it lands.
func (s *Service) AuthenticateAgentRequest(ctx context.Context, request *http.Request, body []byte) (app.Actor, error) {
	if request == nil {
		return app.Actor{}, ErrInvalidToken
	}
	agentID := strings.TrimSpace(request.Header.Get(identity.HeaderAgentID))
	if agentID == "" {
		return app.Actor{}, ErrInvalidToken
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, agentID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			// Do not reveal whether the identity exists.
			return app.Actor{}, ErrInvalidToken
		}
		return app.Actor{}, fmt.Errorf("read Agent identity: %w", err)
	}
	// A rotation_required identity may still authenticate its own rotation request. Every
	// operation handler re-checks the lifecycle state it requires; authentication alone grants
	// nothing.
	if !agent.IsActive() && agent.Status() != contract.AgentIdentityStatusRotationRequired {
		return app.Actor{}, ErrInvalidToken
	}
	now := s.now()
	keys, err := s.store.Agents().ListAgentIdentityKeys(ctx, agent.ID)
	if err != nil {
		return app.Actor{}, fmt.Errorf("read Agent key history: %w", err)
	}
	if len(keys) == 0 {
		// Forward compatibility for a row enrolled before the key-history migration.
		keys = []domain.AgentIdentityKey{{
			AgentID:     agent.ID,
			Fingerprint: agent.PublicKeyFingerprint,
			Algorithm:   agent.KeyAlgorithm,
			PublicKey:   agent.PublicKey,
			Status:      domain.AgentKeyStatusActive,
			CreatedAt:   agent.KeyCreatedAt,
		}}
	}
	verified := false
	for _, key := range keys {
		if !key.IsVerifiableAt(now) || !key.WasCreatedAtOrBefore(now) {
			continue
		}
		publicKey, parseErr := decodeAgentKey(key)
		if parseErr != nil {
			continue
		}
		// The adapter reads the body once and passes the same bytes it will decode. Verifying a
		// different payload than the one a handler acts on would make the signature decorative.
		if verifyErr := identity.VerifyRequest(publicKey, request, body, now); verifyErr == nil {
			verified = true
			break
		}
	}
	if !verified {
		return app.Actor{}, ErrInvalidToken
	}
	nonce := strings.TrimSpace(request.Header.Get(identity.HeaderNonce))
	if !s.acceptNonce(nonce, now) {
		return app.Actor{}, ErrInvalidToken
	}
	effective, err := agentAuthorization(ctx, s.store, agent)
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return app.Actor{}, ErrInvalidToken
		}
		return app.Actor{}, err
	}
	owning := agent.OwningUserID
	return app.Actor{
		Principal: domain.Principal{
			Kind:        contract.PrincipalKindAgent,
			ID:          agent.ID,
			DisplayName: agent.DisplayName,
		},
		OwningUserID:   &owning,
		Permissions:    effective.permissions,
		Capabilities:   effective.capabilities,
		GrantsResolved: true,
		Scopes:         effective.scopes,
		Transport:      domain.TransportAgent,
	}, nil
}

// ResolveAgentActor returns the authorization input for an active Agent identity.
//
// It is the bearer-token path (Issue #37): a static token or OAuth access token names an Agent,
// and this method re-reads the identity, the owning account and every grant on each call. A
// revoked identity, a disabled owner or a narrowed grant therefore takes effect on the next
// request; nothing is cached. Only an active identity is accepted: rotation_required is a
// signed-request state, not a general MCP credential state.
func (s *Service) ResolveAgentActor(ctx context.Context, id domain.AgentIdentityID) (app.Actor, error) {
	if strings.TrimSpace(id) == "" {
		return app.Actor{}, ErrInvalidToken
	}
	agent, err := s.store.Agents().GetAgentIdentity(ctx, id)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return app.Actor{}, ErrInvalidToken
		}
		return app.Actor{}, fmt.Errorf("read Agent identity: %w", err)
	}
	return CurrentAgentGrants(ctx, s.store, agent)
}

// CurrentAgentGrants resolves an already authenticated identity against the
// supplied repository snapshot. Claim transactions use it without replaying
// the request signature or consuming its nonce again.
func CurrentAgentGrants(ctx context.Context, repos persistence.Repositories, agent domain.AgentIdentity) (app.Actor, error) {
	if !agent.IsActive() {
		return app.Actor{}, ErrInvalidToken
	}
	effective, err := agentAuthorization(ctx, repos, agent)
	if err != nil {
		return app.Actor{}, err
	}
	owning := agent.OwningUserID
	return app.Actor{
		Principal: domain.Principal{
			Kind:        contract.PrincipalKindAgent,
			ID:          agent.ID,
			DisplayName: agent.DisplayName,
		},
		OwningUserID:   &owning,
		Permissions:    effective.permissions,
		Capabilities:   effective.capabilities,
		GrantsResolved: true,
		Scopes:         effective.scopes,
	}, nil
}

// agentAuthorization resolves the Agent's effective grants from current storage.
//
// The result is the Agent's own permission snapshot intersected with the owning account's
// current permissions. Scopes are the Agent's explicit narrowing (or its node binding when none
// exists), checked against the owner's expanded scope. Every part is re-read on each request, so
// a revoked role, disabled owner or narrowed grant is effective immediately; an owner permission
// increase cannot widen a snapshotted Agent.
func agentAuthorization(ctx context.Context, repos persistence.Repositories, agent domain.AgentIdentity) (agentGrant, error) {
	owner, err := repos.Users().GetUser(ctx, agent.OwningUserID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return agentGrant{}, ErrInvalidToken
		}
		return agentGrant{}, fmt.Errorf("read owning user: %w", err)
	}
	if owner.Status != persistence.UserStatusActive {
		return agentGrant{}, ErrInvalidToken
	}
	authorization, err := repos.Auth().GetAuthorization(ctx, agent.OwningUserID)
	if err != nil {
		if errors.Is(err, persistence.ErrNotFound) {
			return agentGrant{}, ErrInvalidToken
		}
		return agentGrant{}, fmt.Errorf("read owning user authorization: %w", err)
	}
	customRoles, err := repos.RBAC().ListUserCustomRoles(ctx, agent.OwningUserID)
	if err != nil {
		return agentGrant{}, fmt.Errorf("read owning user custom roles: %w", err)
	}
	ownerPermissions := domain.PermissionsForRole(authorization.Role)
	for _, role := range customRoles {
		ownerPermissions = append(ownerPermissions, role.Permissions...)
	}
	grants, err := repos.RBAC().ListAgentPermissionGrants(ctx, agent.ID)
	if err != nil {
		return agentGrant{}, fmt.Errorf("read Agent permission grants: %w", err)
	}
	hasSnapshot, err := repos.RBAC().AgentPermissionSnapshotExists(ctx, agent.ID)
	if err != nil {
		return agentGrant{}, fmt.Errorf("read Agent grant snapshot state: %w", err)
	}
	capabilities := make([]domain.AgentCapabilityKind, 0, len(agent.Capabilities))
	for _, capability := range agent.Capabilities {
		capabilities = append(capabilities, capability.Kind)
	}
	scopes, err := repos.RBAC().ListAgentScopeGrants(ctx, agent.ID)
	if err != nil {
		return agentGrant{}, fmt.Errorf("read Agent scope grants: %w", err)
	}
	if len(scopes) == 0 {
		_, explicit, err := repos.RBAC().AgentGrantVersion(ctx, agent.ID)
		if err != nil {
			return agentGrant{}, fmt.Errorf("read Agent scope snapshot: %w", err)
		}
		if !explicit {
			scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: agent.NodeID}}
		}
	}
	ownerScopes, err := expandGroupScopes(ctx, repos, authorization.Scopes)
	if err != nil {
		return agentGrant{}, err
	}
	allowed, err := scopesWithin(ctx, repos, ownerScopes, scopes)
	if err != nil {
		return agentGrant{}, err
	}
	if !allowed {
		// The Agent snapshot is wider than the owner's current scope. Fail closed rather
		// than silently narrowing to a different resource; the next grant operation must
		// make the reduction explicit.
		scopes = nil
	} else {
		// Expand only the effective grant. Management reads and version checks
		// must continue to use the original, unexpanded snapshot.
		scopes, err = expandGroupScopes(ctx, repos, scopes)
		if err != nil {
			return agentGrant{}, err
		}
	}
	permissions := domain.IntersectPermissions(grants, ownerPermissions)
	if !hasSnapshot {
		// An identity enrolled before the snapshot table existed has no explicit grant
		// state. Derive the capability set once per request for compatibility; every new
		// enrollment and every SetGrants call writes the state row, so a later owner
		// permission increase cannot widen a snapshotted Agent.
		permissions = domain.AgentEffectivePermissions(ownerPermissions, grants, capabilities)
	}
	return agentGrant{
		permissions:  permissions,
		capabilities: capabilities,
		scopes:       scopes,
	}, nil
}

// agentGrant is one resolved Agent authorization input.
type agentGrant struct {
	permissions  []domain.Permission
	capabilities []domain.AgentCapabilityKind
	scopes       []domain.ResourceScope
}

// scopesWithin reports whether every requested scope is covered by the ceiling.
//
// A node scope is checked against the node's direct group, because a parent-group ceiling covers
// a node inside a descendant group even though the two scope values are not equal. Group and
// resource scopes require an exact match (node-group ceilings are already expanded).
func scopesWithin(ctx context.Context, repos persistence.Repositories, ceiling, scopes []domain.ResourceScope) (bool, error) {
	if len(scopes) == 0 {
		return true, nil
	}
	if domain.HasInstanceScope(ceiling) {
		return true, nil
	}
	for _, scope := range scopes {
		switch scope.Type {
		case contract.ScopeTypeInstance:
			return false, nil
		case contract.ScopeTypeNode:
			node, err := repos.Nodes().GetNode(ctx, scope.ID)
			if err != nil {
				if errors.Is(err, persistence.ErrNotFound) {
					return false, nil
				}
				return false, fmt.Errorf("read Agent scope node: %w", err)
			}
			if !domain.ScopeCoversNode(ceiling, node.ID, node.NodeGroupID) {
				return false, nil
			}
		case contract.ScopeTypeNodeGroup, contract.ScopeTypeResource:
			matched := false
			for _, allowed := range ceiling {
				if allowed.Type == scope.Type && allowed.ID == scope.ID {
					matched = true
					break
				}
			}
			if !matched {
				return false, nil
			}
		default:
			return false, nil
		}
	}
	return true, nil
}

// expandGroupScopes applies the same nested node-group expansion as human authentication.
func expandGroupScopes(ctx context.Context, repos persistence.Repositories, scopes []domain.ResourceScope) ([]domain.ResourceScope, error) {
	if len(scopes) == 0 {
		return []domain.ResourceScope{}, nil
	}
	if domain.HasInstanceScope(scopes) {
		return []domain.ResourceScope{domain.InstanceScope()}, nil
	}
	seen := make(map[domain.ResourceScope]struct{}, len(scopes))
	expanded := make([]domain.ResourceScope, 0, len(scopes))
	add := func(scope domain.ResourceScope) {
		if _, exists := seen[scope]; exists {
			return
		}
		seen[scope] = struct{}{}
		expanded = append(expanded, scope)
	}
	for _, scope := range scopes {
		if scope.Type != contract.ScopeTypeNodeGroup {
			add(scope)
			continue
		}
		descendants, err := repos.NodeGroups().ListDescendantGroupIDs(ctx, scope.ID)
		if err != nil {
			if errors.Is(err, persistence.ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("expand node group scope: %w", err)
		}
		for _, groupID := range descendants {
			add(domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: groupID})
		}
	}
	return expanded, nil
}

// acceptNonce records one request nonce for the freshness window and reports whether it
// was new. Bounded pruning keeps a long-lived process from growing without limit.
func (s *Service) acceptNonce(nonce string, now domain.Timestamp) bool {
	if nonce == "" {
		return false
	}
	cutoff := now.Add(-identity.MaxRequestSkew)
	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	for value, expires := range s.nonces {
		if expires.Before(cutoff) {
			delete(s.nonces, value)
		}
	}
	if _, seen := s.nonces[nonce]; seen {
		return false
	}
	s.nonces[nonce] = now.Add(identity.MaxRequestSkew)
	return true
}
