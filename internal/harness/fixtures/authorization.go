package fixtures

import (
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// DecideAuthorization executes one row of the shared authorization matrix against the real
// domain permission and scope primitives. It is used by both the integration harness and the
// focused RBAC CI test, so a row cannot be declared and then quietly skipped.
//
// The evaluator deliberately models only what the matrix declares: a preset role, the principal's
// scopes, and for an Agent the owning account's scope and active state. The row's expected value
// is not consulted.
func DecideAuthorization(row AuthzCase) (AuthzDecision, string) {
	actor, reason := actorForPrincipal(row.Principal)
	if reason != "" {
		return Deny, reason
	}
	permission, ok := permissionForMatrixAction(row.Action)
	if !ok {
		return Deny, "unsupported_action"
	}
	if !actor.Can(permission) {
		return Deny, "permission_not_granted"
	}
	for _, target := range strings.Split(row.Resource, "->") {
		if !matrixScopeCovers(actor.Scopes, strings.TrimSpace(target)) {
			return Deny, "scope_not_granted"
		}
	}
	return Allow, ""
}

// actorForPrincipal converts a fixture principal into the shared authorization input.
func actorForPrincipal(principal Principal) (app.Actor, string) {
	role := domain.Role(principal.Role)
	if !domain.IsKnownRole(role) {
		return app.Actor{}, "unknown_role"
	}
	if principal.Kind == Service {
		return app.Actor{}, "principal_not_authorized"
	}
	scopes, err := parseMatrixScopes(principal.Scopes)
	if err != nil {
		return app.Actor{}, "invalid_scope"
	}
	permissions := domain.PermissionsForRole(role)
	actor := app.Actor{
		Principal:   domain.Principal{Kind: principal.Kind, ID: principal.ID},
		Role:        role,
		Permissions: permissions,
		Scopes:      scopes,
		Transport:   domain.TransportMCP,
	}
	switch principal.Kind {
	case User:
		return actor, ""
	case Agent:
		if principal.OwnerDisabled {
			return app.Actor{}, "owner_inactive"
		}
		ownerScopes, scopeErr := parseMatrixScopes(principal.OwnerScopes)
		if scopeErr != nil {
			return app.Actor{}, "invalid_owner_scope"
		}
		if len(ownerScopes) == 0 {
			return app.Actor{}, "owner_scope_missing"
		}
		owner := principal.Owner
		actor.OwningUserID = &owner
		actor.Scopes = intersectMatrixScopes(scopes, ownerScopes)
		actor.GrantsResolved = true
		return actor, ""
	default:
		return app.Actor{}, "unknown_principal_kind"
	}
}

// permissionForMatrixAction maps a matrix action name to the single capability it requires.
func permissionForMatrixAction(action string) (domain.Permission, bool) {
	switch action {
	case "resource.read":
		return domain.PermissionNodesRead, true
	case "evidence.read":
		return domain.PermissionEvidenceRead, true
	case "evidence.export":
		return domain.PermissionEvidenceExport, true
	case "graph.relationship.read":
		return domain.PermissionGraphRead, true
	default:
		return "", false
	}
}

// matrixScopeCovers evaluates one target scope. A graph target is split before this call.
func matrixScopeCovers(scopes []domain.ResourceScope, raw string) bool {
	scope, err := parseMatrixScope(raw)
	if err != nil {
		return false
	}
	switch scope.Type {
	case contract.ScopeTypeInstance:
		return domain.HasInstanceScope(scopes)
	case contract.ScopeTypeNode:
		return domain.ScopeCoversNode(scopes, scope.ID, nil)
	case contract.ScopeTypeNodeGroup:
		for _, groupID := range domain.NodeScopeProjects(scopes).GroupIDs {
			if groupID == scope.ID {
				return true
			}
		}
		return false
	case contract.ScopeTypeResource:
		for _, granted := range scopes {
			if granted.Type == contract.ScopeTypeResource && granted.ID == scope.ID {
				return true
			}
		}
		return false
	default:
		return false
	}
}

// parseMatrixScopes parses fixture scope strings such as "node:a" or "instance:".
func parseMatrixScopes(raw []string) ([]domain.ResourceScope, error) {
	scopes := make([]domain.ResourceScope, 0, len(raw))
	for _, value := range raw {
		scope, err := parseMatrixScope(value)
		if err != nil {
			return nil, err
		}
		scopes = append(scopes, scope)
	}
	return scopes, nil
}

func parseMatrixScope(raw string) (domain.ResourceScope, error) {
	scopeType, scopeID, ok := strings.Cut(strings.TrimSpace(raw), ":")
	if !ok {
		return domain.ResourceScope{}, fmt.Errorf("scope %q has no type separator", raw)
	}
	return domain.NewResourceScope(domain.ScopeType(scopeType), scopeID)
}

// intersectMatrixScopes keeps only exact scope matches. The matrix uses concrete node scopes;
// nested group expansion is covered by the domain and HTTP tests.
func intersectMatrixScopes(granted, ceiling []domain.ResourceScope) []domain.ResourceScope {
	allowed := make([]domain.ResourceScope, 0, len(granted))
	for _, candidate := range granted {
		for _, limit := range ceiling {
			if candidate.Type == limit.Type && candidate.ID == limit.ID {
				allowed = append(allowed, candidate)
				break
			}
		}
	}
	return allowed
}
