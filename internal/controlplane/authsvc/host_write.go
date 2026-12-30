package authsvc

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Capture the union before mutating any bindings. Reading just the role being
// edited would revoke work still authorized by another role.
type ownerCeiling struct {
	userID      domain.UserID
	permissions []domain.Permission
}

func currentPermissions(ctx context.Context, repos persistence.Repositories, id domain.UserID) ([]domain.Permission, error) {
	auth, err := repos.Auth().GetAuthorization(ctx, id)
	if err != nil {
		return nil, err
	}
	roles, err := repos.RBAC().ListUserCustomRoles(ctx, id)
	if err != nil {
		return nil, err
	}
	permissions := domain.PermissionsForRole(auth.Role)
	for _, role := range roles {
		permissions = append(permissions, role.Permissions...)
	}
	return domain.UnionPermissions(permissions), nil
}

func roleCeilings(ctx context.Context, repos persistence.Repositories, id domain.CustomRoleID) ([]ownerCeiling, error) {
	ids, err := repos.RBAC().ListCustomRoleUserIDs(ctx, id)
	if err != nil {
		return nil, err
	}
	owners := make([]ownerCeiling, 0, len(ids))
	for _, id := range ids {
		permissions, err := currentPermissions(ctx, repos, id)
		if err != nil {
			return nil, err
		}
		owners = append(owners, ownerCeiling{userID: id, permissions: permissions})
	}
	return owners, nil
}

// This must run before the enclosing role audit, using its writer. A later
// increase of the owner's ceiling must never resurrect a withdrawn grant.
func pruneHostWrites(ctx context.Context, repos persistence.Repositories, owners ...ownerCeiling) (int, error) {
	var removed int
	for _, owner := range owners {
		after, err := currentPermissions(ctx, repos, owner.userID)
		if err != nil {
			return 0, err
		}
		var lost []domain.Permission
		for _, p := range owner.permissions {
			if domain.IsHostWritePermission(p) && !domain.HasPermission(after, p) {
				lost = append(lost, p)
			}
		}
		if len(lost) == 0 {
			continue
		}
		count, err := repos.RBAC().RemoveAgentHostWrites(ctx, owner.userID, nil, lost)
		if err != nil {
			return 0, err
		}
		removed += count
	}
	return removed, nil
}
