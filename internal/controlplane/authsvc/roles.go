package authsvc

import (
	"context"
	"errors"
	"strings"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/grantwrite"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Custom-role administration.
//
// Role definitions are instance-level configuration: a role is not itself scoped, while every
// assignment is still checked against the assigning administrator's resource scope. This keeps
// one permission list reusable across several scopes without duplicating it or letting a
// node-scoped administrator create a globally named role that other administrators might trust.

var _ app.RoleService = (*Service)(nil)

// ListRoles returns every custom role, including archived roles for administration.
func (s *Service) ListRoles(ctx context.Context, actx app.AuthContext) ([]domain.CustomRole, error) {
	if err := app.RequirePermission(actx, domain.PermissionRolesManage); err != nil {
		return nil, err
	}
	if !domain.HasInstanceScope(actx.Scopes()) {
		return nil, app.NewAuthError(app.AuthCodePermissionDenied, "custom role definitions require instance scope")
	}
	roles, err := s.store.RBAC().ListCustomRoles(ctx)
	if err != nil {
		return nil, mapStoreError(err)
	}
	return roles, nil
}

// CreateRole stores a new custom role after the no-escalation check.
func (s *Service) CreateRole(ctx context.Context, actx app.AuthContext, input app.RoleCreateInput) (domain.CustomRole, error) {
	if err := app.RequirePermission(actx, domain.PermissionRolesManage); err != nil {
		return domain.CustomRole{}, err
	}
	if !domain.HasInstanceScope(actx.Scopes()) {
		return domain.CustomRole{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"custom role definitions require instance scope")
	}
	if !domain.PermissionsSubset(input.Permissions, actx.User.Permissions) {
		return domain.CustomRole{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"a role cannot grant a permission the caller does not hold")
	}
	now := s.now()
	role := domain.CustomRole{
		ID:          newID(),
		Name:        strings.TrimSpace(input.Name),
		Description: strings.TrimSpace(input.Description),
		Permissions: domain.UnionPermissions(input.Permissions),
		CreatedAt:   now,
		UpdatedAt:   now,
		CreatedBy:   actx.User.ID,
	}
	if err := domain.ValidateCustomRole(role); err != nil {
		return domain.CustomRole{}, fieldError("role", err)
	}
	if len(role.Description) > 512 {
		return domain.CustomRole{}, fieldError("description", errors.New("description must be at most 512 characters"))
	}
	err := s.store.WriteTx(ctx, func(ctx context.Context, repos persistence.Repositories) error {
		if err := s.checkRoleWriter(ctx, repos, actx.User.ID, role.Permissions); err != nil {
			return err
		}
		if err := repos.RBAC().CreateCustomRole(ctx, role); err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionRoleCreated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{
				"role_id":     role.ID,
				"role_name":   role.Name,
				"permissions": permissionStrings(role.Permissions),
			})
	})
	if err != nil {
		return domain.CustomRole{}, mapStoreError(err)
	}
	return role, nil
}

// UpdateRole replaces the description and permission set. The name is immutable.
func (s *Service) UpdateRole(ctx context.Context, actx app.AuthContext, id domain.CustomRoleID, input app.RoleCreateInput) (domain.CustomRole, error) {
	if err := app.RequirePermission(actx, domain.PermissionRolesManage); err != nil {
		return domain.CustomRole{}, err
	}
	if !domain.HasInstanceScope(actx.Scopes()) {
		return domain.CustomRole{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"custom role definitions require instance scope")
	}
	existing, err := s.store.RBAC().GetCustomRole(ctx, id)
	if err != nil {
		return domain.CustomRole{}, mapStoreError(err)
	}
	if existing.ArchivedAt != nil {
		return domain.CustomRole{}, app.NewAuthError(app.AuthCodeConflict, "an archived role cannot be updated")
	}
	name := strings.TrimSpace(input.Name)
	if name != "" && name != existing.Name {
		return domain.CustomRole{}, app.NewAuthError(app.AuthCodeConflict, "a custom role name is immutable")
	}
	if !domain.PermissionsSubset(input.Permissions, actx.User.Permissions) {
		return domain.CustomRole{}, app.NewAuthError(app.AuthCodePermissionDenied,
			"a role cannot grant a permission the caller does not hold")
	}
	updated := existing
	updated.Description = strings.TrimSpace(input.Description)
	updated.Permissions = domain.UnionPermissions(input.Permissions)
	updated.UpdatedAt = s.now()
	if err := domain.ValidateCustomRole(updated); err != nil {
		return domain.CustomRole{}, fieldError("role", err)
	}
	if len(updated.Description) > 512 {
		return domain.CustomRole{}, fieldError("description", errors.New("description must be at most 512 characters"))
	}
	ctx = grantwrite.WithChangeID(ctx, newID())
	err = s.cfg.ChangeGrantsTx.Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		if err := s.checkRoleWriter(ctx, repos, actx.User.ID, updated.Permissions); err != nil {
			return err
		}
		owners, err := roleCeilings(ctx, repos, id)
		if err != nil {
			return err
		}
		if err := repos.RBAC().UpdateCustomRole(ctx, updated); err != nil {
			return err
		}
		removed, err := s.pruneHostWrites(ctx, repos, actx, owners...)
		if err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionRoleUpdated,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{
				"role_id":     updated.ID,
				"role_name":   updated.Name,
				"permissions": permissionStrings(updated.Permissions),

				"grant_change_id":           grantwrite.ChangeID(ctx),
				"reason_code":               "role_updated",
				"removed_host_write_grants": removed,
			})
	})
	if err != nil {
		return domain.CustomRole{}, mapStoreError(err)
	}
	return updated, nil
}

// ArchiveRole makes a role unavailable for new bindings. Existing bindings stop contributing on
// the next request because every read filters archived roles out.
func (s *Service) ArchiveRole(ctx context.Context, actx app.AuthContext, id domain.CustomRoleID) error {
	if err := app.RequirePermission(actx, domain.PermissionRolesManage); err != nil {
		return err
	}
	if !domain.HasInstanceScope(actx.Scopes()) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "custom role definitions require instance scope")
	}
	role, err := s.store.RBAC().GetCustomRole(ctx, id)
	if err != nil {
		return mapStoreError(err)
	}
	now := s.now()
	ctx = grantwrite.WithChangeID(ctx, newID())
	return mapStoreError(s.cfg.ChangeGrantsTx.Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		if err := s.checkRoleWriter(ctx, repos, actx.User.ID, nil); err != nil {
			return err
		}
		owners, err := roleCeilings(ctx, repos, id)
		if err != nil {
			return err
		}
		if err := repos.RBAC().ArchiveCustomRole(ctx, id, now); err != nil {
			return err
		}
		removed, err := s.pruneHostWrites(ctx, repos, actx, owners...)
		if err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionRoleArchived,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{
				"role_id":   role.ID,
				"role_name": role.Name,

				"grant_change_id":           grantwrite.ChangeID(ctx),
				"reason_code":               "role_archived",
				"removed_host_write_grants": removed,
			})
	}))
}

// AssignCustomRole adds or removes one assignment for an account inside the caller's scope.
func (s *Service) AssignCustomRole(
	ctx context.Context,
	actx app.AuthContext,
	userID domain.UserID,
	roleID domain.CustomRoleID,
	assigned bool,
) (domain.User, error) {
	if err := app.RequirePermission(actx, domain.PermissionRolesManage); err != nil {
		return domain.User{}, err
	}
	if userID == actx.User.ID {
		return domain.User{}, app.NewAuthError(app.AuthCodeConflict, "an account cannot change its own custom roles")
	}
	now := s.now()
	ctx = grantwrite.WithChangeID(ctx, newID())
	err := s.cfg.ChangeGrantsTx.Write(ctx, s.store, func(ctx context.Context, repos persistence.Repositories) error {
		caller, target, err := s.managedAccount(ctx, repos, actx, userID, domain.PermissionRolesManage)
		if err != nil {
			return err
		}
		role, err := repos.RBAC().GetCustomRole(ctx, roleID)
		if err != nil {
			return err
		}
		if role.ArchivedAt != nil {
			return app.NewAuthError(app.AuthCodeConflict, "an archived role cannot be assigned")
		}
		if assigned && (!domain.PermissionsSubset(role.Permissions, actx.User.Permissions) || !domain.PermissionsSubset(role.Permissions, caller.Permissions)) {
			return app.NewAuthError(app.AuthCodePermissionDenied,
				"the role grants a permission the caller does not hold")
		}
		roleIDs := make([]domain.CustomRoleID, 0, len(target.CustomRoles)+1)
		for _, id := range target.CustomRoles {
			if id != roleID {
				roleIDs = append(roleIDs, id)
			}
		}
		if assigned {
			roleIDs = append(roleIDs, roleID)
		}
		if err := repos.RBAC().SetUserCustomRoles(ctx, userID, roleIDs, actx.User.ID, now); err != nil {
			return err
		}
		removed, err := s.pruneHostWrites(ctx, repos, actx, ownerCeiling{userID: userID, permissions: target.Permissions})
		if err != nil {
			return err
		}
		return s.appendAudit(ctx, repos, &actx, domain.AuditActionRoleAssigned,
			domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
			map[string]any{
				"user_id":   userID,
				"role_id":   roleID,
				"role_name": role.Name,
				"assigned":  assigned,

				"grant_change_id":           grantwrite.ChangeID(ctx),
				"reason_code":               "role_binding_changed",
				"removed_host_write_grants": removed,
			})
	})
	if err != nil {
		return domain.User{}, mapStoreError(err)
	}
	return s.userByID(ctx, userID)
}

// permissionStrings converts a permission set for audit detail.
func permissionStrings(permissions []domain.Permission) []string {
	out := make([]string, 0, len(permissions))
	for _, permission := range permissions {
		out = append(out, string(permission))
	}
	return out
}

// Role changes must satisfy both the authenticated request and the administrator's
// current ceiling. The latter may have narrowed while waiting for the writer.
func (s *Service) checkRoleWriter(ctx context.Context, repos persistence.Repositories, id domain.UserID, permissions []domain.Permission) error {
	caller, err := s.loadUser(ctx, repos, id)
	if err != nil {
		return err
	}
	if caller.Status != domain.UserStatusActive || !domain.HasPermission(caller.Permissions, domain.PermissionRolesManage) ||
		!domain.HasInstanceScope(caller.Scopes) || !domain.PermissionsSubset(permissions, caller.Permissions) {
		return app.NewAuthError(app.AuthCodePermissionDenied, "the caller cannot manage this role")
	}
	return nil
}

func (s *Service) managedAccount(ctx context.Context, repos persistence.Repositories, actx app.AuthContext, userID domain.UserID, permission domain.Permission) (domain.User, domain.User, error) {
	caller, err := s.loadUser(ctx, repos, actx.User.ID)
	if err != nil {
		return domain.User{}, domain.User{}, err
	}
	if caller.Status != domain.UserStatusActive || !domain.HasPermission(caller.Permissions, permission) {
		return domain.User{}, domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "the caller cannot manage this account")
	}
	current, err := resolveEffectiveScopes(ctx, repos, caller.Scopes)
	if err != nil {
		return domain.User{}, domain.User{}, err
	}
	target, err := s.loadUser(ctx, repos, userID)
	if err != nil {
		return domain.User{}, domain.User{}, err
	}
	for _, ceiling := range [][]domain.ResourceScope{actx.Scopes(), current} {
		covered, err := scopeCoversTarget(ctx, repos, ceiling, target.Scopes)
		if err != nil {
			return domain.User{}, domain.User{}, err
		}
		if !covered {
			return domain.User{}, domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "the account is outside the administrator's resource scope")
		}
	}
	if (target.Role == domain.RoleOwner || target.Role == domain.RoleAdmin) &&
		(actx.User.Role != domain.RoleOwner || caller.Role != domain.RoleOwner) {
		return domain.User{}, domain.User{}, app.NewAuthError(app.AuthCodePermissionDenied, "only an owner can change an owner or administrator account")
	}
	return caller, target, nil
}
