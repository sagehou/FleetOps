package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// rbacRepo stores custom roles, account role bindings and Agent grant snapshots.
type rbacRepo struct {
	r *repos
}

var _ persistence.RBACRepository = (*rbacRepo)(nil)

// ListCustomRoles returns every custom role, including archived roles, ordered by name.
func (r *rbacRepo) ListCustomRoles(ctx context.Context) ([]domain.CustomRole, error) {
	rows, err := r.r.read().QueryContext(ctx,
		`SELECT id, name, description, created_by, created_at, updated_at, archived_at
		 FROM rbac_custom_roles ORDER BY lower(name), id`)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	roles := make([]domain.CustomRole, 0, 8)
	for rows.Next() {
		role, scanErr := scanCustomRole(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	if err := rows.Close(); err != nil {
		return nil, mapError(err)
	}
	for index := range roles {
		permissions, permErr := r.loadRolePermissions(ctx, roles[index].ID)
		if permErr != nil {
			return nil, permErr
		}
		roles[index].Permissions = permissions
	}
	return roles, nil
}

// GetCustomRole returns one role with its permission set.
func (r *rbacRepo) GetCustomRole(ctx context.Context, id domain.CustomRoleID) (domain.CustomRole, error) {
	if id == "" {
		return domain.CustomRole{}, fmt.Errorf("%w: custom role id is required", persistence.ErrInvalidRecord)
	}
	row := r.r.read().QueryRowContext(ctx,
		`SELECT id, name, description, created_by, created_at, updated_at, archived_at
		 FROM rbac_custom_roles WHERE id = ?`, id)
	role, err := scanCustomRole(row)
	if err != nil {
		return domain.CustomRole{}, err
	}
	permissions, err := r.loadRolePermissions(ctx, role.ID)
	if err != nil {
		return domain.CustomRole{}, err
	}
	role.Permissions = permissions
	return role, nil
}

// CreateCustomRole inserts the role and every permission in one transaction.
func (r *rbacRepo) CreateCustomRole(ctx context.Context, role domain.CustomRole) error {
	if err := domain.ValidateCustomRole(role); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		_, err := tx.ExecContext(ctx,
			`INSERT INTO rbac_custom_roles
			 (id, name, description, created_by, created_at, updated_at, archived_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			role.ID, role.Name, role.Description, nullableString(role.CreatedBy),
			formatTime(role.CreatedAt), formatTime(role.UpdatedAt), formatTimePtr(role.ArchivedAt))
		if err != nil {
			return err
		}
		return insertRolePermissions(ctx, tx, role.ID, role.Permissions)
	})
}

// UpdateCustomRole replaces the description and permission set.
func (r *rbacRepo) UpdateCustomRole(ctx context.Context, role domain.CustomRole) error {
	if err := domain.ValidateCustomRole(role); err != nil {
		return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE rbac_custom_roles SET description = ?, updated_at = ? WHERE id = ? AND archived_at IS NULL`,
			role.Description, formatTime(role.UpdatedAt), role.ID)
		if err != nil {
			return err
		}
		if err := requireAffected(result, "custom role", role.ID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rbac_custom_role_permissions WHERE role_id = ?`, role.ID); err != nil {
			return err
		}
		return insertRolePermissions(ctx, tx, role.ID, role.Permissions)
	})
}

// ArchiveCustomRole prevents new bindings while existing rows remain for audit. Existing
// bindings stop contributing because every read joins on `archived_at IS NULL`.
func (r *rbacRepo) ArchiveCustomRole(ctx context.Context, id domain.CustomRoleID, at time.Time) error {
	if id == "" {
		return fmt.Errorf("%w: custom role id is required", persistence.ErrInvalidRecord)
	}
	if at.IsZero() {
		at = r.r.store.clock.Now().UTC()
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE rbac_custom_roles SET archived_at = ?, updated_at = ?
			 WHERE id = ? AND archived_at IS NULL`, formatTime(at), formatTime(at), id)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			// Archiving an already archived role is idempotent; a missing role is not.
			var exists int
			if scanErr := tx.QueryRowContext(ctx,
				`SELECT count(*) FROM rbac_custom_roles WHERE id = ?`, id).Scan(&exists); scanErr != nil {
				return scanErr
			}
			if exists == 0 {
				return fmt.Errorf("%w: custom role %s", persistence.ErrNotFound, id)
			}
		}
		return nil
	})
}

func (r *rbacRepo) ListCustomRoleUserIDs(ctx context.Context, id domain.CustomRoleID) ([]domain.UserID, error) {
	rows, err := r.r.read().QueryContext(ctx,
		`SELECT user_id FROM rbac_user_role_bindings WHERE role_id = ? ORDER BY user_id`, id)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var ids []domain.UserID
	for rows.Next() {
		var userID domain.UserID
		if err := rows.Scan(&userID); err != nil {
			return nil, mapError(err)
		}
		ids = append(ids, userID)
	}
	return ids, mapError(rows.Err())
}

func (r *rbacRepo) RemoveAgentHostWrites(ctx context.Context, ownerID domain.UserID, agentID *domain.AgentIdentityID, lost []domain.Permission) (int, error) {
	if ownerID == "" {
		return 0, fmt.Errorf("%w: missing Agent owner", persistence.ErrInvalidRecord)
	}
	if len(lost) == 0 {
		return 0, nil
	}
	for _, permission := range lost {
		if !domain.IsHostWritePermission(permission) {
			return 0, fmt.Errorf("%w: expected a host write permission", persistence.ErrInvalidRecord)
		}
	}
	var count int
	err := r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		count = 0
		for _, permission := range lost {
			result, err := tx.ExecContext(ctx, `DELETE FROM rbac_agent_permission_grants
				WHERE permission = ? AND agent_id IN (SELECT id FROM agent_identities WHERE owning_user_id = ?)
				  AND (? IS NULL OR agent_id = ?)`,
				permission, ownerID, agentID, agentID)
			if err != nil {
				return err
			}
			rows, err := result.RowsAffected()
			if err != nil {
				return err
			}
			count += int(rows)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// ListUserCustomRoles returns active roles bound to the account, each with its permissions.
func (r *rbacRepo) ListUserCustomRoles(ctx context.Context, userID domain.UserID) ([]domain.CustomRole, error) {
	if userID == "" {
		return nil, fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	rows, err := r.r.read().QueryContext(ctx,
		`SELECT role.id, role.name, role.description, role.created_by, role.created_at,
		        role.updated_at, role.archived_at
		   FROM rbac_user_role_bindings AS binding
		   JOIN rbac_custom_roles AS role ON role.id = binding.role_id
		  WHERE binding.user_id = ? AND role.archived_at IS NULL
		  ORDER BY lower(role.name), role.id`, userID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	roles := make([]domain.CustomRole, 0, 4)
	for rows.Next() {
		role, scanErr := scanCustomRole(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	if err := rows.Close(); err != nil {
		return nil, mapError(err)
	}
	for index := range roles {
		permissions, permErr := r.loadRolePermissions(ctx, roles[index].ID)
		if permErr != nil {
			return nil, permErr
		}
		roles[index].Permissions = permissions
	}
	return roles, nil
}

// SetUserCustomRoles replaces every custom-role binding for the account.
func (r *rbacRepo) SetUserCustomRoles(
	ctx context.Context,
	userID domain.UserID,
	roleIDs []domain.CustomRoleID,
	grantedBy domain.UserID,
	at time.Time,
) error {
	if userID == "" {
		return fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	if at.IsZero() {
		at = r.r.store.clock.Now().UTC()
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		seen := make(map[domain.CustomRoleID]struct{}, len(roleIDs))
		for _, roleID := range roleIDs {
			if roleID == "" {
				return fmt.Errorf("%w: custom role id is required", persistence.ErrInvalidRecord)
			}
			if _, duplicate := seen[roleID]; duplicate {
				continue
			}
			seen[roleID] = struct{}{}
			var archived sql.NullString
			if err := tx.QueryRowContext(ctx,
				`SELECT archived_at FROM rbac_custom_roles WHERE id = ?`, roleID).Scan(&archived); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("%w: custom role %s", persistence.ErrNotFound, roleID)
				}
				return err
			}
			if archived.Valid {
				return fmt.Errorf("%w: custom role %s is archived", persistence.ErrConflict, roleID)
			}
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rbac_user_role_bindings WHERE user_id = ?`, userID); err != nil {
			return err
		}
		for roleID := range seen {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO rbac_user_role_bindings (user_id, role_id, granted_at, granted_by)
				 VALUES (?, ?, ?, ?)`,
				userID, roleID, formatTime(at), nullableString(grantedBy)); err != nil {
				return err
			}
		}
		return nil
	})
}

// ListAgentPermissionGrants returns the explicit Agent permission snapshot.
func (r *rbacRepo) ListAgentPermissionGrants(ctx context.Context, agentID domain.AgentIdentityID) ([]domain.Permission, error) {
	rows, err := r.r.read().QueryContext(ctx,
		`SELECT permission FROM rbac_agent_permission_grants WHERE agent_id = ? ORDER BY permission`, agentID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var permissions []domain.Permission
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, mapError(err)
		}
		permission := domain.Permission(raw)
		if !domain.IsKnownPermission(permission) {
			return nil, fmt.Errorf("%w: stored permission %q", persistence.ErrCorrupt, raw)
		}
		permissions = append(permissions, permission)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return permissions, nil
}

// SetAgentPermissionGrants replaces the Agent permission snapshot.
func (r *rbacRepo) SetAgentPermissionGrants(
	ctx context.Context,
	agentID domain.AgentIdentityID,
	permissions []domain.Permission,
	grantedBy domain.UserID,
	at time.Time,
) error {
	if agentID == "" {
		return fmt.Errorf("%w: agent id is required", persistence.ErrInvalidRecord)
	}
	if at.IsZero() {
		at = r.r.store.clock.Now().UTC()
	}
	unique := make(map[domain.Permission]struct{}, len(permissions))
	for _, permission := range permissions {
		if !domain.IsKnownPermission(permission) {
			return fmt.Errorf("%w: unknown permission %q", persistence.ErrInvalidRecord, permission)
		}
		unique[permission] = struct{}{}
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		if _, err := tx.ExecContext(ctx,
			`UPDATE agent_identities SET grant_version = grant_version + 1 WHERE id = ?`, agentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rbac_agent_permission_grants WHERE agent_id = ?`, agentID); err != nil {
			return err
		}
		for permission := range unique {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO rbac_agent_permission_grants (agent_id, permission, granted_at, granted_by)
				 VALUES (?, ?, ?, ?)`,
				agentID, string(permission), formatTime(at), nullableString(grantedBy)); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx,
			`INSERT INTO rbac_agent_grant_state (agent_id, snapshotted_at, granted_by)
			 VALUES (?, ?, ?)
			 ON CONFLICT (agent_id) DO UPDATE SET
			   snapshotted_at = excluded.snapshotted_at,
			   granted_by = excluded.granted_by`,
			agentID, formatTime(at), nullableString(grantedBy))
		return err
	})
}

// AgentPermissionSnapshotExists reports whether an explicit snapshot has been stored.
func (r *rbacRepo) AgentPermissionSnapshotExists(ctx context.Context, agentID domain.AgentIdentityID) (bool, error) {
	if agentID == "" {
		return false, fmt.Errorf("%w: agent id is required", persistence.ErrInvalidRecord)
	}
	var count int
	if err := r.r.read().QueryRowContext(ctx,
		`SELECT count(*) FROM rbac_agent_grant_state WHERE agent_id = ?`, agentID).Scan(&count); err != nil {
		return false, mapError(err)
	}
	return count > 0, nil
}

func (r *rbacRepo) UserScopeVersion(ctx context.Context, id domain.UserID) (int64, error) {
	var version int64
	err := r.r.read().QueryRowContext(ctx, `SELECT scope_version FROM users WHERE id = ?`, id).Scan(&version)
	return version, mapError(err)
}

func (r *rbacRepo) AgentGrantVersion(ctx context.Context, id domain.AgentIdentityID) (int64, bool, error) {
	var version int64
	var explicit bool
	err := r.r.read().QueryRowContext(ctx,
		`SELECT grant_version, scope_explicit FROM agent_identities WHERE id = ?`, id).Scan(&version, &explicit)
	return version, explicit, mapError(err)
}

// ListAgentScopeGrants returns the explicit Agent scope narrowing.
func (r *rbacRepo) ListAgentScopeGrants(ctx context.Context, agentID domain.AgentIdentityID) ([]domain.ResourceScope, error) {
	rows, err := r.r.read().QueryContext(ctx,
		`SELECT scope_type, scope_id FROM rbac_agent_scope_grants WHERE agent_id = ?
		 ORDER BY scope_type, scope_id`, agentID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var scopes []domain.ResourceScope
	for rows.Next() {
		var scopeType, scopeID string
		if err := rows.Scan(&scopeType, &scopeID); err != nil {
			return nil, mapError(err)
		}
		scope, scopeErr := domain.NewResourceScope(domain.ScopeType(scopeType), scopeID)
		if scopeErr != nil {
			return nil, fmt.Errorf("%w: %w", persistence.ErrCorrupt, scopeErr)
		}
		scopes = append(scopes, scope)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return scopes, nil
}

// SetAgentScopeGrants replaces the Agent scope narrowing.
func (r *rbacRepo) SetAgentScopeGrants(
	ctx context.Context,
	agentID domain.AgentIdentityID,
	scopes []domain.ResourceScope,
	grantedBy domain.UserID,
	at time.Time,
) error {
	if agentID == "" {
		return fmt.Errorf("%w: agent id is required", persistence.ErrInvalidRecord)
	}
	if at.IsZero() {
		at = r.r.store.clock.Now().UTC()
	}
	unique := make(map[domain.ResourceScope]struct{}, len(scopes))
	for _, scope := range scopes {
		validated, err := domain.NewResourceScope(scope.Type, scope.ID)
		if err != nil {
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
		}
		unique[validated] = struct{}{}
	}
	return r.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx,
			`UPDATE agent_identities SET scope_explicit = 1, grant_version = grant_version + 1 WHERE id = ?`, agentID)
		if err != nil {
			return err
		}
		if err := requireAffected(result, "agent", agentID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM rbac_agent_scope_grants WHERE agent_id = ?`, agentID); err != nil {
			return err
		}
		for scope := range unique {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO rbac_agent_scope_grants
				 (agent_id, scope_type, scope_id, granted_at, granted_by) VALUES (?, ?, ?, ?, ?)`,
				agentID, string(scope.Type), scope.ID, formatTime(at), nullableString(grantedBy)); err != nil {
				return err
			}
		}
		return nil
	})
}

// loadRolePermissions reads one role's permission set.
func (r *rbacRepo) loadRolePermissions(ctx context.Context, roleID domain.CustomRoleID) ([]domain.Permission, error) {
	rows, err := r.r.read().QueryContext(ctx,
		`SELECT permission FROM rbac_custom_role_permissions WHERE role_id = ? ORDER BY permission`, roleID)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	permissions := make([]domain.Permission, 0, 8)
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, mapError(err)
		}
		permission := domain.Permission(raw)
		if !domain.IsKnownPermission(permission) {
			return nil, fmt.Errorf("%w: stored permission %q", persistence.ErrCorrupt, raw)
		}
		permissions = append(permissions, permission)
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return permissions, nil
}

// insertRolePermissions writes the complete permission set inside the caller's transaction.
func insertRolePermissions(ctx context.Context, tx dbTX, roleID domain.CustomRoleID, permissions []domain.Permission) error {
	for _, permission := range permissions {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO rbac_custom_role_permissions (role_id, permission) VALUES (?, ?)`,
			roleID, string(permission)); err != nil {
			return err
		}
	}
	return nil
}

// customRoleScanner is the scan surface shared by *sql.Row and *sql.Rows.
type customRoleScanner interface {
	Scan(dest ...any) error
}

// scanCustomRole reads one role row. Permissions are loaded separately.
func scanCustomRole(scanner customRoleScanner) (domain.CustomRole, error) {
	var (
		role        domain.CustomRole
		id          string
		name        string
		createdBy   sql.NullString
		archivedAt  sql.NullString
		createdAt   string
		updatedAt   string
		description string
	)
	if err := scanner.Scan(&id, &name, &description, &createdBy, &createdAt, &updatedAt, &archivedAt); err != nil {
		return domain.CustomRole{}, mapError(err)
	}
	role.ID = id
	role.Name = name
	role.Description = description
	if createdBy.Valid {
		role.CreatedBy = createdBy.String
	}
	created, err := parseTime(createdAt)
	if err != nil {
		return domain.CustomRole{}, err
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return domain.CustomRole{}, err
	}
	role.CreatedAt = created
	role.UpdatedAt = updated
	if archivedAt.Valid {
		archived, err := parseTime(archivedAt.String)
		if err != nil {
			return domain.CustomRole{}, err
		}
		role.ArchivedAt = &archived
	}
	return role, nil
}
