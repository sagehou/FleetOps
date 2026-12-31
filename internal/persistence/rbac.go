package persistence

import (
	"context"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// RBACRepository persists custom roles, account bindings and Agent grant snapshots (Issue #31).
//
// The preset role and account resource scopes stay on the Issue #8 tables (`user_roles`,
// `user_scopes`). This repository owns the additive parts: custom role definitions, the account
// bindings that union custom permissions with the preset role, and the explicit Agent permission
// and scope snapshots that are intersected with the owning user's current grants.
//
// Every read is live. Nothing here is cached between requests, so revoking a role, assigning a
// narrower scope or changing an Agent grant is visible on the next authorization decision.
type RBACRepository interface {
	ListCustomRoles(ctx context.Context) ([]domain.CustomRole, error)
	GetCustomRole(ctx context.Context, id domain.CustomRoleID) (domain.CustomRole, error)
	// CreateCustomRole stores the role and its complete permission set atomically.
	CreateCustomRole(ctx context.Context, role domain.CustomRole) error
	// UpdateCustomRole replaces the description and permission set. The name is immutable so
	// audit detail and operator references do not silently point at a different role.
	UpdateCustomRole(ctx context.Context, role domain.CustomRole) error
	// ArchiveCustomRole makes a role unavailable for new bindings while preserving existing
	// rows for audit. Existing bindings stop contributing permissions immediately.
	ArchiveCustomRole(ctx context.Context, id domain.CustomRoleID, at time.Time) error

	// ListCustomRoleUserIDs returns the role's bound accounts in ID order.
	ListCustomRoleUserIDs(ctx context.Context, id domain.CustomRoleID) ([]domain.UserID, error)
	// RemoveAgentHostWrites deletes only the lost write grants for one owner's
	// identities, optionally restricted to one Agent. Preserve snapshot markers.
	RemoveAgentHostWrites(ctx context.Context, ownerID domain.UserID, agentID *domain.AgentIdentityID, lost []domain.Permission) (int, error)

	// ListUserCustomRoles returns only active custom roles bound to the account.
	ListUserCustomRoles(ctx context.Context, userID domain.UserID) ([]domain.CustomRole, error)
	// SetUserCustomRoles replaces all custom-role bindings for the account. A role that is
	// archived or unknown is rejected instead of silently skipped.
	SetUserCustomRoles(ctx context.Context, userID domain.UserID, roleIDs []domain.CustomRoleID, grantedBy domain.UserID, at time.Time) error

	// ListAgentPermissionGrants returns the Agent's explicit permission snapshot.
	ListAgentPermissionGrants(ctx context.Context, agentID domain.AgentIdentityID) ([]domain.Permission, error)
	// SetAgentPermissionGrants replaces the snapshot atomically and marks it as explicit. An
	// empty slice is a valid snapshot that grants nothing; it is not the same as "no snapshot".
	SetAgentPermissionGrants(ctx context.Context, agentID domain.AgentIdentityID, permissions []domain.Permission, grantedBy domain.UserID, at time.Time) error
	// AgentPermissionSnapshotExists reports whether an explicit snapshot has ever been stored.
	// The authenticator falls back to capability-derived permissions only when this is false.
	AgentPermissionSnapshotExists(ctx context.Context, agentID domain.AgentIdentityID) (bool, error)

	// UserScopeVersion and AgentGrantVersion are opaque revision tokens. The
	// second Agent result distinguishes a cleared scope from a legacy binding.
	UserScopeVersion(ctx context.Context, id domain.UserID) (int64, error)
	AgentGrantVersion(ctx context.Context, id domain.AgentIdentityID) (version int64, scopeExplicit bool, err error)

	// ListAgentScopeGrants returns the stored scope rows without any fallback.
	ListAgentScopeGrants(ctx context.Context, agentID domain.AgentIdentityID) ([]domain.ResourceScope, error)
	// SetAgentScopeGrants replaces the Agent's scope narrowing atomically.
	SetAgentScopeGrants(ctx context.Context, agentID domain.AgentIdentityID, scopes []domain.ResourceScope, grantedBy domain.UserID, at time.Time) error
}
