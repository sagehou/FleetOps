package fixtures

import (
	"context"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// SeedTaskGrants sets up one operator and one executor in a fresh test store.
// Product integration tests use the administrator routes instead.
func SeedTaskGrants(ctx context.Context, rbac persistence.RBACRepository, user, agent string, now domain.Timestamp, writes ...domain.Permission) error {
	const roleID = "29000000-0000-4000-8000-000000000035"
	if err := rbac.CreateCustomRole(ctx, domain.CustomRole{
		ID: roleID, Name: "operation-writer", Permissions: writes,
		CreatedBy: user, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		return err
	}
	if err := rbac.SetUserCustomRoles(ctx, user, []domain.CustomRoleID{roleID}, user, now); err != nil {
		return err
	}
	return rbac.SetAgentPermissionGrants(ctx, agent, writes, user, now)
}
