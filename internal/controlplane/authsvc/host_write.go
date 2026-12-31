package authsvc

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/grantwrite"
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
func (s *Service) pruneHostWrites(ctx context.Context, repos persistence.Repositories, actx app.AuthContext, owners ...ownerCeiling) (int, error) {
	losses := make(map[domain.UserID][]domain.Permission)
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
		if len(lost) != 0 {
			losses[owner.userID] = lost
		}
	}
	if len(losses) == 0 {
		return 0, nil
	}

	// Visit the identity list once for the entire role, including inactive
	// identities. Grant changes do not change the identity pagination key.
	var removed int
	page := persistence.Page{Limit: persistence.MaxPageLimit}
	for {
		batch, err := repos.Agents().ListAgentIdentities(ctx, persistence.AgentFilter{}, page)
		if err != nil {
			return 0, err
		}
		for _, agent := range batch.Items {
			lost := losses[agent.OwningUserID]
			if len(lost) == 0 {
				continue
			}
			count, err := s.pruneAgentWrites(ctx, repos, actx, agent, lost)
			if err != nil {
				return 0, err
			}
			removed += count
		}
		if !batch.HasMore {
			return removed, nil
		}
		if batch.NextCursor == "" || batch.NextCursor == page.Cursor {
			return 0, errors.New("role grant scan made no progress")
		}
		page.Cursor = batch.NextCursor
	}
}

func (s *Service) pruneAgentWrites(ctx context.Context, repos persistence.Repositories, actx app.AuthContext,
	agent domain.AgentIdentity, lost []domain.Permission) (int, error) {
	before, _, err := repos.RBAC().AgentGrantVersion(ctx, agent.ID)
	if err != nil {
		return 0, err
	}
	count, err := repos.RBAC().RemoveAgentHostWrites(ctx, agent.OwningUserID, &agent.ID, lost)
	if err != nil || count == 0 {
		return 0, err
	}
	after, _, err := repos.RBAC().AgentGrantVersion(ctx, agent.ID)
	if err != nil {
		return 0, err
	}
	err = s.appendAudit(ctx, repos, &actx, domain.AuditActionAgentGrantsChanged,
		domain.AuditOutcomeSuccess, domain.TransportWeb, "", actx.Session.UserAgent,
		map[string]any{
			"agent_id":                  agent.ID,
			"node_id":                   agent.NodeID,
			"owner_id":                  agent.OwningUserID,
			"grant_change_id":           grantwrite.ChangeID(ctx),
			"reason_code":               "role_write_pruned",
			"version_before":            before,
			"version_after":             after,
			"removed_host_write_grants": count,
		})
	return count, err
}
