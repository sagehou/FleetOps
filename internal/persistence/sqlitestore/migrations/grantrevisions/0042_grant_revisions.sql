-- Versions are opaque compare-and-swap tokens. No authorization rows are
-- inserted by this migration, including for identities with no snapshot.
ALTER TABLE users ADD COLUMN scope_version INTEGER NOT NULL DEFAULT 1
    CHECK (scope_version > 0);
ALTER TABLE agent_identities ADD COLUMN grant_version INTEGER NOT NULL DEFAULT 1
    CHECK (grant_version > 0);
ALTER TABLE agent_identities ADD COLUMN scope_explicit INTEGER NOT NULL DEFAULT 0
    CHECK (scope_explicit IN (0, 1));

UPDATE agent_identities SET scope_explicit = 1
 WHERE id IN (SELECT agent_id FROM rbac_agent_scope_grants);

-- Role and capability reductions prune permissions without replacing the
-- snapshot. Invalidate every affected identity, even for a shared role.
CREATE TRIGGER rbac_invalidate_pruned_grant AFTER DELETE ON rbac_agent_permission_grants
BEGIN
    UPDATE agent_identities SET grant_version = grant_version + 1 WHERE id = OLD.agent_id;
END;
