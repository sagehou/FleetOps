-- 0011_rbac.sql
--
-- Multi-user RBAC, custom roles and resource-scope grants (Issue #31).
--
-- Additive only: the preset role remains the persisted `user_roles.role` value owned by Issue
-- #8, and resource scopes remain `user_scopes` owned by Issue #8. This migration adds:
--
--   * custom role definitions and their permission sets;
--   * per-account custom-role bindings, unioned with the preset role at request time;
--   * Agent permission snapshots and Agent scope narrowings, intersected with the owning
--     user's current grants on every authenticated request.
--
-- Why Agent permissions are a snapshot and not a role reference: the product baseline requires
-- that increasing a user's permissions must not automatically broaden an existing Agent grant.
-- A role reference would re-evaluate on every read and violate that rule. The explicit list is
-- changed only by an authorized Agent-grant operation.

CREATE TABLE rbac_custom_roles (
	id           TEXT NOT NULL PRIMARY KEY,
	name         TEXT NOT NULL,
	description  TEXT NOT NULL DEFAULT '',
	created_by   TEXT REFERENCES users (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	created_at   TEXT NOT NULL,
	updated_at   TEXT NOT NULL,
	archived_at  TEXT,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(name) BETWEEN 2 AND 64),
	CHECK (length(description) <= 512),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (archived_at IS NULL OR (length(archived_at) >= 20 AND substr(archived_at, -1) = 'Z'))
) STRICT;

-- Custom-role names are stable, case-insensitive identifiers for operators and audit detail.
CREATE UNIQUE INDEX rbac_custom_roles_name_unique ON rbac_custom_roles (lower(name));
CREATE INDEX rbac_custom_roles_active_idx ON rbac_custom_roles (updated_at) WHERE archived_at IS NULL;

CREATE TABLE rbac_custom_role_permissions (
	role_id     TEXT NOT NULL
		REFERENCES rbac_custom_roles (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	permission  TEXT NOT NULL,
	PRIMARY KEY (role_id, permission),
	CHECK (permission <> '')
) STRICT;

CREATE INDEX rbac_custom_role_permissions_permission_idx
	ON rbac_custom_role_permissions (permission);

CREATE TABLE rbac_user_role_bindings (
	user_id     TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	role_id     TEXT NOT NULL
		REFERENCES rbac_custom_roles (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	granted_at  TEXT NOT NULL,
	granted_by  TEXT REFERENCES users (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	PRIMARY KEY (user_id, role_id),
	CHECK (length(granted_at) >= 20 AND substr(granted_at, -1) = 'Z')
) STRICT;

CREATE INDEX rbac_user_role_bindings_role_idx ON rbac_user_role_bindings (role_id);

-- The Agent's own permission snapshot. An empty list means "the capability-derived set only";
-- a row here may only narrow or add inside the owning user's ceiling, never outside it.
CREATE TABLE rbac_agent_permission_grants (
	agent_id    TEXT NOT NULL
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	permission  TEXT NOT NULL,
	granted_at  TEXT NOT NULL,
	granted_by  TEXT REFERENCES users (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	PRIMARY KEY (agent_id, permission),
	CHECK (permission <> ''),
	CHECK (length(granted_at) >= 20 AND substr(granted_at, -1) = 'Z')
) STRICT;

-- Presence of this row distinguishes an explicit empty snapshot from "no snapshot yet". Without
-- it, SetGrants([]) would delete the permission rows and the authenticator would fall back to the
-- capability-derived set, silently re-widening an Agent that an administrator had just narrowed.
CREATE TABLE rbac_agent_grant_state (
	agent_id      TEXT NOT NULL PRIMARY KEY
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	snapshotted_at TEXT NOT NULL,
	granted_by    TEXT REFERENCES users (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	CHECK (length(snapshotted_at) >= 20 AND substr(snapshotted_at, -1) = 'Z')
) STRICT;

-- An Agent's own resource-scope narrowing. The effective set is intersected with the owning
-- user's current scopes; when no row exists the Agent keeps its node-bound scope from #9.
CREATE TABLE rbac_agent_scope_grants (
	agent_id    TEXT NOT NULL
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	scope_type  TEXT NOT NULL CHECK (scope_type IN ('instance', 'node_group', 'node', 'resource')),
	scope_id    TEXT NOT NULL DEFAULT '',
	granted_at  TEXT NOT NULL,
	granted_by  TEXT REFERENCES users (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	PRIMARY KEY (agent_id, scope_type, scope_id),
	CHECK (scope_type = 'instance' OR scope_id <> ''),
	CHECK (scope_type <> 'instance' OR scope_id = ''),
	CHECK (length(granted_at) >= 20 AND substr(granted_at, -1) = 'Z')
) STRICT;

CREATE INDEX rbac_agent_scope_grants_scope_idx
	ON rbac_agent_scope_grants (scope_type, scope_id);
