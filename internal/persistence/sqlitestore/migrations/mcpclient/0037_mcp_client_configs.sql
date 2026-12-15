-- 0037_mcp_client_configs.sql
--
-- MCP client configuration records (Issue #39).
--
-- A record is an operator's saved answer to "which client, which FleetOps instance, which
-- credential and which permissions". The generated paste-ready entry is *not* stored: it is
-- rendered on read from this record and the current contract, so a contract change can be
-- reported as a stale configuration instead of silently leaving an old template on disk.
--
-- No column here can hold a secret. `credential_ref` is a public client id (`fmcid_…`) or an
-- operator label; the credential itself lives in the operator's keystore, and the generated entry
-- only carries an environment placeholder or a `keystore://` reference.
--
-- Alias uniqueness is per owner: two accounts may each call their installation "prod", and the
-- authorization rule is ownership. `profile` is stored as the wire value of the client profile
-- (codex, hermes, openhands, claude_desktop, cursor, generic); an unknown value is refused by the
-- application service rather than constrained here, so a new profile is a service change and not a
-- migration.

CREATE TABLE mcp_client_configs (
	id                TEXT NOT NULL PRIMARY KEY,
	owner_user_id     TEXT NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	alias             TEXT NOT NULL,
	profile           TEXT NOT NULL,
	endpoint          TEXT NOT NULL,
	auth_kind         TEXT NOT NULL CHECK (auth_kind IN ('static_token', 'oauth_client')),
	credential_ref    TEXT NOT NULL DEFAULT '',
	scopes            TEXT NOT NULL DEFAULT '[]'
		CHECK (json_valid(scopes) AND json_type(scopes) = 'array'),
	contract_version  TEXT NOT NULL,
	created_at        TEXT NOT NULL,
	updated_at        TEXT NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(alias) BETWEEN 1 AND 32),
	CHECK (length(endpoint) BETWEEN 1 AND 2048),
	CHECK (length(credential_ref) <= 128),
	CHECK (length(contract_version) = 10),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	UNIQUE (owner_user_id, alias)
) STRICT;

-- The read path is always "one owner's records", so the unique index above doubles as the lookup
-- index and no second index is needed. This one covers the owner join an account deletion and a
-- future administrative audit walk both use.
CREATE INDEX mcp_client_configs_updated_at ON mcp_client_configs (updated_at);