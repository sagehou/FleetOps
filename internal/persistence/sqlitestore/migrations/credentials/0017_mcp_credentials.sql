-- 0017_mcp_credentials.sql
--
-- MCP Agent credentials, static bearer tokens and OAuth client-credentials records (Issue #37).
--
-- Additive only. The credential is a durable identity object owned by an Agent identity; the
-- Agent's permissions and scopes remain the #31 snapshot and are re-read on every request. This
-- migration adds:
--
--   * the credential lifecycle row (kind, expiry, revocation, reminder state);
--   * hash-only secret rows shared by static tokens, OAuth client secrets and short-lived
--     opaque access tokens.
--
-- No column here can hold a plaintext credential. `hash` is the lowercase SHA-256 hex digest of
-- the presented value, and `fingerprint` is a short digest prefix used for display and audit.

CREATE TABLE mcp_credentials (
	id                 TEXT NOT NULL PRIMARY KEY,
	agent_id           TEXT NOT NULL
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	kind               TEXT NOT NULL CHECK (kind IN ('static_token', 'oauth_client')),
	name               TEXT NOT NULL,
	status             TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
	client_id          TEXT,
	issuer             TEXT NOT NULL DEFAULT '',
	expires_at         TEXT,
	created_by         TEXT REFERENCES users (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	created_at         TEXT NOT NULL,
	updated_at         TEXT NOT NULL,
	revoked_at         TEXT,
	revocation_reason  TEXT NOT NULL DEFAULT '',
	reminded_at        TEXT,
	secret_rotated_at  TEXT,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(name) BETWEEN 1 AND 128),
	CHECK (kind <> 'oauth_client' OR (client_id IS NOT NULL AND length(client_id) BETWEEN 1 AND 128)),
	CHECK (kind <> 'oauth_client' OR (issuer <> '' AND length(issuer) <= 256)),
	CHECK (kind <> 'static_token' OR (client_id IS NULL AND issuer = '')),
	CHECK (expires_at IS NULL OR (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z')),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (revoked_at IS NULL OR (length(revoked_at) >= 20 AND substr(revoked_at, -1) = 'Z')),
	CHECK (reminded_at IS NULL OR (length(reminded_at) >= 20 AND substr(reminded_at, -1) = 'Z')),
	CHECK (secret_rotated_at IS NULL OR (length(secret_rotated_at) >= 20 AND substr(secret_rotated_at, -1) = 'Z')),
	CHECK (length(revocation_reason) <= 256),
	CHECK (status = 'revoked' OR revoked_at IS NULL)
) STRICT;

CREATE UNIQUE INDEX mcp_credentials_client_id_unique
	ON mcp_credentials (client_id) WHERE client_id IS NOT NULL;
CREATE INDEX mcp_credentials_agent_idx ON mcp_credentials (agent_id, created_at DESC);
CREATE INDEX mcp_credentials_expiry_idx
	ON mcp_credentials (expires_at) WHERE status = 'active' AND expires_at IS NOT NULL;

CREATE TABLE mcp_credential_secrets (
	hash           TEXT NOT NULL PRIMARY KEY,
	credential_id  TEXT NOT NULL
		REFERENCES mcp_credentials (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	purpose        TEXT NOT NULL CHECK (purpose IN ('static_token', 'client_secret', 'access_token')),
	fingerprint    TEXT NOT NULL,
	created_at     TEXT NOT NULL,
	not_after      TEXT,
	revoked_at     TEXT,
	CHECK (length(hash) = 64 AND hash = lower(hash)),
	CHECK (length(fingerprint) BETWEEN 8 AND 64),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (not_after IS NULL OR (length(not_after) >= 20 AND substr(not_after, -1) = 'Z')),
	CHECK (revoked_at IS NULL OR (length(revoked_at) >= 20 AND substr(revoked_at, -1) = 'Z'))
) STRICT;

CREATE INDEX mcp_credential_secrets_credential_idx
	ON mcp_credential_secrets (credential_id, purpose, created_at DESC);
CREATE INDEX mcp_credential_secrets_expiry_idx
	ON mcp_credential_secrets (not_after) WHERE not_after IS NOT NULL;
