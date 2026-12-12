-- 0008_bootstrap_enrollment.sql
--
-- One-time Bootstrap, Agent enrollment and node identity lifecycle (Issue #9).
--
-- The base schema already carries nodes, agent identities and enrollments. This migration
-- adds only the metadata #9 needs, plus forward-compatible public-key fields for #30:
--
--   * enrollment note and creation idempotency (the plaintext token is NEVER stored, so a
--     replay fails closed instead of persisting a secret to make the replay possible);
--   * public key material on the identity and a key-history table, so #30 can rotate keys
--     without changing the identity row shape;
--   * an explicitly reserved mTLS certificate fingerprint; #30 owns writing it;
--   * node-create idempotency so a retried Web create returns the original pending node.
--
-- Additive only: no existing migration is edited and no column is dropped or renamed.

ALTER TABLE enrollments ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE enrollments ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT '';
ALTER TABLE enrollments ADD COLUMN request_hash TEXT NOT NULL DEFAULT '';

-- A user cannot reuse the same Idempotency-Key for two enrollments. The unique index is
-- partial because older rows (created before this migration) have an empty key.
CREATE UNIQUE INDEX enrollments_idempotency_unique
	ON enrollments (created_by_user_id, idempotency_key)
	WHERE idempotency_key <> '';

-- Finding the one open token for a node must be cheap for revoke/reissue.
CREATE INDEX enrollments_open_idx
	ON enrollments (node_id, expires_at)
	WHERE status = 'issued';

-- Public identity metadata. The private key never leaves the Agent.
ALTER TABLE agent_identities ADD COLUMN public_key TEXT NOT NULL DEFAULT '';
-- Reserved for #30's hybrid mTLS path. It is a certificate fingerprint, not a secret.
ALTER TABLE agent_identities ADD COLUMN mtls_certificate_fingerprint TEXT NOT NULL DEFAULT '';

-- Append-only key history. The identity row points at the active fingerprint; this table
-- lets #30 rotate with an overlap window and keeps the superseded fingerprint for audit.
CREATE TABLE agent_identity_keys (
	agent_id    TEXT    NOT NULL
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	fingerprint TEXT    NOT NULL,
	algorithm   TEXT    NOT NULL CHECK (algorithm IN ('ml-dsa-65')),
	public_key  TEXT    NOT NULL,
	status      TEXT    NOT NULL CHECK (status IN ('active', 'superseded', 'revoked')),
	created_at  TEXT    NOT NULL,
	superseded_at TEXT,
	revoked_at  TEXT,
	PRIMARY KEY (agent_id, fingerprint),
	CHECK (fingerprint <> ''),
	CHECK (public_key <> ''),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (superseded_at IS NULL OR (length(superseded_at) >= 20 AND substr(superseded_at, -1) = 'Z')),
	CHECK (revoked_at IS NULL OR (length(revoked_at) >= 20 AND substr(revoked_at, -1) = 'Z'))
) STRICT;

-- At most one active key per identity. A rotation inserts the new active key and marks
-- the previous one superseded in the same transaction.
CREATE UNIQUE INDEX agent_identity_keys_one_active
	ON agent_identity_keys (agent_id)
	WHERE status = 'active';

-- Node creation idempotency. The Web dialog keeps one key across retries, so a lost
-- response must return the original pending node instead of creating a second draft.
CREATE TABLE node_create_idempotency (
	user_id         TEXT    NOT NULL
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	idempotency_key TEXT    NOT NULL,
	request_hash    TEXT    NOT NULL,
	node_id         TEXT    NOT NULL
		REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	created_at      TEXT    NOT NULL,
	PRIMARY KEY (user_id, idempotency_key),
	CHECK (length(idempotency_key) BETWEEN 8 AND 128),
	CHECK (length(request_hash) = 64),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;
