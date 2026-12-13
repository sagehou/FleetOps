-- 0009_identity_key_lifecycle.sql
--
-- Post-quantum Agent identity, key rotation overlap and durable authorization replay
-- protection (Issue #30).
--
-- Additive only. Migration 0008 already created agent_identity_keys and reserved the mTLS
-- fingerprint; this migration adds the one field the rotation verifier needs (the exclusive end
-- of the previous key's overlap window) and a durable nonce table so a signed authorization
-- cannot be replayed across a Control Plane restart.
--
-- No column can hold private key material: both the enrollment path and the rotation path store
-- only the canonical public key, its SHA-256 fingerprint and lifecycle timestamps.

ALTER TABLE agent_identity_keys ADD COLUMN overlap_until TEXT;

-- A superseded key is verifiable only while overlap_until is in the future. This index keeps
-- the per-request lookup bounded to the small active/overlap set instead of scanning history.
CREATE INDEX agent_identity_keys_verify_idx
	ON agent_identity_keys (agent_id, status, overlap_until);

-- Signed-authorization nonces are single-use. The composite primary key makes the insert
-- itself the replay check, so two concurrent Control Plane requests cannot both accept the same
-- nonce even without an application lock. Rows are deleted after their authorization window.
CREATE TABLE agent_authorization_nonces (
	agent_id   TEXT NOT NULL
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	nonce      TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL,
	PRIMARY KEY (agent_id, nonce),
	CHECK (length(nonce) BETWEEN 16 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z')
) STRICT;

CREATE INDEX agent_authorization_nonces_expiry_idx
	ON agent_authorization_nonces (expires_at);

-- Rotation idempotency. A retry after a lost response must return the original result; the
-- same Idempotency-Key with a different new key must fail as a conflict instead of rotating a
-- second time. The new fingerprint is stored rather than a free-form request body so a retry
-- that refreshes its signed instant (a bounded outage) still matches.
CREATE TABLE agent_key_rotations (
	agent_id               TEXT NOT NULL
		REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	idempotency_key        TEXT NOT NULL,
	new_fingerprint        TEXT NOT NULL,
	superseded_fingerprint TEXT NOT NULL,
	overlap_until          TEXT NOT NULL,
	created_at             TEXT NOT NULL,
	PRIMARY KEY (agent_id, idempotency_key),
	CHECK (length(idempotency_key) BETWEEN 8 AND 128),
	CHECK (new_fingerprint <> ''),
	CHECK (superseded_fingerprint <> ''),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(overlap_until) >= 20 AND substr(overlap_until, -1) = 'Z')
) STRICT;
