-- Issue #11: collection policy delivery and revision audit.
--
-- The base schema already owns collection_policies and collection_policy_revisions. This
-- migration only adds what the sync path needs:
--
--   * change_summary on each revision, matching the frozen PolicyRevision schema. It is a
--     stable machine-readable key, so an audit reader can identify the change without
--     parsing localized prose.
--   * one monotonic configuration revision token Agents compare their accepted revision
--     against. A single global counter is deliberate: every policy edit makes a new
--     configuration revision, so an Agent can never mistake an older effective policy for
--     a newer one just because it carries a higher scope-local revision number.
--   * the idempotency replay table for policy creation. The response body is stored beside
--     the request hash, so a replay returns exactly what the first call returned.

ALTER TABLE collection_policy_revisions
	ADD COLUMN change_summary TEXT NOT NULL DEFAULT '';

CREATE TABLE policy_config_revision (
	singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
	-- Zero means no policy has been created yet. The contract permits a zero snapshot
	-- revision, and the Agent treats it as "documented local defaults still in force".
	revision   INTEGER NOT NULL CHECK (revision >= 0),
	updated_at TEXT    NOT NULL,
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

INSERT INTO policy_config_revision (singleton, revision, updated_at)
VALUES (1, 0, '2026-01-01T00:00:00.000000000Z');

CREATE TABLE collection_policy_idempotency (
	user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	idempotency_key TEXT NOT NULL,
	-- SHA-256 of the canonical request content. The same key with a different hash is a
	-- documented 409 instead of a silent second policy.
	request_hash    TEXT NOT NULL,
	policy_json     TEXT NOT NULL CHECK (json_valid(policy_json) AND json_type(policy_json) = 'object'),
	created_at      TEXT NOT NULL,
	PRIMARY KEY (user_id, idempotency_key),
	CHECK (length(idempotency_key) BETWEEN 8 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;
