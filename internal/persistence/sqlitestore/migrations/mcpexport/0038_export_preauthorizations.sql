-- 0038_export_preauthorizations.sql
--
-- Issue #48: durable MCP evidence-export preauthorizations.
--
-- This migration is additive. It creates one table and its indexes; no existing table changes
-- meaning. Package storage, export jobs, quotas and cleanup belong to #47 and deliberately do not
-- appear here: this table answers only "who may start an export, over which frozen scope, of which
-- evidence categories, until when, and was it revoked".
--
-- Three rules are structural rather than documented:
--
--   1. The format is fixed to the strict-redacted ordinary ZIP. The AES-256 format's one-time
--      passphrase cannot travel through an MCP tool result, so an AES grant cannot be represented
--      at rest.
--   2. The four fixed core categories are always present. The category JSON is re-validated by the
--      domain model on read, but the CHECK here keeps a direct SQL writer from storing an empty or
--      obviously invalid whitelist.
--   3. Revocation is one-way and terminal, and the expiry reminder marker is one-shot. The update
--      trigger permits exactly the transition from an unrevoked row to a revoked row, or from an
--      unreminded active row to a reminded row; every other edit is refused.
--
-- Expiry is not a stored status. It is derived from expires_at by the domain model, so a clock
-- passing the instant cannot leave a stale "active" row in the database.

CREATE TABLE evidence_export_preauthorizations (
	id               TEXT NOT NULL PRIMARY KEY,
	grantee_kind     TEXT NOT NULL CHECK (grantee_kind IN ('user', 'agent')),
	grantee_id       TEXT NOT NULL,
	-- An Agent grant carries the owning user, which is what makes same-user package sharing
	-- auditable. A user grant has no separate owner.
	owning_user_id   TEXT,
	-- Frozen narrowing, as a JSON array of {"type": ..., "id": ...} entries.
	scope_json       TEXT NOT NULL
		CHECK (json_valid(scope_json) AND json_type(scope_json) = 'array'
			AND json_array_length(scope_json) > 0),
	-- Evidence whitelist, as a JSON array of the declared category names.
	categories_json  TEXT NOT NULL
		CHECK (json_valid(categories_json) AND json_type(categories_json) = 'array'
			AND json_array_length(categories_json) > 0),
	format           TEXT NOT NULL CHECK (format = 'strict_redacted_zip'),
	-- Q294 policy confirmation: an Owner/Admin may permit passphrase-protected archives to travel
	-- unchanged and marked Unscanned. Ordinary unscanned binary attachments remain excluded from
	-- the ordinary ZIP regardless of this flag.
	allow_unscanned  INTEGER NOT NULL DEFAULT 0 CHECK (allow_unscanned IN (0, 1)),
	note             TEXT NOT NULL DEFAULT '',
	created_by_kind  TEXT NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id    TEXT NOT NULL,
	created_at       TEXT NOT NULL,
	expires_at       TEXT NOT NULL,
	expiry_reminded_at TEXT,
	revoked_at       TEXT,
	revoked_by_kind  TEXT CHECK (revoked_by_kind IS NULL OR revoked_by_kind IN ('user', 'agent', 'service')),
	revoked_by_id    TEXT,
	revoke_reason    TEXT,
	CHECK (length(id) = 36),
	CHECK (length(grantee_id) BETWEEN 1 AND 128),
	CHECK (grantee_kind = 'agent' OR owning_user_id IS NULL),
	CHECK (grantee_kind = 'user' OR
		(owning_user_id IS NOT NULL AND length(owning_user_id) BETWEEN 1 AND 128)),
	CHECK (length(note) <= 512),
	CHECK (length(created_by_id) BETWEEN 1 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	CHECK (expires_at > created_at),
	CHECK (expiry_reminded_at IS NULL OR
		(length(expiry_reminded_at) >= 20 AND substr(expiry_reminded_at, -1) = 'Z'
			AND expiry_reminded_at >= created_at AND expiry_reminded_at < expires_at)),
	-- Revocation fields are all present or all absent.
	CHECK ((revoked_at IS NULL AND revoked_by_kind IS NULL AND revoked_by_id IS NULL
			AND revoke_reason IS NULL)
		OR (revoked_at IS NOT NULL AND revoked_by_kind IS NOT NULL
			AND revoked_by_id IS NOT NULL AND revoke_reason IS NOT NULL
			AND length(revoke_reason) BETWEEN 1 AND 512
			AND length(revoked_at) >= 20 AND substr(revoked_at, -1) = 'Z'
			AND revoked_at >= created_at))
) STRICT;

-- The hot lookup is "the newest active grant for this grantee". SQLite cannot index a derived
-- status, so the query filters revoked_at and expires_at through this covering index.
CREATE INDEX evidence_export_preauthorizations_grantee_lookup_idx
	ON evidence_export_preauthorizations (grantee_kind, grantee_id, revoked_at, expires_at,
		created_at DESC, id);

-- The administration list is ordered newest first and may filter by grantee.
CREATE INDEX evidence_export_preauthorizations_created_idx
	ON evidence_export_preauthorizations (created_at DESC, id);
CREATE INDEX evidence_export_preauthorizations_revoked_idx
	ON evidence_export_preauthorizations (revoked_at, created_at DESC);

-- Revocation and the one-shot expiry reminder marker are the only legal mutations. Everything
-- frozen at creation is compared explicitly, so a later edit is refused.
CREATE TRIGGER evidence_export_preauthorizations_revoke_only
BEFORE UPDATE ON evidence_export_preauthorizations
WHEN NOT (
	(OLD.revoked_at IS NULL
		AND NEW.revoked_at IS NOT NULL
		AND NEW.id = OLD.id
		AND NEW.grantee_kind = OLD.grantee_kind
		AND NEW.grantee_id = OLD.grantee_id
		AND NEW.owning_user_id IS OLD.owning_user_id
		AND NEW.scope_json = OLD.scope_json
		AND NEW.categories_json = OLD.categories_json
		AND NEW.format = OLD.format
		AND NEW.allow_unscanned = OLD.allow_unscanned
		AND NEW.note = OLD.note
		AND NEW.created_by_kind = OLD.created_by_kind
		AND NEW.created_by_id = OLD.created_by_id
		AND NEW.created_at = OLD.created_at
		AND NEW.expires_at = OLD.expires_at
		AND NEW.expiry_reminded_at IS OLD.expiry_reminded_at
		AND NEW.revoked_by_kind IS NOT NULL
		AND NEW.revoked_by_id IS NOT NULL
		AND NEW.revoke_reason IS NOT NULL)
	OR
	(OLD.revoked_at IS NULL
		AND NEW.revoked_at IS NULL
		AND OLD.expiry_reminded_at IS NULL
		AND NEW.expiry_reminded_at IS NOT NULL
		AND NEW.id = OLD.id
		AND NEW.grantee_kind = OLD.grantee_kind
		AND NEW.grantee_id = OLD.grantee_id
		AND NEW.owning_user_id IS OLD.owning_user_id
		AND NEW.scope_json = OLD.scope_json
		AND NEW.categories_json = OLD.categories_json
		AND NEW.format = OLD.format
		AND NEW.allow_unscanned = OLD.allow_unscanned
		AND NEW.note = OLD.note
		AND NEW.created_by_kind = OLD.created_by_kind
		AND NEW.created_by_id = OLD.created_by_id
		AND NEW.created_at = OLD.created_at
		AND NEW.expires_at = OLD.expires_at
		AND NEW.revoked_by_kind IS NULL
		AND NEW.revoked_by_id IS NULL
		AND NEW.revoke_reason IS NULL)
)
BEGIN
	SELECT RAISE(ABORT, 'export preauthorizations are transition-only: update refused');
END;

CREATE TRIGGER evidence_export_preauthorizations_no_delete
BEFORE DELETE ON evidence_export_preauthorizations
BEGIN
	SELECT RAISE(ABORT, 'export preauthorizations are retained for audit: delete refused');
END;
