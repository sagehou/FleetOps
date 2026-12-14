-- 0034_export_jobs.sql
--
-- Issue #47: durable evidence-export jobs, private temporary storage metadata, queue quotas and
-- the retryable cleanup queue.
--
-- This migration extends the frozen `exports`/`export_manifests` tables from 0001 rather than
-- creating a second export identity. An export was already the delivery artefact with a published
-- lifecycle; the job is how that artefact is produced. Reusing the row keeps one Export ID across
-- queueing, packaging, delivery, expiry and cleanup.
--
-- Why the two frozen tables are rebuilt:
--
--   * 0001 tied `integrity_sha256` and `ready_at` to status ready/held, which forced both to NULL
--     when a package expired. Issue #47 must retain the package digest and manifest after the ZIP
--     is deleted, so the CHECK is relaxed to "ready/held must have them"; it deliberately does not
--     forbid an expired row from keeping them, so an older expired row still migrates.
--   * SQLite cannot alter a CHECK in place, so the pair is rebuilt together: create the new parent,
--     copy every row, create the new child pointing at the new parent, copy every manifest, drop
--     the old child then the old parent, rename parent first so the child FK is rewritten to the
--     final name, then rename the child. This is the same pattern migration 0026 used for
--     notifications and their attempts.
--
-- Everything else is additive: the job columns, the scope index, the attempt ledger, the download
-- ledger and the cleanup queue are new tables or new columns. No existing access path is changed.

CREATE TABLE exports_new (
	id              TEXT    NOT NULL PRIMARY KEY,
	format          TEXT    NOT NULL CHECK (format IN ('aes256_zip', 'strict_redacted_zip')),
	status          TEXT    NOT NULL
		CHECK (status IN ('requested', 'queued', 'preparing', 'packaging', 'ready', 'expired',
			'failed', 'cancelled', 'held')),
	task_id         TEXT,
	plan_id         TEXT,
	scope           TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(scope) AND json_type(scope) = 'array'),
	cutoff_at       TEXT    NOT NULL,
	redaction_profile TEXT  NOT NULL DEFAULT 'standard'
		CHECK (redaction_profile IN ('standard', 'privacy', 'strict')),
	redaction_rules TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(redaction_rules) AND json_type(redaction_rules) = 'array'),
	redacted_field_count INTEGER NOT NULL DEFAULT 0 CHECK (redacted_field_count >= 0),
	created_by_kind TEXT    NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id   TEXT    NOT NULL,
	created_by_agent_id TEXT,
	created_at      TEXT    NOT NULL,
	expires_at      TEXT    NOT NULL,
	ready_at        TEXT,
	deleted_at      TEXT,
	integrity_sha256 TEXT,
	integrity_size_bytes INTEGER,
	integrity_sidecar INTEGER NOT NULL DEFAULT 0 CHECK (integrity_sidecar IN (0, 1)),
	integrity_range_supported INTEGER NOT NULL DEFAULT 0 CHECK (integrity_range_supported IN (0, 1)),
	hold_active     INTEGER NOT NULL DEFAULT 0 CHECK (hold_active IN (0, 1)),
	hold_held_at    TEXT,
	hold_held_by_kind TEXT  CHECK (hold_held_by_kind IS NULL OR hold_held_by_kind IN ('user', 'agent', 'service')),
	hold_held_by_id TEXT,
	hold_reason     TEXT    NOT NULL DEFAULT '',
	hold_next_review_at TEXT,
	download_count  INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
	last_downloaded_at TEXT,

	-- Issue #47 job fields.
	snapshot_id     TEXT,
	redaction_run_id TEXT,
	allow_unscanned INTEGER NOT NULL DEFAULT 0 CHECK (allow_unscanned IN (0, 1)),
	attempt         INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
	progress        INTEGER NOT NULL DEFAULT 0 CHECK (progress BETWEEN 0 AND 100),
	failure_code    TEXT    NOT NULL DEFAULT '',
	failure_detail  TEXT    NOT NULL DEFAULT '',
	storage_key     TEXT    NOT NULL DEFAULT '',
	staging_key     TEXT    NOT NULL DEFAULT '',
	reserved_bytes  INTEGER NOT NULL DEFAULT 0 CHECK (reserved_bytes >= 0),
	started_at      TEXT,
	finished_at     TEXT,
	cancel_requested_at TEXT,
	cancel_reason   TEXT    NOT NULL DEFAULT '',
	download_grace_until TEXT,
	artifact_deleted_at TEXT,
	idempotency_key TEXT    NOT NULL DEFAULT '',
	request_hash    TEXT    NOT NULL DEFAULT '',
	creator_authorization TEXT NOT NULL DEFAULT '{}'
		CHECK (json_valid(creator_authorization) AND json_type(creator_authorization) = 'object'),
	lease_owner     TEXT    NOT NULL DEFAULT '',
	lease_expires_at TEXT,
	scope_instance  INTEGER NOT NULL DEFAULT 0 CHECK (scope_instance IN (0, 1)),
	updated_at      TEXT    NOT NULL,

	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(cutoff_at) >= 20 AND substr(cutoff_at, -1) = 'Z'),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	-- Ready and held packages always have a digest and a size; an expired package may keep both so
	-- its metadata survives the ZIP, and a failed/cancelled job has neither.
	CHECK (status NOT IN ('ready', 'held') OR integrity_sha256 IS NOT NULL),
	CHECK (status NOT IN ('ready', 'held') OR ready_at IS NOT NULL),
	CHECK (status NOT IN ('ready', 'held') OR integrity_size_bytes IS NOT NULL),
	CHECK (integrity_sha256 IS NULL OR (length(integrity_sha256) = 64 AND integrity_sha256 = lower(integrity_sha256))),
	CHECK (integrity_size_bytes IS NULL OR integrity_size_bytes > 0),
	-- A hold always carries who, when and why; a review reminder follows at 90 days.
	CHECK (hold_active = 0 OR (hold_held_at IS NOT NULL AND hold_held_by_id IS NOT NULL
		AND hold_reason <> '' AND hold_next_review_at IS NOT NULL)),
	CHECK (snapshot_id IS NULL OR (length(snapshot_id) = 36 AND snapshot_id = lower(snapshot_id))),
	CHECK (redaction_run_id IS NULL OR length(redaction_run_id) BETWEEN 1 AND 64),
	CHECK (length(failure_code) <= 64),
	CHECK (length(failure_detail) <= 512),
	CHECK (length(storage_key) <= 64),
	CHECK (length(staging_key) <= 64),
	CHECK (length(cancel_reason) <= 512),
	CHECK (idempotency_key = '' OR length(idempotency_key) BETWEEN 1 AND 128),
	CHECK (request_hash = '' OR (length(request_hash) = 64 AND request_hash = lower(request_hash))),
	CHECK (length(lease_owner) <= 128),
	CHECK (lease_expires_at IS NULL OR (length(lease_expires_at) >= 20 AND substr(lease_expires_at, -1) = 'Z')),
	CHECK (started_at IS NULL OR (length(started_at) >= 20 AND substr(started_at, -1) = 'Z')),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z')),
	CHECK (cancel_requested_at IS NULL OR (length(cancel_requested_at) >= 20 AND substr(cancel_requested_at, -1) = 'Z')),
	CHECK (download_grace_until IS NULL OR (length(download_grace_until) >= 20 AND substr(download_grace_until, -1) = 'Z')),
	CHECK (artifact_deleted_at IS NULL OR (length(artifact_deleted_at) >= 20 AND substr(artifact_deleted_at, -1) = 'Z')),
	CHECK (deleted_at IS NULL OR (length(deleted_at) >= 20 AND substr(deleted_at, -1) = 'Z'))
) STRICT;

INSERT INTO exports_new (
	id, format, status, task_id, plan_id, scope, cutoff_at, redaction_profile, redaction_rules,
	redacted_field_count, created_by_kind, created_by_id, created_by_agent_id, created_at,
	expires_at, ready_at, deleted_at, integrity_sha256, integrity_size_bytes, integrity_sidecar,
	integrity_range_supported, hold_active, hold_held_at, hold_held_by_kind, hold_held_by_id,
	hold_reason, hold_next_review_at, download_count, last_downloaded_at, updated_at
)
SELECT
	id, format, status, task_id, plan_id, scope, cutoff_at, redaction_profile, redaction_rules,
	redacted_field_count, created_by_kind, created_by_id, created_by_agent_id, created_at,
	expires_at, ready_at, deleted_at, integrity_sha256, integrity_size_bytes, integrity_sidecar,
	integrity_range_supported, hold_active, hold_held_at, hold_held_by_kind, hold_held_by_id,
	hold_reason, hold_next_review_at, download_count, last_downloaded_at, created_at
FROM exports;

CREATE TABLE export_manifests_new (
	export_id       TEXT    NOT NULL PRIMARY KEY
		REFERENCES exports_new (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	schema_version  TEXT    NOT NULL,
	exporter_version TEXT   NOT NULL,
	core_complete   INTEGER NOT NULL CHECK (core_complete IN (0, 1)),
	package_sha256  TEXT    NOT NULL,
	package_size_bytes INTEGER NOT NULL CHECK (package_size_bytes > 0),
	document        TEXT    NOT NULL CHECK (json_valid(document) AND json_type(document) = 'object'),
	created_at      TEXT    NOT NULL,
	CHECK (core_complete = 1),
	CHECK (length(package_sha256) = 64 AND package_sha256 = lower(package_sha256)),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;

INSERT INTO export_manifests_new (
	export_id, schema_version, exporter_version, core_complete, package_sha256,
	package_size_bytes, document, created_at
)
SELECT
	export_id, schema_version, exporter_version, core_complete, package_sha256,
	package_size_bytes, document, created_at
FROM export_manifests;

DROP TABLE export_manifests;
DROP TABLE exports;
ALTER TABLE exports_new RENAME TO exports;
ALTER TABLE export_manifests_new RENAME TO export_manifests;

CREATE INDEX exports_status_idx ON exports (status, created_at);
CREATE INDEX exports_task_idx ON exports (task_id) WHERE task_id IS NOT NULL;
CREATE INDEX exports_creator_idx
	ON exports (created_by_kind, created_by_id, created_at DESC);
-- The worker's claim query selects only queued rows; a partial index keeps the queue small even
-- when thousands of retained ready/expired metadata rows exist.
CREATE INDEX exports_queue_idx ON exports (created_at) WHERE status = 'queued';
CREATE INDEX exports_lease_idx ON exports (lease_expires_at) WHERE lease_expires_at IS NOT NULL;
CREATE INDEX exports_expiry_idx ON exports (expires_at) WHERE status = 'ready';
-- Idempotency is scoped to the creator and applies only when a key was supplied. The unique index
-- is the race winner: a concurrent duplicate cannot create a second export.
CREATE UNIQUE INDEX exports_idempotency_idx
	ON exports (created_by_kind, created_by_id, idempotency_key)
	WHERE idempotency_key <> '';

-- The scope index lets a list decide visibility without parsing the scope JSON. It mirrors
-- evidence_snapshot_nodes (#44): every node scope is one row; an instance scope is recorded on the
-- export row because no node row can represent it.
CREATE TABLE export_scope_nodes (
	export_id TEXT NOT NULL
		REFERENCES exports (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	node_id   TEXT NOT NULL,
	PRIMARY KEY (export_id, node_id)
) STRICT;

CREATE INDEX export_scope_nodes_node_idx ON export_scope_nodes (node_id);

-- One row per claim. The claim and the lease commit together, so an attempt number cannot exist
-- without the lease that granted it; a replacement claim increments the attempt and makes the old
-- worker's compare-and-set fail.
CREATE TABLE export_attempts (
	export_id       TEXT NOT NULL
		REFERENCES exports (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	attempt         INTEGER NOT NULL CHECK (attempt >= 1),
	worker_id       TEXT NOT NULL,
	claimed_at      TEXT NOT NULL,
	lease_expires_at TEXT NOT NULL,
	started_at      TEXT,
	finished_at     TEXT,
	outcome         TEXT NOT NULL DEFAULT 'claimed'
		CHECK (outcome IN ('claimed', 'succeeded', 'failed', 'cancelled', 'interrupted')),
	error_code      TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (export_id, attempt),
	CHECK (length(worker_id) BETWEEN 1 AND 128),
	CHECK (length(claimed_at) >= 20 AND substr(claimed_at, -1) = 'Z'),
	CHECK (length(lease_expires_at) >= 20 AND substr(lease_expires_at, -1) = 'Z'),
	CHECK (started_at IS NULL OR (length(started_at) >= 20 AND substr(started_at, -1) = 'Z')),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z')),
	CHECK (length(error_code) <= 64)
) STRICT;

-- The cleanup queue is durable and independent of the worker that produced the export. A retry is
-- a new attempt on the same row; the exponential delay is computed by the service and stored, so a
-- restart resumes the same schedule instead of starting over.
CREATE TABLE export_cleanup_queue (
	id              TEXT NOT NULL PRIMARY KEY,
	export_id       TEXT NOT NULL
		REFERENCES exports (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	kind            TEXT NOT NULL CHECK (kind IN ('artifact', 'staging')),
	state           TEXT NOT NULL DEFAULT 'pending'
		CHECK (state IN ('pending', 'running', 'done', 'failed')),
	attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	next_attempt_at TEXT NOT NULL,
	lease_owner     TEXT NOT NULL DEFAULT '',
	lease_expires_at TEXT,
	last_error_code TEXT NOT NULL DEFAULT '',
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	completed_at    TEXT,
	UNIQUE (export_id, kind),
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(next_attempt_at) >= 20 AND substr(next_attempt_at, -1) = 'Z'),
	CHECK (length(lease_owner) <= 128),
	CHECK (length(last_error_code) <= 64),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (completed_at IS NULL OR (length(completed_at) >= 20 AND substr(completed_at, -1) = 'Z')),
	CHECK (state <> 'done' OR completed_at IS NOT NULL)
) STRICT;

CREATE INDEX export_cleanup_due_idx ON export_cleanup_queue (state, next_attempt_at);
CREATE INDEX export_cleanup_export_idx ON export_cleanup_queue (export_id, kind);

-- The download ledger is append-only metadata. #48 re-checks authorization before every transfer;
-- this table is where those authorized opens are recorded so the history survives ZIP deletion.
CREATE TABLE export_downloads (
	id                  TEXT NOT NULL PRIMARY KEY,
	export_id           TEXT NOT NULL
		REFERENCES exports (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	requested_by_kind   TEXT NOT NULL CHECK (requested_by_kind IN ('user', 'agent', 'service')),
	requested_by_id     TEXT NOT NULL,
	requesting_agent_id TEXT,
	requested_at        TEXT NOT NULL,
	range_start         INTEGER CHECK (range_start IS NULL OR range_start >= 0),
	range_end           INTEGER CHECK (range_end IS NULL OR range_end >= 0),
	status              TEXT NOT NULL CHECK (status IN ('authorized', 'completed', 'failed', 'revoked')),
	error_code          TEXT NOT NULL DEFAULT '',
	sha256              TEXT NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(requested_by_id) BETWEEN 1 AND 128),
	CHECK (requesting_agent_id IS NULL OR length(requesting_agent_id) BETWEEN 1 AND 128),
	CHECK (length(requested_at) >= 20 AND substr(requested_at, -1) = 'Z'),
	CHECK (length(error_code) <= 64),
	CHECK (length(sha256) = 64 AND sha256 = lower(sha256))
) STRICT;

CREATE INDEX export_downloads_export_idx ON export_downloads (export_id, requested_at DESC);
