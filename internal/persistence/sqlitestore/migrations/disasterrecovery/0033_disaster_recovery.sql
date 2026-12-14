-- 0033_disaster_recovery.sql
--
-- Issue #51: application-consistent backup batches, restore drills and the disaster-recovery
-- workflow checkpoints.
--
-- This migration is additive. It creates four tables and their indexes; no existing table changes
-- meaning.
--
-- Why the batch is a table and not just a directory:
--
--   * A batch has exactly two required members: the verified SQLite online snapshot produced by
--     Issue #28/#50 and the per-node application-state document. "Available" is a property of the
--     pair, not of either file. Storing the members in their own table makes that structural: a
--     batch cannot claim availability without both member rows, and the reader can see which half
--     is missing instead of discovering it at restore time.
--   * A drill and a workflow are attempts, not batch content. They reference the batch and are
--     retained separately, so a failed drill never rewrites the restore point it was testing.
--
-- The tables are STRICT and every checksum is constrained to lowercase SHA-256. Timestamps are the
-- fixed-width UTC form the rest of the schema uses, so lexical order is chronological order.

CREATE TABLE disaster_recovery_batches (
	id              TEXT    NOT NULL PRIMARY KEY,
	created_at      TEXT    NOT NULL,
	finished_at     TEXT,
	status          TEXT    NOT NULL
		CHECK (status IN ('creating', 'available', 'unavailable')),
	error_code      TEXT    NOT NULL DEFAULT '',
	detail          TEXT    NOT NULL DEFAULT '',
	schema_version  INTEGER NOT NULL DEFAULT 0 CHECK (schema_version >= 0),
	node_shards     INTEGER NOT NULL DEFAULT 0 CHECK (node_shards >= 0),
	total_size_bytes INTEGER NOT NULL DEFAULT 0 CHECK (total_size_bytes >= 0),
	CHECK (length(id) BETWEEN 1 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z')),
	CHECK (length(error_code) <= 64),
	CHECK (length(detail) <= 1024),
	-- An available batch is a complete pair with a positive size. A batch that could not produce
	-- both members stays unavailable even when one file is present.
	CHECK (status <> 'available' OR (total_size_bytes > 0 AND error_code = '')),
	-- A completed attempt always carries the instant it stopped.
	CHECK (status = 'creating' OR finished_at IS NOT NULL)
) STRICT;

-- The list is newest first, and the cursor is (created_at, id).
CREATE INDEX disaster_recovery_batches_created_idx
	ON disaster_recovery_batches (created_at DESC, id DESC);

CREATE TABLE disaster_recovery_batch_members (
	batch_id        TEXT    NOT NULL
		REFERENCES disaster_recovery_batches (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	name            TEXT    NOT NULL CHECK (name IN ('database', 'application_state')),
	path            TEXT    NOT NULL,
	sha256          TEXT    NOT NULL,
	size_bytes      INTEGER NOT NULL CHECK (size_bytes > 0),
	schema_version  INTEGER NOT NULL DEFAULT 0 CHECK (schema_version >= 0),
	node_shards     INTEGER NOT NULL DEFAULT 0 CHECK (node_shards >= 0),
	PRIMARY KEY (batch_id, name),
	CHECK (length(path) BETWEEN 1 AND 4096),
	CHECK (length(sha256) = 64 AND sha256 = lower(sha256))
) STRICT;

CREATE TABLE disaster_recovery_drills (
	id                TEXT NOT NULL PRIMARY KEY,
	batch_id          TEXT NOT NULL
		REFERENCES disaster_recovery_batches (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	status            TEXT NOT NULL
		CHECK (status IN ('running', 'succeeded', 'failed', 'interrupted')),
	started_at        TEXT NOT NULL,
	finished_at       TEXT,
	duration_ms       INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
	shadow_root       TEXT NOT NULL DEFAULT '',
	error_code        TEXT NOT NULL DEFAULT '',
	detail            TEXT NOT NULL DEFAULT '',
	schema_version    INTEGER NOT NULL DEFAULT 0 CHECK (schema_version >= 0),
	tables            INTEGER NOT NULL DEFAULT 0 CHECK (tables >= 0),
	indexes           INTEGER NOT NULL DEFAULT 0 CHECK (indexes >= 0),
	foreign_keys      INTEGER NOT NULL DEFAULT 0 CHECK (foreign_keys >= 0),
	node_shards       INTEGER NOT NULL DEFAULT 0 CHECK (node_shards >= 0),
	state_sha256      TEXT NOT NULL DEFAULT '',
	database_verified INTEGER NOT NULL DEFAULT 0 CHECK (database_verified IN (0, 1)),
	state_verified    INTEGER NOT NULL DEFAULT 0 CHECK (state_verified IN (0, 1)),
	cleanup_removed   INTEGER NOT NULL DEFAULT 0 CHECK (cleanup_removed IN (0, 1)),
	CHECK (length(id) BETWEEN 1 AND 128),
	CHECK (length(started_at) >= 20 AND substr(started_at, -1) = 'Z'),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z')),
	CHECK (length(shadow_root) <= 4096),
	CHECK (length(error_code) <= 64),
	CHECK (length(detail) <= 1024),
	CHECK (state_sha256 = '' OR (length(state_sha256) = 64 AND state_sha256 = lower(state_sha256))),
	CHECK (status = 'running' OR finished_at IS NOT NULL)
) STRICT;

-- "The latest drill for this batch" and "the latest drill overall" are both used.
CREATE INDEX disaster_recovery_drills_batch_idx
	ON disaster_recovery_drills (batch_id, started_at DESC, id DESC);
CREATE INDEX disaster_recovery_drills_started_idx
	ON disaster_recovery_drills (started_at DESC, id DESC);

CREATE TABLE disaster_recovery_workflows (
	id           TEXT NOT NULL PRIMARY KEY,
	batch_id     TEXT NOT NULL DEFAULT '',
	status       TEXT NOT NULL
		CHECK (status IN ('running', 'succeeded', 'failed', 'interrupted')),
	started_at   TEXT NOT NULL,
	finished_at  TEXT,
	duration_ms  INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
	error_code   TEXT NOT NULL DEFAULT '',
	detail       TEXT NOT NULL DEFAULT '',
	failed_step  TEXT NOT NULL DEFAULT '',
	freeze_token TEXT NOT NULL DEFAULT '',
	CHECK (length(id) BETWEEN 1 AND 128),
	CHECK (length(batch_id) <= 128),
	CHECK (length(started_at) >= 20 AND substr(started_at, -1) = 'Z'),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z')),
	CHECK (length(error_code) <= 64),
	CHECK (length(detail) <= 2048),
	CHECK (length(failed_step) <= 64),
	CHECK (length(freeze_token) <= 128),
	CHECK (status = 'running' OR finished_at IS NOT NULL)
) STRICT;

CREATE INDEX disaster_recovery_workflows_started_idx
	ON disaster_recovery_workflows (started_at DESC, id DESC);

CREATE TABLE disaster_recovery_workflow_steps (
	workflow_id TEXT    NOT NULL
		REFERENCES disaster_recovery_workflows (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	position    INTEGER NOT NULL CHECK (position >= 0),
	name        TEXT    NOT NULL
		CHECK (name IN ('stop_writes', 'take_snapshot', 'backup', 'restore_target', 'verify',
			'resume_writes')),
	status      TEXT    NOT NULL
		CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'interrupted', 'skipped')),
	started_at  TEXT    NOT NULL,
	finished_at TEXT,
	duration_ms INTEGER NOT NULL DEFAULT 0 CHECK (duration_ms >= 0),
	error_code  TEXT    NOT NULL DEFAULT '',
	detail      TEXT    NOT NULL DEFAULT '',
	evidence    TEXT    NOT NULL DEFAULT '{}'
		CHECK (json_valid(evidence) AND json_type(evidence) = 'object'),
	PRIMARY KEY (workflow_id, position),
	CHECK (length(name) BETWEEN 1 AND 64),
	CHECK (length(started_at) >= 20 AND substr(started_at, -1) = 'Z'),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z')),
	CHECK (length(error_code) <= 64),
	CHECK (length(detail) <= 1024),
	CHECK (status IN ('pending', 'running') OR finished_at IS NOT NULL)
) STRICT;
