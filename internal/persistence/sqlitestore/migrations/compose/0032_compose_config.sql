-- 0032_compose_config.sql
--
-- Issue #55 snapshots the controlled configuration of an adopted Compose project and plans a
-- controlled restore. The node-local Compose files remain the runtime authority; the Control
-- Plane stores only the safe projection the Agent reports.
--
-- Why these are projections rather than a second source of truth:
--
--   * the snapshot row is a point-in-time observation: `captured_at`, the canonical digest and
--     the normalized service fingerprints. It never carries a Compose file body, so `.env`,
--     Compose secrets, container environment values and business mount contents have no column
--     to reach;
--   * the restore plan is an immutable dry-run binding of one snapshot digest to the exact file
--     hashes and affected services, containers, volumes and networks. An approval is an audit
--     event and a fingerprint match, never an update of this row;
--   * the Agent's own database keeps the file bodies it needs for a restore. Only the safe JSON
--     document crosses the node/Control Plane boundary.
--
-- Nothing existing is altered: both tables, their indexes and their constraints are additive.

CREATE TABLE compose_snapshot (
	node_id       TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	project       TEXT    NOT NULL,
	-- digest is the canonical snapshot digest; it is also the row identity's version.
	digest        TEXT    NOT NULL,
	captured_at   TEXT    NOT NULL,
	-- complete is the Agent's assertion that every declared controlled field was read. An
	-- incomplete snapshot is stored for history but is never a restore candidate.
	complete      INTEGER NOT NULL CHECK (complete IN (0, 1)),
	-- protected records that the project contains a container on the default denylist. It is
	-- metadata for the planner, not an authorization decision on its own.
	protected     INTEGER NOT NULL DEFAULT 0 CHECK (protected IN (0, 1)),
	-- snapshot_json is the safe projection: names, hashes and #22-shaped fingerprints only.
	snapshot_json TEXT    NOT NULL
		CHECK (json_valid(snapshot_json) AND json_type(snapshot_json) = 'object'),
	PRIMARY KEY (node_id, project, digest),
	CHECK (length(project) BETWEEN 1 AND 63),
	CHECK (length(digest) BETWEEN 8 AND 128),
	CHECK (length(captured_at) >= 20 AND substr(captured_at, -1) = 'Z')
) STRICT;

-- The history query is "newest first for this node and project", under the caller's scope.
CREATE INDEX compose_snapshot_history_idx
	ON compose_snapshot (node_id, project, captured_at DESC, digest DESC);
CREATE INDEX compose_snapshot_scope_idx ON compose_snapshot (node_id, captured_at DESC);

CREATE TABLE compose_restore_plan (
	-- plan_id and fingerprint are the same canonical digest. The table makes that binding a
	-- schema rule rather than a service convention.
	plan_id         TEXT    NOT NULL PRIMARY KEY,
	node_id         TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	project         TEXT    NOT NULL,
	snapshot_digest TEXT    NOT NULL,
	fingerprint     TEXT    NOT NULL,
	created_at      TEXT    NOT NULL,
	plan_json       TEXT    NOT NULL
		CHECK (json_valid(plan_json) AND json_type(plan_json) = 'object'),
	CHECK (length(plan_id) BETWEEN 8 AND 128),
	CHECK (length(fingerprint) BETWEEN 8 AND 128),
	CHECK (plan_id = fingerprint),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;

CREATE INDEX compose_restore_plan_node_idx
	ON compose_restore_plan (node_id, created_at DESC);

-- A plan is immutable. The feature never updates it, and an approval is appended to the audit
-- chain rather than written here. The trigger is the storage-level guard for that rule.
CREATE TRIGGER compose_restore_plan_no_update
BEFORE UPDATE ON compose_restore_plan
BEGIN
	SELECT RAISE (ABORT, 'compose restore plans are immutable');
END;
