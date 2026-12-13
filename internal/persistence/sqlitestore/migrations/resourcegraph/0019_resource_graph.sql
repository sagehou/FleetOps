-- 0019_resource_graph.sql
--
-- Issue #40 owns stable Resource Graph storage: typed directed relationships with provenance,
-- same-priority conflict candidates and resource tombstones. Issue #17 already stores the
-- resources an Agent observed and the human decision about a Compose project; this migration
-- adds the graph edges and the evidence needed to age or adjudicate them without deleting
-- history.
--
-- Three additive tables are created. No existing table is altered, no row is rewritten and no
-- constraint is relaxed:
--
--   * resource_relationships holds the effective edge. Its primary key is the typed direction
--     (from, to, type), so a replayed observation is the same row rather than a duplicate.
--   * resource_relationship_conflicts keeps a same-priority challenger beside the retained
--     effective edge until an administrator confirms or rejects it. It is separate from the
--     edge because the effective value must not change before that decision.
--   * resource_tombstones records why a stable identity left the active graph. The resources
--     row is never deleted and the old identity is never redirected to a replacement.

CREATE TABLE resource_relationships (
	from_resource_id  TEXT NOT NULL
		REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	to_resource_id    TEXT NOT NULL
		REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	relationship_type TEXT NOT NULL
		CHECK (relationship_type IN ('contains', 'runs_on', 'depends_on', 'mounts',
			'exposes', 'managed_by')),
	-- Source precedence is enforced by the service/repository (admin > operation executor >
	-- agent discovery); the CHECK only keeps an undeclared source out of the database.
	source            TEXT NOT NULL
		CHECK (source IN ('admin', 'operation_executor', 'agent_discovery')),
	visibility        TEXT NOT NULL DEFAULT 'unverified'
		CHECK (visibility IN ('active', 'unverified', 'stale', 'removed')),
	confidence        REAL NOT NULL DEFAULT 0 CHECK (confidence >= 0 AND confidence <= 1),
	-- observed_at is the source-time provenance of the current value. last_seen_at is the
	-- Control Plane instant of the last accepted report and is the aging baseline, so an Agent
	-- cannot extend an edge by claiming a future clock.
	observed_at       TEXT NOT NULL,
	last_seen_at      TEXT NOT NULL,
	confirmed_at      TEXT,
	confirmed_by      TEXT NOT NULL DEFAULT '',
	revision          INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
	miss_count        INTEGER NOT NULL DEFAULT 0 CHECK (miss_count >= 0),
	updated_at        TEXT NOT NULL,
	PRIMARY KEY (from_resource_id, to_resource_id, relationship_type),
	CHECK (from_resource_id <> to_resource_id),
	CHECK (length(from_resource_id) BETWEEN 1 AND 256),
	CHECK (length(to_resource_id) BETWEEN 1 AND 256),
	CHECK (length(confirmed_by) <= 256),
	CHECK ((confirmed_at IS NULL AND confirmed_by = '')
		OR (confirmed_at IS NOT NULL AND confirmed_by <> '')),
	CHECK (length(observed_at) >= 20 AND substr(observed_at, -1) = 'Z'),
	CHECK (length(last_seen_at) >= 20 AND substr(last_seen_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (confirmed_at IS NULL
		OR (length(confirmed_at) >= 20 AND substr(confirmed_at, -1) = 'Z'))
) STRICT;

-- Reverse traversal is a first-class graph operation (#41 impact analysis), so the target side
-- needs its own index. The primary key already serves forward traversal.
CREATE INDEX resource_relationships_to_idx
	ON resource_relationships (to_resource_id, relationship_type, from_resource_id);
CREATE INDEX resource_relationships_source_idx
	ON resource_relationships (source, visibility);

-- A functional relationship (runs_on, managed_by) has at most one effective target from a given
-- source object. Removed rows are history and do not participate. The repository marks a
-- superseded target removed before it writes a higher-priority replacement, so the constraint
-- is a backstop against two effective answers rather than the reconciliation itself.
CREATE UNIQUE INDEX resource_relationships_functional_idx
	ON resource_relationships (from_resource_id, relationship_type)
	WHERE (relationship_type = 'runs_on' OR relationship_type = 'managed_by')
	AND visibility <> 'removed';

CREATE TABLE resource_relationship_conflicts (
	id                       TEXT NOT NULL PRIMARY KEY,
	from_resource_id         TEXT NOT NULL
		REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	candidate_to_resource_id TEXT NOT NULL
		REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	current_to_resource_id   TEXT NOT NULL
		REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	relationship_type        TEXT NOT NULL
		CHECK (relationship_type IN ('contains', 'runs_on', 'depends_on', 'mounts',
			'exposes', 'managed_by')),
	candidate_source         TEXT NOT NULL
		CHECK (candidate_source IN ('admin', 'operation_executor', 'agent_discovery')),
	candidate_visibility     TEXT NOT NULL
		CHECK (candidate_visibility IN ('active', 'unverified', 'stale', 'removed')),
	candidate_observed_at    TEXT NOT NULL,
	current_source           TEXT NOT NULL
		CHECK (current_source IN ('admin', 'operation_executor', 'agent_discovery')),
	current_observed_at      TEXT NOT NULL,
	state                    TEXT NOT NULL DEFAULT 'open'
		CHECK (state IN ('open', 'confirmed', 'rejected', 'superseded')),
	detected_at              TEXT NOT NULL,
	resolved_by              TEXT NOT NULL DEFAULT '',
	resolved_at              TEXT,
	audit_event_id           TEXT NOT NULL DEFAULT '',
	CHECK (from_resource_id <> candidate_to_resource_id),
	CHECK (from_resource_id <> current_to_resource_id),
	CHECK (candidate_to_resource_id <> current_to_resource_id),
	CHECK ((state = 'open' AND resolved_at IS NULL AND resolved_by = '')
		OR (state <> 'open' AND resolved_at IS NOT NULL AND resolved_by <> '')),
	CHECK (length(candidate_observed_at) >= 20 AND substr(candidate_observed_at, -1) = 'Z'),
	CHECK (length(current_observed_at) >= 20 AND substr(current_observed_at, -1) = 'Z'),
	CHECK (length(detected_at) >= 20 AND substr(detected_at, -1) = 'Z'),
	CHECK (resolved_at IS NULL
		OR (length(resolved_at) >= 20 AND substr(resolved_at, -1) = 'Z')),
	CHECK (length(audit_event_id) <= 36)
) STRICT;

-- One open candidate per proposed target. A repeated challenge refreshes that candidate instead
-- of growing an unbounded queue, and two different challengers are two separate candidates.
CREATE UNIQUE INDEX resource_relationship_conflicts_open_idx
	ON resource_relationship_conflicts (from_resource_id, relationship_type,
		candidate_to_resource_id)
	WHERE state = 'open';
CREATE INDEX resource_relationship_conflicts_state_idx
	ON resource_relationship_conflicts (state, detected_at);

CREATE TABLE resource_tombstones (
	resource_id   TEXT NOT NULL PRIMARY KEY
		REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	state         TEXT NOT NULL CHECK (state IN ('removed', 'archived', 'terminated')),
	reason        TEXT NOT NULL,
	tombstoned_at TEXT NOT NULL,
	CHECK (length(reason) BETWEEN 1 AND 128),
	CHECK (length(tombstoned_at) >= 20 AND substr(tombstoned_at, -1) = 'Z')
) STRICT;

CREATE INDEX resource_tombstones_state_idx
	ON resource_tombstones (state, tombstoned_at);

-- Every material change writes the previous effective value here before the row is updated.
-- The effective row therefore answers "what is true now" while this append-only table answers
-- "how did it get there", including the removed state that a later explicit correction restores.
-- The row is identified by the typed direction plus the revision it replaced.
CREATE TABLE resource_relationship_history (
	from_resource_id  TEXT NOT NULL,
	to_resource_id    TEXT NOT NULL,
	relationship_type TEXT NOT NULL,
	revision          INTEGER NOT NULL,
	source            TEXT NOT NULL,
	visibility        TEXT NOT NULL,
	confidence        REAL NOT NULL,
	observed_at       TEXT NOT NULL,
	last_seen_at      TEXT NOT NULL,
	confirmed_at      TEXT,
	confirmed_by      TEXT NOT NULL DEFAULT '',
	miss_count        INTEGER NOT NULL DEFAULT 0,
	reason            TEXT NOT NULL,
	recorded_at       TEXT NOT NULL,
	PRIMARY KEY (from_resource_id, to_resource_id, relationship_type, revision),
	CHECK (from_resource_id <> to_resource_id),
	CHECK (revision >= 1),
	CHECK (source IN ('admin', 'operation_executor', 'agent_discovery')),
	CHECK (visibility IN ('active', 'unverified', 'stale', 'removed')),
	CHECK (confidence >= 0 AND confidence <= 1),
	CHECK (length(observed_at) >= 20 AND substr(observed_at, -1) = 'Z'),
	CHECK (length(last_seen_at) >= 20 AND substr(last_seen_at, -1) = 'Z'),
	CHECK (length(recorded_at) >= 20 AND substr(recorded_at, -1) = 'Z'),
	CHECK (confirmed_at IS NULL
		OR (length(confirmed_at) >= 20 AND substr(confirmed_at, -1) = 'Z'))
) STRICT;

CREATE INDEX resource_relationship_history_time_idx
	ON resource_relationship_history (recorded_at);
