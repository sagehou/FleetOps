-- 0012_discovery_lifecycle.sql
--
-- Issue #17 owns Docker and Compose discovery. The Agent reports what it observed; a human
-- decides what a discovered Compose project *is*. This migration stores that decision.
--
-- Why a separate table rather than a column on `resources`:
--
--   * `resources` holds observed facts with an observation timestamp, and ingestion may
--     overwrite a row from a late snapshot. A human decision must never be overwritten by a
--     newer observation, so it cannot share that row's replace-on-conflict path.
--   * The decision is per project and per node, while a resource row is per identity. Keeping
--     them apart means a container rebuild cannot lose the project's adoption state.
--
-- The table is additive: it adds no column to an existing table, changes no existing
-- constraint and is safe to apply to a populated database.

CREATE TABLE discovery_decisions (
	node_id       TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- project_name is the Compose project label value, not a display name. It is part of the
	-- identity together with the node, because Compose project names are only unique per host.
	project_name  TEXT    NOT NULL,
	-- state is the discovery lifecycle. `discovered` is the implicit default and is stored
	-- explicitly only when a project is reopened, so the absence of a row means discovered.
	state         TEXT    NOT NULL
		CHECK (state IN ('discovered', 'managed', 'ignored', 'system')),
	-- decided_by is the human principal that made the decision. An Agent cannot write here; the
	-- service refuses a non-user principal, so this column records who to ask about a change.
	decided_by    TEXT    NOT NULL,
	-- decided_at is when the decision was recorded, in the contract's nanosecond UTC layout.
	decided_at    TEXT    NOT NULL,
	updated_at    TEXT    NOT NULL,
	PRIMARY KEY (node_id, project_name),
	CHECK (length(project_name) BETWEEN 1 AND 128),
	CHECK (length(decided_by) BETWEEN 1 AND 256),
	CHECK (length(decided_at) >= 20 AND substr(decided_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

-- The operator surface lists decisions for one node, so the primary key's leading column is
-- already the right index for that query. A state-first index supports "show me every managed
-- project" without a full scan.
CREATE INDEX discovery_decisions_state_idx ON discovery_decisions (state, node_id);
