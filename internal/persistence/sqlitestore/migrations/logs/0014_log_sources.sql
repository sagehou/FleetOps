-- 0014_log_sources.sql
--
-- Issue #19 owns bounded log access. A Docker container and a journal unit have an observed
-- identity and are addressed directly; a log file has none, so this table is the explicit,
-- auditable allowlist of paths an operator registered for a node.
--
-- The table stores configuration, never content. An excerpt is an interactive read with a
-- line, byte, time-window and lease bound; keeping it here would turn a bounded read into an
-- unbounded retention surface. No column can hold a log message.
--
-- The table is additive and references only the existing nodes table, so it is safe to apply
-- to a populated database.

CREATE TABLE log_sources (
	id           TEXT    NOT NULL PRIMARY KEY,
	node_id      TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- Only file sources are registered. The check is narrowed to the one kind this table
	-- stores; a later kind needs its own migration and its own access pattern.
	kind         TEXT    NOT NULL CHECK (kind = 'file'),
	-- target is a path relative to the Agent's configured log root. It is not absolute and
	-- must be clean: the service validates the shape and the Agent re-checks containment.
	target       TEXT    NOT NULL,
	display_name TEXT    NOT NULL DEFAULT '',
	-- created_by is the human principal that registered the path. A deleted account keeps its
	-- identifier here so the audit trail remains attributable.
	created_by   TEXT    NOT NULL,
	created_at   TEXT    NOT NULL,
	PRIMARY KEY (id),
	UNIQUE (node_id, kind, target),
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(target) BETWEEN 1 AND 512),
	CHECK (target NOT LIKE '/%'),
	CHECK (length(display_name) <= 128),
	CHECK (length(created_by) BETWEEN 1 AND 256),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;

-- The listing query is per node, so the unique constraint's leading column is already the
-- right access path. A target lookup exists for idempotent creation and is covered by the
-- same unique index.
CREATE INDEX log_sources_node_idx ON log_sources (node_id, display_name, id);
