-- 0013_discovery_availability.sql
--
-- Issue #17 must report *why* a Docker host produced no containers, and must let the
-- Control Plane read back the discovery state of a resource. Both need storage; neither can
-- reuse what 0012 created.
--
-- Two additive changes:
--
--   * collector_status records one row per (node, collector) with the availability the Agent
--     reported. A separate table rather than a column on nodes because a node can carry
--     several collectors (#18 will add systemd), and because the value is a fresh report that
--     must not be confused with operator-editable node metadata.
--   * resources.discovery_state carries the discovery lifecycle a resource was reported with,
--     so the Control Plane reads back the same state the Agent observed. It defaults to
--     'discovered', which is exactly what a row created before this migration means: no
--     human has decided anything about it.
--
-- Nothing existing is rewritten: no column is dropped, no constraint is relaxed and no row is
-- updated beyond the additive default.

CREATE TABLE collector_status (
	node_id        TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- collector is a stable machine name such as "docker", never a localized label.
	collector      TEXT    NOT NULL,
	-- state is the reported availability. The distinct values are the point: collapsing them
	-- would store a misconfiguration as a healthy host.
	state          TEXT    NOT NULL
		CHECK (state IN ('available', 'not_installed', 'permission_denied', 'restricted',
			'unsupported_version', 'query_failed')),
	-- Identity fields are empty when the upstream was not read; an empty string means
	-- "unknown", never a fabricated version.
	server_version TEXT    NOT NULL DEFAULT '',
	api_version    TEXT    NOT NULL DEFAULT '',
	os_type        TEXT    NOT NULL DEFAULT '',
	architecture   TEXT    NOT NULL DEFAULT '',
	-- observed_at is the Agent's collection instant, which orders reports; updated_at is when
	-- this row was last written.
	observed_at    TEXT    NOT NULL,
	updated_at     TEXT    NOT NULL,
	PRIMARY KEY (node_id, collector),
	CHECK (length(collector) BETWEEN 1 AND 64),
	CHECK (length(server_version) <= 64),
	CHECK (length(api_version) <= 32),
	CHECK (length(os_type) <= 32),
	CHECK (length(architecture) <= 32),
	CHECK (length(observed_at) >= 20 AND substr(observed_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

-- The operator surface reads one node's collectors, which the primary key's leading column
-- already serves.

-- discovery_state is the lifecycle the Agent reported for this resource. It is reported data
-- and grants nothing; the authoritative human decision stays in discovery_decisions.
ALTER TABLE resources ADD COLUMN discovery_state TEXT NOT NULL DEFAULT 'discovered'
	CHECK (discovery_state IN ('discovered', 'managed', 'ignored', 'system'));
