-- Issue #23: read-only Watchtower observation and update-event correlation.
--
-- The Agent observes the Watchtower instance it already runs; FleetOps never pulls an image,
-- recreates a container or changes Watchtower's configuration. The tables below are the Control
-- Plane's read projection of the events the Agent reports:
--
--   * watchtower_status is one row per node, carrying the collector availability as the Agent
--     observed it. The detail is a stable machine reason, never log text. It is separate from
--     collector_status because the latter is the generic per-collector vocabulary and has no
--     detail column; the state still travels in the inventory collector entry so the existing
--     /nodes/{id}/collectors read shows the same value.
--   * watchtower_instances is the current instance inventory: version, running state, health,
--     Compose placement, the last scan and the last log activity. An unavailable observation
--     does not delete rows; only a newer `available` observation can replace the set.
--   * watchtower_updates is the append-only correlation record. One row is one container update
--     the Watchtower log reported, with the image digest observed before and after. `audit_sequence`
--     points at the #33 audit record written in the same transaction, so the correlation can be
--     traced back to the hash chain.
--
-- Nothing existing is altered. No row changes meaning, no constraint is relaxed, and the
-- migration is additive: an older database keeps every table and receives these three.

CREATE TABLE watchtower_status (
	node_id        TEXT    NOT NULL PRIMARY KEY
		REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- The same six states the collector vocabulary declares. Only `available` permits the
	-- conclusion that there is no Watchtower or no update: every other value means the
	-- observation itself is unknown.
	state          TEXT    NOT NULL
		CHECK (state IN ('available', 'not_installed', 'permission_denied', 'restricted',
			'unsupported_version', 'query_failed')),
	-- A stable machine reason such as watchtower_absent or log_format_unknown. Never raw log
	-- text and never a localized label.
	detail         TEXT    NOT NULL DEFAULT '',
	observed_at    TEXT    NOT NULL,
	received_at    TEXT    NOT NULL,
	instance_count INTEGER NOT NULL DEFAULT 0 CHECK (instance_count >= 0),
	CHECK (length(detail) <= 64),
	CHECK (length(observed_at) >= 20 AND substr(observed_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE TABLE watchtower_instances (
	node_id                TEXT    NOT NULL
		REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	container_id           TEXT    NOT NULL,
	name                   TEXT    NOT NULL DEFAULT '',
	image                  TEXT    NOT NULL DEFAULT '',
	version                TEXT    NOT NULL DEFAULT '',
	version_known          INTEGER NOT NULL DEFAULT 0 CHECK (version_known IN (0, 1)),
	status                 TEXT    NOT NULL DEFAULT '',
	health                 TEXT    NOT NULL DEFAULT '',
	compose_project        TEXT    NOT NULL DEFAULT '',
	compose_service        TEXT    NOT NULL DEFAULT '',
	log_format             TEXT    NOT NULL DEFAULT '',
	state                  TEXT    NOT NULL
		CHECK (state IN ('available', 'not_installed', 'permission_denied', 'restricted',
			'unsupported_version', 'query_failed')),
	detail                 TEXT    NOT NULL DEFAULT '',
	last_activity_at       TEXT,
	last_scan_at           TEXT,
	observed_at            TEXT    NOT NULL,
	received_at            TEXT    NOT NULL,
	PRIMARY KEY (node_id, container_id),
	CHECK (length(container_id) BETWEEN 1 AND 128),
	CHECK (length(name) <= 256),
	CHECK (length(image) <= 512),
	CHECK (length(version) <= 64),
	CHECK (length(status) <= 64),
	CHECK (length(health) <= 64),
	CHECK (length(compose_project) <= 128),
	CHECK (length(compose_service) <= 128),
	CHECK (length(log_format) <= 32),
	CHECK (length(detail) <= 64),
	CHECK (last_activity_at IS NULL OR
		(length(last_activity_at) >= 20 AND substr(last_activity_at, -1) = 'Z')),
	CHECK (last_scan_at IS NULL OR
		(length(last_scan_at) >= 20 AND substr(last_scan_at, -1) = 'Z')),
	CHECK (length(observed_at) >= 20 AND substr(observed_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE INDEX watchtower_instances_node_idx ON watchtower_instances (node_id, name);

CREATE TABLE watchtower_updates (
	node_id                        TEXT    NOT NULL
		REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- update_id is the deterministic UUID the Agent derived from the scan and the container.
	-- It is the idempotency key: replaying the same event cannot create a second row.
	update_id                      TEXT    NOT NULL,
	watchtower_container_id        TEXT    NOT NULL DEFAULT '',
	watchtower_name                TEXT    NOT NULL DEFAULT '',
	container_key                  TEXT    NOT NULL DEFAULT '',
	container_resource_id          TEXT    NOT NULL DEFAULT '',
	previous_container_resource_id TEXT    NOT NULL DEFAULT '',
	container_name                 TEXT    NOT NULL DEFAULT '',
	compose_project                TEXT    NOT NULL DEFAULT '',
	compose_service                TEXT    NOT NULL DEFAULT '',
	image                          TEXT    NOT NULL DEFAULT '',
	-- Digests are empty when the node could not observe them. Empty means unknown, never "no
	-- change": the pair is the evidence an operator reads.
	previous_digest                TEXT    NOT NULL DEFAULT '',
	image_digest                   TEXT    NOT NULL DEFAULT '',
	outcome                        TEXT    NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
	-- A stable machine reason such as unhealthy_after_update or container_not_running.
	reason                         TEXT    NOT NULL DEFAULT '',
	scan_at                        TEXT    NOT NULL,
	observed_at                    TEXT    NOT NULL,
	received_at                    TEXT    NOT NULL,
	event_id                       TEXT    NOT NULL,
	-- The #33 audit sequence written in the same transaction. Zero only if a future audit
	-- integration is disabled; the current projection always writes one.
	audit_sequence                 INTEGER NOT NULL DEFAULT 0 CHECK (audit_sequence >= 0),
	PRIMARY KEY (node_id, update_id),
	CHECK (length(update_id) BETWEEN 1 AND 64),
	CHECK (length(watchtower_container_id) <= 128),
	CHECK (length(watchtower_name) <= 256),
	CHECK (length(container_key) <= 512),
	CHECK (length(container_resource_id) <= 128),
	CHECK (length(previous_container_resource_id) <= 128),
	CHECK (length(container_name) <= 256),
	CHECK (length(compose_project) <= 128),
	CHECK (length(compose_service) <= 128),
	CHECK (length(image) <= 512),
	CHECK (length(previous_digest) <= 256),
	CHECK (length(image_digest) <= 256),
	CHECK (length(reason) <= 64),
	CHECK (length(scan_at) >= 20 AND substr(scan_at, -1) = 'Z'),
	CHECK (length(observed_at) >= 20 AND substr(observed_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z'),
	CHECK (length(event_id) BETWEEN 1 AND 64)
) STRICT;

-- The operator read is "updates on this node, newest first", so the index matches that shape.
CREATE INDEX watchtower_updates_node_scan_idx ON watchtower_updates (node_id, scan_at DESC);

-- A correlation row is evidence. It is inserted once and never rewritten, so a later event
-- cannot silently change the old/new digest pair an operator already acted on. The audit
-- sequence is part of the insert, not a later update, for the same reason.
CREATE TRIGGER watchtower_updates_no_update
BEFORE UPDATE ON watchtower_updates
BEGIN
	SELECT RAISE(ABORT, 'watchtower_updates is append-only: UPDATE is not permitted');
END;
