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
--     Compose placement, the last scan and the last log activity. A newer observation replaces
--     the set, including a failed-log observation that still carries the current containers; a
--     late observation does not.
--   * watchtower_updates is the append-only correlation record. One row is one container update
--     the Watchtower log reported, with the image digest observed before and after. `audit_sequence`
--     points at the #33 audit record written in the same transaction, so the correlation can be
--     traced back to the hash chain.
--
-- Nothing existing is altered. No row changes meaning, no constraint is relaxed, and the
-- migration is additive: an older database keeps every row and receives these three tables.
--
-- The event type CHECK must also accept the eight additive Watchtower types. SQLite cannot
-- alter a CHECK in place, so the events table is rebuilt with the same columns, foreign keys,
-- bounds and indexes and every existing row is copied. This is the same additive pattern
-- migration 0021 used for `package.updates_detected`: events has no child table, so it can be
-- dropped and renamed on its own. `notifications` is handled differently below; no event type is
-- removed.

-- The notification queue stores the routed event type in a CHECK. The six new alert types must
-- be accepted. `notifications` is not like `events`: it has a child table,
-- `notification_attempts`, whose foreign key is `ON DELETE RESTRICT`. SQLite enforces RESTRICT
-- immediately and `PRAGMA defer_foreign_keys = ON` does not relax it, so a parent-only rebuild
-- would fail on any database that has ever delivered a notification. The pair is rebuilt
-- together instead, child last:
--
--   1. create `notifications_new` with the extended CHECK and copy every queue row;
--   2. create `notification_attempts_new` pointing at `notifications_new` and copy every attempt;
--   3. drop the old child, then the old parent;
--   4. rename the parent first, so SQLite rewrites the new child's FK to the final table name,
--      then rename the child;
--   5. recreate the queue indexes and the append-only attempt triggers.
--
-- Migration 0005 is already applied and is not edited. Every attempt row is preserved, and the
-- foreign key on the rebuilt `notification_attempts` still targets `notifications`.
CREATE TABLE notifications_new (
	id              TEXT NOT NULL PRIMARY KEY,
	dedup_key       TEXT NOT NULL,
	kind            TEXT NOT NULL CHECK (kind IN ('alert', 'recovery')),
	node_id         TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	resource_id     TEXT NOT NULL DEFAULT '',
	event_type      TEXT NOT NULL
		CHECK (event_type IN ('node.enrolled', 'node.retired', 'node.disabled', 'node.enabled',
			'node.unreachable', 'node.recovered', 'agent.rotation_due', 'agent.suspended',
			'agent.revoked', 'metric.anomaly.detected', 'metric.anomaly.recovered', 'task.created',
			'task.awaiting_approval', 'task.approved', 'task.claimed', 'task.cancelled',
			'task.unknown', 'task.succeeded', 'task.failed', 'approval.granted', 'approval.rejected',
			'approval.expired', 'policy.revision_changed', 'config.drift_detected',
			'config.drift_cleared', 'watchtower.update_failed', 'watchtower.update_recovered',
			'watchtower.inactive', 'watchtower.activity_resumed', 'watchtower.instance_exited',
			'watchtower.instance_recovered', 'export.requested', 'export.completed', 'export.failed',
			'backup.completed', 'backup.failed')),
	severity        TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
	event_id        TEXT NOT NULL,
	locale          TEXT NOT NULL,
	title           TEXT NOT NULL,
	message         TEXT NOT NULL,
	state           TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed', 'expired')),
	attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	next_attempt_at TEXT,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	delivered_at    TEXT,
	last_error_code TEXT NOT NULL DEFAULT '',
	last_error      TEXT NOT NULL DEFAULT '',
	terminal_reason TEXT NOT NULL DEFAULT ''
		CHECK (terminal_reason IN ('', 'permanent', 'retry_exhausted', 'ttl_expired', 'queue_full')),
	CHECK (length(dedup_key) BETWEEN 1 AND 512),
	CHECK (length(event_id) BETWEEN 1 AND 128),
	CHECK (length(locale) BETWEEN 2 AND 16),
	CHECK (length(title) BETWEEN 1 AND 256),
	CHECK (length(message) BETWEEN 1 AND 2048),
	CHECK (length(last_error_code) <= 64),
	CHECK (length(last_error) <= 512),
	CHECK (state <> 'pending' OR next_attempt_at IS NOT NULL),
	CHECK (state = 'pending' OR next_attempt_at IS NULL),
	CHECK (state <> 'delivered' OR delivered_at IS NOT NULL),
	CHECK (state <> 'delivered' OR terminal_reason = ''),
	CHECK (state NOT IN ('pending', 'delivered') OR terminal_reason = ''),
	CHECK (state IN ('pending', 'delivered') OR
		terminal_reason IN ('permanent', 'retry_exhausted', 'ttl_expired', 'queue_full')),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (next_attempt_at IS NULL OR
		(length(next_attempt_at) >= 20 AND substr(next_attempt_at, -1) = 'Z')),
	CHECK (delivered_at IS NULL OR
		(length(delivered_at) >= 20 AND substr(delivered_at, -1) = 'Z'))
) STRICT;

INSERT INTO notifications_new (
	id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id, locale, title,
	message, state, attempts, next_attempt_at, created_at, updated_at, delivered_at,
	last_error_code, last_error, terminal_reason
)
SELECT
	id, dedup_key, kind, node_id, resource_id, event_type, severity, event_id, locale, title,
	message, state, attempts, next_attempt_at, created_at, updated_at, delivered_at,
	last_error_code, last_error, terminal_reason
FROM notifications;

CREATE TABLE notification_attempts_new (
	notification_id TEXT NOT NULL
		REFERENCES notifications_new (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	attempt         INTEGER NOT NULL CHECK (attempt >= 1),
	attempted_at    TEXT NOT NULL,
	outcome         TEXT NOT NULL
		CHECK (outcome IN ('delivered', 'duplicate', 'retryable_failure', 'permanent_failure')),
	status_code     INTEGER NOT NULL DEFAULT 0 CHECK (status_code >= 0),
	error_code      TEXT NOT NULL DEFAULT '' CHECK (length(error_code) <= 64),
	latency_ms      INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
	PRIMARY KEY (notification_id, attempt),
	CHECK (length(attempted_at) >= 20 AND substr(attempted_at, -1) = 'Z')
) STRICT;

INSERT INTO notification_attempts_new (
	notification_id, attempt, attempted_at, outcome, status_code, error_code, latency_ms
)
SELECT
	notification_id, attempt, attempted_at, outcome, status_code, error_code, latency_ms
FROM notification_attempts;

DROP TABLE notification_attempts;
DROP TABLE notifications;
ALTER TABLE notifications_new RENAME TO notifications;
ALTER TABLE notification_attempts_new RENAME TO notification_attempts;

CREATE INDEX notifications_due_idx ON notifications (state, next_attempt_at);
CREATE INDEX notifications_created_idx ON notifications (created_at, id);
CREATE INDEX notifications_node_idx ON notifications (node_id, created_at);
-- Added by maintenance migration 0023; the rebuild must preserve it.
CREATE INDEX notifications_retention_idx
	ON notifications (updated_at)
	WHERE state IN ('delivered', 'failed', 'expired');
CREATE INDEX notification_attempts_time_idx ON notification_attempts (attempted_at);
CREATE INDEX notification_attempts_failure_idx
	ON notification_attempts (attempted_at)
	WHERE outcome IN ('retryable_failure', 'permanent_failure');

CREATE TRIGGER notification_attempts_no_update
BEFORE UPDATE ON notification_attempts
BEGIN
	SELECT RAISE(ABORT, 'notification_attempts is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER notification_attempts_no_delete
BEFORE DELETE ON notification_attempts
WHEN NOT EXISTS (
	SELECT 1 FROM notification_retention_segments
	 WHERE notification_id = OLD.notification_id
)
BEGIN
	SELECT RAISE(ABORT, 'notification_attempts is append-only: DELETE is not permitted without a retention segment');
END;

CREATE TABLE events_new (
	event_id        TEXT    NOT NULL PRIMARY KEY,
	batch_id        TEXT    REFERENCES event_batches (batch_id) ON DELETE SET NULL ON UPDATE RESTRICT,
	node_id         TEXT    REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	agent_id        TEXT    REFERENCES agent_identities (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	resource_id     TEXT,
	task_id         TEXT,
	type            TEXT    NOT NULL
		CHECK (type IN ('node.enrolled', 'node.retired', 'node.disabled', 'node.enabled',
			'node.unreachable', 'node.recovered', 'agent.rotation_due', 'agent.suspended',
			'agent.revoked', 'metric.anomaly.detected', 'metric.anomaly.recovered', 'task.created',
			'task.awaiting_approval', 'task.approved', 'task.claimed', 'task.cancelled',
			'task.unknown', 'task.succeeded', 'task.failed', 'approval.granted', 'approval.rejected',
			'approval.expired', 'policy.revision_changed', 'config.drift_detected',
			'config.drift_cleared', 'package.updates_detected', 'watchtower.observed',
			'watchtower.update_detected', 'watchtower.update_failed', 'watchtower.update_recovered',
			'watchtower.inactive', 'watchtower.activity_resumed', 'watchtower.instance_exited',
			'watchtower.instance_recovered', 'export.requested', 'export.completed', 'export.failed',
			'backup.completed', 'backup.failed')),
	severity        TEXT    NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
	occurred_at     TEXT    NOT NULL,
	received_at     TEXT    NOT NULL,
	source          TEXT    NOT NULL DEFAULT '',
	correlation_id  TEXT    NOT NULL DEFAULT '',
	payload         TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(payload) AND json_type(payload) = 'object'),
	CHECK (length(event_id) BETWEEN 1 AND 128),
	CHECK (source <> ''),
	CHECK (length(occurred_at) >= 20 AND substr(occurred_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

INSERT INTO events_new (
	event_id, batch_id, node_id, agent_id, resource_id, task_id, type, severity,
	occurred_at, received_at, source, correlation_id, payload
)
SELECT
	event_id, batch_id, node_id, agent_id, resource_id, task_id, type, severity,
	occurred_at, received_at, source, correlation_id, payload
FROM events;

DROP TABLE events;
ALTER TABLE events_new RENAME TO events;

CREATE INDEX events_node_time_idx ON events (node_id, occurred_at);
CREATE INDEX events_severity_time_idx ON events (severity, occurred_at);
CREATE INDEX events_time_idx ON events (occurred_at);
CREATE INDEX events_batch_idx ON events (batch_id);
CREATE INDEX events_received_idx ON events (received_at, event_id);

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
