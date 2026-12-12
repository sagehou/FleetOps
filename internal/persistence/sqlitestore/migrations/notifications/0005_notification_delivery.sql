-- Issue #15: durable event notification delivery and the Gotify adapter.
--
-- Issue #4 owns the base schema. This migration is additive: it creates the notification
-- pipeline's own tables and adds one index to the event log. No existing table changes meaning,
-- and no event row is rewritten when a notification is queued or delivered.
--
-- The pipeline reads committed events instead of being called inside the ingestion transaction.
-- That separation is what makes a notification outage unable to delay or fail an Agent report.

-- ---------------------------------------------------------------------------
-- Event observation
--
-- Exactly-once intake is keyed by event id rather than by a monotonic cursor. Events can commit
-- out of order (two overlapping write transactions), and a cursor on received_at would silently
-- skip an event that committed after a later one was observed. The marker table also records
-- events that no route selected, so they are not rescanned on every pass.
-- ---------------------------------------------------------------------------
CREATE TABLE notification_events (
	event_id    TEXT NOT NULL PRIMARY KEY,
	received_at TEXT NOT NULL,
	seen_at     TEXT NOT NULL,
	CHECK (length(event_id) BETWEEN 1 AND 128),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z'),
	CHECK (length(seen_at) >= 20 AND substr(seen_at, -1) = 'Z')
) STRICT;

CREATE INDEX notification_events_seen_idx ON notification_events (seen_at);

-- Intake scans unobserved events by receive time. The event log had no index for that ordering,
-- so migration 0005 adds one; it does not change what an event row means.
CREATE INDEX events_received_idx ON events (received_at, event_id);

-- ---------------------------------------------------------------------------
-- Alert episodes
--
-- One row per (node, alert type, resource). While state is active, a repeated event only
-- increments occurrence_count: the operator already knows about the problem. A recovery event
-- moves the row to recovered and queues the recovery notice. The next alert for the same key
-- starts a new episode by resetting the row, so the table stays bounded by live episode keys
-- rather than growing with every event.
-- ---------------------------------------------------------------------------
CREATE TABLE notification_alerts (
	dedup_key        TEXT NOT NULL PRIMARY KEY,
	node_id          TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	resource_id      TEXT NOT NULL DEFAULT '',
	event_type       TEXT NOT NULL,
	state            TEXT NOT NULL CHECK (state IN ('active', 'recovered')),
	severity         TEXT NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
	first_event_id   TEXT NOT NULL,
	last_event_id    TEXT NOT NULL,
	first_seen_at    TEXT NOT NULL,
	last_seen_at     TEXT NOT NULL,
	recovered_at     TEXT,
	occurrence_count INTEGER NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
	CHECK (length(dedup_key) BETWEEN 1 AND 512),
	CHECK (length(event_type) BETWEEN 1 AND 64),
	CHECK (length(first_event_id) BETWEEN 1 AND 128),
	CHECK (length(last_event_id) BETWEEN 1 AND 128),
	CHECK (state <> 'recovered' OR recovered_at IS NOT NULL),
	CHECK (length(first_seen_at) >= 20 AND substr(first_seen_at, -1) = 'Z'),
	CHECK (length(last_seen_at) >= 20 AND substr(last_seen_at, -1) = 'Z'),
	CHECK (recovered_at IS NULL OR
		(length(recovered_at) >= 20 AND substr(recovered_at, -1) = 'Z'))
) STRICT;

CREATE INDEX notification_alerts_state_idx ON notification_alerts (state, last_seen_at);

-- ---------------------------------------------------------------------------
-- Outbound queue
--
-- Rows are self-contained: rendered title and body are stored with the queue row so a retry after
-- the source event has been pruned still sends exactly what was reviewed. The state vocabulary is
-- pending -> delivered | failed | expired; only pending rows are ever retried.
--
-- terminal_reason is a stable machine value, not a localized message:
--   permanent        the notifier rejected the request and a retry cannot fix it
--   retry_exhausted  every bounded attempt failed
--   ttl_expired      the message stayed pending longer than the configured TTL
--   queue_full       the oldest pending row was expired to keep the queue bounded
-- ---------------------------------------------------------------------------
CREATE TABLE notifications (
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
			'config.drift_cleared', 'export.requested', 'export.completed', 'export.failed',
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

CREATE INDEX notifications_due_idx ON notifications (state, next_attempt_at);
CREATE INDEX notifications_created_idx ON notifications (created_at, id);
CREATE INDEX notifications_node_idx ON notifications (node_id, created_at);

-- ---------------------------------------------------------------------------
-- Append-only attempt ledger
--
-- The queue row states what is true now; this ledger states how it became true. It is append-only
-- for the same reason the audit chain is: a failure an operator is asked to investigate must not
-- be editable by the code that produced it. Deleting a notification is refused while attempts
-- reference it, so a retention job must archive the ledger first rather than silently erasing
-- evidence.
-- ---------------------------------------------------------------------------
CREATE TABLE notification_attempts (
	notification_id TEXT NOT NULL
		REFERENCES notifications (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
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
BEGIN
	SELECT RAISE(ABORT, 'notification_attempts is append-only: DELETE is not permitted');
END;
