-- 0018_package_update_state.sql
--
-- Issue #24 detects available Linux package upgrades on the Agent and reports the snapshot as a
-- `package.updates_detected` event. This branch uses 0018 so its own history is contiguous while
-- the 0018/0019 migrations owned by #22/#40 are still in flight; the merge owner renumbers this
-- file to 0020 when those land. This migration does two additive things:
--
--   1. rebuilds the `events` table so its declared type CHECK accepts the new additive event
--      type. SQLite cannot alter a CHECK constraint in place, so the table is recreated with the
--      same columns, foreign keys, bounds and indexes, and the existing rows are copied. No row
--      changes meaning and no existing event type is removed.
--   2. adds the Control Plane's read-optimised current-state projection of that event stream.
--
-- Why a projection rather than querying events:
--
--   * plan generation needs the current update list in one indexed lookup, not a replay of JSON
--     history that may have been retained or pruned;
--   * a replayed event cannot create a second state row;
--   * the events table stays the append-only history and is never rewritten by this feature.
--
-- The projection row is written in the same transaction as the accepted event. A non-available
-- row stores zero updates: "could not ask" is not "there are none", and the state column carries
-- that distinction.

-- ---------------------------------------------------------------------------
-- 1. The additive event type.
-- ---------------------------------------------------------------------------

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
			'config.drift_cleared', 'package.updates_detected', 'export.requested',
			'export.completed', 'export.failed', 'backup.completed', 'backup.failed')),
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

-- ---------------------------------------------------------------------------
-- 2. The current package-update projection.
-- ---------------------------------------------------------------------------

CREATE TABLE package_update_state (
    node_id                  TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
    -- manager is a stable machine value: apt, dnf or unsupported.
    manager                  TEXT    NOT NULL CHECK (manager IN ('apt', 'dnf', 'unsupported')),
    distribution_id          TEXT    NOT NULL DEFAULT '',
    distribution_version     TEXT    NOT NULL DEFAULT '',
    supported                INTEGER NOT NULL CHECK (supported IN (0, 1)),
    -- state mirrors the four host conditions plus failed; it is never derived from a count.
    state                    TEXT    NOT NULL
        CHECK (state IN ('available', 'unavailable', 'restricted', 'permission_denied', 'failed')),
    detail                   TEXT    NOT NULL,
    collected_at             TEXT    NOT NULL,
    reboot_required          INTEGER NOT NULL CHECK (reboot_required IN (0, 1)),
    reboot_required_source   TEXT    NOT NULL DEFAULT '',
    disk_known               INTEGER NOT NULL CHECK (disk_known IN (0, 1)),
    disk_path                TEXT    NOT NULL DEFAULT '',
    disk_free_bytes          INTEGER NOT NULL DEFAULT 0 CHECK (disk_free_bytes >= 0),
    disk_total_bytes         INTEGER NOT NULL DEFAULT 0 CHECK (disk_total_bytes >= 0),
    update_count             INTEGER NOT NULL DEFAULT 0 CHECK (update_count >= 0),
    security_count           INTEGER NOT NULL DEFAULT 0 CHECK (security_count >= 0),
    truncated                INTEGER NOT NULL CHECK (truncated IN (0, 1)),
    -- payload is the validated versioned event payload. It carries package names, versions and
    -- repository ids only; the Agent never puts credentials or arbitrary command output in it.
    payload                  TEXT    NOT NULL
        CHECK (json_valid(payload) AND json_type(payload) = 'object'),
    received_at              TEXT    NOT NULL,
    PRIMARY KEY (node_id),
    CHECK (length(distribution_id) <= 64),
    CHECK (length(distribution_version) <= 64),
    CHECK (length(detail) BETWEEN 1 AND 64),
    CHECK (length(reboot_required_source) <= 64),
    CHECK (length(disk_path) <= 1024),
    CHECK (disk_known = 1 OR (disk_free_bytes = 0 AND disk_total_bytes = 0)),
    CHECK (disk_total_bytes = 0 OR disk_free_bytes <= disk_total_bytes),
    CHECK (length(collected_at) >= 20 AND substr(collected_at, -1) = 'Z'),
    CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

-- The operator read is "the current package state for this node"; the state and detail are
-- carried for filtering without decoding the payload.
CREATE INDEX package_update_state_state_idx ON package_update_state (state, node_id);
