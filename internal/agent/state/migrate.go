package state

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// migrations is the forward-only migration list.
//
// A migration is applied exactly once and its level is recorded in
// PRAGMA user_version, which SQLite stores in the database header. Forward-only
// matches the repository rule: production migrates forward, never back. A newer
// database is refused rather than opened, because an older binary cannot know
// which columns it is missing.
var migrations = []string{
	// Level 1: Agent identity reference, accepted configuration revision, idempotent
	// task records, pending reports/outbox and the bounded offline buffer.
	`
CREATE TABLE IF NOT EXISTS agent_identity (
    -- A single row. The primary key is a constant so a second insert fails instead
    -- of silently creating a second identity.
    singleton           INTEGER PRIMARY KEY CHECK (singleton = 1),
    agent_identity_id   TEXT    NOT NULL,
    node_id             TEXT    NOT NULL,
    key_algorithm       TEXT    NOT NULL,
    enrolled_at         TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS agent_config_revision (
    singleton                    INTEGER PRIMARY KEY CHECK (singleton = 1),
    revision                     INTEGER NOT NULL,
    etag                         TEXT    NOT NULL,
    generated_at                 TEXT,
    accepted_at                  TEXT    NOT NULL,
    heartbeat_interval_seconds   INTEGER NOT NULL,
    task_poll_interval_seconds   INTEGER NOT NULL,
    collection_interval_seconds  INTEGER NOT NULL,
    upload_interval_seconds      INTEGER NOT NULL,
    inventory_interval_seconds   INTEGER NOT NULL,
    event_interval_seconds       INTEGER NOT NULL,
    health_interval_seconds      INTEGER NOT NULL,
    jitter_fraction              REAL    NOT NULL,
    offline_retention_seconds    INTEGER NOT NULL,
    offline_buffer_max_bytes     INTEGER NOT NULL,
    max_log_lines_per_request    INTEGER NOT NULL,
    enabled_capabilities         TEXT    NOT NULL
);

-- Accepted task records. The pair (task_id, plan_fingerprint) is the idempotency
-- key: a duplicate claim returns the existing row instead of starting the work
-- twice.
CREATE TABLE IF NOT EXISTS agent_task (
    task_id             TEXT    NOT NULL,
    plan_fingerprint    TEXT    NOT NULL,
    state               TEXT    NOT NULL,
    config_revision     INTEGER NOT NULL,
    claimed_at          TEXT    NOT NULL,
    updated_at          TEXT    NOT NULL,
    result_json         TEXT,
    PRIMARY KEY (task_id)
);

-- Durable outbox for at-least-once delivery. A row is deleted only after the
-- server acknowledgement is recorded, never on submission.
CREATE TABLE IF NOT EXISTS agent_outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    kind            TEXT    NOT NULL,
    item_id         TEXT    NOT NULL,
    payload         BLOB    NOT NULL,
    payload_bytes   INTEGER NOT NULL,
    priority        INTEGER NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TEXT    NOT NULL,
    created_at      TEXT    NOT NULL,
    -- A replay of the same item must not create a second row. The unique index
    -- is the local half of deduplication; the server ack is the other half.
    UNIQUE (kind, item_id)
);

CREATE INDEX IF NOT EXISTS agent_outbox_ready
    ON agent_outbox (priority DESC, next_attempt_at);

-- Recorded acknowledgements. Keeping the acknowledgement id lets a restart avoid
-- resending an item that was already acknowledged but not yet deleted.
CREATE TABLE IF NOT EXISTS agent_ack (
    kind       TEXT    NOT NULL,
    item_id    TEXT    NOT NULL,
    acked_at   TEXT    NOT NULL,
    PRIMARY KEY (kind, item_id)
);
`,

	// Level 2: permanently rejected deliveries are retained instead of being deleted as
	// if the server had acknowledged them. A rejected row is excluded from the ready
	// queue, remains inside the bounded buffer and ages out under the same retention as
	// any other buffered item. It is never recorded in agent_ack, because no server
	// acknowledgement exists.
	`
ALTER TABLE agent_outbox ADD COLUMN rejected_at TEXT;
ALTER TABLE agent_outbox ADD COLUMN rejection_reason TEXT;
CREATE INDEX IF NOT EXISTS agent_outbox_rejected
    ON agent_outbox (rejected_at);
`,
	// Level 3 (Issue #11): the category gate carried by an accepted collection policy.
	//
	// Existing rows are backfilled with every declared category, which is exactly the
	// pre-#11 collection behaviour: an upgrade must not silently stop detailed sampling
	// before the server has sent a policy.
	`
ALTER TABLE agent_config_revision
	ADD COLUMN enabled_categories TEXT NOT NULL DEFAULT '[]';

UPDATE agent_config_revision
   SET enabled_categories = '["basic","cpu","memory","disk","network","process","docker","systemd","temperature","power"]'
 WHERE singleton = 1;
`,

	// Level 4 (Issue #9): enrollment metadata. The private key is deliberately not stored
	// here; it lives in a 0600 file so #30 can replace key storage without a DB migration.
	`
ALTER TABLE agent_identity ADD COLUMN server_url TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_identity ADD COLUMN public_key_fingerprint TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_identity ADD COLUMN machine_id_hash TEXT NOT NULL DEFAULT '';
`,

	// Level 5 (Issue #18): the systemd inventory loop's cadence.
	//
	// The contract carries no per-collector cadence, so the value is local. Existing rows are
	// backfilled with the documented 15-minute default, which is exactly what an upgraded
	// Agent would use on its first start: an upgrade must not require a config sync before the
	// loop can be scheduled.
	`
ALTER TABLE agent_config_revision
	ADD COLUMN systemd_interval_seconds INTEGER NOT NULL DEFAULT 900;
`,

	// Level 6 (Issue #17): the discovery state the Control Plane decided per Compose project.
	//
	// The Control Plane is the only writer; this table is the node's durable copy of its
	// decision, delivered in the inventory acknowledgement. It exists so a restart reports the
	// same state instead of falling back to `discovered` until the next acknowledgement, and so
	// a human confirmation of `managed` is actually observable on the node.
	`
CREATE TABLE IF NOT EXISTS agent_discovery_project (
    node_id     TEXT NOT NULL,
    project     TEXT NOT NULL,
    state       TEXT NOT NULL
        CHECK (state IN ('discovered', 'managed', 'ignored', 'system')),
    updated_at  TEXT NOT NULL,
    PRIMARY KEY (node_id, project)
);
`,

	// Level 7 (Issue #20): durable local attempt tracking.
	//
	// The Control Plane hands a running task back to the same Agent after a restart. Without a
	// local record of "this attempt already began", the new process would execute the side effect
	// a second time. The row is written before the executor is called, so the conservative case -
	// a crash between the write and the call - is reported as uncertain instead of replayed.
	//
	// Existing installations have the table from level 1 but no rows: the table was created and
	// never used before this level.
	`
ALTER TABLE agent_task ADD COLUMN attempt INTEGER NOT NULL DEFAULT 1;
ALTER TABLE agent_task ADD COLUMN lease_expires_at TEXT;
ALTER TABLE agent_task ADD COLUMN started_at TEXT;
ALTER TABLE agent_task ADD COLUMN previous_attempt INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS agent_task_state ON agent_task (state);
`,

	// Level 8 (Issue #22): configuration fingerprints and the debounced drift episodes.
	//
	// The baseline is the last confirmed configuration. A pending episode survives a restart so
	// an announced drift is not announced again and a window that had almost elapsed is not
	// reset by a process restart. The JSON payloads are bounded by the collector before they
	// reach this table; the CHECK is the storage-level guard that a malformed value cannot be
	// read back as a different shape.
	`
CREATE TABLE IF NOT EXISTS agent_drift_baseline (
    kind             TEXT    NOT NULL,
    resource_key     TEXT    NOT NULL,
    digest           TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL,
    fingerprint_json TEXT    NOT NULL
        CHECK (json_valid(fingerprint_json) AND json_type(fingerprint_json) = 'object'),
    PRIMARY KEY (kind, resource_key),
    CHECK (length(resource_key) BETWEEN 1 AND 512),
    CHECK (length(digest) BETWEEN 1 AND 128)
);

CREATE TABLE IF NOT EXISTS agent_drift_pending (
    kind         TEXT    NOT NULL,
    resource_key TEXT    NOT NULL,
    diff_digest  TEXT    NOT NULL,
    first_seen   TEXT    NOT NULL,
    last_seen    TEXT    NOT NULL,
    alerted      INTEGER NOT NULL DEFAULT 0 CHECK (alerted IN (0, 1)),
    pending_json TEXT    NOT NULL
        CHECK (json_valid(pending_json) AND json_type(pending_json) = 'object'),
    PRIMARY KEY (kind, resource_key),
    CHECK (length(resource_key) BETWEEN 1 AND 512),
    CHECK (length(diff_digest) BETWEEN 1 AND 128),
    CHECK (length(first_seen) >= 20 AND substr(first_seen, -1) = 'Z'),
    CHECK (length(last_seen) >= 20 AND substr(last_seen, -1) = 'Z')
);

CREATE TABLE IF NOT EXISTS agent_drift_kind (
    kind           TEXT NOT NULL PRIMARY KEY,
    initialized_at TEXT NOT NULL,
    CHECK (length(initialized_at) >= 20 AND substr(initialized_at, -1) = 'Z')
);
`,

	// Level 9 (Issue #32): adaptive sampling, upload backoff and the anomaly detector policy.
	//
	// Existing rows are backfilled with the documented baseline, which is exactly what an
	// upgraded Agent uses on its first start: an upgrade must not need a config sync before
	// the adaptive state machine can schedule a sample.
	`
ALTER TABLE agent_config_revision
	ADD COLUMN sampling_anomaly_seconds INTEGER NOT NULL DEFAULT 15;
ALTER TABLE agent_config_revision
	ADD COLUMN sampling_severe_seconds INTEGER NOT NULL DEFAULT 5;
ALTER TABLE agent_config_revision
	ADD COLUMN upload_anomaly_seconds INTEGER NOT NULL DEFAULT 300;
ALTER TABLE agent_config_revision
	ADD COLUMN upload_severe_initial_seconds INTEGER NOT NULL DEFAULT 60;
ALTER TABLE agent_config_revision
	ADD COLUMN critical_events_immediate INTEGER NOT NULL DEFAULT 1;
ALTER TABLE agent_config_revision
	ADD COLUMN anomaly_policy TEXT NOT NULL DEFAULT '{"Enabled":true,"WindowSamples":1440,"LearningPausedDuringAnomaly":true,"MADMultiplierWarning":3,"MADMultiplierCritical":6,"ConsecutiveConfirmationSamples":3,"RecoveryThresholdRatio":0.6}';
`,
	// Level 10 (Issue #23): durable Watchtower observation state.
	//
	// The observer must know the image digest it saw last cycle to report the before/after pair
	// of an update, and it must remember which alert and which update correlation it already
	// emitted so a restart or a re-read log line is not announced twice. The values are JSON
	// objects owned by internal/agent/watchtower; this table only stores and replaces them.
	//
	// The rows are keyed by scope and stable key rather than by container id alone: a
	// Watchtower rebuild changes the container id, while the Compose project/service key is what
	// survives it and keeps the digest history attached.
	`
CREATE TABLE IF NOT EXISTS agent_watchtower_state (
    scope      TEXT NOT NULL CHECK (scope IN ('meta', 'instance', 'container', 'alert')),
    key        TEXT NOT NULL,
    value_json TEXT NOT NULL
        CHECK (json_valid(value_json) AND json_type(value_json) = 'object'),
    updated_at TEXT NOT NULL,
    PRIMARY KEY (scope, key),
    CHECK (length(key) BETWEEN 1 AND 512)
);
`,
	// Level 11 (Issue #55): versioned Compose configuration snapshots.
	//
	// The node-local Compose files stay the authority. A row is the safe projection of one
	// capture plus the local file bodies the snapshot may restore. The two are separate columns
	// so the projection can be read and reported without ever selecting a file body, and the
	// body is retained only for a non-sensitive file. The table is immutable: SaveSnapshot is
	// an idempotent insert on the digest, and the only deletion is the history-bound prune.
	`
CREATE TABLE IF NOT EXISTS agent_compose_snapshot (
    node_id       TEXT NOT NULL,
    project       TEXT NOT NULL,
    digest        TEXT NOT NULL,
    captured_at   TEXT NOT NULL,
    complete      INTEGER NOT NULL CHECK (complete IN (0, 1)),
    snapshot_json TEXT NOT NULL
        CHECK (json_valid(snapshot_json) AND json_type(snapshot_json) = 'object'),
    content_json  TEXT NOT NULL
        CHECK (json_valid(content_json) AND json_type(content_json) = 'object'),
    PRIMARY KEY (node_id, project, digest),
    CHECK (length(project) BETWEEN 1 AND 63),
    CHECK (length(digest) BETWEEN 8 AND 128)
);

CREATE INDEX IF NOT EXISTS agent_compose_snapshot_history
    ON agent_compose_snapshot (node_id, project, captured_at DESC, digest DESC);
`,
	// Level 12 (Issue #291): durable local write-confirmation state.
	//
	// Every host write records its request before the Agent asks the Control Plane for a permit
	// and records the permit before any privileged helper call. The primary key is the same
	// fixed write identity the Control Plane binds, and the triggers stop a later write from
	// rewriting the request identity or a terminal decision.
	`
CREATE TABLE IF NOT EXISTS agent_task_write (
    task_id                     TEXT    NOT NULL,
    attempt                     INTEGER NOT NULL CHECK (attempt > 0),
    step_id                     TEXT    NOT NULL,
    sub_operation               INTEGER NOT NULL CHECK (sub_operation >= 0),
    operation                   TEXT    NOT NULL,
    parameters_hash             TEXT    NOT NULL,
    plan_fingerprint            TEXT    NOT NULL,
    plan_binding_digest         TEXT    NOT NULL,
    resource_ids_json           TEXT    NOT NULL
        CHECK (json_valid(resource_ids_json) AND json_type(resource_ids_json) = 'array'),
    state                       TEXT    NOT NULL
        CHECK (state IN ('requested', 'confirmed', 'refused')),
    confirmation_id             TEXT,
    confirmation_binding_digest TEXT,
    confirmation_expires_at     TEXT,
    confirmation_audit_id       TEXT,
    failure_reason              TEXT,
    requested_at                TEXT    NOT NULL,
    updated_at                  TEXT    NOT NULL,
    PRIMARY KEY (task_id, attempt, step_id, sub_operation),
    CHECK (length(task_id) BETWEEN 1 AND 128),
    CHECK (length(step_id) BETWEEN 1 AND 128),
    CHECK (length(operation) BETWEEN 1 AND 128),
    CHECK (length(parameters_hash) BETWEEN 1 AND 256),
    CHECK (length(plan_fingerprint) BETWEEN 1 AND 256),
    CHECK (length(plan_binding_digest) BETWEEN 1 AND 256),
    CHECK (length(requested_at) >= 20 AND substr(requested_at, -1) = 'Z'),
    CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
    CHECK (confirmation_expires_at IS NULL OR
        (length(confirmation_expires_at) >= 20 AND substr(confirmation_expires_at, -1) = 'Z')),
    CHECK ((state = 'confirmed') = (confirmation_id IS NOT NULL AND
        confirmation_binding_digest IS NOT NULL AND confirmation_expires_at IS NOT NULL AND
        confirmation_audit_id IS NOT NULL)),
    CHECK (state <> 'refused' OR failure_reason IS NOT NULL)
);

CREATE INDEX IF NOT EXISTS agent_task_write_state
    ON agent_task_write (state, updated_at);

CREATE TRIGGER IF NOT EXISTS agent_task_write_identity_immutable
BEFORE UPDATE OF task_id, attempt, step_id, sub_operation, operation, parameters_hash,
    plan_fingerprint, plan_binding_digest, resource_ids_json ON agent_task_write
BEGIN
    SELECT RAISE(ABORT, 'agent_task_write identity is immutable');
END;

CREATE TRIGGER IF NOT EXISTS agent_task_write_terminal
BEFORE UPDATE OF state ON agent_task_write
WHEN OLD.state <> 'requested'
BEGIN
    SELECT RAISE(ABORT, 'agent_task_write is terminal once confirmed or refused');
END;

CREATE TRIGGER IF NOT EXISTS agent_task_write_confirmation_immutable
BEFORE UPDATE OF confirmation_id, confirmation_binding_digest, confirmation_expires_at,
    confirmation_audit_id, failure_reason ON agent_task_write
WHEN OLD.state <> 'requested'
BEGIN
    SELECT RAISE(ABORT, 'agent_task_write decision is immutable');
END;

CREATE TRIGGER IF NOT EXISTS agent_task_write_no_delete
BEFORE DELETE ON agent_task_write
BEGIN
    SELECT RAISE(ABORT, 'agent_task_write is append-only');
END;
`,
}

// migrate applies every pending migration in one transaction per level.
func (db *DB) migrate(ctx context.Context) error {
	current, err := db.schemaVersion(ctx)
	if err != nil {
		return err
	}
	if current > len(migrations) {
		return fmt.Errorf("agent database schema version %d is newer than this build supports (%d); refusing to open it",
			current, len(migrations))
	}
	for level := current; level < len(migrations); level++ {
		// One transaction per level: a failure leaves the database at the previous
		// level instead of half-migrated.
		if err := db.applyMigration(ctx, level); err != nil {
			return err
		}
	}
	return nil
}

// applyMigration runs one migration level and records it.
func (db *DB) applyMigration(ctx context.Context, level int) error {
	tx, err := db.sql.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin migration to level %d: %w", level+1, err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, migrations[level]); err != nil {
		return fmt.Errorf("migration to level %d: %w", level+1, err)
	}
	// PRAGMA does not accept a bind parameter, so the level is rendered from an
	// int loop counter rather than a string.
	if _, err := tx.ExecContext(ctx, "PRAGMA user_version = "+strconv.Itoa(level+1)); err != nil {
		return fmt.Errorf("record migration level %d: %w", level+1, err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("commit migration to level %d: %w", level+1, err)
	}
	return nil
}

// schemaVersion reads the recorded migration level.
func (db *DB) schemaVersion(ctx context.Context) (int, error) {
	var version int
	if err := db.sql.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return 0, fmt.Errorf("read agent database schema version: %w", err)
	}
	return version, nil
}

// SchemaVersion reports the migration level the open database is at.
func (db *DB) SchemaVersion(ctx context.Context) (int, error) {
	return db.schemaVersion(ctx)
}

// errEmptyValue reports an empty required identifier.
var errEmptyValue = errors.New("empty value")

// requireNonEmpty rejects an empty identifier before it reaches SQL.
func requireNonEmpty(field, value string) error {
	if value == "" {
		return fmt.Errorf("%w: %s", errEmptyValue, field)
	}
	return nil
}

// TimeLayout is the storage format for instants: UTC RFC 3339 with a mandatory Z
// suffix, matching the contract's time rule. Storing a local offset would make
// ordering ambiguous across a timezone change.
const TimeLayout = "2006-01-02T15:04:05.000000000Z07:00"

// FormatTime renders an instant for storage as UTC.
func FormatTime(t time.Time) string {
	return t.UTC().Format(TimeLayout)
}

// ParseTime reads a stored instant.
func ParseTime(raw string) (time.Time, error) {
	parsed, err := time.Parse(TimeLayout, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse stored timestamp %q: %w", raw, err)
	}
	return parsed, nil
}
