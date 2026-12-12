-- 0001_base_schema.sql
--
-- FleetOps Control Plane base schema (Issue #4).
--
-- Conventions that hold for every table in this file and in every later migration:
--
--   * Identifiers are UUID text in their canonical lowercase hyphenated form. SQLite has no UUID
--     type, so a TEXT column plus a length CHECK is the portable equivalent; the domain types are
--     string aliases and there is no binary ID that could silently lose a byte.
--   * Every instant is UTC RFC 3339 with a 'Z' suffix, stored as TEXT. A local offset is rejected
--     by the CHECK constraints so a buggy writer cannot introduce a second time convention. The
--     format is fixed-width, so lexical ordering is chronological ordering and index ranges work.
--   * Every enum column is TEXT with a CHECK against the values declared in
--     internal/domain/contract/vocabulary.gen.go. The database refuses an undeclared value, which
--     is what makes "a corrupted row surfaces as an error" true at the storage boundary rather
--     than only in the Go mapper.
--   * JSON is stored as TEXT containing a JSON object or array, never as a blob. Queries use
--     json_extract; no query depends on key order.
--   * Booleans are INTEGER 0/1 with a CHECK. SQLite has no boolean type, and a NULL must not be
--     able to stand for "false".
--   * Tables are STRICT so a TEXT value cannot silently land in an INTEGER column.
--   * No PostgreSQL-specific SQL: no SERIAL, no JSONB, no arrays, no RETURNING-dependent logic.
--
-- Ownership: this file is owned by Issue #4. Feature Issues append later numbered migrations in
-- their own directory and must never edit this one.

-- ---------------------------------------------------------------------------
-- Identity directory
--
-- Issue #8 owns authentication (credentials, MFA, sessions, OIDC bindings). Issue #4 owns only
-- the account row those subsystems attach to, so the columns here are deliberately minimal: an
-- internal user id, the login name, the display name and lifecycle state. Storing a credential
-- in this table would let a preference update path reach it; keeping it in 0008's tables keeps
-- that impossible by construction.
-- ---------------------------------------------------------------------------
CREATE TABLE users (
	id            TEXT    NOT NULL PRIMARY KEY,
	username      TEXT    NOT NULL,
	display_name  TEXT    NOT NULL DEFAULT '',
	email         TEXT,
	-- Account lifecycle. Only 'active' accounts may authenticate; the rest are kept so audit
	-- and ownership references survive deactivation.
	status        TEXT    NOT NULL DEFAULT 'active'
		CHECK (status IN ('active', 'disabled', 'deleted')),
	created_at    TEXT    NOT NULL,
	updated_at    TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (username <> ''),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

-- Login names are compared case-insensitively: a user typing 'Sage' must not miss 'sage'.
CREATE UNIQUE INDEX users_username_unique ON users (lower(username));
CREATE INDEX users_status_idx ON users (status) WHERE status <> 'active';

-- ---------------------------------------------------------------------------
-- Node groups
-- ---------------------------------------------------------------------------
CREATE TABLE node_groups (
	id               TEXT    NOT NULL PRIMARY KEY,
	name             TEXT    NOT NULL,
	description      TEXT    NOT NULL DEFAULT '',
	parent_group_id  TEXT    REFERENCES node_groups (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	status           TEXT    NOT NULL
		CHECK (status IN ('active', 'archived')),
	created_at       TEXT    NOT NULL,
	updated_at       TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (name <> ''),
	-- A group is its own parent only if someone made a mistake; the recursive cycle is caught by
	-- the repository, this catches the degenerate self-reference cheaply.
	CHECK (parent_group_id IS NULL OR parent_group_id <> id),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX node_groups_parent_idx ON node_groups (parent_group_id);
CREATE INDEX node_groups_status_idx ON node_groups (status);

-- ---------------------------------------------------------------------------
-- Nodes
--
-- reported_* columns hold untrusted Agent input (hostname, platform string). They are display
-- data only: nothing in authorization or lifecycle reads them.
-- ---------------------------------------------------------------------------
CREATE TABLE nodes (
	id                TEXT    NOT NULL PRIMARY KEY,
	display_name      TEXT    NOT NULL,
	hostname          TEXT    NOT NULL DEFAULT '',
	node_group_id     TEXT    REFERENCES node_groups (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	status            TEXT    NOT NULL
		CHECK (status IN ('pending', 'active', 'degraded', 'unreachable', 'disabled', 'retired')),
	agent_registered  INTEGER NOT NULL DEFAULT 0 CHECK (agent_registered IN (0, 1)),
	tags              TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(tags) AND json_type(tags) = 'array'),
	platform_os          TEXT NOT NULL DEFAULT '',
	platform_os_version  TEXT NOT NULL DEFAULT '',
	platform_kernel      TEXT NOT NULL DEFAULT '',
	platform_arch        TEXT NOT NULL DEFAULT '',
	platform_machine_id_hash TEXT NOT NULL DEFAULT '',
	clock_synchronized   INTEGER NOT NULL DEFAULT 0 CHECK (clock_synchronized IN (0, 1)),
	clock_offset_seconds REAL    NOT NULL DEFAULT 0,
	clock_confidence     TEXT    NOT NULL DEFAULT '',
	created_at        TEXT    NOT NULL,
	updated_at        TEXT    NOT NULL,
	retired_at        TEXT,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (display_name <> ''),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	-- retired_at is present exactly when the node is retired. A tombstone without a time is
	-- unusable in evidence, and a time on a live node is a lie.
	CHECK ((status = 'retired') = (retired_at IS NOT NULL)),
	CHECK (retired_at IS NULL OR (length(retired_at) >= 20 AND substr(retired_at, -1) = 'Z'))
) STRICT;

CREATE INDEX nodes_group_idx ON nodes (node_group_id);
CREATE INDEX nodes_status_idx ON nodes (status);
CREATE INDEX nodes_updated_idx ON nodes (updated_at);

-- ---------------------------------------------------------------------------
-- Agent identities and capabilities
--
-- Only public key material and a non-secret fingerprint are stored. Private keys never leave the
-- Agent, so this schema has no column that could hold one.
-- ---------------------------------------------------------------------------
CREATE TABLE agent_identities (
	id                     TEXT    NOT NULL PRIMARY KEY,
	node_id                TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	display_name           TEXT    NOT NULL DEFAULT '',
	status                 TEXT    NOT NULL
		CHECK (status IN ('pending_enrollment', 'active', 'rotation_required', 'suspended', 'revoked')),
	key_algorithm          TEXT    NOT NULL
		CHECK (key_algorithm IN ('ml-dsa-65')),
	public_key_fingerprint TEXT    NOT NULL,
	key_created_at         TEXT    NOT NULL,
	rotation_due_at        TEXT,
	agent_version          TEXT    NOT NULL DEFAULT '',
	last_seen_at           TEXT,
	revoked_at             TEXT,
	revocation_reason      TEXT    NOT NULL DEFAULT '',
	-- The owning human whose permission ceiling always applies to this Agent. An Agent can never
	-- exceed it, so the binding is stored, not inferred.
	owning_user_id         TEXT    NOT NULL REFERENCES users (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	created_at             TEXT    NOT NULL,
	updated_at             TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (public_key_fingerprint <> ''),
	CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX agent_identities_node_idx ON agent_identities (node_id);
CREATE INDEX agent_identities_status_idx ON agent_identities (status);
CREATE INDEX agent_identities_owner_idx ON agent_identities (owning_user_id);

-- Grantable capabilities, one row per capability family. Scope and constraints are JSON because
-- their shape is a typed nested structure in the contract, not a set of columns.
CREATE TABLE agent_capabilities (
	agent_id     TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	kind         TEXT    NOT NULL
		CHECK (kind IN ('inventory', 'metrics', 'events', 'docker_discovery', 'docker_lifecycle',
			'compose_discovery', 'systemd_discovery', 'systemd_lifecycle', 'package_discovery',
			'package_upgrade', 'log_query', 'log_stream', 'config_snapshot', 'backup_orchestration')),
	status       TEXT    NOT NULL DEFAULT 'granted'
		CHECK (status IN ('granted', 'suspended', 'revoked')),
	scopes       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(scopes) AND json_type(scopes) = 'array'),
	constraints  TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(constraints) AND json_type(constraints) = 'object'),
	granted_at   TEXT    NOT NULL,
	updated_at   TEXT    NOT NULL,
	PRIMARY KEY (agent_id, kind),
	CHECK (length(granted_at) >= 20 AND substr(granted_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX agent_capabilities_kind_idx ON agent_capabilities (kind, status);

-- ---------------------------------------------------------------------------
-- One-time enrollment
--
-- The bootstrap token is stored only as a SHA-256 hash. The plaintext exists in the creation
-- response and nowhere else, so a database leak cannot replay an enrollment.
-- ---------------------------------------------------------------------------
CREATE TABLE enrollments (
	id                    TEXT    NOT NULL PRIMARY KEY,
	node_id               TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	status                TEXT    NOT NULL
		CHECK (status IN ('issued', 'consumed', 'expired', 'revoked')),
	token_hash            TEXT    NOT NULL,
	expires_at            TEXT    NOT NULL,
	consumed_at           TEXT,
	consumed_by_agent_id  TEXT    REFERENCES agent_identities (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	created_by_user_id    TEXT    NOT NULL REFERENCES users (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	created_at            TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	-- A 64 hex character digest; nothing shorter is accepted.
	CHECK (length(token_hash) = 64 AND token_hash = lower(token_hash)),
	CHECK ((status = 'consumed') = (consumed_at IS NOT NULL)),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	CHECK (length(consumed_at) >= 20 OR consumed_at IS NULL),
	CHECK (consumed_at IS NULL OR substr(consumed_at, -1) = 'Z')
) STRICT;

-- A token is single-use, so its hash is unique for the lifetime of the row.
CREATE UNIQUE INDEX enrollments_token_unique ON enrollments (token_hash);
CREATE INDEX enrollments_node_idx ON enrollments (node_id, status);
CREATE INDEX enrollments_expiry_idx ON enrollments (status, expires_at);

-- ---------------------------------------------------------------------------
-- Telemetry: batches, samples, events, inventory
-- ---------------------------------------------------------------------------
CREATE TABLE metric_batches (
	batch_id       TEXT    NOT NULL PRIMARY KEY,
	node_id        TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	agent_id       TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	tier           TEXT    NOT NULL
		CHECK (tier IN ('normal', 'anomaly', 'severe_anomaly')),
	config_revision INTEGER NOT NULL DEFAULT 0,
	sample_count   INTEGER NOT NULL DEFAULT 0 CHECK (sample_count >= 0),
	received_at    TEXT    NOT NULL,
	CHECK (length(batch_id) BETWEEN 1 AND 128),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE INDEX metric_batches_node_idx ON metric_batches (node_id, received_at);
CREATE INDEX metric_batches_agent_idx ON metric_batches (agent_id, received_at);

-- Samples are deduplicated by agent_id + sample_id: the Agent may resend a batch it did not see
-- acknowledged, and a duplicate must not double-count or fail the acknowledgement.
CREATE TABLE metric_samples (
	agent_id     TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	sample_id    TEXT    NOT NULL,
	batch_id     TEXT    NOT NULL REFERENCES metric_batches (batch_id) ON DELETE CASCADE ON UPDATE RESTRICT,
	node_id      TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	series_key   TEXT    NOT NULL,
	kind         TEXT    NOT NULL CHECK (kind IN ('gauge', 'counter', 'state')),
	category     TEXT    NOT NULL
		CHECK (category IN ('basic', 'cpu', 'memory', 'disk', 'network', 'process', 'docker',
			'systemd', 'temperature', 'power')),
	unit         TEXT    NOT NULL
		CHECK (unit IN ('percent', 'bytes', 'bytes_per_second', 'count', 'seconds', 'milliseconds',
			'celsius', 'watts', 'bool', 'ratio')),
	value        REAL,
	state_value  TEXT    NOT NULL DEFAULT '',
	labels       TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(labels) AND json_type(labels) = 'object'),
	sampled_at   TEXT    NOT NULL,
	received_at  TEXT    NOT NULL,
	PRIMARY KEY (agent_id, sample_id),
	CHECK (length(sample_id) BETWEEN 1 AND 128),
	-- A state metric carries a state label; a numeric metric carries a value.
	CHECK (kind <> 'state' OR state_value <> ''),
	CHECK (kind = 'state' OR value IS NOT NULL),
	CHECK (length(sampled_at) >= 20 AND substr(sampled_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE INDEX metric_samples_node_series_idx ON metric_samples (node_id, series_key, sampled_at);
CREATE INDEX metric_samples_batch_idx ON metric_samples (batch_id);

CREATE TABLE event_batches (
	batch_id     TEXT    NOT NULL PRIMARY KEY,
	node_id      TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	agent_id     TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	event_count  INTEGER NOT NULL DEFAULT 0 CHECK (event_count >= 0),
	received_at  TEXT    NOT NULL,
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE TABLE events (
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
			'config.drift_cleared', 'export.requested', 'export.completed', 'export.failed',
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

CREATE INDEX events_node_time_idx ON events (node_id, occurred_at);
CREATE INDEX events_severity_time_idx ON events (severity, occurred_at);
CREATE INDEX events_time_idx ON events (occurred_at);
CREATE INDEX events_batch_idx ON events (batch_id);

CREATE TABLE inventory_snapshots (
	batch_id      TEXT    NOT NULL PRIMARY KEY,
	node_id       TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	agent_id      TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	collected_at  TEXT    NOT NULL,
	received_at   TEXT    NOT NULL,
	incomplete    INTEGER NOT NULL DEFAULT 0 CHECK (incomplete IN (0, 1)),
	resource_count INTEGER NOT NULL DEFAULT 0 CHECK (resource_count >= 0),
	CHECK (length(collected_at) >= 20 AND substr(collected_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE INDEX inventory_snapshots_node_idx ON inventory_snapshots (node_id, collected_at);

-- Current resource inventory. The row is replaced by a newer snapshot, which is why it is keyed
-- by resource and carries the snapshot that last observed it.
CREATE TABLE resources (
	id            TEXT    NOT NULL PRIMARY KEY,
	kind          TEXT    NOT NULL
		CHECK (kind IN ('node', 'node_group', 'container', 'compose_project', 'compose_service',
			'systemd_unit', 'package', 'volume', 'task', 'export')),
	node_id       TEXT    REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	display_name  TEXT    NOT NULL DEFAULT '',
	visibility    TEXT    NOT NULL DEFAULT 'active'
		CHECK (visibility IN ('active', 'unverified', 'stale', 'removed')),
	provenance_source      TEXT NOT NULL DEFAULT 'agent_discovery'
		CHECK (provenance_source IN ('admin', 'operation_executor', 'agent_discovery')),
	provenance_observed_at TEXT NOT NULL,
	provenance_confidence  REAL NOT NULL DEFAULT 0,
	snapshot_batch_id TEXT REFERENCES inventory_snapshots (batch_id) ON DELETE SET NULL ON UPDATE RESTRICT,
	updated_at    TEXT    NOT NULL,
	CHECK (length(id) BETWEEN 1 AND 256),
	CHECK (length(provenance_observed_at) >= 20 AND substr(provenance_observed_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX resources_node_idx ON resources (node_id, kind);
CREATE INDEX resources_kind_idx ON resources (kind, visibility);

-- ---------------------------------------------------------------------------
-- Collection policy revisions
--
-- A policy is a head row plus an append-only revision chain. Revision content is never rewritten,
-- because a report references a revision id and that reference must stay meaningful.
-- ---------------------------------------------------------------------------
CREATE TABLE collection_policies (
	id          TEXT    NOT NULL PRIMARY KEY,
	name        TEXT    NOT NULL,
	scope       TEXT    NOT NULL CHECK (scope IN ('global', 'node_group', 'node')),
	scope_id    TEXT,
	head_revision INTEGER NOT NULL DEFAULT 1 CHECK (head_revision >= 1),
	created_by_user_id TEXT NOT NULL REFERENCES users (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	created_at  TEXT    NOT NULL,
	updated_at  TEXT    NOT NULL,
	CHECK (name <> ''),
	-- A global policy has no scope id; every narrower scope has one.
	CHECK ((scope = 'global') = (scope_id IS NULL)),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

-- At most one current policy per scope. Global needs its own partial index because SQLite treats
-- NULLs as distinct in a unique index.
CREATE UNIQUE INDEX collection_policies_scope_unique
	ON collection_policies (scope, scope_id) WHERE scope_id IS NOT NULL;
CREATE UNIQUE INDEX collection_policies_global_unique
	ON collection_policies (scope) WHERE scope = 'global';

CREATE TABLE collection_policy_revisions (
	revision_id        TEXT    NOT NULL PRIMARY KEY,
	policy_id          TEXT    NOT NULL REFERENCES collection_policies (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	revision           INTEGER NOT NULL CHECK (revision >= 1),
	categories         TEXT    NOT NULL CHECK (json_valid(categories) AND json_type(categories) = 'array'),
	sampling_seconds_normal  INTEGER NOT NULL CHECK (sampling_seconds_normal > 0),
	sampling_seconds_anomaly INTEGER NOT NULL CHECK (sampling_seconds_anomaly > 0),
	sampling_seconds_severe  INTEGER NOT NULL CHECK (sampling_seconds_severe > 0),
	upload_seconds_normal        INTEGER NOT NULL CHECK (upload_seconds_normal > 0),
	upload_seconds_anomaly       INTEGER NOT NULL CHECK (upload_seconds_anomaly > 0),
	upload_seconds_severe_initial INTEGER NOT NULL CHECK (upload_seconds_severe_initial > 0),
	critical_events_immediate    INTEGER NOT NULL DEFAULT 1 CHECK (critical_events_immediate IN (0, 1)),
	anomaly_enabled                   INTEGER NOT NULL DEFAULT 1 CHECK (anomaly_enabled IN (0, 1)),
	anomaly_window_samples            INTEGER NOT NULL DEFAULT 1440 CHECK (anomaly_window_samples > 0),
	anomaly_learning_paused           INTEGER NOT NULL DEFAULT 1 CHECK (anomaly_learning_paused IN (0, 1)),
	anomaly_mad_warning               REAL    NOT NULL DEFAULT 3 CHECK (anomaly_mad_warning > 0),
	anomaly_mad_critical              REAL    NOT NULL DEFAULT 6 CHECK (anomaly_mad_critical > 0),
	anomaly_confirmation_samples      INTEGER NOT NULL DEFAULT 3 CHECK (anomaly_confirmation_samples > 0),
	anomaly_recovery_ratio            REAL    NOT NULL DEFAULT 0.6 CHECK (anomaly_recovery_ratio > 0),
	created_by_user_id TEXT NOT NULL REFERENCES users (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	created_at         TEXT NOT NULL,
	UNIQUE (policy_id, revision),
	-- Tier ordering: severe samples at least as often as anomaly, which samples at least as often
	-- as normal. A policy where an incident is observed less often than normal operation would
	-- silently reduce observability exactly when it matters.
	CHECK (sampling_seconds_severe <= sampling_seconds_anomaly),
	CHECK (sampling_seconds_anomaly <= sampling_seconds_normal),
	CHECK (upload_seconds_anomaly <= upload_seconds_normal),
	CHECK (upload_seconds_severe_initial <= upload_seconds_anomaly),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;

CREATE INDEX collection_policy_revisions_policy_idx ON collection_policy_revisions (policy_id, revision);

-- ---------------------------------------------------------------------------
-- Tasks and steps
--
-- The task row is the durable record that must exist before an Agent is told the work was
-- accepted. plan_id is unique when present: one Plan ID creates at most one execution task, and
-- the uniqueness is in the schema rather than in a service path.
-- ---------------------------------------------------------------------------
CREATE TABLE tasks (
	id            TEXT    NOT NULL PRIMARY KEY,
	type          TEXT    NOT NULL,
	risk          TEXT    NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'critical')),
	status        TEXT    NOT NULL
		CHECK (status IN ('queued', 'awaiting_approval', 'approved', 'claimed', 'running',
			'cancelling', 'unknown', 'partially_succeeded', 'succeeded', 'failed', 'cancelled',
			'expired')),
	plan_id       TEXT,
	plan_fingerprint TEXT NOT NULL DEFAULT '',
	approval_id   TEXT,
	idempotency_key TEXT NOT NULL DEFAULT '',
	created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id   TEXT NOT NULL,
	targets       TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(targets) AND json_type(targets) = 'array'),
	progress_percent REAL NOT NULL DEFAULT 0 CHECK (progress_percent >= 0 AND progress_percent <= 100),
	claimed_by_agent_id TEXT REFERENCES agent_identities (id) ON DELETE SET NULL ON UPDATE RESTRICT,
	lease_expires_at TEXT,
	expires_at    TEXT,
	finished_at   TEXT,
	cancellation_requested_at TEXT,
	unknown_reason TEXT NOT NULL DEFAULT '',
	result_outcome TEXT
		CHECK (result_outcome IS NULL OR result_outcome IN ('succeeded', 'failed',
			'partially_succeeded', 'cancelled', 'unknown')),
	result_completed_steps TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(result_completed_steps) AND json_type(result_completed_steps) = 'array'),
	result_failed_steps    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(result_failed_steps) AND json_type(result_failed_steps) = 'array'),
	result_exit_summary    TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(result_exit_summary) AND json_type(result_exit_summary) = 'object'),
	result_log_reference   TEXT NOT NULL DEFAULT '',
	created_at    TEXT    NOT NULL,
	updated_at    TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (type <> ''),
	-- The agent name is reserved by SQLite for ROWID aliasing; `type` is a keyword in some
	-- dialects too, but STRICT tables accept both as column names, so no quoting is needed here.
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	-- A finished task has a finish time; a live one does not.
	CHECK ((status IN ('partially_succeeded', 'succeeded', 'failed', 'cancelled', 'expired'))
		= (finished_at IS NOT NULL)),
	-- An unknown outcome must say why it is unknown.
	CHECK (status <> 'unknown' OR unknown_reason <> ''),
	-- Only one lease per task, and a lease belongs to the agent that claimed it.
	CHECK ((lease_expires_at IS NULL) = (claimed_by_agent_id IS NULL))
) STRICT;

CREATE UNIQUE INDEX tasks_plan_unique ON tasks (plan_id) WHERE plan_id IS NOT NULL;
CREATE UNIQUE INDEX tasks_idempotency_key_unique
	ON tasks (created_by_kind, created_by_id, idempotency_key) WHERE idempotency_key <> '';
CREATE INDEX tasks_status_idx ON tasks (status, created_at);
CREATE INDEX tasks_node_idx ON tasks (claimed_by_agent_id, status);
CREATE INDEX tasks_lease_idx ON tasks (status, lease_expires_at) WHERE lease_expires_at IS NOT NULL;

CREATE TABLE task_steps (
	task_id       TEXT    NOT NULL REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	step_id       TEXT    NOT NULL,
	operation     TEXT    NOT NULL,
	depends_on    TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(depends_on) AND json_type(depends_on) = 'array'),
	failure_policy TEXT   NOT NULL DEFAULT 'stop_dependents'
		CHECK (failure_policy IN ('stop_dependents', 'stop_task', 'continue_independent')),
	status        TEXT    NOT NULL DEFAULT 'pending'
		CHECK (status IN ('pending', 'running', 'succeeded', 'failed', 'skipped', 'blocked', 'unknown')),
	progress      REAL    NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
	started_at    TEXT,
	finished_at   TEXT,
	checkpoint    TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(checkpoint) AND json_type(checkpoint) = 'object'),
	result_summary TEXT   NOT NULL DEFAULT '{}' CHECK (json_valid(result_summary) AND json_type(result_summary) = 'object'),
	updated_at    TEXT    NOT NULL,
	PRIMARY KEY (task_id, step_id),
	CHECK (operation <> ''),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	-- A finished step has a finish time, and a pending one has none.
	CHECK ((status IN ('succeeded', 'failed', 'skipped', 'blocked')) = (finished_at IS NOT NULL))
) STRICT;

CREATE INDEX task_steps_status_idx ON task_steps (status);

-- ---------------------------------------------------------------------------
-- Plans and approvals
--
-- A plan is immutable content plus a lifecycle. The content columns are written once at insert;
-- only the status and the execution binding change. Content immutability is enforced by triggers
-- at the end of this file.
-- ---------------------------------------------------------------------------
CREATE TABLE plans (
	id             TEXT    NOT NULL PRIMARY KEY,
	task_type      TEXT    NOT NULL,
	risk           TEXT    NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'critical')),
	status         TEXT    NOT NULL
		CHECK (status IN ('proposed', 'approved', 'rejected', 'expired', 'invalidated',
			'executing', 'executed')),
	fingerprint    TEXT    NOT NULL,
	targets        TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(targets) AND json_type(targets) = 'array'),
	steps          TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(steps) AND json_type(steps) = 'array'),
	impact         TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(impact) AND json_type(impact) = 'object'),
	requires_approval INTEGER NOT NULL DEFAULT 1 CHECK (requires_approval IN (0, 1)),
	dry_run_only      INTEGER NOT NULL DEFAULT 0 CHECK (dry_run_only IN (0, 1)),
	created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id   TEXT NOT NULL,
	approval_id    TEXT,
	task_id        TEXT,
	created_at     TEXT    NOT NULL,
	expires_at     TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (task_type <> ''),
	CHECK (fingerprint <> ''),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z')
) STRICT;

CREATE INDEX plans_status_idx ON plans (status, created_at);
CREATE INDEX plans_task_idx ON plans (task_id) WHERE task_id IS NOT NULL;
-- One plan binds at most one execution task.
CREATE UNIQUE INDEX plans_task_unique ON plans (task_id) WHERE task_id IS NOT NULL;

CREATE TABLE approvals (
	id              TEXT    NOT NULL PRIMARY KEY,
	plan_id         TEXT    NOT NULL REFERENCES plans (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	plan_fingerprint TEXT   NOT NULL,
	risk            TEXT    NOT NULL CHECK (risk IN ('low', 'medium', 'high', 'critical')),
	status          TEXT    NOT NULL
		CHECK (status IN ('pending', 'granted', 'rejected', 'expired', 'revoked')),
	requested_by_kind TEXT  NOT NULL CHECK (requested_by_kind IN ('user', 'agent', 'service')),
	requested_by_id   TEXT  NOT NULL,
	requested_at    TEXT    NOT NULL,
	expires_at      TEXT    NOT NULL,
	decided_by_kind TEXT    CHECK (decided_by_kind IS NULL OR decided_by_kind IN ('user', 'agent', 'service')),
	decided_by_id   TEXT,
	decided_at      TEXT,
	decision_reason TEXT    NOT NULL DEFAULT '',
	step_up_method  TEXT    CHECK (step_up_method IS NULL OR step_up_method IN ('webauthn', 'totp', 'recovery_code')),
	step_up_at      TEXT,
	self_approved   INTEGER NOT NULL DEFAULT 0 CHECK (self_approved IN (0, 1)),
	emergency_override TEXT NOT NULL DEFAULT 'null' CHECK (json_valid(emergency_override)),
	created_at      TEXT    NOT NULL,
	updated_at      TEXT    NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (plan_fingerprint <> ''),
	CHECK ((decided_by_kind IS NULL) = (decided_by_id IS NULL)),
	CHECK ((decided_at IS NULL) = (decided_by_id IS NULL)),
	-- A granted or rejected approval carries the MFA evidence that justified it.
	CHECK (status NOT IN ('granted', 'rejected') OR (step_up_method IS NOT NULL AND step_up_at IS NOT NULL)),
	CHECK (length(requested_at) >= 20 AND substr(requested_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX approvals_plan_idx ON approvals (plan_id);
CREATE INDEX approvals_status_idx ON approvals (status, expires_at);

-- ---------------------------------------------------------------------------
-- Audit
--
-- Append-only is enforced three ways: this schema has no update path in the repository interface,
-- the triggers below reject UPDATE and DELETE, and every event carries the chain linkage that
-- Issue #33 computes. A record without a hash cannot be stored, because an unlinked event breaks
-- the evidence guarantee of the whole chain.
-- ---------------------------------------------------------------------------
CREATE TABLE audit_events (
	sequence       INTEGER NOT NULL PRIMARY KEY,
	id             TEXT    NOT NULL,
	occurred_at    TEXT    NOT NULL,
	recorded_at    TEXT    NOT NULL,
	action         TEXT    NOT NULL,
	outcome        TEXT    NOT NULL CHECK (outcome IN ('success', 'failure', 'denied', 'unknown')),
	actor_kind     TEXT    NOT NULL CHECK (actor_kind IN ('user', 'agent', 'service')),
	actor_id       TEXT    NOT NULL,
	owning_user_id TEXT,
	agent_id       TEXT,
	credential_fingerprint TEXT NOT NULL DEFAULT '',
	target         TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(target) AND json_type(target) = 'array'),
	task_id        TEXT,
	plan_id        TEXT,
	export_id      TEXT,
	request_id     TEXT    NOT NULL DEFAULT '',
	transport      TEXT    NOT NULL
		CHECK (transport IN ('web', 'rest', 'cli', 'mcp', 'agent', 'scheduler', 'internal')),
	source_ip      TEXT    NOT NULL DEFAULT '',
	user_agent     TEXT    NOT NULL DEFAULT '',
	sensitivity    TEXT    NOT NULL CHECK (sensitivity IN ('public', 'internal', 'sensitive', 'secret')),
	redaction_profile TEXT NOT NULL DEFAULT 'standard'
		CHECK (redaction_profile IN ('standard', 'privacy', 'strict')),
	redaction_rules TEXT   NOT NULL DEFAULT '[]' CHECK (json_valid(redaction_rules) AND json_type(redaction_rules) = 'array'),
	redacted_fields TEXT   NOT NULL DEFAULT '[]' CHECK (json_valid(redacted_fields) AND json_type(redacted_fields) = 'array'),
	redacted_field_count INTEGER NOT NULL DEFAULT 0 CHECK (redacted_field_count >= 0),
	detail         TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(detail) AND json_type(detail) = 'object'),
	prev_hash      TEXT    NOT NULL,
	hash           TEXT    NOT NULL,
	checkpoint_id  TEXT,
	CHECK (sequence >= 1),
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (action <> ''),
	CHECK (actor_id <> ''),
	-- An Agent action must record its owning user, so a permission-ceiling breach is always
	-- visible in the evidence.
	CHECK (actor_kind <> 'agent' OR (owning_user_id IS NOT NULL AND owning_user_id <> '')),
	-- The chain linkage is mandatory: an unlinked event cannot be verified as evidence.
	CHECK (length(hash) = 64 AND hash = lower(hash)),
	CHECK (length(prev_hash) = 64 AND prev_hash = lower(prev_hash)),
	CHECK (length(occurred_at) >= 20 AND substr(occurred_at, -1) = 'Z'),
	CHECK (length(recorded_at) >= 20 AND substr(recorded_at, -1) = 'Z')
) STRICT;

CREATE UNIQUE INDEX audit_events_id_unique ON audit_events (id);
CREATE INDEX audit_events_action_idx ON audit_events (action, occurred_at);
CREATE INDEX audit_events_actor_idx ON audit_events (actor_kind, actor_id, occurred_at);
CREATE INDEX audit_events_task_idx ON audit_events (task_id) WHERE task_id IS NOT NULL;
CREATE INDEX audit_events_recorded_idx ON audit_events (recorded_at);

CREATE TRIGGER audit_events_no_update
BEFORE UPDATE ON audit_events
BEGIN
	SELECT RAISE(ABORT, 'audit_events is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
	SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is not permitted');
END;

-- ---------------------------------------------------------------------------
-- Evidence exports and manifests
--
-- The ZIP itself is not stored in the database: only metadata, the frozen manifest and the hold
-- state. A cleaned-up package therefore leaves a readable export record, which is what keeps a
-- manifest reference meaningful after retention ran.
-- ---------------------------------------------------------------------------
CREATE TABLE exports (
	id              TEXT    NOT NULL PRIMARY KEY,
	format          TEXT    NOT NULL CHECK (format IN ('aes256_zip', 'strict_redacted_zip')),
	status          TEXT    NOT NULL
		CHECK (status IN ('requested', 'queued', 'preparing', 'packaging', 'ready', 'expired',
			'failed', 'cancelled', 'held')),
	task_id         TEXT,
	plan_id         TEXT,
	scope           TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(scope) AND json_type(scope) = 'array'),
	cutoff_at       TEXT    NOT NULL,
	redaction_profile TEXT  NOT NULL DEFAULT 'standard'
		CHECK (redaction_profile IN ('standard', 'privacy', 'strict')),
	redaction_rules TEXT    NOT NULL DEFAULT '[]' CHECK (json_valid(redaction_rules) AND json_type(redaction_rules) = 'array'),
	redacted_field_count INTEGER NOT NULL DEFAULT 0 CHECK (redacted_field_count >= 0),
	created_by_kind TEXT    NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id   TEXT    NOT NULL,
	created_by_agent_id TEXT,
	created_at      TEXT    NOT NULL,
	expires_at      TEXT    NOT NULL,
	ready_at        TEXT,
	deleted_at      TEXT,
	integrity_sha256 TEXT,
	integrity_size_bytes INTEGER,
	integrity_sidecar INTEGER NOT NULL DEFAULT 0 CHECK (integrity_sidecar IN (0, 1)),
	integrity_range_supported INTEGER NOT NULL DEFAULT 0 CHECK (integrity_range_supported IN (0, 1)),
	hold_active     INTEGER NOT NULL DEFAULT 0 CHECK (hold_active IN (0, 1)),
	hold_held_at    TEXT,
	hold_held_by_kind TEXT  CHECK (hold_held_by_kind IS NULL OR hold_held_by_kind IN ('user', 'agent', 'service')),
	hold_held_by_id TEXT,
	hold_reason     TEXT    NOT NULL DEFAULT '',
	hold_next_review_at TEXT,
	download_count  INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
	last_downloaded_at TEXT,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(cutoff_at) >= 20 AND substr(cutoff_at, -1) = 'Z'),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	-- A ready package has a digest and a size; anything else has neither.
	CHECK ((status IN ('ready', 'held')) = (integrity_sha256 IS NOT NULL)),
	CHECK ((status IN ('ready', 'held')) = (ready_at IS NOT NULL)),
	CHECK (integrity_sha256 IS NULL OR (length(integrity_sha256) = 64 AND integrity_sha256 = lower(integrity_sha256))),
	-- A hold always carries who, when and why; a review reminder follows at 90 days.
	CHECK (hold_active = 0 OR (hold_held_at IS NOT NULL AND hold_held_by_id IS NOT NULL
		AND hold_reason <> '' AND hold_next_review_at IS NOT NULL))
) STRICT;

CREATE INDEX exports_status_idx ON exports (status, created_at);
CREATE INDEX exports_task_idx ON exports (task_id) WHERE task_id IS NOT NULL;

-- The manifest is stored as one JSON document because it is written once and read whole for
-- evidence; its schema version is a column so a reader can select a compatible shape.
CREATE TABLE export_manifests (
	export_id       TEXT    NOT NULL PRIMARY KEY
		REFERENCES exports (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	schema_version  TEXT    NOT NULL,
	exporter_version TEXT   NOT NULL,
	core_complete   INTEGER NOT NULL CHECK (core_complete IN (0, 1)),
	package_sha256  TEXT    NOT NULL,
	package_size_bytes INTEGER NOT NULL CHECK (package_size_bytes > 0),
	document        TEXT    NOT NULL CHECK (json_valid(document) AND json_type(document) = 'object'),
	created_at      TEXT    NOT NULL,
	-- Table-level constraints must follow every column definition; SQLite does not allow a column
	-- to be declared after a table constraint, so these live at the end of the list.
	--
	-- Core evidence must be complete or the export is blocked; storing an incomplete core would let
	-- a broken package be described as valid evidence.
	CHECK (core_complete = 1),
	CHECK (length(package_sha256) = 64 AND package_sha256 = lower(package_sha256)),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z')
) STRICT;

-- ---------------------------------------------------------------------------
-- Plan content immutability
--
-- A plan is approved against a fingerprint of its content. If the content could change after
-- approval, the approval would silently cover different work. The repository never updates these
-- columns; these triggers make the database refuse even a direct SQL update.
-- ---------------------------------------------------------------------------
CREATE TRIGGER plans_content_immutable
BEFORE UPDATE OF fingerprint, task_type, risk, targets, steps, impact, created_by_kind, created_by_id, created_at
ON plans
WHEN OLD.fingerprint <> NEW.fingerprint
	OR OLD.task_type <> NEW.task_type
	OR OLD.risk <> NEW.risk
	OR OLD.targets <> NEW.targets
	OR OLD.steps <> NEW.steps
	OR OLD.impact <> NEW.impact
	OR OLD.created_by_kind <> NEW.created_by_kind
	OR OLD.created_by_id <> NEW.created_by_id
	OR OLD.created_at <> NEW.created_at
BEGIN
	SELECT RAISE(ABORT, 'plans content is immutable: only status and execution binding may change');
END;

-- A plan binds one task, once. Clearing the binding after it is set would allow a second
-- execution of the same plan, which the approval model forbids.
CREATE TRIGGER plans_task_binding_immutable
BEFORE UPDATE OF task_id ON plans
WHEN OLD.task_id IS NOT NULL AND NEW.task_id IS NOT OLD.task_id
BEGIN
	SELECT RAISE(ABORT, 'plans.task_id is write-once: a plan executes at most once');
END;

-- Steps and approvals belong to an immutable plan; a step row may record execution state, but the
-- declared plan steps are stored with the plan, so this table holds only task-scoped execution.
