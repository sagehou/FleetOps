-- Issue #27: Healthchecks.io bindings and the durable check-in queue.
--
-- This migration is additive. It creates two tables and their indexes; no existing table changes
-- meaning. In particular, there is no column for an API key: the adapter reads the key from a
-- Secret file on every request, so a database dump cannot contain it.
--
-- A binding associates one node's task type with exactly one remote check. A check may be bound to
-- at most one live (active or paused) binding by default, and one node/task-type pair may have at
-- most one live binding. Unbound rows are retained as history, so the same check can be bound
-- again later without deleting evidence.
CREATE TABLE healthcheck_bindings (
	id                  TEXT NOT NULL PRIMARY KEY,
	check_uuid          TEXT NOT NULL,
	check_name          TEXT NOT NULL,
	node_id             TEXT NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	task_type           TEXT NOT NULL,
	management_mode     TEXT NOT NULL CHECK (management_mode IN ('managed', 'linked')),
	state               TEXT NOT NULL CHECK (state IN ('active', 'paused', 'unbound')),
	ping_url            TEXT NOT NULL,
	period_seconds      INTEGER NOT NULL DEFAULT 0 CHECK (period_seconds >= 0),
	grace_seconds       INTEGER NOT NULL DEFAULT 0 CHECK (grace_seconds >= 0),
	created_at          TEXT NOT NULL,
	updated_at          TEXT NOT NULL,
	last_ping_at        TEXT,
	last_ping_kind      TEXT NOT NULL DEFAULT '' CHECK (last_ping_kind IN ('', 'start', 'success', 'fail')),
	last_ping_outcome   TEXT NOT NULL DEFAULT ''
		CHECK (last_ping_outcome IN ('', 'delivered', 'retryable_failure', 'permanent_failure')),
	last_status_code    INTEGER NOT NULL DEFAULT 0 CHECK (last_status_code >= 0),
	last_latency_ms     INTEGER NOT NULL DEFAULT 0 CHECK (last_latency_ms >= 0),
	consecutive_failures INTEGER NOT NULL DEFAULT 0 CHECK (consecutive_failures >= 0),
	last_error_code     TEXT NOT NULL DEFAULT '' CHECK (length(last_error_code) <= 64),
	last_error          TEXT NOT NULL DEFAULT '' CHECK (length(last_error) <= 512),
	CHECK (length(id) = 36),
	CHECK (length(check_uuid) BETWEEN 1 AND 64),
	CHECK (length(check_name) BETWEEN 1 AND 256),
	CHECK (length(task_type) BETWEEN 1 AND 128),
	CHECK (length(ping_url) BETWEEN 8 AND 2048),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (last_ping_at IS NULL OR
		(length(last_ping_at) >= 20 AND substr(last_ping_at, -1) = 'Z'))
) STRICT;

-- One live binding per check. The partial predicate is what lets an unbind release the check
-- without deleting the historical row.
CREATE UNIQUE INDEX healthcheck_bindings_check_idx
	ON healthcheck_bindings (check_uuid)
	WHERE state <> 'unbound';

-- One live binding per node/task type, so "which task type pings which check" has exactly one
-- answer at a time. A second binding must explicitly unbind the first.
CREATE UNIQUE INDEX healthcheck_bindings_node_task_idx
	ON healthcheck_bindings (node_id, task_type)
	WHERE state <> 'unbound';

CREATE INDEX healthcheck_bindings_node_state_idx ON healthcheck_bindings (node_id, state);
CREATE INDEX healthcheck_bindings_state_idx ON healthcheck_bindings (state, updated_at);

-- ---------------------------------------------------------------------------
-- Durable check-in queue
--
-- A task transition enqueues at most one row per (binding, task, kind, exact transition instant).
-- The unique dedup key is what makes a replayed report harmless: the task row did not advance, so
-- the same transition cannot produce a second check-in. A second task attempt has a new instant
-- and therefore its own check-in.
--
-- state is pending -> delivered | failed | expired. Only pending rows are retried. The queue row
-- carries the last attempt's status code and latency and the bounded retry budget, so the most
-- recent outcome is observable without a second ledger.
-- ---------------------------------------------------------------------------
CREATE TABLE healthcheck_pings (
	id              TEXT NOT NULL PRIMARY KEY,
	dedup_key       TEXT NOT NULL UNIQUE,
	binding_id      TEXT NOT NULL
		REFERENCES healthcheck_bindings (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	check_uuid      TEXT NOT NULL,
	node_id         TEXT NOT NULL,
	task_id         TEXT NOT NULL,
	task_type       TEXT NOT NULL,
	kind            TEXT NOT NULL CHECK (kind IN ('start', 'success', 'fail')),
	state           TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed', 'expired')),
	attempts        INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	next_attempt_at TEXT,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	delivered_at    TEXT,
	status_code     INTEGER NOT NULL DEFAULT 0 CHECK (status_code >= 0),
	latency_ms      INTEGER NOT NULL DEFAULT 0 CHECK (latency_ms >= 0),
	last_error_code TEXT NOT NULL DEFAULT '' CHECK (length(last_error_code) <= 64),
	last_error      TEXT NOT NULL DEFAULT '' CHECK (length(last_error) <= 512),
	terminal_reason TEXT NOT NULL DEFAULT ''
		CHECK (terminal_reason IN ('', 'permanent', 'retry_exhausted', 'ttl_expired',
			'queue_full', 'binding_unbound', 'binding_paused')),
	CHECK (length(id) = 36),
	CHECK (length(dedup_key) BETWEEN 1 AND 512),
	CHECK (length(check_uuid) BETWEEN 1 AND 64),
	CHECK (length(task_id) BETWEEN 1 AND 128),
	CHECK (length(task_type) BETWEEN 1 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (state <> 'pending' OR next_attempt_at IS NOT NULL),
	CHECK (state = 'pending' OR next_attempt_at IS NULL),
	CHECK (state <> 'delivered' OR delivered_at IS NOT NULL),
	CHECK (state = 'delivered' OR delivered_at IS NULL),
	CHECK (state NOT IN ('pending', 'delivered') OR terminal_reason = ''),
	CHECK (state IN ('pending', 'delivered') OR terminal_reason <> ''),
	CHECK (next_attempt_at IS NULL OR
		(length(next_attempt_at) >= 20 AND substr(next_attempt_at, -1) = 'Z')),
	CHECK (delivered_at IS NULL OR
		(length(delivered_at) >= 20 AND substr(delivered_at, -1) = 'Z'))
) STRICT;

CREATE INDEX healthcheck_pings_due_idx ON healthcheck_pings (state, next_attempt_at);
CREATE INDEX healthcheck_pings_created_idx ON healthcheck_pings (created_at, id);
CREATE INDEX healthcheck_pings_binding_idx ON healthcheck_pings (binding_id, created_at);
CREATE INDEX healthcheck_pings_node_idx ON healthcheck_pings (node_id, created_at);
