-- 0045_unknown_observations.sql
--
-- Issue #162 W04b: persisted read-only observation requests for Unknown task outcomes.
-- Requests are bounded, bound to one task attempt/node/agent/plan/targets, and terminal results
-- are immutable. Observations never transition a task.

CREATE TABLE unknown_observations (
	id                  TEXT NOT NULL PRIMARY KEY,
	task_id             TEXT NOT NULL
		REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	attempt             INTEGER NOT NULL CHECK (attempt >= 1),
	node_id             TEXT NOT NULL,
	agent_id            TEXT NOT NULL,
	plan_fingerprint    TEXT NOT NULL,
	operation           TEXT NOT NULL,
	validator           TEXT NOT NULL
		CHECK (validator IN ('systemd_unit_state', 'docker_container_state')),
	target_resource_ids TEXT NOT NULL,
	status              TEXT NOT NULL
		CHECK (status IN ('pending', 'dispatched', 'completed', 'failed', 'expired')),
	requested_at        TEXT NOT NULL,
	valid_until         TEXT NOT NULL,
	dispatched_at       TEXT,
	completed_at        TEXT,
	result_status       TEXT NOT NULL DEFAULT ''
		CHECK (result_status IN ('', 'observed', 'unavailable', 'failed')),
	findings            TEXT NOT NULL DEFAULT '[]',
	observed_at         TEXT,
	error_code          TEXT NOT NULL DEFAULT '',
	result_digest       TEXT NOT NULL DEFAULT '',
	created_at          TEXT NOT NULL,
	updated_at          TEXT NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(task_id) BETWEEN 1 AND 128),
	CHECK (length(node_id) BETWEEN 1 AND 64),
	CHECK (length(agent_id) BETWEEN 1 AND 64),
	CHECK (length(plan_fingerprint) BETWEEN 1 AND 128),
	CHECK (length(operation) BETWEEN 1 AND 128),
	CHECK (length(target_resource_ids) BETWEEN 2 AND 4096),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (length(requested_at) >= 20 AND substr(requested_at, -1) = 'Z'),
	CHECK (length(valid_until) >= 20 AND substr(valid_until, -1) = 'Z'),
	CHECK ((status IN ('completed', 'failed')) = (result_status <> '' AND completed_at IS NOT NULL)),
	CHECK (status <> 'failed' OR result_status = 'failed'),
	CHECK (status <> 'completed' OR result_status IN ('observed', 'unavailable'))
) STRICT;

CREATE INDEX unknown_observations_task_idx ON unknown_observations (task_id, created_at);
CREATE INDEX unknown_observations_claim_idx ON unknown_observations (agent_id, status, requested_at);
CREATE INDEX unknown_observations_expiry_idx ON unknown_observations (status, valid_until);

CREATE TRIGGER unknown_observations_terminal_immutable
BEFORE UPDATE ON unknown_observations
WHEN OLD.status IN ('completed', 'failed', 'expired')
BEGIN
	SELECT RAISE(ABORT, 'terminal unknown observation is immutable');
END;
