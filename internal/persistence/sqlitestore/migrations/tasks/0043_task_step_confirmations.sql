-- 0043_task_step_confirmations.sql
--
-- Durable one-time write confirmations (Issue #291).
--
-- One row binds the exact task, attempt, step and fixed sub-operation to the complete
-- resource set and plan binding it authorizes. The composite primary key makes a retry
-- of the same write return the original permit; different content for the same key
-- conflicts instead of replacing or extending an issued permit. Rows are immutable and
-- expire on their own; no path updates or deletes a permit.

CREATE TABLE task_step_confirmations (
	task_id             TEXT    NOT NULL REFERENCES tasks (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	attempt             INTEGER NOT NULL CHECK (attempt >= 1),
	step_id             TEXT    NOT NULL CHECK (length(step_id) BETWEEN 1 AND 64),
	sub_operation       INTEGER NOT NULL CHECK (sub_operation >= 0 AND sub_operation <= 15),
	agent_id            TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	operation           TEXT    NOT NULL CHECK (length(operation) BETWEEN 1 AND 128),
	parameters_hash     TEXT    NOT NULL CHECK (length(parameters_hash) BETWEEN 1 AND 128),
	plan_fingerprint    TEXT    NOT NULL CHECK (length(plan_fingerprint) BETWEEN 1 AND 128),
	plan_binding_digest TEXT    NOT NULL CHECK (length(plan_binding_digest) BETWEEN 1 AND 128),
	resource_ids        TEXT    NOT NULL CHECK (json_valid(resource_ids) AND json_type(resource_ids) = 'array' AND json_array_length(resource_ids) BETWEEN 1 AND 10),
	confirmation_id     TEXT    NOT NULL UNIQUE CHECK (length(confirmation_id) BETWEEN 1 AND 64),
	binding_digest      TEXT    NOT NULL CHECK (length(binding_digest) BETWEEN 1 AND 128),
	audit_id            TEXT    NOT NULL CHECK (length(audit_id) BETWEEN 1 AND 64),
	issued_at           TEXT    NOT NULL,
	expires_at          TEXT    NOT NULL,
	PRIMARY KEY (task_id, attempt, step_id, sub_operation),
	CHECK (length(issued_at) >= 20 AND substr(issued_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	CHECK (expires_at > issued_at)
) STRICT;

CREATE TRIGGER task_step_confirmations_no_update
BEFORE UPDATE ON task_step_confirmations
BEGIN
	SELECT RAISE(ABORT, 'task_step_confirmations is immutable: UPDATE is not permitted');
END;

CREATE TRIGGER task_step_confirmations_no_delete
BEFORE DELETE ON task_step_confirmations
BEGIN
	SELECT RAISE(ABORT, 'task_step_confirmations is immutable: DELETE is not permitted');
END;
