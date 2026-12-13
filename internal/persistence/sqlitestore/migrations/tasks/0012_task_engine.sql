-- 0012_task_engine.sql
--
-- Durable Task Engine state (Issue #20).
--
-- Additive only. The `tasks` and `task_steps` tables and their status CHECK constraints were
-- created by #4 in 0001 and are not redefined here: #3 froze the TaskStatus enum and #4 froze
-- the schema shape, so this migration adds only what a *durable queue with leases* needs on top
-- of them.
--
-- What is added, and why:
--
--   * task_attempts — the per-claim attempt record. The contract makes result reporting
--     idempotent per (task, attempt), which only means something if an attempt is a stored
--     number rather than a number the Agent chose. A row is written when a claim is granted, so
--     a late report from an attempt the Control Plane no longer owns is distinguishable from the
--     current one and can be refused instead of overwriting the outcome.
--
--   * task_cancellations — the cancellation ledger. A cancellation is a request that may be
--     accepted, refused or superseded, so it is recorded as an event with its own instant and
--     reason code rather than folded into a mutable column. The `tasks.cancellation_requested_at`
--     column remains the coalesced "is a stop pending" flag.
--
--   * task_logs — bounded, per-task log lines. "Bounded" is enforced in the schema with a
--     per-task sequence that the service caps, so a chatty Agent cannot grow the table without
--     limit. Log text is untrusted data: it is stored as an opaque string and never parsed into
--     an instruction, permission or state.
--
--   * tasks_expiry_idx and tasks_claim_idx — the queue scan. A claim must find the oldest
--     `approved` task for one Agent without a table scan, and the expiry sweep must find due
--     rows cheaply. 0001 has `tasks_status_idx (status, created_at)` and
--     `tasks_lease_idx (status, lease_expires_at)`, which cover most of it; the extra indexes
--     below narrow the claim path to `(status, expires_at, created_at)` because an expired task
--     must be skipped, not claimed and then failed.
--
-- Nothing here renames or drops a column, and every CHECK matches the enum values frozen in
-- api/openapi/components/operations.yaml. A value the contract does not declare is refused by
-- the database, not silently coerced by a reader.

-- One row per granted claim.
--
-- `attempt` starts at 1 for the first claim of a task and increases on every re-claim after a
-- lease expiry or a restart. `lease_expires_at` is duplicated here from `tasks` on purpose: the
-- task row holds the current lease, while this table keeps the history of who held which lease
-- and when it lapsed, which is the evidence a disputed "it was still running" claim needs.
CREATE TABLE task_attempts (
	task_id          TEXT    NOT NULL REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	attempt          INTEGER NOT NULL CHECK (attempt >= 1),
	agent_id         TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	claimed_at       TEXT    NOT NULL,
	lease_expires_at TEXT    NOT NULL,
	finished_at      TEXT,
	PRIMARY KEY (task_id, attempt),
	CHECK (length(claimed_at) >= 20 AND substr(claimed_at, -1) = 'Z'),
	CHECK (length(lease_expires_at) >= 20 AND substr(lease_expires_at, -1) = 'Z'),
	CHECK (lease_expires_at > claimed_at),
	CHECK (finished_at IS NULL OR (length(finished_at) >= 20 AND substr(finished_at, -1) = 'Z'))
) STRICT;

CREATE INDEX task_attempts_agent_idx ON task_attempts (agent_id, claimed_at);
CREATE INDEX task_attempts_lease_idx ON task_attempts (lease_expires_at) WHERE finished_at IS NULL;

-- The cancellation ledger. Append-only: a cancellation request is a historical fact, and the
-- outcome (`accepted` vs `refused`) is decided once, when it is written, in the same transaction
-- as the task state it describes.
CREATE TABLE task_cancellations (
	task_id      TEXT    NOT NULL REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	sequence     INTEGER NOT NULL CHECK (sequence >= 1),
	requested_at TEXT    NOT NULL,
	requested_by_kind TEXT NOT NULL CHECK (requested_by_kind IN ('user', 'agent', 'service')),
	requested_by_id   TEXT NOT NULL,
	reason_code  TEXT    NOT NULL CHECK (reason_code <> ''),
	reason_note  TEXT    NOT NULL DEFAULT '' CHECK (length(reason_note) <= 512),
	-- `accepted` starts a cooperative stop; `refused` records a cancellation the task state
	-- would not accept (a terminal task, for example) so the refusal is auditable rather than
	-- invisible.
	outcome      TEXT    NOT NULL CHECK (outcome IN ('accepted', 'refused')),
	refusal_code TEXT    NOT NULL DEFAULT '',
	PRIMARY KEY (task_id, sequence),
	CHECK (length(requested_at) >= 20 AND substr(requested_at, -1) = 'Z'),
	-- A refusal always says why; the code is a stable machine value, never prose.
	CHECK ((outcome = 'refused') = (refusal_code <> ''))
) STRICT;

CREATE TRIGGER task_cancellations_no_update
BEFORE UPDATE ON task_cancellations
BEGIN
	SELECT RAISE(ABORT, 'task_cancellations is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER task_cancellations_no_delete
BEFORE DELETE ON task_cancellations
BEGIN
	SELECT RAISE(ABORT, 'task_cancellations is append-only: DELETE is not permitted');
END;

-- Bounded per-task log lines.
--
-- The bound is per task, not per table: `MaxLogLinesPerTask` is enforced by the service, and
-- `sequence` is allocated inside the same write transaction as the insert so two concurrent
-- appends cannot both take the last slot. `stream` distinguishes the operation output from the
-- Agent's own diagnostic lines; both are untrusted text.
CREATE TABLE task_logs (
	task_id   TEXT    NOT NULL REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	sequence  INTEGER NOT NULL CHECK (sequence >= 1),
	attempt   INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
	stream    TEXT    NOT NULL DEFAULT 'stdout' CHECK (stream IN ('stdout', 'stderr', 'agent')),
	occurred_at TEXT  NOT NULL,
	-- One line is capped so a single hostile report cannot exhaust the row budget.
	line      TEXT    NOT NULL CHECK (length(line) <= 4096),
	PRIMARY KEY (task_id, sequence),
	CHECK (length(occurred_at) >= 20 AND substr(occurred_at, -1) = 'Z')
) STRICT;

-- ---------------------------------------------------------------------------
-- Step parameter schema
-- ---------------------------------------------------------------------------
--
-- Issue #20 requires the claim to validate the task's parameter *schema*. The frozen contract
-- carries a plan step's `parameters_hash` (a hash of the canonicalized parameters) and never the
-- values, because storing values would persist secrets a plan deliberately hashes away.
--
-- What the engine can therefore validate at claim time is the declared parameter shape: which
-- parameters exist, how many, and whether the step still carries the hash that binds it to its
-- approval. Two columns make that checkable without inventing a second contract:
--
--   * parameters_hash — the plan step's hash, copied onto the task step when the task is created.
--     Without it a step cannot be matched to the approval that authorized it, so a step that lost
--     its hash is not executable and must be refused rather than half-run.
--
--   * parameters — the declared parameter *names* (never values), capped at 64 entries. An
--     operation adapter uses these to assert the step carries what its operation requires; the
--     Control Plane uses them to reject a step whose shape cannot satisfy its operation.
--
-- Both are additive: 0001 created `task_steps` without them, and a pre-existing row reads back as
-- "no hash, no declared parameters", which the claim refuses with `task_schema_invalid` instead of
-- treating as valid.
ALTER TABLE task_steps ADD COLUMN parameters_hash TEXT NOT NULL DEFAULT ''
	CHECK (length(parameters_hash) <= 128);
ALTER TABLE task_steps ADD COLUMN parameters TEXT NOT NULL DEFAULT '[]'
	CHECK (json_valid(parameters) AND json_type(parameters) = 'array' AND json_array_length(parameters) <= 64);

-- The claim scan: oldest approved task that has not already passed its TTL.
CREATE INDEX tasks_claim_idx ON tasks (status, expires_at, created_at);

-- The expiry sweep: approved/queued/awaiting_approval rows whose TTL is due.
-- The predicate is `expires_at IS NOT NULL` because the sweep only ever reads rows that have a
-- deadline. The submission path always writes one (see TaskEngine's default TTL), so a NULL here
-- means a row written before this Issue rather than a task that never expires.
CREATE INDEX tasks_expiry_idx ON tasks (status, expires_at) WHERE expires_at IS NOT NULL;
