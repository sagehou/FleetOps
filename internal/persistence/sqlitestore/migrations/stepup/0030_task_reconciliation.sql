-- 0030_task_reconciliation.sql
--
-- Issue #43: the manual and automatic reconciliation ledger of an `unknown` task outcome.
--
-- This migration is additive. It creates one table and its indexes; no existing table changes
-- meaning.
--
-- Why a ledger and not only an audit event:
--
--   * the audit chain records *who did what and when*; it deliberately carries stable identifiers
--     and bounded machine values, not the operator's evidence reference and reason. An `unknown`
--     outcome may only be closed by an evidence-backed decision ("confirmed applied", "confirmed
--     not applied", "partially applied", "unresolved"), and that basis has to stay readable next
--     to the task after the audit event is exported or rotated out;
--   * an automatic read-only check must be bounded. Counting its rows is how the Control Plane
--     stops re-checking a task forever and hands it to a human instead;
--   * write-once rows make "the original reconciliation record cannot be rewritten" structural.
--     A corrected conclusion is a new row (and a new audit event), never an UPDATE of the old one.
--
-- The four manual decisions map onto the contract's declared `unknown` edges:
--
--   confirmed_applied     -> reconciled_present  -> succeeded
--   confirmed_not_applied -> reconciled_absent   -> failed
--   partially_applied     -> reconciled_partial  -> partially_succeeded
--   cancelled             -> reconciled_and_cancelled -> cancelled
--
-- `unresolved` is the fifth decision and deliberately has no edge: the Control Plane keeps the
-- task `unknown` and records that a human looked. "Cannot confirm" is never turned into "failed".

CREATE TABLE task_reconciliations (
	id                  TEXT NOT NULL PRIMARY KEY,
	task_id             TEXT NOT NULL
		REFERENCES tasks (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- sequence is per task and starts at 1, so the ledger reads in decision order.
	sequence            INTEGER NOT NULL CHECK (sequence >= 1),
	-- kind separates the bounded automatic read-only check from a human decision.
	kind                TEXT NOT NULL CHECK (kind IN ('automatic', 'manual')),
	decision            TEXT NOT NULL
		CHECK (decision IN ('confirmed_applied', 'confirmed_not_applied',
			'partially_applied', 'cancelled', 'unresolved')),
	-- from_status is the state the decision observed. A first decision observes `unknown`; a
	-- correction observes the terminal state the original decision produced. The application
	-- validates the pair against the current task, so storage does not pin it to `unknown` and
	-- block the append-only correction the Issue requires.
	from_status         TEXT NOT NULL
		CHECK (from_status IN ('unknown', 'succeeded', 'failed', 'partially_succeeded',
			'cancelled', 'expired')),
	to_status           TEXT NOT NULL
		CHECK (to_status IN ('unknown', 'succeeded', 'failed', 'partially_succeeded', 'cancelled')),
	-- The task attempt the decision is about. An unknown outcome belongs to one attempt; a
	-- correction must still name that same attempt, never a later one.
	attempt             INTEGER NOT NULL DEFAULT 0 CHECK (attempt >= 0),
	-- A manual decision must cite a frozen evidence snapshot (#44) of this task. An automatic
	-- check cites the newest snapshot it re-read, or nothing when none exists yet.
	evidence_snapshot_id TEXT NOT NULL DEFAULT '',
	-- A correction is appended after a confirmed decision. It never overwrites the original row:
	-- supersedes is that row's id, and the task state stays the frozen terminal one.
	correction          INTEGER NOT NULL DEFAULT 0 CHECK (correction IN (0, 1)),
	supersedes          TEXT NOT NULL DEFAULT '',
	-- reason is the stable machine code of an automatic check or the operator's bounded note.
	reason              TEXT NOT NULL,
	actor_kind          TEXT NOT NULL CHECK (actor_kind IN ('user', 'agent', 'service')),
	actor_id            TEXT NOT NULL,
	actor_role          TEXT NOT NULL DEFAULT '',
	step_up_method      TEXT
		CHECK (step_up_method IS NULL OR step_up_method IN ('webauthn', 'totp', 'recovery_code')),
	step_up_at          TEXT,
	created_at          TEXT NOT NULL,
	UNIQUE (task_id, sequence),
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(task_id) BETWEEN 1 AND 128),
	CHECK (length(evidence_snapshot_id) <= 128),
	CHECK (length(reason) BETWEEN 1 AND 512),
	CHECK (length(actor_id) BETWEEN 1 AND 128),
	CHECK (length(actor_role) <= 32),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (step_up_at IS NULL OR (length(step_up_at) >= 20 AND substr(step_up_at, -1) = 'Z')),
	-- Manual re-verifies MFA every time; automatic has no principal step-up.
	CHECK ((kind = 'manual') = (step_up_method IS NOT NULL AND step_up_at IS NOT NULL)),
	-- A manual decision must say what it saw; an automatic check may cite what it re-read.
	CHECK (kind <> 'manual' OR evidence_snapshot_id <> ''),
	-- Unresolved is the only decision that keeps the task unknown, and it is the only decision
	-- that may not change the state. The reverse also holds: a confirmed decision must transition.
	CHECK ((decision = 'unresolved') = (to_status = 'unknown')),
	-- A correction observes the terminal state it is correcting and keeps it: the task row is
	-- immutable after the first decision, so the ledger is where the new conclusion lives.
	CHECK (correction = 0 OR (from_status <> 'unknown' AND to_status = from_status AND supersedes <> '')),
	CHECK (length(supersedes) <= 36)
) STRICT;

CREATE INDEX task_reconciliations_task_idx ON task_reconciliations (task_id, sequence);
-- The automatic sweep counts one task's checks before deciding whether the budget is spent.
CREATE INDEX task_reconciliations_kind_idx ON task_reconciliations (kind, task_id);

-- A reconciliation record is evidence: it can be appended, never rewritten or removed.
CREATE TRIGGER task_reconciliations_no_update
BEFORE UPDATE ON task_reconciliations
BEGIN
	SELECT RAISE(ABORT, 'task_reconciliations is append-only');
END;

CREATE TRIGGER task_reconciliations_no_delete
BEFORE DELETE ON task_reconciliations
BEGIN
	SELECT RAISE(ABORT, 'task_reconciliations is append-only');
END;
