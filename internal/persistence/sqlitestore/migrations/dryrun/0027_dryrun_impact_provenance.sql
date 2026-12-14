-- 0027_dryrun_impact_provenance.sql
--
-- Immutable Dry Run plans and reproducible impact provenance (Issue #42).
--
-- The frozen impact snapshot is already part of the plan content and its fingerprint. Execution
-- also needs the analysis *input* (the seed resources, depth and relationship types) so it can
-- re-run Issue #41's analysis and compare the content digest before binding the plan to a task.
-- The content digest is stored as `graph_version`: a material graph change changes it, while an
-- unrelated relationship change does not.
--
-- `target_key` is the canonical digest of the target set. Two plans with the same task type and
-- target key are versions of one intent: creating the newer plan marks the older unbound plan as
-- superseded. `superseded_by` and `superseded_at` are that write-once marker; the old plan's
-- status becomes `invalidated`, so execution refuses it without relying on plan-id ordering.
--
-- The columns are additive. `impact_provenance` defaults to `{}` for legacy rows, but a legacy
-- row is refused at execution because its analysis input cannot be reproduced (a missing
-- provenance is never treated as "nothing to check").
--
-- The existing 0001 content trigger did not cover the approval window, the approval flags, the
-- idempotency key or the newly added target/version columns. This migration adds a complete
-- immutable-column trigger, plus write-once triggers for the approval binding and the
-- supersession marker. Only `status`, `task_id` and the write-once `approval_id` may move.

ALTER TABLE plans ADD COLUMN impact_provenance TEXT NOT NULL DEFAULT '{}'
	CHECK (json_valid(impact_provenance) AND json_type(impact_provenance) = 'object');

ALTER TABLE plans ADD COLUMN target_key TEXT NOT NULL DEFAULT ''
	CHECK (target_key = '' OR length(target_key) <= 128);

ALTER TABLE plans ADD COLUMN superseded_by TEXT;

ALTER TABLE plans ADD COLUMN superseded_at TEXT
	CHECK (superseded_at IS NULL OR
		(length(superseded_at) >= 20 AND substr(superseded_at, -1) = 'Z'));

CREATE INDEX plans_supersession_idx
	ON plans (task_type, target_key, superseded_by);

-- Content and provenance are immutable after insert. Grouped here rather than relying on the
-- 0001 trigger so every column the user-facing plan contract exposes is named in one place.
CREATE TRIGGER plans_immutable_columns
BEFORE UPDATE ON plans
WHEN OLD.id <> NEW.id
	OR OLD.task_type <> NEW.task_type
	OR OLD.risk <> NEW.risk
	OR OLD.fingerprint <> NEW.fingerprint
	OR OLD.targets <> NEW.targets
	OR OLD.steps <> NEW.steps
	OR OLD.impact <> NEW.impact
	OR OLD.impact_provenance <> NEW.impact_provenance
	OR OLD.target_key <> NEW.target_key
	OR OLD.expires_at <> NEW.expires_at
	OR OLD.requires_approval <> NEW.requires_approval
	OR OLD.dry_run_only <> NEW.dry_run_only
	OR OLD.created_by_kind <> NEW.created_by_kind
	OR OLD.created_by_id <> NEW.created_by_id
	OR OLD.created_at <> NEW.created_at
	OR OLD.idempotency_key <> NEW.idempotency_key
BEGIN
	SELECT RAISE(ABORT, 'plans content, schedule and version key are immutable');
END;

-- The approval binding is write-once: NULL -> approval is the decision, but a later rewrite or
-- clear would let an approval cover different work.
CREATE TRIGGER plans_approval_binding_immutable
BEFORE UPDATE OF approval_id ON plans
WHEN OLD.approval_id IS NOT NULL AND NEW.approval_id IS NOT OLD.approval_id
BEGIN
	SELECT RAISE(ABORT, 'plans.approval_id is write-once');
END;

-- The supersession marker is write-once too. A row that was superseded cannot be repointed at
-- another successor or silently cleared.
CREATE TRIGGER plans_supersession_binding_immutable
BEFORE UPDATE OF superseded_by, superseded_at ON plans
WHEN (OLD.superseded_by IS NOT NULL AND NEW.superseded_by IS NOT OLD.superseded_by)
	OR (OLD.superseded_at IS NOT NULL AND NEW.superseded_at IS NOT OLD.superseded_at)
BEGIN
	SELECT RAISE(ABORT, 'plans supersession binding is write-once');
END;

-- The marker is a pair: a successor without an instant (or the reverse) is a half-written
-- supersession and must not be storable.
CREATE TRIGGER plans_supersession_pair
BEFORE UPDATE OF superseded_by, superseded_at ON plans
WHEN (NEW.superseded_by IS NULL) <> (NEW.superseded_at IS NULL)
BEGIN
	SELECT RAISE(ABORT, 'plans supersession marker must set both successor and instant');
END;

-- `impact_provenance` is also covered by the grouped trigger above; keep the dedicated message
-- for callers that update only that column.
CREATE TRIGGER plans_impact_provenance_immutable
BEFORE UPDATE OF impact_provenance
ON plans
WHEN OLD.impact_provenance <> NEW.impact_provenance
BEGIN
	SELECT RAISE(ABORT, 'plans.impact_provenance is immutable: it records how the approved snapshot was produced');
END;
