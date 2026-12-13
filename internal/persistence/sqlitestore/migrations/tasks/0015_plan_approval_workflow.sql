-- 0015_plan_approval_workflow.sql
--
-- Dry Run plan and approval workflow (Issue #25).
--
-- Additive only. The `plans` and `approvals` tables were created by #4 (0001) with the full
-- contract shape and content-immutability triggers; this migration adds only what the approval
-- workflow needs to be idempotent and sweepable:
--
--   * plans.idempotency_key — a create retry with the same caller key must return the original
--     plan instead of creating a second one. The key is scoped to the creator, and an empty key
--     is allowed for callers that do not send `Idempotency-Key`; the partial unique index keeps
--     those rows from colliding with each other.
--
--   * approvals_one_pending_per_plan — a plan has at most one open decision. Without this, two
--     concurrent approvals could both be granted and the plan could be approved twice for two
--     different fingerprints in the reviewer's mind.
--
--   * approvals_pending_idx and plans_expiry_idx — the expiry sweeps read only rows that are still
--     open and due, so they must not scan every historical plan and approval.
--
-- Nothing here changes an existing column, trigger or enum. A database that never creates a plan
-- is unaffected.

ALTER TABLE plans ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''
	CHECK (length(idempotency_key) <= 128);

-- A caller's idempotency key identifies one plan. Empty keys are excluded so a caller that does
-- not use idempotency is not forced to reuse the first plan it ever created.
CREATE UNIQUE INDEX plans_idempotency_unique
	ON plans (created_by_kind, created_by_id, idempotency_key)
	WHERE idempotency_key <> '';

-- One plan has at most one open approval decision. A rejected or expired approval may be followed
-- by a new plan, not by a second decision on the same plan.
CREATE UNIQUE INDEX approvals_one_pending_per_plan
	ON approvals (plan_id)
	WHERE status = 'pending';

-- The approval expiry sweep.
CREATE INDEX approvals_pending_expiry_idx
	ON approvals (expires_at)
	WHERE status = 'pending';

-- The plan expiry sweep: proposed plans whose approval window closed and approved plans that were
-- never executed.
CREATE INDEX plans_expiry_idx
	ON plans (status, expires_at);
