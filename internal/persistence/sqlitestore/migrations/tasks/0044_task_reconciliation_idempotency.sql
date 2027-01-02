-- 0044_task_reconciliation_idempotency.sql
--
-- Issue #162 (W04c): manual Unknown reconciliation requests carry an Idempotency-Key so a
-- retried submission replays the original decision instead of appending a correction or a
-- second ledger row. Automatic checks leave the column empty and are not deduplicated by it.

ALTER TABLE task_reconciliations ADD COLUMN idempotency_key TEXT NOT NULL DEFAULT ''
	CHECK (length(idempotency_key) <= 128);

CREATE UNIQUE INDEX task_reconciliations_idempotency_idx
	ON task_reconciliations (task_id, idempotency_key)
	WHERE idempotency_key <> '';
