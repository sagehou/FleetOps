-- Issue #28: indexes for the bounded retention queries.
--
-- Every category deletes by age with LIMIT, so the age column must be indexed on its own. The
-- existing indexes are documented in 0001 and 0020; they are composite indexes whose leading
-- column is a node/agent/series, and none of them can serve a global "oldest rows first" scan.
-- Without these indexes a sweep would scan the whole table for each batch, which is exactly the
-- long write transaction the batch design is meant to avoid.
--
-- The indexes are additive and do not change any table's meaning. They are partial where the
-- retention predicate is partial, so index maintenance stays proportional to the rows a retention
-- rule can actually remove.

-- Raw metric samples: retention orders by sample time.
CREATE INDEX metric_samples_sampled_at_idx ON metric_samples (sampled_at);

-- Aggregated rollups: retention orders by the end of the aggregation window.
CREATE INDEX metric_aggregates_window_end_idx ON metric_aggregates (window_end);

-- Batch metadata is removed only after its children are gone; the cleanup still scans by receive
-- time. The existing node/agent composite indexes cannot serve that global scan.
CREATE INDEX metric_batches_received_at_idx ON metric_batches (received_at);
CREATE INDEX event_batches_received_at_idx ON event_batches (received_at);

-- Task-result retention selects only finished tasks, so a partial index keeps every live task out
-- of the index entirely.
CREATE INDEX tasks_finished_at_idx ON tasks (finished_at) WHERE finished_at IS NOT NULL;

-- Notification retention selects only terminal deliveries. A partial index on updated_at is
-- smaller than the full queue index and matches the predicate the scheduler uses.
CREATE INDEX notifications_retention_idx
	ON notifications (updated_at)
	WHERE state IN ('delivered', 'failed', 'expired');
