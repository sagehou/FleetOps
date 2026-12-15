-- 0036_metric_aggregate_labels.sql
--
-- Issue #84: MetricBatchItem gains optional labels so Counter and State rollups can aggregate
-- by (series_key, labels) instead of falling back to raw samples. The rollup identity is now
-- (batch_id, series_key, labels, window_start, window_end), and the read path keys on
-- (node_id, series_key, labels, window_end).
--
-- SQLite cannot extend a PRIMARY KEY in place, so the table is rebuilt with the same columns,
-- foreign keys and kind-specific CHECK constraints plus the labels column. Every existing row
-- is copied with labels = '{}': pre-#84 rollups were label-free, and {} is the canonical
-- empty label set, so old rows stay readable with an empty labels map. The indexes 0020 and
-- 0023 created are recreated alongside the new dimension index because dropping the old table
-- drops its indexes too.

CREATE TABLE metric_aggregates_new (
	batch_id        TEXT    NOT NULL REFERENCES metric_batches (batch_id) ON DELETE CASCADE ON UPDATE RESTRICT,
	node_id         TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	agent_id        TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	series_key      TEXT    NOT NULL,
	labels          TEXT    NOT NULL DEFAULT '{}' CHECK (json_valid(labels) AND json_type(labels) = 'object'),
	kind            TEXT    NOT NULL CHECK (kind IN ('gauge', 'counter', 'state')),
	unit            TEXT    NOT NULL
		CHECK (unit IN ('percent', 'bytes', 'bytes_per_second', 'count', 'seconds',
			'milliseconds', 'celsius', 'watts', 'bool', 'ratio')),
	window_start    TEXT    NOT NULL,
	window_end      TEXT    NOT NULL,
	sample_count    INTEGER NOT NULL CHECK (sample_count >= 1),
	min             REAL,
	max             REAL,
	avg             REAL,
	last            REAL,
	delta           REAL,
	rate_per_second REAL,
	state_value     TEXT    NOT NULL DEFAULT '',
	transitions     INTEGER NOT NULL DEFAULT 0 CHECK (transitions >= 0),
	received_at     TEXT    NOT NULL,
	PRIMARY KEY (batch_id, series_key, labels, window_start, window_end),
	CHECK (length(series_key) BETWEEN 1 AND 256),
	CHECK (window_end >= window_start),
	CHECK (length(window_start) >= 20 AND substr(window_start, -1) = 'Z'),
	CHECK (length(window_end) >= 20 AND substr(window_end, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z'),
	CHECK (kind <> 'gauge' OR (min IS NOT NULL AND max IS NOT NULL AND avg IS NOT NULL AND last IS NOT NULL)),
	CHECK (kind <> 'counter' OR (delta IS NOT NULL AND rate_per_second IS NOT NULL)),
	CHECK (kind <> 'state' OR state_value <> '')
) STRICT;

INSERT INTO metric_aggregates_new (
	batch_id, node_id, agent_id, series_key, labels, kind, unit,
	window_start, window_end, sample_count, min, max, avg, last,
	delta, rate_per_second, state_value, transitions, received_at
)
SELECT
	batch_id, node_id, agent_id, series_key, '{}', kind, unit,
	window_start, window_end, sample_count, min, max, avg, last,
	delta, rate_per_second, state_value, transitions, received_at
FROM metric_aggregates;

DROP TABLE metric_aggregates;
ALTER TABLE metric_aggregates_new RENAME TO metric_aggregates;

-- Preserve the indexes 0020 and 0023 created, then add the dimensional read index.
CREATE INDEX metric_aggregates_node_series_idx
	ON metric_aggregates (node_id, series_key, window_end);
CREATE INDEX metric_aggregates_batch_idx
	ON metric_aggregates (batch_id);
CREATE INDEX metric_aggregates_window_end_idx
	ON metric_aggregates (window_end);
CREATE INDEX metric_aggregates_dimension_idx
	ON metric_aggregates (node_id, series_key, labels, window_end);

-- Refresh the planner statistics for the rebuilt table so the new dimension index is chosen
-- by the read query without falling back to a table scan or a stale pre-rebuild entry.
ANALYZE metric_aggregates;
