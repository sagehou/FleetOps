-- Issue #32: aggregated rollups for normal-density metric uploads.
--
-- The base schema stores raw samples. Normal windows are aggregated by the Agent and carry
-- one MetricBatchItem per series instead of every raw sample; those rollups need their own
-- table so replaying a batch can never double-count them. The batch id is part of the key,
-- and a replayed batch is recognised before any aggregate row is written.
--
-- MetricBatchItem has no labels in the frozen contract, so the Agent only aggregates
-- label-free series. This table therefore has no label column: an aggregate's identity is its
-- series key and window. Dimensional series remain raw samples, which keeps the two paths
-- unambiguous.

CREATE TABLE metric_aggregates (
	batch_id        TEXT    NOT NULL REFERENCES metric_batches (batch_id) ON DELETE CASCADE ON UPDATE RESTRICT,
	node_id         TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	agent_id        TEXT    NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	series_key      TEXT    NOT NULL,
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
	PRIMARY KEY (batch_id, series_key, window_start, window_end),
	CHECK (length(series_key) BETWEEN 1 AND 256),
	CHECK (window_end >= window_start),
	CHECK (length(window_start) >= 20 AND substr(window_start, -1) = 'Z'),
	CHECK (length(window_end) >= 20 AND substr(window_end, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z'),
	-- The contract's kind-specific shape is enforced in storage as well as in the domain
	-- validator: a gauge without min/max/avg/last or a counter without delta/rate would be
	-- unreadable evidence and must not be silently accepted.
	CHECK (kind <> 'gauge' OR (min IS NOT NULL AND max IS NOT NULL AND avg IS NOT NULL AND last IS NOT NULL)),
	CHECK (kind <> 'counter' OR (delta IS NOT NULL AND rate_per_second IS NOT NULL)),
	CHECK (kind <> 'state' OR state_value <> '')
) STRICT;

CREATE INDEX metric_aggregates_node_series_idx
	ON metric_aggregates (node_id, series_key, window_end);
CREATE INDEX metric_aggregates_batch_idx
	ON metric_aggregates (batch_id);

-- The administrator baseline-reset entry. Baselines are local to the Agent, so the Control
-- Plane records an opaque token per node and delivers it on the Agent configuration response.
-- The Agent keeps the last token it applied and resets its learned windows when the token
-- changes, which makes the reset observable without adding a second control channel.
CREATE TABLE telemetry_baseline_resets (
	node_id      TEXT NOT NULL PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	token        TEXT NOT NULL,
	requested_at TEXT NOT NULL,
	requested_by TEXT NOT NULL DEFAULT '',
	CHECK (length(token) BETWEEN 1 AND 64),
	CHECK (length(requested_at) >= 20 AND substr(requested_at, -1) = 'Z')
) STRICT;
