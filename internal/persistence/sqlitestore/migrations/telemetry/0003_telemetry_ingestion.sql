-- Issue #10: heartbeat deduplication and liveness bookkeeping.
--
-- Issue #4 owns the base schema. This migration is additive: it adds the liveness state
-- the telemetry path needs and changes no existing table's meaning. The metric, event and
-- inventory tables themselves were created in 0001 so this Issue only writes to them.

-- The contract's Node carries last_heartbeat_at but the base schema did not. It is the
-- server's receive instant of the last accepted heartbeat, not the Agent-reported sent_at:
-- liveness must not be steerable by a skewed Agent clock. The heartbeat ledger keeps the
-- reported source time separately.
ALTER TABLE nodes ADD COLUMN last_heartbeat_at TEXT;
CREATE INDEX nodes_last_heartbeat_idx ON nodes (last_heartbeat_at);

-- Heartbeat idempotency. (agent_id, sent_at) is the contract's key, so a retry of the same
-- report is recognised instead of being applied twice. The ledger is deliberately not the
-- liveness source: node_connectivity is, and it advances on receive time.
CREATE TABLE agent_heartbeats (
	agent_id    TEXT NOT NULL REFERENCES agent_identities (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	sent_at     TEXT NOT NULL,
	received_at TEXT NOT NULL,
	PRIMARY KEY (agent_id, sent_at),
	CHECK (length(sent_at) >= 20 AND substr(sent_at, -1) = 'Z'),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

CREATE INDEX agent_heartbeats_received_idx ON agent_heartbeats (received_at);

-- Current liveness classification per node.
--
-- This is intentionally separate from nodes.status. The Node lifecycle is a contract state
-- machine owned by the node/identity work (#9/#20); a missing heartbeat is evidence, not an
-- authorization to move that machine. A sweep updates this table and records an event; it
-- never writes nodes.status.
CREATE TABLE node_connectivity (
	node_id           TEXT NOT NULL PRIMARY KEY REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	state             TEXT NOT NULL CHECK (state IN ('online', 'unstable', 'offline')),
	since             TEXT NOT NULL,
	last_heartbeat_at TEXT,
	updated_at        TEXT NOT NULL,
	CHECK (length(since) >= 20 AND substr(since, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (last_heartbeat_at IS NULL OR
		(length(last_heartbeat_at) >= 20 AND substr(last_heartbeat_at, -1) = 'Z')),
	-- An online row without a heartbeat instant would make "time since last seen"
	-- unanswerable, which is the only thing this table exists to answer.
	CHECK (state <> 'online' OR last_heartbeat_at IS NOT NULL)
) STRICT;

CREATE INDEX node_connectivity_state_idx ON node_connectivity (state);
