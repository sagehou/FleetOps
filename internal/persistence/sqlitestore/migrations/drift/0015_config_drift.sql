-- 0015_config_drift.sql
--
-- Issue #22 detects configuration drift on the Agent and reports it through the existing event
-- pipeline. This migration adds the Control Plane's read-optimised projection of that event
-- stream.
--
-- Why a projection rather than querying events:
--
--   * "what is drifted on this node right now" is one indexed lookup instead of decoding a
--     history of JSON payloads;
--   * the aggregate view (counts by kind/state/classification) can be answered by the database
--     under the caller's scope, before a page boundary, instead of in the service;
--   * the events table stays the append-only history and is never rewritten by this feature.
--
-- The row is written in the same transaction as the drift event, so a stored event always has its
-- projection and a replayed event cannot create a second episode.
--
-- Nothing existing is altered: the table, its indexes and its constraints are additive.

CREATE TABLE config_drift (
	node_id             TEXT    NOT NULL REFERENCES nodes (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	-- resource_kind is a stable machine value such as docker_container or systemd_unit.
	resource_kind       TEXT    NOT NULL
		CHECK (resource_kind IN ('docker_container', 'compose_service', 'systemd_unit',
			'agent_config', 'file')),
	-- resource_key is the identity within the kind: a container id, project/service, unit name,
	-- Agent configuration name or registered path.
	resource_key        TEXT    NOT NULL,
	-- resource_id is the Resource Graph identity when one exists. Agent configuration and files
	-- have none, so it is nullable rather than an invented id.
	resource_id         TEXT,
	display_name        TEXT    NOT NULL DEFAULT '',
	-- state says whether the configuration still differs from the confirmed baseline.
	state               TEXT    NOT NULL CHECK (state IN ('active', 'cleared')),
	change_type         TEXT    NOT NULL
		CHECK (change_type IN ('added', 'removed', 'modified', 'permission_changed', 'recovered')),
	-- classification separates a planned rollout from an unplanned edit.
	classification      TEXT    NOT NULL
		CHECK (classification IN ('expected_change', 'unplanned_change')),
	severity            TEXT    NOT NULL CHECK (severity IN ('info', 'warning', 'error', 'critical')),
	-- fingerprint_version is the algorithm that produced the diff. A newer version is stored as
	-- text and can be surfaced; it is never silently compared with the current one.
	fingerprint_version TEXT    NOT NULL,
	diff_digest         TEXT    NOT NULL,
	field_count         INTEGER NOT NULL DEFAULT 0 CHECK (field_count >= 0),
	occurrence_count    INTEGER NOT NULL DEFAULT 1 CHECK (occurrence_count >= 1),
	first_detected_at   TEXT    NOT NULL,
	last_detected_at    TEXT    NOT NULL,
	cleared_at          TEXT,
	-- payload is the redacted structured diff exactly as it arrived. Secret values never reach
	-- this column: the Agent redacts before uploading and the Control Plane validates the shape.
	payload             TEXT    NOT NULL
		CHECK (json_valid(payload) AND json_type(payload) = 'object'),
	received_at         TEXT    NOT NULL,
	PRIMARY KEY (node_id, resource_kind, resource_key),
	CHECK (length(resource_key) BETWEEN 1 AND 512),
	CHECK (length(resource_id) <= 128),
	CHECK (length(display_name) <= 256),
	CHECK (length(fingerprint_version) BETWEEN 1 AND 64),
	CHECK (length(diff_digest) BETWEEN 1 AND 128),
	CHECK (length(first_detected_at) >= 20 AND substr(first_detected_at, -1) = 'Z'),
	CHECK (length(last_detected_at) >= 20 AND substr(last_detected_at, -1) = 'Z'),
	CHECK (cleared_at IS NULL OR (length(cleared_at) >= 20 AND substr(cleared_at, -1) = 'Z')),
	CHECK (length(received_at) >= 20 AND substr(received_at, -1) = 'Z')
) STRICT;

-- The operator read is "active drift on these nodes", so state leads the scan after the scope.
CREATE INDEX config_drift_active_idx ON config_drift (state, node_id, resource_kind);
-- The resource graph can ask which resources drift without knowing the node first.
CREATE INDEX config_drift_resource_idx ON config_drift (resource_id);
-- The summary groups by kind and classification.
CREATE INDEX config_drift_summary_idx ON config_drift (node_id, resource_kind, classification);
