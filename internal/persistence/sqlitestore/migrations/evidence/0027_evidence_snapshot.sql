-- 0027_evidence_snapshot.sql
--
-- Issue #44: the evidence snapshot, its core evidence items and their source provenance.
--
-- This migration is additive. It creates five tables and their indexes; no existing table changes
-- meaning. Packaging, redaction passes, ZIP writing and delivery are #45-#49 and add their own
-- migrations.
--
-- Why a snapshot table rather than reusing `exports` (0001):
--
--   * an export is a delivery artefact with a lifecycle and a Legal Hold; a snapshot is the frozen
--     evidence a delivery packages. One snapshot may be packaged more than once (a re-export is a
--     new export of the same frozen scope), and an export may be created before its snapshot is
--     collected, so neither identity can own the other;
--   * the #44 acceptance criterion is "after freezing, new data never joins the snapshot". That is
--     enforced here by refusing every mutation of a stored snapshot and its rows, not by
--     convention in a service.
--
-- Two rules are structural rather than documented:
--
--   1. Write-once. Triggers reject UPDATE and DELETE on evidence_snapshots and evidence_items. A
--      re-collection inserts a new snapshot id; it never rewrites the existing row.
--   2. Provenance is mandatory. Every item carries a source class, the stable identity of the
--      original record, a collector and a collection instant, so an item that cannot be traced
--      back cannot be stored at all.

CREATE TABLE evidence_snapshots (
	id                  TEXT    NOT NULL PRIMARY KEY,
	task_id             TEXT    NOT NULL,
	plan_id             TEXT,
	plan_fingerprint    TEXT    NOT NULL DEFAULT '',
	-- scope is the frozen coverage: the resource scopes this snapshot claims to cover.
	scope               TEXT    NOT NULL CHECK (json_valid(scope) AND json_type(scope) = 'array'),
	-- cutoff_at is the frozen evidence cutoff. An item collected after it can never join.
	cutoff_at           TEXT    NOT NULL,
	-- collected_at is the Control Plane instant the snapshot was frozen. It is not a source time.
	collected_at        TEXT    NOT NULL,
	created_by_kind     TEXT    NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id       TEXT    NOT NULL,
	created_by_agent_id TEXT,
	-- The referenced #33 audit interval. This table references the chain; it never copies an
	-- event, a hash or a signature, so retracting a claim about the chain has one owner.
	audit_first_sequence INTEGER NOT NULL CHECK (audit_first_sequence >= 1),
	audit_last_sequence  INTEGER NOT NULL,
	audit_event_count    INTEGER NOT NULL CHECK (audit_event_count >= 1),
	audit_checkpoint_id  TEXT NOT NULL DEFAULT '',
	-- content_digest covers the frozen content. A reader recomputes it before trusting the rows.
	content_digest      TEXT    NOT NULL,
	item_count          INTEGER NOT NULL CHECK (item_count >= 0),
	conflict_count      INTEGER NOT NULL CHECK (conflict_count >= 0),
	CHECK (length(id) = 36),
	CHECK (length(task_id) BETWEEN 1 AND 128),
	CHECK (plan_id IS NULL OR length(plan_id) BETWEEN 1 AND 128),
	CHECK (length(plan_fingerprint) <= 128),
	CHECK (length(created_by_id) BETWEEN 1 AND 128),
	CHECK (created_by_agent_id IS NULL OR length(created_by_agent_id) BETWEEN 1 AND 128),
	CHECK (length(cutoff_at) >= 20 AND substr(cutoff_at, -1) = 'Z'),
	CHECK (length(collected_at) >= 20 AND substr(collected_at, -1) = 'Z'),
	CHECK (length(audit_checkpoint_id) <= 128),
	CHECK (length(content_digest) = 64 AND content_digest = lower(content_digest)),
	-- The interval must be coherent at rest as well as in the model.
	CHECK (audit_last_sequence >= audit_first_sequence),
	CHECK (audit_event_count = audit_last_sequence - audit_first_sequence + 1),
	-- A snapshot is always frozen at or after the cutoff it claims.
	CHECK (collected_at >= cutoff_at)
) STRICT;

-- The operator read is "the evidence for this task", newest first.
CREATE INDEX evidence_snapshots_task_idx ON evidence_snapshots (task_id, collected_at DESC);
-- The list is ordered by collection instant, and the cursor is that instant plus id.
CREATE INDEX evidence_snapshots_collected_idx ON evidence_snapshots (collected_at DESC, id);

CREATE TABLE evidence_items (
	snapshot_id     TEXT NOT NULL
		REFERENCES evidence_snapshots (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	id              TEXT NOT NULL,
	kind            TEXT NOT NULL
		CHECK (kind IN ('node_status', 'config_fingerprint', 'task_record', 'approval_record',
			'audit_chain_position', 'log_fragment', 'command_output', 'resource_snapshot',
			'user_attachment')),
	-- Source provenance. `source` is where the value came from, never whether it is true.
	source          TEXT NOT NULL
		CHECK (source IN ('control_plane_generated', 'agent_collected', 'agent_reported',
			'user_uploaded', 'fleetops_processed')),
	source_id       TEXT NOT NULL,
	collector       TEXT NOT NULL,
	collected_at    TEXT NOT NULL,
	-- source_time is the source-local rendering, preserved as provenance only.
	source_time_local    TEXT,
	source_time_zone     TEXT,
	source_time_offset   INTEGER,
	-- clock_sync is the node clock's trust state at collection time. It never changes an instant.
	clock_sync_synchronized INTEGER CHECK (clock_sync_synchronized IS NULL OR clock_sync_synchronized IN (0, 1)),
	clock_sync_offset       REAL,
	clock_sync_confidence   TEXT,
	content_digest  TEXT NOT NULL DEFAULT '',
	-- processing_chain records derived steps (redaction, decoding) as a JSON array of rule
	-- identifiers and counts. It never carries a removed value.
	processing_chain TEXT NOT NULL DEFAULT '[]'
		CHECK (json_valid(processing_chain) AND json_type(processing_chain) = 'array'),
	sensitivity     TEXT NOT NULL DEFAULT 'internal'
		CHECK (sensitivity IN ('public', 'internal', 'sensitive', 'secret')),
	-- A partial item is allowed only with a declared reason; a complete one carries neither.
	partial         INTEGER NOT NULL DEFAULT 0 CHECK (partial IN (0, 1)),
	gap_reason      TEXT NOT NULL DEFAULT ''
		CHECK (gap_reason IN ('', 'not_collected', 'retention_elapsed', 'collection_failed',
			'excluded_by_policy', 'permission_denied', 'quarantined', 'unsupported_type')),
	gap_detail      TEXT NOT NULL DEFAULT '',
	-- The subject identities the item is about. At least one is required.
	subject_node_id     TEXT,
	subject_resource_id TEXT,
	subject_task_id     TEXT,
	subject_plan_id     TEXT,
	subject_approval_id TEXT,
	-- The kind-specific reference, stored as one JSON document so a new #45-#49 reference shape
	-- does not require a schema change. Its content digest is covered by the snapshot digest.
	reference       TEXT NOT NULL CHECK (json_valid(reference) AND json_type(reference) = 'object'),
	PRIMARY KEY (snapshot_id, id),
	CHECK (length(id) BETWEEN 1 AND 128),
	CHECK (length(source_id) BETWEEN 1 AND 256),
	CHECK (length(collector) BETWEEN 1 AND 256),
	CHECK (length(collected_at) >= 20 AND substr(collected_at, -1) = 'Z'),
	CHECK (source_time_local IS NULL OR length(source_time_local) <= 64),
	CHECK (source_time_zone IS NULL OR length(source_time_zone) <= 64),
	CHECK (source_time_offset IS NULL OR (source_time_offset >= -86400 AND source_time_offset <= 86400)),
	CHECK (clock_sync_offset IS NULL OR (clock_sync_offset >= -86400 AND clock_sync_offset <= 86400)),
	CHECK (clock_sync_confidence IS NULL OR length(clock_sync_confidence) <= 64),
	CHECK (content_digest = '' OR
		(length(content_digest) = 64 AND content_digest = lower(content_digest))),
	CHECK (length(gap_detail) <= 512),
	CHECK (subject_node_id IS NULL OR length(subject_node_id) BETWEEN 1 AND 128),
	CHECK (subject_resource_id IS NULL OR length(subject_resource_id) BETWEEN 1 AND 128),
	CHECK (subject_task_id IS NULL OR length(subject_task_id) BETWEEN 1 AND 128),
	CHECK (subject_plan_id IS NULL OR length(subject_plan_id) BETWEEN 1 AND 128),
	CHECK (subject_approval_id IS NULL OR length(subject_approval_id) BETWEEN 1 AND 128),
	-- An item must name at least one subject identity: unattributable evidence is refused.
	CHECK (subject_node_id IS NOT NULL OR subject_resource_id IS NOT NULL
		OR subject_task_id IS NOT NULL OR subject_plan_id IS NOT NULL
		OR subject_approval_id IS NOT NULL),
	-- A partial item needs a reason; a complete item must not claim one.
	CHECK ((partial = 1) = (gap_reason <> ''))
) STRICT;

CREATE INDEX evidence_items_kind_idx ON evidence_items (snapshot_id, kind);

-- ---------------------------------------------------------------------------
-- Node identities: every node one snapshot references.
--
-- A snapshot is readable only when the caller's scope covers all of it, so an authorization check
-- has to ask "which nodes does this snapshot mention" without parsing item references. That set is
-- the union of the frozen scope and the nodes the items are about; the model requires the second to
-- be a subset of the first (EvidenceSnapshot.ValidateScope), so in a valid snapshot this table is
-- exactly the scope's node set.
--
-- Keeping it normalized makes the list filter a plain NOT EXISTS over an indexed column instead of a
-- JSON path over `scope`, which is both faster and readable. It also makes "any item is visible"
-- impossible to express by accident: the query must check that *no* node is outside the grant.
CREATE TABLE evidence_snapshot_nodes (
	snapshot_id TEXT NOT NULL
		REFERENCES evidence_snapshots (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	node_id     TEXT NOT NULL,
	PRIMARY KEY (snapshot_id, node_id),
	CHECK (length(node_id) BETWEEN 1 AND 128)
) STRICT;

-- The list filter scans this table per candidate snapshot, so it leads with the node.
CREATE INDEX evidence_snapshot_nodes_node_idx ON evidence_snapshot_nodes (node_id, snapshot_id);

-- ---------------------------------------------------------------------------
-- Declared gaps: the optional evidence that is absent, with source, reason and time.
--
-- Core evidence never appears here. The CHECK below restricts the kind set to the auxiliary kinds,
-- so a caller cannot describe a missing task record, approval or audit interval as an acceptable
-- gap; the model refuses such a snapshot outright (EvidenceSnapshot.ValidateCore), and
-- domain.RequiredEvidenceKinds decides per snapshot which core kinds that task actually required.
-- A configuration fingerprint is auxiliary: a freshly enrolled node legitimately has none yet.
-- ---------------------------------------------------------------------------
CREATE TABLE evidence_missing (
	snapshot_id     TEXT NOT NULL
		REFERENCES evidence_snapshots (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	-- order_index is the position in the snapshot's declared gap list. It is the primary key
	-- rather than (kind, source) because one snapshot may legitimately have the same kind of gap for
	-- several subjects: two covered nodes can both lack a configuration fingerprint, and collapsing
	-- them would silently drop one node's declared absence.
	order_index     INTEGER NOT NULL CHECK (order_index >= 0),
	kind            TEXT NOT NULL
		CHECK (kind IN ('config_fingerprint', 'log_fragment', 'command_output',
			'resource_snapshot', 'user_attachment')),
	subject_node_id     TEXT,
	subject_resource_id TEXT,
	subject_task_id     TEXT,
	subject_plan_id     TEXT,
	subject_approval_id TEXT,
	source          TEXT NOT NULL,
	reason          TEXT NOT NULL
		CHECK (reason IN ('not_collected', 'retention_elapsed', 'collection_failed',
			'excluded_by_policy', 'permission_denied', 'quarantined', 'unsupported_type')),
	recorded_at     TEXT NOT NULL,
	detail          TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (snapshot_id, order_index),
	CHECK (length(source) BETWEEN 1 AND 128),
	CHECK (length(recorded_at) >= 20 AND substr(recorded_at, -1) = 'Z'),
	CHECK (length(detail) <= 512)
) STRICT;

-- ---------------------------------------------------------------------------
-- Source conflicts: two sources asserted different content for the same subject and kind.
--
-- Both items stay in evidence_items. This table only records that they disagree, so an operator can
-- ask "which sources disagreed" without re-deriving it and without either source being discarded.
-- ---------------------------------------------------------------------------
CREATE TABLE evidence_conflicts (
	snapshot_id     TEXT NOT NULL
		REFERENCES evidence_snapshots (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	order_index     INTEGER NOT NULL CHECK (order_index >= 0),
	kind            TEXT NOT NULL,
	subject_node_id     TEXT,
	subject_resource_id TEXT,
	subject_task_id     TEXT,
	subject_plan_id     TEXT,
	subject_approval_id TEXT,
	-- item_ids is the JSON array of every item on every side of the disagreement.
	item_ids        TEXT NOT NULL CHECK (json_valid(item_ids) AND json_type(item_ids) = 'array'),
	detected_at     TEXT NOT NULL,
	PRIMARY KEY (snapshot_id, order_index),
	CHECK (json_array_length(item_ids) >= 2),
	CHECK (length(detected_at) >= 20 AND substr(detected_at, -1) = 'Z')
) STRICT;

-- ---------------------------------------------------------------------------
-- Write-once enforcement.
--
-- The repository has no update or delete method, but a rule that only the repository follows is
-- not a storage invariant. These triggers make a direct UPDATE or DELETE fail, so "a frozen
-- snapshot is immutable" survives a bug in a caller, a migration script or an operator with a
-- SQLite shell.
-- ---------------------------------------------------------------------------
CREATE TRIGGER evidence_snapshots_immutable
BEFORE UPDATE ON evidence_snapshots
BEGIN
	SELECT RAISE(ABORT, 'evidence snapshots are write-once: update refused');
END;

CREATE TRIGGER evidence_snapshots_no_delete
BEFORE DELETE ON evidence_snapshots
BEGIN
	SELECT RAISE(ABORT, 'evidence snapshots are retained: delete refused');
END;

CREATE TRIGGER evidence_items_immutable
BEFORE UPDATE ON evidence_items
BEGIN
	SELECT RAISE(ABORT, 'evidence items are write-once: update refused');
END;

CREATE TRIGGER evidence_items_no_delete
BEFORE DELETE ON evidence_items
BEGIN
	SELECT RAISE(ABORT, 'evidence items are retained: delete refused');
END;

CREATE TRIGGER evidence_snapshot_nodes_immutable
BEFORE UPDATE ON evidence_snapshot_nodes
BEGIN
	SELECT RAISE(ABORT, 'evidence snapshot node identities are write-once: update refused');
END;

CREATE TRIGGER evidence_snapshot_nodes_no_delete
BEFORE DELETE ON evidence_snapshot_nodes
BEGIN
	SELECT RAISE(ABORT, 'evidence snapshot node identities are retained: delete refused');
END;

CREATE TRIGGER evidence_missing_immutable
BEFORE UPDATE ON evidence_missing
BEGIN
	SELECT RAISE(ABORT, 'declared evidence gaps are write-once: update refused');
END;

CREATE TRIGGER evidence_missing_no_delete
BEFORE DELETE ON evidence_missing
BEGIN
	SELECT RAISE(ABORT, 'declared evidence gaps are retained: delete refused');
END;

CREATE TRIGGER evidence_conflicts_immutable
BEFORE UPDATE ON evidence_conflicts
BEGIN
	SELECT RAISE(ABORT, 'evidence conflicts are write-once: update refused');
END;

CREATE TRIGGER evidence_conflicts_no_delete
BEFORE DELETE ON evidence_conflicts
BEGIN
	SELECT RAISE(ABORT, 'evidence conflicts are retained: delete refused');
END;
