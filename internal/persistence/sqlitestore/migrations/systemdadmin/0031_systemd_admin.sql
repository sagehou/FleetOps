-- 0031_systemd_admin.sql
--
-- Issue #54: protected systemd management state and the approved drop-in revisions.
--
-- The migration is additive: it creates two tables, their indexes and one trigger. No existing
-- table changes meaning. The version is the next contiguous number after 0030 on main: #45 took
-- 0029 and #43 took 0030, so #54 is renumbered to 0031 rather than editing them.
--
-- Two properties are structural:
--
--   1. A unit is not manageable merely because it was observed. `systemd_unit_management` records
--      the operator decision (`discovered` is the default, `managed` is required before the full
--      administrative verbs and drop-ins are planned). An Agent report can never write it: only
--      the authenticated Control Plane service does, and the audit event commits beside it.
--   2. A drop-in revision carries the exact approved content so the task can transport it, but the
--      audit path stores hashes only. The content column is therefore never copied into
--      `audit_events`; the service reads it by plan id and the Agent receives it in the task's
--      opaque checkpoint, where the approved parameter hash binds it.
--
-- `systemd_dropin_revisions` is keyed by a UUID because two plans may carry identical content for
-- different units. The content digest is indexed for an operator lookup, not as the identity.

CREATE TABLE systemd_unit_management (
	node_id       TEXT NOT NULL REFERENCES nodes (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	resource_id   TEXT NOT NULL REFERENCES resources (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	unit_name     TEXT NOT NULL,
	state         TEXT NOT NULL CHECK (state IN ('discovered', 'managed', 'ignored')),
	updated_by_kind TEXT NOT NULL CHECK (updated_by_kind IN ('user', 'service')),
	updated_by_id TEXT NOT NULL,
	updated_at    TEXT NOT NULL,
	PRIMARY KEY (node_id, resource_id),
	CHECK (length(node_id) = 36),
	CHECK (length(resource_id) = 36),
	CHECK (length(unit_name) BETWEEN 1 AND 256),
	CHECK (length(updated_by_id) BETWEEN 1 AND 128),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX systemd_unit_management_state_idx
	ON systemd_unit_management (node_id, state, unit_name);

CREATE TABLE systemd_dropin_revisions (
	id              TEXT NOT NULL PRIMARY KEY,
	plan_id         TEXT,
	task_id         TEXT,
	node_id         TEXT NOT NULL,
	resource_id     TEXT NOT NULL,
	unit_name       TEXT NOT NULL,
	dropin_name     TEXT NOT NULL,
	-- content is the exact approved file body. It is bounded by the service and the domain
	-- (16 KiB); the CHECK is the last line of defence against a schema-level widening.
	content         TEXT NOT NULL,
	content_digest  TEXT NOT NULL,
	-- before_digest is the content the operator expected to replace, or the literal 'absent'.
	before_digest   TEXT NOT NULL DEFAULT '',
	-- before_content is the last FleetOps-managed version when one exist; it is used only to
	-- render the approval diff. Current host content is re-read by the Agent at execution.
	before_content  TEXT,
	status          TEXT NOT NULL CHECK (status IN ('planned', 'applied', 'rolled_back', 'failed')),
	created_by_kind TEXT NOT NULL CHECK (created_by_kind IN ('user', 'service')),
	created_by_id   TEXT NOT NULL,
	created_at      TEXT NOT NULL,
	updated_at      TEXT NOT NULL,
	CHECK (length(id) = 36),
	CHECK (plan_id IS NULL OR length(plan_id) BETWEEN 1 AND 128),
	CHECK (task_id IS NULL OR length(task_id) BETWEEN 1 AND 128),
	CHECK (length(node_id) = 36),
	CHECK (length(resource_id) = 36),
	CHECK (length(unit_name) BETWEEN 1 AND 256),
	CHECK (length(dropin_name) BETWEEN 6 AND 96 AND dropin_name LIKE '%.conf'),
	CHECK (length(content) BETWEEN 1 AND 16384),
	CHECK (length(content_digest) = 71 AND substr(content_digest, 1, 7) = 'sha256:'),
	CHECK (length(before_digest) BETWEEN 0 AND 71),
	CHECK (before_content IS NULL OR length(before_content) <= 16384),
	CHECK (length(created_by_id) BETWEEN 1 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

-- One plan binds at most one revision. The unique index is the compare-and-set that stops a
-- retried planner from attaching a second content body to an already approved plan.
CREATE UNIQUE INDEX systemd_dropin_revisions_plan_idx
	ON systemd_dropin_revisions (plan_id) WHERE plan_id IS NOT NULL;
CREATE INDEX systemd_dropin_revisions_unit_idx
	ON systemd_dropin_revisions (node_id, resource_id, created_at DESC);
CREATE INDEX systemd_dropin_revisions_digest_idx
	ON systemd_dropin_revisions (content_digest);

-- A revision body is immutable after it is created. Only the plan/task binding and the result
-- status may advance, and the trigger refuses a changed body or digest even through a direct SQL
-- write. That is what makes the approval's content digest meaningful after the fact.
CREATE TRIGGER systemd_dropin_revisions_content_immutable
BEFORE UPDATE OF content, content_digest, unit_name, dropin_name, node_id, resource_id
ON systemd_dropin_revisions
FOR EACH ROW
WHEN OLD.content <> NEW.content
  OR OLD.content_digest <> NEW.content_digest
  OR OLD.unit_name <> NEW.unit_name
  OR OLD.dropin_name <> NEW.dropin_name
  OR OLD.node_id <> NEW.node_id
  OR OLD.resource_id <> NEW.resource_id
BEGIN
	SELECT RAISE(ABORT, 'systemd drop-in revision content is immutable');
END;
