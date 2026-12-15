-- 0037_skills.sql
--
-- Issue #38: instance-level Skill core, GitHub distribution and installation provenance.
--
-- A Skill is declarative guidance, not an execution surface. This schema stores the declaration
-- exactly as it was verified, an immutable revision history for provenance and rollback, and one
-- installation row per scope/target that carries the independent version lock. No column stores a
-- credential: the declaration validator refuses secrets before anything reaches these tables.
--
-- The installation row keeps running tasks independent from package cleanup: uninstall marks the
-- row uninstalled and removes the active pointer, while an immutable revision row remains readable
-- for a task that already bound the version.

CREATE TABLE skills (
	id            TEXT NOT NULL PRIMARY KEY,
	name          TEXT NOT NULL UNIQUE,
	template_kind TEXT NOT NULL CHECK (template_kind IN ('official', 'shared', 'instance')),
	description   TEXT NOT NULL DEFAULT '',
	created_at    TEXT NOT NULL,
	updated_at    TEXT NOT NULL,
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(name) BETWEEN 2 AND 64),
	CHECK (length(description) <= 1024),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE TABLE skill_revisions (
	id               TEXT NOT NULL PRIMARY KEY,
	skill_id         TEXT NOT NULL REFERENCES skills (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	version          TEXT NOT NULL,
	source_kind      TEXT NOT NULL CHECK (source_kind IN ('github', 'bundle')),
	source_repository TEXT NOT NULL DEFAULT '',
	source_ref       TEXT NOT NULL DEFAULT '',
	source_path      TEXT NOT NULL DEFAULT '',
	content_sha256   TEXT NOT NULL,
	declaration_json TEXT NOT NULL
		CHECK (json_valid(declaration_json) AND json_type(declaration_json) = 'object'),
	installed_by_kind TEXT NOT NULL CHECK (installed_by_kind IN ('user', 'agent', 'service')),
	installed_by_id   TEXT NOT NULL,
	installed_at      TEXT NOT NULL,
	UNIQUE (skill_id, version, content_sha256, source_kind, source_repository, source_ref, source_path),
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(version) BETWEEN 5 AND 20),
	CHECK (length(source_repository) <= 256),
	CHECK (length(source_ref) <= 160),
	CHECK (length(source_path) <= 200),
	CHECK (length(content_sha256) = 64 AND content_sha256 = lower(content_sha256)),
	CHECK (length(installed_by_id) BETWEEN 1 AND 128),
	CHECK (length(installed_at) >= 20 AND substr(installed_at, -1) = 'Z')
) STRICT;

CREATE TABLE skill_installs (
	id             TEXT NOT NULL PRIMARY KEY,
	skill_id       TEXT NOT NULL REFERENCES skills (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	skill_name     TEXT NOT NULL,
	scope          TEXT NOT NULL CHECK (scope IN ('global', 'project')),
	scope_key      TEXT NOT NULL DEFAULT '',
	install_path   TEXT NOT NULL,
	revision_id    TEXT NOT NULL REFERENCES skill_revisions (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	version        TEXT NOT NULL,
	content_sha256 TEXT NOT NULL,
	pinned         INTEGER NOT NULL DEFAULT 0 CHECK (pinned IN (0, 1)),
	status         TEXT NOT NULL CHECK (status IN ('installed', 'uninstalled')),
	installed_at   TEXT NOT NULL,
	updated_at     TEXT NOT NULL,
	UNIQUE (scope, scope_key, skill_id),
	CHECK (length(id) = 36 AND id = lower(id)),
	CHECK (length(skill_name) BETWEEN 2 AND 64),
	CHECK (scope <> 'global' OR scope_key = ''),
	CHECK (scope <> 'project' OR scope_key <> ''),
	CHECK (length(scope_key) <= 64),
	CHECK (length(install_path) BETWEEN 1 AND 1024),
	CHECK (length(version) BETWEEN 5 AND 20),
	CHECK (length(content_sha256) = 64 AND content_sha256 = lower(content_sha256)),
	CHECK (length(installed_at) >= 20 AND substr(installed_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z')
) STRICT;

CREATE INDEX skill_revisions_skill_idx ON skill_revisions (skill_id, installed_at DESC);
CREATE INDEX skill_installs_skill_idx ON skill_installs (skill_id, status);
CREATE INDEX skill_installs_active_idx ON skill_installs (status, skill_name)
	WHERE status = 'installed';