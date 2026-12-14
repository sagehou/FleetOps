-- 0031_evidence_redaction.sql
--
-- Issue #45: the two-stage redaction run, the attachment decisions it made, and quarantine.
--
-- This migration is additive. It creates five tables and their indexes; no existing table changes
-- meaning. Packaging (ZIP writing), delivery, lifecycle and Legal Hold are #46-#49 and add their
-- own migrations.
--
-- Why a run table rather than columns on `evidence_snapshots` (0028):
--
--   * a snapshot is frozen evidence and is write-once; a redaction run is a *decision* about how
--     that evidence is delivered, and the same snapshot may be prepared for the AES-256 ZIP and for
--     the strict-redacted ordinary ZIP, which hide different categories and admit different
--     attachments. One snapshot can therefore have several runs, and neither identity can own the
--     other;
--   * Issue #45 requires both passes to have run before a package is produced. Storing the two
--     passes as a row set (one row per stage, with a fixed order) makes "one pass only" a record
--     the model has to refuse rather than a claim nobody can check.
--
-- Three rules are structural rather than documented:
--
--   1. Write-once. Triggers reject UPDATE and DELETE on the run, its documents and its attachment
--      rows. Re-preparing an export inserts a new run id; it never rewrites the decisions an earlier
--      run recorded.
--   2. Quarantine is retained. A quarantined attachment keeps its path, digest, size and the
--      signature version that flagged it even after the bytes are gone, so a reader can still
--      answer "what was it and why was it withheld".
--   3. A release is appended, never an edit. The original detection stays; the release row records
--      who cleared it, on what authority and with what rescan result.

CREATE TABLE evidence_redaction_runs (
	id                  TEXT NOT NULL PRIMARY KEY,
	snapshot_id         TEXT NOT NULL,
	task_id             TEXT NOT NULL,
	format              TEXT NOT NULL CHECK (format IN ('aes256_zip', 'strict_redacted_zip')),
	-- allow_unscanned is the explicit confirmation that lets an unscanned file into the AES-256 ZIP.
	-- It never admits a quarantined attachment; that is enforced by the model and re-derived on read.
	allow_unscanned     INTEGER NOT NULL DEFAULT 0 CHECK (allow_unscanned IN (0, 1)),
	rule_set_version    TEXT NOT NULL,
	profile             TEXT NOT NULL CHECK (profile IN ('standard', 'privacy', 'strict')),
	-- Two passes, in order: collection then export. A run without both cannot be constructed by the
	-- model; the CHECK here makes the same rule visible to a direct SQL reader.
	-- The two passes are JSON documents whose fields are lower_snake_case, matching the rest of the
	-- schema's JSON columns so a direct SQL reader can extract a value without a second mapping.
	collection_pass     TEXT NOT NULL
		CHECK (json_valid(collection_pass) AND json_type(collection_pass) = 'object'),
	export_pass         TEXT NOT NULL
		CHECK (json_valid(export_pass) AND json_type(export_pass) = 'object'),
	content_digest      TEXT NOT NULL,
	document_count      INTEGER NOT NULL CHECK (document_count >= 0),
	attachment_count    INTEGER NOT NULL CHECK (attachment_count >= 0),
	quarantined_count   INTEGER NOT NULL CHECK (quarantined_count >= 0),
	excluded_count      INTEGER NOT NULL CHECK (excluded_count >= 0),
	created_by_kind     TEXT NOT NULL CHECK (created_by_kind IN ('user', 'agent', 'service')),
	created_by_id       TEXT NOT NULL,
	created_by_agent_id TEXT,
	created_at          TEXT NOT NULL,
	CHECK (length(id) = 36),
	CHECK (length(snapshot_id) = 36),
	CHECK (length(task_id) BETWEEN 1 AND 128),
	CHECK (length(rule_set_version) BETWEEN 1 AND 64),
	CHECK (length(content_digest) = 64 AND content_digest = lower(content_digest)),
	CHECK (length(created_by_id) BETWEEN 1 AND 128),
	CHECK (created_by_agent_id IS NULL OR length(created_by_agent_id) BETWEEN 1 AND 128),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	-- Both passes must name the same rule set and profile as the run that contains them. A record
	-- whose passes disagree cannot be interpreted, so it is refused at rest as well as in the model.
	CHECK (json_extract(collection_pass, '$.stage') = 'collection'),
	CHECK (json_extract(export_pass, '$.stage') = 'export'),
	CHECK (json_extract(collection_pass, '$.rule_set_version') = rule_set_version),
	CHECK (json_extract(export_pass, '$.rule_set_version') = rule_set_version),
	CHECK (json_extract(collection_pass, '$.profile') = profile),
	CHECK (json_extract(export_pass, '$.profile') = profile)
) STRICT;

-- The operator read is "the redaction runs for this snapshot", newest first.
CREATE INDEX evidence_redaction_runs_snapshot_idx
	ON evidence_redaction_runs (snapshot_id, created_at DESC);
-- The list is ordered by creation instant, and the cursor is that instant plus id.
CREATE INDEX evidence_redaction_runs_created_idx
	ON evidence_redaction_runs (created_at DESC, id);

-- One redacted document per run. The derived copy itself belongs to the package (#46); what is kept
-- here is the identity, the before/after digest and the count, so a reader can prove redaction ran
-- without retaining the content it removed.
CREATE TABLE evidence_redaction_documents (
	run_id        TEXT NOT NULL
		REFERENCES evidence_redaction_runs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	name          TEXT NOT NULL,
	input_digest  TEXT NOT NULL,
	output_digest TEXT NOT NULL,
	field_count   INTEGER NOT NULL CHECK (field_count >= 0),
	changed       INTEGER NOT NULL CHECK (changed IN (0, 1)),
	PRIMARY KEY (run_id, name),
	CHECK (length(name) BETWEEN 1 AND 512),
	CHECK (length(input_digest) = 64 AND input_digest = lower(input_digest)),
	CHECK (length(output_digest) = 64 AND output_digest = lower(output_digest))
) STRICT;

-- One attachment decision per run.
CREATE TABLE evidence_redaction_attachments (
	run_id               TEXT NOT NULL
		REFERENCES evidence_redaction_runs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	attachment_id        TEXT NOT NULL,
	path                 TEXT NOT NULL,
	declared_type        TEXT NOT NULL,
	detected_type        TEXT NOT NULL,
	size_bytes           INTEGER NOT NULL CHECK (size_bytes >= 0),
	content_digest       TEXT NOT NULL,
	status               TEXT NOT NULL
		CHECK (status IN ('included', 'redacted', 'unscanned', 'excluded', 'quarantined')),
	scan_status          TEXT NOT NULL
		CHECK (scan_status IN ('clean', 'infected', 'failed', 'timeout', 'unavailable',
			'disabled', 'unscanned')),
	scan_engine          TEXT NOT NULL,
	scan_engine_version  TEXT NOT NULL DEFAULT '',
	signature_version    TEXT NOT NULL DEFAULT '',
	signature_date       TEXT,
	signature_stale      INTEGER NOT NULL DEFAULT 0 CHECK (signature_stale IN (0, 1)),
	-- The detection name, never the matched bytes.
	detection            TEXT NOT NULL DEFAULT '',
	detail               TEXT NOT NULL DEFAULT '',
	archive_report       TEXT NOT NULL DEFAULT 'null'
		CHECK (json_valid(archive_report)),
	scanned_at           TEXT NOT NULL,
	PRIMARY KEY (run_id, attachment_id),
	CHECK (length(attachment_id) BETWEEN 1 AND 128),
	CHECK (length(path) BETWEEN 1 AND 512),
	CHECK (length(declared_type) BETWEEN 1 AND 128),
	CHECK (length(detected_type) BETWEEN 1 AND 128),
	CHECK (length(content_digest) = 64 AND content_digest = lower(content_digest)),
	CHECK (length(scan_engine) BETWEEN 1 AND 64),
	CHECK (length(scan_engine_version) <= 128),
	CHECK (length(signature_version) <= 128),
	CHECK (signature_date IS NULL OR
		(length(signature_date) >= 20 AND substr(signature_date, -1) = 'Z')),
	CHECK (length(detection) <= 256),
	CHECK (length(detail) <= 512),
	CHECK (length(scanned_at) >= 20 AND substr(scanned_at, -1) = 'Z'),
	-- A decision and its scan cannot disagree: only an infected scan is quarantined, and a
	-- quarantined attachment is one an infected scan found.
	CHECK ((scan_status = 'infected') = (status = 'quarantined')),
	-- A clean scan names the signature database it used. Anything else must not claim clean.
	CHECK (scan_status <> 'clean' OR signature_version <> '')
) STRICT;

CREATE INDEX evidence_redaction_attachments_path_idx
	ON evidence_redaction_attachments (run_id, path);
CREATE INDEX evidence_redaction_attachments_status_idx
	ON evidence_redaction_attachments (status, scan_status);

-- Quarantined attachments, kept traceable without their content.
CREATE TABLE evidence_quarantine (
	run_id                     TEXT NOT NULL
		REFERENCES evidence_redaction_runs (id) ON DELETE RESTRICT ON UPDATE RESTRICT,
	attachment_id              TEXT NOT NULL,
	path                       TEXT NOT NULL,
	reason                     TEXT NOT NULL CHECK (reason IN ('malware_detected')),
	detection                  TEXT NOT NULL,
	content_digest             TEXT NOT NULL,
	size_bytes                 INTEGER NOT NULL CHECK (size_bytes >= 0),
	detected_type              TEXT NOT NULL,
	quarantined_at             TEXT NOT NULL,
	expires_at                 TEXT NOT NULL,
	-- The database that produced the detection. A release must rescan with an updated one, so
	-- "rescan with the same stale signatures" cannot clear a false positive.
	original_signature_version TEXT NOT NULL,
	PRIMARY KEY (run_id, attachment_id),
	CHECK (length(attachment_id) BETWEEN 1 AND 128),
	CHECK (length(path) BETWEEN 1 AND 512),
	CHECK (length(detection) BETWEEN 1 AND 256),
	CHECK (length(content_digest) = 64 AND content_digest = lower(content_digest)),
	CHECK (length(detected_type) BETWEEN 1 AND 128),
	CHECK (length(quarantined_at) >= 20 AND substr(quarantined_at, -1) = 'Z'),
	CHECK (length(expires_at) >= 20 AND substr(expires_at, -1) = 'Z'),
	CHECK (expires_at >= quarantined_at),
	CHECK (length(original_signature_version) BETWEEN 1 AND 128)
) STRICT;

CREATE INDEX evidence_quarantine_expiry_idx ON evidence_quarantine (expires_at, run_id);

-- False-positive releases. Append-only: the detection stays, and this row says who cleared it.
CREATE TABLE evidence_quarantine_releases (
	id                       TEXT NOT NULL PRIMARY KEY,
	run_id                   TEXT NOT NULL,
	attachment_id            TEXT NOT NULL,
	released_at              TEXT NOT NULL,
	released_by_kind         TEXT NOT NULL CHECK (released_by_kind IN ('user', 'agent', 'service')),
	released_by_id           TEXT NOT NULL,
	reason                   TEXT NOT NULL,
	mfa_verified             INTEGER NOT NULL CHECK (mfa_verified IN (0, 1)),
	rescan_status            TEXT NOT NULL CHECK (rescan_status = 'clean'),
	rescan_signature_version TEXT NOT NULL,
	rescan_at                TEXT NOT NULL,
	FOREIGN KEY (run_id, attachment_id)
		REFERENCES evidence_quarantine (run_id, attachment_id)
		ON DELETE RESTRICT ON UPDATE RESTRICT,
	CHECK (length(id) = 36),
	CHECK (length(run_id) = 36),
	CHECK (length(attachment_id) BETWEEN 1 AND 128),
	CHECK (length(released_at) >= 20 AND substr(released_at, -1) = 'Z'),
	CHECK (length(released_by_id) BETWEEN 1 AND 128),
	CHECK (length(reason) BETWEEN 1 AND 1024),
	CHECK (mfa_verified = 1),
	CHECK (length(rescan_signature_version) BETWEEN 1 AND 128),
	CHECK (length(rescan_at) >= 20 AND substr(rescan_at, -1) = 'Z')
) STRICT;

CREATE INDEX evidence_quarantine_releases_idx
	ON evidence_quarantine_releases (run_id, attachment_id, released_at);

-- Write-once: a recorded decision is frozen. Re-preparing an export inserts a new run.
CREATE TRIGGER evidence_redaction_runs_immutable
BEFORE UPDATE ON evidence_redaction_runs
BEGIN
	SELECT RAISE(ABORT, 'evidence redaction runs are write-once: update refused');
END;

CREATE TRIGGER evidence_redaction_runs_no_delete
BEFORE DELETE ON evidence_redaction_runs
BEGIN
	SELECT RAISE(ABORT, 'evidence redaction runs are retained: delete refused');
END;

CREATE TRIGGER evidence_redaction_documents_immutable
BEFORE UPDATE ON evidence_redaction_documents
BEGIN
	SELECT RAISE(ABORT, 'redacted document records are write-once: update refused');
END;

CREATE TRIGGER evidence_redaction_documents_no_delete
BEFORE DELETE ON evidence_redaction_documents
BEGIN
	SELECT RAISE(ABORT, 'redacted document records are retained: delete refused');
END;

CREATE TRIGGER evidence_redaction_attachments_immutable
BEFORE UPDATE ON evidence_redaction_attachments
BEGIN
	SELECT RAISE(ABORT, 'attachment decisions are write-once: update refused');
END;

CREATE TRIGGER evidence_redaction_attachments_no_delete
BEFORE DELETE ON evidence_redaction_attachments
BEGIN
	SELECT RAISE(ABORT, 'attachment decisions are retained: delete refused');
END;

CREATE TRIGGER evidence_quarantine_immutable
BEFORE UPDATE ON evidence_quarantine
BEGIN
	SELECT RAISE(ABORT, 'quarantine entries are write-once: update refused');
END;

CREATE TRIGGER evidence_quarantine_no_delete
BEFORE DELETE ON evidence_quarantine
BEGIN
	SELECT RAISE(ABORT, 'quarantine entries are retained: delete refused');
END;

CREATE TRIGGER evidence_quarantine_releases_immutable
BEFORE UPDATE ON evidence_quarantine_releases
BEGIN
	SELECT RAISE(ABORT, 'quarantine releases are append-only: update refused');
END;

CREATE TRIGGER evidence_quarantine_releases_no_delete
BEFORE DELETE ON evidence_quarantine_releases
BEGIN
	SELECT RAISE(ABORT, 'quarantine releases are append-only: delete refused');
END;
