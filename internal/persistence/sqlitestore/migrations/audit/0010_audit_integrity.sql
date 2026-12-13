-- Issue #33: audit hash-chain state, signed checkpoints, anchor receipts and explainable
-- retention segments.
--
-- This migration is additive. It never rewrites audit_events and it preserves the append-only
-- triggers from 0001, with the one documented exception below.
--
-- Historical strategy:
--   Existing audit_events were written by the interim chain from Issue #8 before the canonical
--   v2 encoding existed. They are preserved byte-for-byte. audit_chain_state records the highest
--   such sequence as `legacy_through_sequence`; the first v2 event links to the preserved legacy
--   head and everything after the cutover is fully verifiable. The legacy prefix is reported,
--   never silently declared verified. A database with no prior audit rows has a cutover of zero.
--
-- Retention strategy:
--   An event is never deleted from the middle of the chain. A retention sweep records a
--   segment bounded by a signed checkpoint, writes it to audit_retention_segments and then
--   deletes exactly that complete prefix range in the same transaction. The delete trigger
--   below accepts only a range that a retention segment already explains.

CREATE TABLE audit_chain_state (
    id                     INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    next_sequence          INTEGER NOT NULL CHECK (next_sequence >= 1),
    head_sequence          INTEGER NOT NULL CHECK (head_sequence >= 0),
    head_hash              TEXT    NOT NULL
        CHECK (length(head_hash) = 64 AND head_hash = lower(head_hash)),
    legacy_through_sequence INTEGER NOT NULL CHECK (legacy_through_sequence >= 0),
    legacy_head_hash       TEXT    NOT NULL
        CHECK (length(legacy_head_hash) = 64 AND legacy_head_hash = lower(legacy_head_hash)),
    activated_at           TEXT    NOT NULL,
    updated_at             TEXT    NOT NULL,
    CHECK (head_sequence = 0 OR head_sequence < next_sequence)
) STRICT;

INSERT INTO audit_chain_state
    (id, next_sequence, head_sequence, head_hash, legacy_through_sequence,
     legacy_head_hash, activated_at, updated_at)
SELECT
    1,
    COALESCE(MAX(sequence), 0) + 1,
    COALESCE(MAX(sequence), 0),
    COALESCE((SELECT hash FROM audit_events ORDER BY sequence DESC LIMIT 1),
             '0000000000000000000000000000000000000000000000000000000000000000'),
    COALESCE(MAX(sequence), 0),
    COALESCE((SELECT hash FROM audit_events ORDER BY sequence DESC LIMIT 1),
             '0000000000000000000000000000000000000000000000000000000000000000'),
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now'),
    strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
FROM audit_events;

-- A signed checkpoint covers every event from the chain start through `sequence`.
--
-- The payload is the canonical document that was signed; the duplicated columns are indexes.
-- An update is refused because rewriting a checkpoint after it was anchored is exactly the
-- forgery the signature is meant to expose.
CREATE TABLE audit_checkpoints (
    id                      TEXT    NOT NULL PRIMARY KEY,
    sequence                INTEGER NOT NULL CHECK (sequence >= 1),
    event_hash              TEXT    NOT NULL
        CHECK (length(event_hash) = 64 AND event_hash = lower(event_hash)),
    previous_checkpoint_hash TEXT   NOT NULL
        CHECK (length(previous_checkpoint_hash) = 64 AND previous_checkpoint_hash = lower(previous_checkpoint_hash)),
    payload                 TEXT    NOT NULL
        CHECK (json_valid(payload) AND json_type(payload) = 'object'),
    payload_hash            TEXT    NOT NULL
        CHECK (length(payload_hash) = 64 AND payload_hash = lower(payload_hash)),
    signature               TEXT    NOT NULL CHECK (signature <> ''),
    signer_key_id           TEXT    NOT NULL CHECK (signer_key_id <> ''),
    signer_algorithm        TEXT    NOT NULL CHECK (signer_algorithm <> ''),
    signer_public_key       TEXT    NOT NULL CHECK (signer_public_key <> ''),
    created_at              TEXT    NOT NULL
        CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
    legacy_through_sequence INTEGER NOT NULL CHECK (legacy_through_sequence >= 0),
    CHECK (length(id) = 36 AND id = lower(id))
) STRICT;

CREATE INDEX audit_checkpoints_sequence_idx ON audit_checkpoints (sequence, created_at);

CREATE TRIGGER audit_checkpoints_no_update
BEFORE UPDATE ON audit_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER audit_checkpoints_no_delete
BEFORE DELETE ON audit_checkpoints
BEGIN
    SELECT RAISE(ABORT, 'audit_checkpoints is append-only: DELETE is not permitted');
END;

-- Anchor publication is retried independently from local commit. A failure is visible here
-- and never removes the local checkpoint or event.
CREATE TABLE audit_checkpoint_anchors (
    checkpoint_id TEXT    NOT NULL REFERENCES audit_checkpoints (id),
    anchor_name   TEXT    NOT NULL CHECK (anchor_name <> ''),
    status        TEXT    NOT NULL
        CHECK (status IN ('pending', 'anchored', 'failed', 'disabled')),
    reference     TEXT    NOT NULL DEFAULT '',
    detail        TEXT    NOT NULL DEFAULT '',
    attempts      INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    anchored_at   TEXT,
    updated_at    TEXT    NOT NULL
        CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
    PRIMARY KEY (checkpoint_id, anchor_name)
) STRICT;

-- One explainable removed prefix. `last_deleted_hash` is the predecessor of the first retained
-- event, so verification continues from the signed boundary rather than reporting a false gap.
CREATE TABLE audit_retention_segments (
    id                     TEXT    NOT NULL PRIMARY KEY,
    first_deleted_sequence INTEGER NOT NULL CHECK (first_deleted_sequence >= 1),
    last_deleted_sequence  INTEGER NOT NULL CHECK (last_deleted_sequence >= first_deleted_sequence),
    checkpoint_id          TEXT    NOT NULL REFERENCES audit_checkpoints (id),
    last_deleted_hash      TEXT    NOT NULL
        CHECK (length(last_deleted_hash) = 64 AND last_deleted_hash = lower(last_deleted_hash)),
    reason                 TEXT    NOT NULL CHECK (reason <> ''),
    deleted_at             TEXT    NOT NULL
        CHECK (length(deleted_at) >= 20 AND substr(deleted_at, -1) = 'Z'),
    CHECK (length(id) = 36 AND id = lower(id))
) STRICT;

CREATE INDEX audit_retention_segments_range_idx
    ON audit_retention_segments (first_deleted_sequence, last_deleted_sequence);

CREATE TRIGGER audit_retention_segments_no_update
BEFORE UPDATE ON audit_retention_segments
BEGIN
    SELECT RAISE(ABORT, 'audit_retention_segments is append-only: UPDATE is not permitted');
END;

CREATE TRIGGER audit_retention_segments_no_delete
BEFORE DELETE ON audit_retention_segments
BEGIN
    SELECT RAISE(ABORT, 'audit_retention_segments is append-only: DELETE is not permitted');
END;

-- Replace the blanket no-delete trigger with the one documented retention exception.
-- The exception is narrow: a matching segment row must already exist in the same transaction.
DROP TRIGGER audit_events_no_delete;

CREATE TRIGGER audit_events_no_delete
BEFORE DELETE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only: DELETE is permitted only for a recorded retention segment')
    WHERE NOT EXISTS (
        SELECT 1
        FROM audit_retention_segments
        WHERE audit_retention_segments.first_deleted_sequence <= OLD.sequence
          AND OLD.sequence <= audit_retention_segments.last_deleted_sequence
    );
END;
