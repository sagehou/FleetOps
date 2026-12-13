-- Issue #28: explainable retention for the notification delivery ledger.
--
-- Issue #15 deliberately made notification_attempts append-only: an attempt is evidence of what
-- the notifier was asked to send and what happened, and a retention job must not silently erase
-- it. That rule is still correct, but it needs the same narrow exception the audit chain has:
-- a bounded retention sweep may remove a *terminal* notification only after it records an
-- explainable segment naming the notification and the last attempt.
--
-- Pending notifications are not covered by this migration. The retention predicate in
-- sqlitestore/maintenance.go selects only delivered, failed and expired rows, so a message still
-- being retried cannot be removed by a maintenance rule.

CREATE TABLE notification_retention_segments (
	-- The notification whose terminal queue row and attempt ledger were removed. It is not a
	-- foreign key: the point of the row is that the referenced notification no longer exists.
	notification_id TEXT    NOT NULL PRIMARY KEY,
	-- The highest attempt number that was removed, or zero when the row never had an attempt.
	last_attempt    INTEGER NOT NULL DEFAULT 0 CHECK (last_attempt >= 0),
	-- The maintenance instant that removed the rows. This is the explainable boundary an
	-- operator or an audit query reads; it is intentionally not the delivery timestamp.
	deleted_at      TEXT    NOT NULL,
	reason          TEXT    NOT NULL CHECK (length(reason) BETWEEN 1 AND 128),
	CHECK (length(notification_id) BETWEEN 1 AND 128),
	CHECK (length(deleted_at) >= 20 AND substr(deleted_at, -1) = 'Z')
) STRICT;

CREATE INDEX notification_retention_segments_time_idx
	ON notification_retention_segments (deleted_at);

-- Replace the blanket delete refusal with the same narrow, explained exception the audit chain
-- uses: a delete is accepted only while a segment for that notification already exists.
DROP TRIGGER notification_attempts_no_delete;

CREATE TRIGGER notification_attempts_no_delete
BEFORE DELETE ON notification_attempts
WHEN NOT EXISTS (
	SELECT 1 FROM notification_retention_segments
	 WHERE notification_id = OLD.notification_id
)
BEGIN
	SELECT RAISE(ABORT, 'notification_attempts is append-only: DELETE is not permitted without a retention segment');
END;
