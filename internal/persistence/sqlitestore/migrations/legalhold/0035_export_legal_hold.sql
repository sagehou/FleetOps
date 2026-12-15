-- 0035_export_legal_hold.sql
--
-- Issue #49: Export ID Legal Hold, bulk hold and the 90-day review reminder.
--
-- Migration 0034 already added the hold columns to `exports`: who placed the hold, when, why and
-- the next review instant. A hold is metadata on the existing Export ID, not a second export and
-- not a second package, so this migration adds no hold table and no second lifecycle.
--
-- The only new state is the reminder marker. `hold_next_review_at` is the due instant for the
-- current 90-day cycle; `hold_last_review_reminded_at` records that the sweep notified the
-- responsible operators for that cycle. Without it, a 30-second sweep would page an operator
-- every pass until the review happened. A review decision resets `hold_next_review_at` (and clears
-- this marker), so the next cycle is reminded exactly once.
--
-- The partial index keeps the due-review scan small even when many ready packages exist. Both
-- instants are stored in the same fixed-width UTC form as every other timestamp, so the lexical
-- comparison is also chronological.

ALTER TABLE exports ADD COLUMN hold_last_review_reminded_at TEXT;

CREATE INDEX exports_hold_review_due_idx
	ON exports (hold_next_review_at)
	WHERE hold_active = 1;