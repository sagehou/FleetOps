-- 0002_profile_preferences.sql
--
-- Profile locale and timezone persistence (Issue #4; API contract owned by Issue #3).
--
-- This migration is additive and independently named, as the parallel-work rules require: it
-- lives in its own feature directory (migrations/profile) and owns its own version (0002). A later
-- feature Issue appends 0003+ in its own directory; nobody edits this file or 0001.
--
-- Why a separate table rather than columns on `users`:
--
--   * The Issue requires preferences to be persisted separately from account identity and
--     authentication data. A separate table means a preference update statement cannot name an
--     identity column at all, so "changing a preference never rewrites credential state" is a
--     property of the schema rather than of careful coding.
--   * Locale and time zone are separate columns, so "updating one never rewrites the other" is
--     likewise structural: a partial update touches one column and the test compares the other
--     byte for byte.
--   * `auto` is a stored value, not NULL. The contract says "resolve again each session", which is
--     a decision the user made. NULL is therefore reserved for "no row yet", and the repository
--     answers that case with the documented defaults.
--
-- SQLite cannot add a CHECK to an existing table, so folding these constraints into `users` would
-- require a full table rebuild of the identity table inside a feature migration. A new table
-- avoids that risk entirely.

CREATE TABLE profile_preferences (
	user_id             TEXT    NOT NULL PRIMARY KEY
		REFERENCES users (id) ON DELETE CASCADE ON UPDATE RESTRICT,
	preferred_locale    TEXT    NOT NULL DEFAULT 'auto',
	timezone            TEXT    NOT NULL DEFAULT 'auto',
	time_format         TEXT    NOT NULL DEFAULT 'auto'
		CHECK (time_format IN ('auto', 'h12', 'h24')),
	-- Whether the stored locale came from an explicit choice. Kept separate from the value so
	-- 'auto' (nothing chosen) is distinguishable from "explicitly chose the default locale".
	locale_explicit     INTEGER NOT NULL DEFAULT 0 CHECK (locale_explicit IN (0, 1)),
	created_at          TEXT    NOT NULL,
	updated_at          TEXT    NOT NULL,
	-- Stored spelling is the canonical form produced by domain.NewLocalePreference: a lowercase
	-- language subtag, then optional further subtags separated by '-'. The repository normalises
	-- before writing, so an un-normalised value reaching the database is a bug; these checks turn
	-- it into an error instead of a second row that means the same thing.
	CHECK (preferred_locale <> ''),
	CHECK (length(preferred_locale) BETWEEN 2 AND 35),
	-- SQLite has no regexp in the core build, so the shape is expressed as:
	--   1. only ASCII letters, digits and '-';
	--   2. no empty subtag (no leading, trailing or doubled '-');
	--   3. the language subtag is 2 or 3 lowercase letters.
	-- Together these accept 'zh-CN', 'en-US', 'sr-Latn-RS', 'de' and reject 'ZH-cn', 'zh-',
	-- 'x', 'zh--CN', 'zh CN' and 'auto ' (trailing space).
	CHECK (
		preferred_locale = 'auto'
		OR (
			preferred_locale NOT GLOB '*[^A-Za-z0-9-]*'
			AND preferred_locale NOT GLOB '-*'
			AND preferred_locale NOT GLOB '*-'
			AND preferred_locale NOT GLOB '*--*'
			AND substr(preferred_locale, 1, 1) GLOB '[a-z]'
			AND (
				-- two-letter language with no region: 'de'
				(length(preferred_locale) = 2 AND substr(preferred_locale, 2, 1) GLOB '[a-z]')
				-- two-letter language plus subtags: 'zh-CN'
				OR (length(preferred_locale) > 3 AND substr(preferred_locale, 3, 1) = '-'
					AND substr(preferred_locale, 2, 1) GLOB '[a-z]')
				-- three-letter language, either alone or plus subtags
				OR (substr(preferred_locale, 1, 3) GLOB '[a-z][a-z][a-z]'
					AND (length(preferred_locale) = 3 OR substr(preferred_locale, 4, 1) = '-'))
			)
		)
	),
	-- IANA identifier containing at least one '/', or 'auto'. A UTC offset such as '+08:00' fails
	-- here: an offset cannot follow daylight saving changes, so it is not a storable preference.
	CHECK (
		timezone = 'auto'
		-- 'UTC' is a legitimate IANA identifier and has no '/', so it is listed explicitly
		-- rather than relaxing the rule to "any single word".
		OR timezone = 'UTC'
		OR (instr(timezone, '/') > 1 AND timezone NOT GLOB '*[^A-Za-z0-9_+/-]*')
	),
	CHECK (length(timezone) BETWEEN 2 AND 64),
	CHECK (length(created_at) >= 20 AND substr(created_at, -1) = 'Z'),
	CHECK (length(updated_at) >= 20 AND substr(updated_at, -1) = 'Z'),
	CHECK (updated_at >= created_at)
) STRICT;

-- The settings page and support tooling ask "who has an explicit locale?"; without this index that
-- question scans every profile row.
CREATE INDEX profile_preferences_locale_idx
	ON profile_preferences (locale_explicit, preferred_locale);

-- ---------------------------------------------------------------------------
-- Preference change history
--
-- Every preference update is audited by the application service. The audit table lives in 0001;
-- this partial index turns "show me this user's preference history" into a range scan, because the
-- settings page is the one place a user reviews their own security-relevant changes.
-- ---------------------------------------------------------------------------
-- The WHERE clause uses substr rather than LIKE: a partial index may only reference deterministic
-- expressions, and SQLite rejects LIKE there. substr is deterministic, so this is the same
-- predicate in an allowed form.
CREATE INDEX audit_events_preference_idx
	ON audit_events (actor_kind, actor_id, occurred_at)
	WHERE substr(action, 1, 8) = 'profile.';
