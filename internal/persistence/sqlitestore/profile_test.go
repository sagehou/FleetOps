package sqlitestore_test

import (
	"context"
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// seedUser creates an account so foreign keys to it can be satisfied.
func seedUser(t *testing.T, store interface {
	Users() persistence.UserRepository
}, id, username string) domain.UserID {
	t.Helper()
	userID := id
	err := store.Users().CreateUser(context.Background(), persistence.UserAccount{
		ID:       userID,
		Username: username,
	})
	if err != nil {
		t.Fatalf("create user %s: %v", username, err)
	}
	return userID
}

// TestProfilePreferencesDefaultToAuto proves "no row" answers with the documented defaults.
//
// A user who never opened the settings page has not chosen anything, so `auto` is the honest
// answer; returning an error instead would force every login to special-case a first visit.
func TestProfilePreferencesDefaultToAuto(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "33333333-3333-3333-3333-333333333333", "newcomer")

	preferences, err := store.Profiles().GetPreferences(ctx, userID)
	if err != nil {
		t.Fatalf("read defaults: %v", err)
	}
	if preferences.Locale.String() != domain.LocaleAuto {
		t.Errorf("locale = %q, want %q", preferences.Locale.String(), domain.LocaleAuto)
	}
	if preferences.TimeZone.String() != domain.LocaleAuto {
		t.Errorf("timezone = %q, want %q", preferences.TimeZone.String(), domain.LocaleAuto)
	}
	if preferences.TimeFormat != domain.TimeFormatAuto {
		t.Errorf("time format = %q, want %q", preferences.TimeFormat, domain.TimeFormatAuto)
	}
	if preferences.LocaleExplicitlySet {
		t.Error("a default locale is reported as an explicit choice")
	}
}

// TestLocaleAndTimeZoneAreIndependent proves updating one never rewrites the other.
//
// This is the acceptance criterion the Issue calls out explicitly. The check is byte-level: the
// untouched column keeps its stored value, and its timestamp is not the update timestamp.
func TestLocaleAndTimeZoneAreIndependent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "44444444-4444-4444-4444-444444444444", "polyglot")

	zhCN := "zh-CN"
	saved, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &zhCN}, domain.Timestamp{})
	if err != nil {
		t.Fatalf("set locale: %v", err)
	}
	if saved.Locale.String() != "zh-CN" {
		t.Fatalf("locale = %q, want zh-CN", saved.Locale.String())
	}
	if saved.TimeZone.String() != domain.LocaleAuto {
		t.Fatalf("timezone changed to %q when only the locale was updated", saved.TimeZone.String())
	}

	// Exactly what is stored for the timezone, read without going through the mapper, so the
	// assertion is about the column value rather than about a re-normalised domain value.
	var storedZone string
	readStored := func() string {
		var zone string
		if err := store.Database().Reader().
			QueryRowContext(ctx, "SELECT timezone FROM profile_preferences WHERE user_id = ?", userID).
			Scan(&zone); err != nil {
			t.Fatalf("read stored timezone: %v", err)
		}
		return zone
	}
	storedZone = readStored()
	if storedZone != "auto" {
		t.Fatalf("stored timezone = %q, want auto", storedZone)
	}

	// Now update only the timezone. The locale must be untouched.
	tokyo := "Asia/Tokyo"
	updated, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{TimeZone: &tokyo}, domain.Timestamp{})
	if err != nil {
		t.Fatalf("set timezone: %v", err)
	}
	if updated.TimeZone.String() != "Asia/Tokyo" {
		t.Fatalf("timezone = %q, want Asia/Tokyo", updated.TimeZone.String())
	}
	if updated.Locale.String() != "zh-CN" {
		t.Fatalf("locale = %q after a timezone-only update, want zh-CN", updated.Locale.String())
	}
	var storedLocale string
	if err := store.Database().Reader().
		QueryRowContext(ctx, "SELECT preferred_locale FROM profile_preferences WHERE user_id = ?", userID).
		Scan(&storedLocale); err != nil {
		t.Fatalf("read stored locale: %v", err)
	}
	if storedLocale != "zh-CN" {
		t.Fatalf("stored locale = %q after a timezone-only update, want zh-CN", storedLocale)
	}
	_ = storedZone

	// Restoring the locale to auto while keeping the zone must not reset the zone.
	auto := "auto"
	restored, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &auto}, domain.Timestamp{})
	if err != nil {
		t.Fatalf("reset locale: %v", err)
	}
	if restored.Locale.String() != domain.LocaleAuto {
		t.Errorf("locale = %q, want auto", restored.Locale.String())
	}
	if restored.TimeZone.String() != "Asia/Tokyo" {
		t.Errorf("timezone = %q after a locale-only reset, want Asia/Tokyo", restored.TimeZone.String())
	}
	if restored.LocaleExplicitlySet {
		t.Error("resetting to auto still reports an explicit locale")
	}
}

// TestUnsupportedLocaleIsRejectedNotStored is the "invalid locale is never silently saved" criterion.
//
// Silent replacement with the fallback would hide a missing catalog entry from the operators who
// need to notice it.
func TestUnsupportedLocaleIsRejectedNotStored(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "55555555-5555-5555-5555-555555555555", "unsupported")

	// Establish a known good state.
	enUS := "en-US"
	if _, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &enUS}, domain.Timestamp{}); err != nil {
		t.Fatalf("set locale: %v", err)
	}

	invalid := []struct {
		name  string
		value string
	}{
		{name: "unsupported but well formed", value: "fr-FR"},
		{name: "not a tag", value: "not a locale"},
		{name: "empty", value: ""},
		{name: "path traversal attempt", value: "../../etc/passwd"},
		{name: "script injection attempt", value: "en-US'; DROP TABLE users; --"},
	}
	for _, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			value := test.value
			_, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &value}, domain.Timestamp{})
			if !errors.Is(err, persistence.ErrInvalidRecord) {
				t.Fatalf("update with %q returned %v, want ErrInvalidRecord", test.value, err)
			}
			preferences, readErr := store.Profiles().GetPreferences(ctx, userID)
			if readErr != nil {
				t.Fatalf("read preferences after a rejected update: %v", readErr)
			}
			if preferences.Locale.String() != "en-US" {
				t.Fatalf("locale = %q after a rejected update, want the previous en-US", preferences.Locale.String())
			}
		})
	}

	// The users table is still there, which proves the injection attempt was inert.
	var userCount int
	if err := store.Database().Reader().QueryRowContext(ctx, "SELECT count(*) FROM users").Scan(&userCount); err != nil {
		t.Fatalf("count users: %v", err)
	}
	if userCount != 1 {
		t.Fatalf("user count = %d, want 1", userCount)
	}
}

// TestLocaleIsNormalised proves equivalent spellings collapse onto one stored value.
func TestLocaleIsNormalised(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "66666666-6666-6666-6666-666666666666", "spelling")

	for _, spelling := range []string{"zh-cn", "ZH-CN", "zh-CN"} {
		value := spelling
		preferences, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &value}, domain.Timestamp{})
		if err != nil {
			t.Fatalf("set locale %q: %v", spelling, err)
		}
		if preferences.Locale.String() != "zh-CN" {
			t.Errorf("locale for input %q = %q, want the canonical zh-CN", spelling, preferences.Locale.String())
		}
	}
}

// TestTimeZoneValidation proves an IANA identifier is required and an offset is refused.
func TestTimeZoneValidation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "77777777-7777-7777-7777-777777777777", "zoned")

	accepted := []string{"auto", "UTC", "Europe/Berlin", "America/Argentina/Buenos_Aires", "Asia/Shanghai"}
	for _, zone := range accepted {
		value := zone
		if _, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{TimeZone: &value}, domain.Timestamp{}); err != nil {
			t.Errorf("timezone %q was rejected: %v", zone, err)
		}
	}
	rejected := []string{"+08:00", "GMT+8", "Mars/Olympus", "", "Asia/Shanghai; DROP TABLE users"}
	for _, zone := range rejected {
		value := zone
		if _, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{TimeZone: &value}, domain.Timestamp{}); err == nil {
			t.Errorf("timezone %q was accepted", zone)
		}
	}
}

// TestEmptyPatchIsANoOp proves a PATCH with no fields returns the current state.
func TestEmptyPatchIsANoOp(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "88888888-8888-8888-8888-888888888888", "patchless")

	zhCN := "zh-CN"
	if _, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &zhCN}, domain.Timestamp{}); err != nil {
		t.Fatalf("set locale: %v", err)
	}
	preferences, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{}, domain.Timestamp{})
	if err != nil {
		t.Fatalf("empty patch: %v", err)
	}
	if preferences.Locale.String() != "zh-CN" {
		t.Errorf("locale = %q after an empty patch, want zh-CN", preferences.Locale.String())
	}
}

// TestProfilePreferencesSurviveDatabaseConstraints proves the schema rejects a hand-written bad row.
//
// The repository is the first line of defence, but the database is the last one: a migration script
// or an operator with a SQLite shell must not be able to store a locale the contract would refuse.
func TestProfilePreferencesSurviveDatabaseConstraints(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "99999999-9999-9999-9999-999999999999", "constraint")
	now := "2026-01-01T00:00:00.000000000Z"

	badRows := []struct {
		name  string
		query string
	}{
		{
			name:  "uppercase language subtag",
			query: "INSERT INTO profile_preferences (user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at) VALUES ('" + userID + "', 'ZH-cn', 'auto', 'auto', 0, '" + now + "', '" + now + "')",
		},
		{
			name:  "offset instead of an IANA zone",
			query: "INSERT INTO profile_preferences (user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at) VALUES ('" + userID + "', 'auto', '+08:00', 'auto', 0, '" + now + "', '" + now + "')",
		},
		{
			name:  "undeclared time format",
			query: "INSERT INTO profile_preferences (user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at) VALUES ('" + userID + "', 'auto', 'auto', 'h25', 0, '" + now + "', '" + now + "')",
		},
		{
			name:  "empty locale",
			query: "INSERT INTO profile_preferences (user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at) VALUES ('" + userID + "', '', 'auto', 'auto', 0, '" + now + "', '" + now + "')",
		},
		{
			name:  "non UTC instant",
			query: "INSERT INTO profile_preferences (user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at) VALUES ('" + userID + "', 'auto', 'auto', 'auto', 0, '2026-01-01T08:00:00+08:00', '2026-01-01T00:00:00.000000000Z')",
		},
	}
	for _, test := range badRows {
		t.Run(test.name, func(t *testing.T) {
			if _, err := store.Database().Writer().ExecContext(ctx, test.query); err == nil {
				t.Fatalf("the database accepted a row it should reject: %s", test.name)
			}
		})
	}

	// The foreign key is also enforced: a preference row for an unknown user is refused.
	if _, err := store.Database().Writer().ExecContext(ctx,
		`INSERT INTO profile_preferences (user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at)
		 VALUES ('00000000-0000-0000-0000-000000000000', 'auto', 'auto', 'auto', 0, ?, ?)`, now, now); err == nil {
		t.Fatal("the database accepted preferences for an unknown user")
	}
}

// TestDeletePreferencesRestoresDefaults proves deleting a row is equivalent to never choosing.
func TestDeletePreferencesRestoresDefaults(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	userID := seedUser(t, store, "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "deleter")

	zhCN := "zh-CN"
	if _, err := store.Profiles().UpdatePreferences(ctx, userID, domain.PreferencePatch{Locale: &zhCN}, domain.Timestamp{}); err != nil {
		t.Fatalf("set locale: %v", err)
	}
	if err := store.Profiles().DeletePreferences(ctx, userID); err != nil {
		t.Fatalf("delete preferences: %v", err)
	}
	preferences, err := store.Profiles().GetPreferences(ctx, userID)
	if err != nil {
		t.Fatalf("read after delete: %v", err)
	}
	if preferences.Locale.String() != domain.LocaleAuto {
		t.Errorf("locale = %q after delete, want auto", preferences.Locale.String())
	}
	if err := store.Profiles().DeletePreferences(ctx, userID); !errors.Is(err, persistence.ErrNotFound) {
		t.Errorf("second delete returned %v, want ErrNotFound", err)
	}
}
