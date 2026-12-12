package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	// The IANA zone database is embedded so validation does not depend on the host shipping
	// /usr/share/zoneinfo. The distroless runtime image does not, and a validation that silently
	// accepts every zone on one host and rejects it on another would be worse than no validation.
	_ "time/tzdata"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// validateTimeZone rejects an identifier that is structurally valid but absent from the IANA
// database.
//
// The domain validates the shape only, because it deliberately owns no platform data. The store is
// the layer that has a zone database, so it is the layer that can answer "does this zone exist".
// Without this check, "Mars/Olympus" would be stored and the rendering layer would silently fall
// back at display time, which hides the bad preference instead of rejecting it.
func validateTimeZone(preference domain.TimeZonePreference) error {
	if preference.IsAuto() {
		return nil
	}
	if _, err := time.LoadLocation(preference.String()); err != nil {
		return fmt.Errorf("%w: %q is not an IANA time zone identifier: %w", persistence.ErrInvalidRecord, preference.String(), err)
	}
	return nil
}

// profileRepo stores profile rendering preferences.
//
// The table is separate from `users` (see migration 0002) so a preference update cannot name an
// identity column. Every write path here validates through the domain first: an unsupported locale
// is rejected with ErrInvalidRecord and the stored row is left untouched, because silently
// replacing it with the fallback would hide a missing catalog entry from operators.
type profileRepo struct {
	r *repos
}

var _ persistence.ProfileRepository = (*profileRepo)(nil)

// profileColumns is the column list every read uses, in scan order.
const profileColumns = `user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at`

// GetPreferences returns the stored preferences, or the documented defaults when no row exists.
//
// A missing row is not an error: a user who has never opened the settings page has not chosen
// anything, and `auto` is the honest answer. Returning ErrNotFound here would force every caller to
// special-case a first login.
func (p *profileRepo) GetPreferences(ctx context.Context, userID domain.UserID) (domain.ProfilePreferences, error) {
	if userID == "" {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	query := "SELECT " + profileColumns + " FROM profile_preferences WHERE user_id = ?"
	row := p.r.read().QueryRowContext(ctx, query, userID)
	preferences, err := scanPreferences(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.DefaultProfilePreferences(), nil
		}
		return domain.ProfilePreferences{}, mapError(err)
	}
	return preferences, nil
}

// scanPreferences reads one row into the domain type.
func scanPreferences(row *sql.Row) (domain.ProfilePreferences, error) {
	var (
		userID         string
		localeRaw      string
		timeZoneRaw    string
		timeFormatRaw  string
		localeExplicit int64
		createdAt      string
		updatedAt      string
	)
	if err := row.Scan(&userID, &localeRaw, &timeZoneRaw, &timeFormatRaw, &localeExplicit, &createdAt, &updatedAt); err != nil {
		return domain.ProfilePreferences{}, err
	}
	// createdAt is read so a malformed instant is still caught here rather than surfacing as a zero
	// time later; the caller only needs the preferences.
	if _, err := parseTime(createdAt); err != nil {
		return domain.ProfilePreferences{}, err
	}
	return hydratePreferences(localeRaw, timeZoneRaw, timeFormatRaw, localeExplicit, updatedAt)
}

// hydratePreferences rebuilds the domain value from stored columns.
//
// Each stored value is re-validated through the domain constructor. The schema constrains the
// shape, but the domain is the authority on what is supported, so a row written by a different
// build (or edited by hand) surfaces as ErrCorrupt instead of being accepted as a preference.
func hydratePreferences(localeRaw, timeZoneRaw, timeFormatRaw string, localeExplicit int64, updatedAt string) (domain.ProfilePreferences, error) {
	locale, err := domain.NewLocalePreference(localeRaw, nil)
	if err != nil {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: stored locale %q: %w", persistence.ErrCorrupt, localeRaw, err)
	}
	timeZone, err := domain.NewTimeZonePreference(timeZoneRaw)
	if err != nil {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: stored timezone %q: %w", persistence.ErrCorrupt, timeZoneRaw, err)
	}
	// Hydration checks the shape only. A zone that was valid when written must stay readable even if
	// a later tzdata release renames it; rejecting it here would turn a historical preference into an
	// unreadable profile. The write path is where membership is enforced.
	switch timeFormatRaw {
	case domain.TimeFormatAuto, domain.TimeFormat12, domain.TimeFormat24:
	default:
		return domain.ProfilePreferences{}, fmt.Errorf("%w: stored time format %q", persistence.ErrCorrupt, timeFormatRaw)
	}
	updated, err := parseTime(updatedAt)
	if err != nil {
		return domain.ProfilePreferences{}, err
	}
	return domain.ProfilePreferences{
		Locale:              locale,
		TimeZone:            timeZone,
		TimeFormat:          timeFormatRaw,
		LocaleExplicitlySet: localeExplicit != 0,
		UpdatedAt:           &updated,
	}, nil
}

// SavePreferences validates and stores both preferences.
//
// It is a full write, used by an import or a support action. The partial-update path is
// UpdatePreferences, which is what the API uses: sending both columns for a one-field patch is how
// a concurrent edit of the other field gets lost.
func (p *profileRepo) SavePreferences(ctx context.Context, userID domain.UserID, preferences domain.ProfilePreferences) (domain.ProfilePreferences, error) {
	if userID == "" {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	// Re-validate: the caller may have built the value by hand rather than through the domain.
	locale, err := domain.NewLocalePreference(preferences.Locale.String(), nil)
	if err != nil {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	timeZone, err := domain.NewTimeZonePreference(preferences.TimeZone.String())
	if err != nil {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, err)
	}
	if err := validateTimeZone(timeZone); err != nil {
		return domain.ProfilePreferences{}, err
	}
	timeFormat := preferences.TimeFormat
	switch timeFormat {
	case domain.TimeFormatAuto, domain.TimeFormat12, domain.TimeFormat24:
	case "":
		timeFormat = domain.TimeFormatAuto
	default:
		return domain.ProfilePreferences{}, fmt.Errorf("%w: unsupported time format %q", persistence.ErrInvalidRecord, timeFormat)
	}
	now := p.r.store.clock.Now().UTC()
	localeExplicit := 0
	if preferences.LocaleExplicitlySet || !locale.IsAuto() {
		localeExplicit = 1
	}

	err = p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		statement := `INSERT INTO profile_preferences
			(user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (user_id) DO UPDATE SET
				preferred_locale = excluded.preferred_locale,
				timezone         = excluded.timezone,
				time_format      = excluded.time_format,
				locale_explicit  = excluded.locale_explicit,
				updated_at       = excluded.updated_at`
		if _, execErr := tx.ExecContext(ctx, statement, userID, locale.String(), timeZone.String(),
			timeFormat, localeExplicit, formatTime(now), formatTime(now)); execErr != nil {
			return execErr
		}
		return nil
	})
	if err != nil {
		return domain.ProfilePreferences{}, mapError(err)
	}
	return domain.ProfilePreferences{
		Locale:              locale,
		TimeZone:            timeZone,
		TimeFormat:          timeFormat,
		LocaleExplicitlySet: localeExplicit == 1,
		UpdatedAt:           &now,
	}, nil
}

// UpdatePreferences applies a partial patch, leaving omitted fields untouched.
//
// The SQL names only the columns present in the patch. That is the whole point: a locale-only
// update does not write the timezone column, so a concurrent timezone change cannot be clobbered by
// a stale read, and a test can compare the untouched column byte for byte.
func (p *profileRepo) UpdatePreferences(ctx context.Context, userID domain.UserID, patch domain.PreferencePatch, now domain.Timestamp) (domain.ProfilePreferences, error) {
	if userID == "" {
		return domain.ProfilePreferences{}, fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	if patch.Locale == nil && patch.TimeZone == nil && patch.TimeFormat == nil {
		// An empty patch is a no-op, not an error: the API allows PATCH with an empty object and
		// returning the current state is the useful answer.
		return p.GetPreferences(ctx, userID)
	}
	if now.IsZero() {
		now = p.r.store.clock.Now()
	}

	var result domain.ProfilePreferences
	err := p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		current, exists, readErr := readPreferencesTx(ctx, tx, userID)
		if readErr != nil {
			return readErr
		}
		if !exists {
			current = domain.DefaultProfilePreferences()
		}
		applied, applyErr := current.Apply(patch, nil, now)
		if applyErr != nil {
			return fmt.Errorf("%w: %w", persistence.ErrInvalidRecord, applyErr)
		}
		if patch.TimeZone != nil {
			if err := validateTimeZone(applied.TimeZone); err != nil {
				return err
			}
		}
		if !exists {
			statement := `INSERT INTO profile_preferences
				(user_id, preferred_locale, timezone, time_format, locale_explicit, created_at, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)`
			explicit := 0
			if applied.LocaleExplicitlySet {
				explicit = 1
			}
			if _, execErr := tx.ExecContext(ctx, statement, userID, applied.Locale.String(),
				applied.TimeZone.String(), applied.TimeFormat, explicit, formatTime(now), formatTime(now)); execErr != nil {
				return execErr
			}
			result = applied
			return nil
		}
		// Only the patched columns are named, so the untouched preference keeps its stored value.
		statement := "UPDATE profile_preferences SET updated_at = ?"
		args := []any{formatTime(now)}
		if patch.Locale != nil {
			statement += ", preferred_locale = ?, locale_explicit = ?"
			explicit := 0
			if applied.LocaleExplicitlySet {
				explicit = 1
			}
			args = append(args, applied.Locale.String(), explicit)
		}
		if patch.TimeZone != nil {
			statement += ", timezone = ?"
			args = append(args, applied.TimeZone.String())
		}
		if patch.TimeFormat != nil {
			statement += ", time_format = ?"
			args = append(args, applied.TimeFormat)
		}
		statement += " WHERE user_id = ?"
		args = append(args, userID)
		if _, execErr := tx.ExecContext(ctx, statement, args...); execErr != nil {
			return execErr
		}
		result = applied
		return nil
	})
	if err != nil {
		return domain.ProfilePreferences{}, mapError(err)
	}
	return result, nil
}

// readPreferencesTx reads one row inside a transaction, reporting whether it exists.
func readPreferencesTx(ctx context.Context, tx dbTX, userID domain.UserID) (domain.ProfilePreferences, bool, error) {
	query := "SELECT " + profileColumns + " FROM profile_preferences WHERE user_id = ?"
	row := tx.QueryRowContext(ctx, query, userID)
	preferences, err := scanPreferences(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ProfilePreferences{}, false, nil
		}
		return domain.ProfilePreferences{}, false, err
	}
	return preferences, true, nil
}

// ListProfiles returns every stored preference row, ordered by user id.
func (p *profileRepo) ListProfiles(ctx context.Context) ([]persistence.StoredProfilePreferences, error) {
	query := "SELECT " + profileColumns + " FROM profile_preferences ORDER BY user_id"
	rows, err := p.r.read().QueryContext(ctx, query)
	if err != nil {
		return nil, mapError(err)
	}
	defer func() { _ = rows.Close() }()
	var out []persistence.StoredProfilePreferences
	for rows.Next() {
		var (
			userID         string
			localeRaw      string
			timeZoneRaw    string
			timeFormatRaw  string
			localeExplicit int64
			createdAt      string
			updatedAt      string
		)
		if err := rows.Scan(&userID, &localeRaw, &timeZoneRaw, &timeFormatRaw, &localeExplicit, &createdAt, &updatedAt); err != nil {
			return nil, mapError(err)
		}
		preferences, err := hydratePreferences(localeRaw, timeZoneRaw, timeFormatRaw, localeExplicit, updatedAt)
		if err != nil {
			return nil, err
		}
		out = append(out, persistence.StoredProfilePreferences{UserID: userID, Preferences: preferences})
	}
	if err := rows.Err(); err != nil {
		return nil, mapError(err)
	}
	return out, nil
}

// DeletePreferences removes a row.
//
// Deleting is the correct answer for "reset to defaults": the next read returns
// domain.DefaultProfilePreferences, which is exactly the documented fallback, and no sentinel value
// has to be stored to represent "unset".
func (p *profileRepo) DeletePreferences(ctx context.Context, userID domain.UserID) error {
	if userID == "" {
		return fmt.Errorf("%w: user id is required", persistence.ErrInvalidRecord)
	}
	return p.r.write(ctx, func(ctx context.Context, tx dbTX) error {
		result, err := tx.ExecContext(ctx, "DELETE FROM profile_preferences WHERE user_id = ?", userID)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected == 0 {
			return fmt.Errorf("%w: profile preferences for %s", persistence.ErrNotFound, userID)
		}
		return nil
	})
}
