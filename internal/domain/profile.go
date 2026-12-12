package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// This file is the locale and time zone contract.
//
// The two preferences are independent by construction: they live in separate fields,
// validate against different rules, and neither update path touches the other. Nothing here
// changes a stored instant, an API enum, an error code or a machine-readable payload.
//
// Resolution priority for locale is: explicit user selection > saved profile preference >
// supported browser preference > en-US fallback. The domain only owns the stored preference
// and the "auto" semantics; request-time negotiation belongs to the caller.

// LocaleAuto means "re-resolve from the browser/OS preference on each session".
const LocaleAuto = "auto"

// FallbackLocale is the fixed fallback for this release.
//
// It is a constant rather than a setting: a fallback that could drift would make error and
// empty-state text depend on instance configuration.
const FallbackLocale = "en-US"

// bcp47Pattern matches the subset of BCP-47 the contract accepts: language, optional script,
// optional region. Matching is case-insensitive because spelling is normalized to the catalog's
// canonical form, not rejected: `zh-cn` and `zh-CN` are the same preference. A full BCP-47
// library is deliberately avoided; the tag is validated structurally, then checked for support.
var bcp47Pattern = regexp.MustCompile(`(?i)^[a-z]{2,3}(-[A-Z][a-z]{3})?(-([A-Z]{2}|[0-9]{3}))?$`)

// timeZonePattern matches an IANA identifier or the literal "auto".
//
// "auto" means "keep using the detected device zone without saving an explicit override",
// which is why an explicit zone and the automatic mode can be distinguished without a
// second boolean.
var timeZonePattern = regexp.MustCompile(`^auto$|^[A-Za-z][A-Za-z0-9_+-]*(/[A-Za-z0-9_+-]+)*$`)

// ErrInvalidLocale is returned for an unsupported or malformed locale.
var ErrInvalidLocale = errors.New("invalid locale preference")

// ErrInvalidTimeZone is returned for an unsupported or malformed time zone.
var ErrInvalidTimeZone = errors.New("invalid time zone preference")

// SupportedLocales is the set of locale tags this instance can render.
//
// The set is data, not code: publishing a new catalog (owned by #57) extends it without
// touching business logic or the API contract. `auto` is accepted in addition to these.
var SupportedLocales = []string{"zh-CN", "en-US"}

// LocaleCatalog provides the supported tags. Implementations may read configuration; the
// domain validates against whatever the catalog publishes.
type LocaleCatalog interface {
	SupportedLocales() []string
}

// StaticLocaleCatalog is a fixed catalog used by tests and by the initial release.
type StaticLocaleCatalog struct {
	Tags []string
}

// SupportedLocales implements LocaleCatalog.
func (c StaticLocaleCatalog) SupportedLocales() []string {
	if len(c.Tags) == 0 {
		return SupportedLocales
	}
	return c.Tags
}

// LocalePreference is the stored preferred locale: `auto` or a supported BCP-47 tag.
type LocalePreference struct {
	value string
}

// NewLocalePreference validates and normalizes a locale preference.
//
// `auto` is accepted verbatim. A tag is matched case-insensitively on input but stored in its
// canonical form, so `zh-cn` and `zh-CN` cannot both exist as separate preferences. An
// unsupported tag is rejected: it is never silently replaced with the fallback, because a
// silent replacement would hide a catalog gap from operators.
func NewLocalePreference(raw string, catalog LocaleCatalog) (LocalePreference, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return LocalePreference{}, fmt.Errorf("%w: value is required", ErrInvalidLocale)
	}
	if strings.EqualFold(trimmed, LocaleAuto) {
		return LocalePreference{value: LocaleAuto}, nil
	}
	if !bcp47Pattern.MatchString(trimmed) {
		return LocalePreference{}, fmt.Errorf("%w: %q is not a BCP-47 tag or %q", ErrInvalidLocale, raw, LocaleAuto)
	}
	canonical := canonicalizeLocale(trimmed)
	supported := SupportedLocales
	if catalog != nil {
		supported = catalog.SupportedLocales()
	}
	for _, tag := range supported {
		if canonicalizeLocale(tag) == canonical {
			return LocalePreference{value: canonicalizeLocale(tag)}, nil
		}
	}
	return LocalePreference{}, fmt.Errorf("%w: %q is not a supported locale", ErrInvalidLocale, raw)
}

// canonicalizeLocale upper-cases the region and title-cases the script so that equivalent
// spellings map onto one stored value.
func canonicalizeLocale(tag string) string {
	parts := strings.Split(tag, "-")
	if len(parts) == 0 {
		return tag
	}
	out := []string{strings.ToLower(parts[0])}
	for _, part := range parts[1:] {
		switch {
		case len(part) == 4:
			out = append(out, strings.ToUpper(part[:1])+strings.ToLower(part[1:]))
		case len(part) == 2 || len(part) == 3:
			out = append(out, strings.ToUpper(part))
		default:
			out = append(out, part)
		}
	}
	return strings.Join(out, "-")
}

// String returns the stored value. It is a machine identifier: never translated.
func (l LocalePreference) String() string { return l.value }

// IsAuto reports whether resolution happens per session rather than from a saved choice.
func (l LocalePreference) IsAuto() bool { return l.value == LocaleAuto }

// Resolve returns the locale to use for rendering given the request's accepted preferences.
//
// Order: saved explicit preference, then the first accepted tag that is supported, then the
// fallback. An unsupported accepted tag is skipped rather than treated as an error, which
// matches browser negotiation semantics.
func (l LocalePreference) Resolve(accepted []string, catalog LocaleCatalog) string {
	if !l.IsAuto() && l.value != "" {
		return l.value
	}
	supported := SupportedLocales
	if catalog != nil {
		supported = catalog.SupportedLocales()
	}
	for _, candidate := range accepted {
		canonical := canonicalizeLocale(strings.TrimSpace(candidate))
		for _, tag := range supported {
			if canonicalizeLocale(tag) == canonical {
				return canonicalizeLocale(tag)
			}
		}
	}
	return FallbackLocale
}

// TimeZonePreference is the stored time zone: `auto` or an IANA identifier.
type TimeZonePreference struct {
	value string
}

// NewTimeZonePreference validates a time zone preference.
//
// Structural validation happens here; membership in the tz database is checked by the caller
// that owns the zone database, so the domain stays free of platform data.
func NewTimeZonePreference(raw string) (TimeZonePreference, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return TimeZonePreference{}, fmt.Errorf("%w: value is required", ErrInvalidTimeZone)
	}
	if !timeZonePattern.MatchString(trimmed) {
		return TimeZonePreference{}, fmt.Errorf("%w: %q is not an IANA identifier or %q", ErrInvalidTimeZone, raw, LocaleAuto)
	}
	return TimeZonePreference{value: trimmed}, nil
}

// String returns the stored value.
func (t TimeZonePreference) String() string { return t.value }

// IsAuto reports whether the detected device zone is in use.
func (t TimeZonePreference) IsAuto() bool { return t.value == LocaleAuto }

// TimeFormatPreference is the 12/24-hour rendering preference.
type TimeFormatPreference = string

// Declared time format preferences.
const (
	TimeFormatAuto TimeFormatPreference = "auto"
	TimeFormat12   TimeFormatPreference = "h12"
	TimeFormat24   TimeFormatPreference = "h24"
)

// ProfilePreferences is the stored pair of independent rendering preferences.
//
// The struct intentionally has no shared "locale settings" object: keeping the two fields
// separate is what makes "changing one never changes the other" checkable in a test.
type ProfilePreferences struct {
	Locale              LocalePreference
	TimeZone            TimeZonePreference
	TimeFormat          TimeFormatPreference
	LocaleExplicitlySet bool
	UpdatedAt           *Timestamp
}

// DefaultProfilePreferences returns the initial preferences for a new account.
//
// Locale starts as `auto` (nothing chosen yet) and the time zone starts as `auto` too, so a
// new user immediately gets browser-matched language and their device zone.
func DefaultProfilePreferences() ProfilePreferences {
	return ProfilePreferences{
		Locale:     LocalePreference{value: LocaleAuto},
		TimeZone:   TimeZonePreference{value: LocaleAuto},
		TimeFormat: TimeFormatAuto,
	}
}

// PreferencePatch is a partial update. A nil field means "leave unchanged".
//
// Pointers are used rather than empty strings so an omitted field and an explicitly empty
// field cannot be confused; the adapter rejects explicit nulls before reaching this type.
type PreferencePatch struct {
	Locale     *string
	TimeZone   *string
	TimeFormat *string
}

// Apply merges a patch into the preferences and returns the result.
//
// Only the fields present in the patch are validated and replaced. This is the single place
// that implements "locale and time zone are independent", so no adapter can accidentally
// rewrite one while updating the other.
func (p ProfilePreferences) Apply(patch PreferencePatch, catalog LocaleCatalog, now Timestamp) (ProfilePreferences, error) {
	result := p
	if patch.Locale != nil {
		locale, err := NewLocalePreference(*patch.Locale, catalog)
		if err != nil {
			return p, err
		}
		result.Locale = locale
		result.LocaleExplicitlySet = !locale.IsAuto()
	}
	if patch.TimeZone != nil {
		zone, err := NewTimeZonePreference(*patch.TimeZone)
		if err != nil {
			return p, err
		}
		result.TimeZone = zone
	}
	if patch.TimeFormat != nil {
		format := strings.TrimSpace(*patch.TimeFormat)
		switch format {
		case TimeFormatAuto, TimeFormat12, TimeFormat24:
			result.TimeFormat = format
		default:
			return p, fmt.Errorf("invalid time format preference %q", *patch.TimeFormat)
		}
	}
	updated := now
	result.UpdatedAt = &updated
	return result, nil
}

// Profile is a user's account-level profile and is the only place preferences are stored.
//
// Preferences are a separate field from identity and authentication data, so a rendering
// change never touches credential state and an authentication change never resets a language.
// Having one storage location means "saved preference" has a single meaning for Web, CLI and MCP.
type Profile struct {
	UserID      UserID
	Username    string
	DisplayName string
	Email       string
	Roles       []string
	Preferences ProfilePreferences
	MFAEnrolled bool
	CreatedAt   Timestamp
	UpdatedAt   Timestamp
	LastLoginAt *Timestamp
}
