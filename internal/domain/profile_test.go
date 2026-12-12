package domain_test

import (
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
)

// TestLocalePreferenceAcceptsAutoAndSupportedTags covers the accepted values from Issue #3.
func TestLocalePreferenceAcceptsAutoAndSupportedTags(t *testing.T) {
	cases := []struct {
		input string
		want  string
	}{
		{"auto", "auto"},
		{"AUTO", "auto"},
		{"zh-CN", "zh-CN"},
		{"en-US", "en-US"},
		{"zh-cn", "zh-CN"},
		{"  en-US  ", "en-US"},
	}
	for _, testCase := range cases {
		preference, err := domain.NewLocalePreference(testCase.input, nil)
		if err != nil {
			t.Fatalf("NewLocalePreference(%q): %v", testCase.input, err)
		}
		if preference.String() != testCase.want {
			t.Fatalf("NewLocalePreference(%q) = %q, want %q", testCase.input, preference.String(), testCase.want)
		}
	}
}

// TestLocalePreferenceRejectsUnsupportedValues proves an unsupported locale is rejected rather
// than silently replaced, so a missing catalog entry cannot hide behind the fallback.
func TestLocalePreferenceRejectsUnsupportedValues(t *testing.T) {
	for _, input := range []string{"", "  ", "fr-FR", "not a locale", "zz", "en_US", "<script>"} {
		if _, err := domain.NewLocalePreference(input, nil); !errors.Is(err, domain.ErrInvalidLocale) {
			t.Fatalf("NewLocalePreference(%q) should fail, got %v", input, err)
		}
	}
}

// TestLocaleResolutionPriority follows the documented order: an explicit preference wins, then
// supported accepted tags, then the en-US fallback. IP geolocation is never consulted.
func TestLocaleResolutionPriority(t *testing.T) {
	explicit, err := domain.NewLocalePreference("zh-CN", nil)
	if err != nil {
		t.Fatalf("explicit locale: %v", err)
	}
	if got := explicit.Resolve([]string{"en-US"}, nil); got != "zh-CN" {
		t.Fatalf("explicit preference should win, got %q", got)
	}

	auto, err := domain.NewLocalePreference("auto", nil)
	if err != nil {
		t.Fatalf("auto locale: %v", err)
	}
	if got := auto.Resolve([]string{"fr-FR", "zh-CN", "en-US"}, nil); got != "zh-CN" {
		t.Fatalf("auto should pick the first supported accepted tag, got %q", got)
	}
	if got := auto.Resolve([]string{"fr-FR", "de-DE"}, nil); got != "en-US" {
		t.Fatalf("unsupported accepted tags must fall back to en-US, got %q", got)
	}
	if got := auto.Resolve(nil, nil); got != "en-US" {
		t.Fatalf("no accepted tags must fall back to en-US, got %q", got)
	}
}

// TestTimeZonePreferenceAcceptsIANAAndAuto covers the time zone half of the contract.
func TestTimeZonePreferenceAcceptsIANAAndAuto(t *testing.T) {
	for _, input := range []string{"auto", "Etc/UTC", "Asia/Shanghai", "America/New_York", "Europe/Berlin"} {
		if _, err := domain.NewTimeZonePreference(input); err != nil {
			t.Fatalf("NewTimeZonePreference(%q): %v", input, err)
		}
	}
	// Structural rejection only: whether `Mars/Olympus` exists is a tz-database question
	// answered by the caller that owns the database, not by the domain's pattern.
	for _, input := range []string{"", "  ", "...", "Asia/", "/UTC", "Asia//Shanghai"} {
		if _, err := domain.NewTimeZonePreference(input); !errors.Is(err, domain.ErrInvalidTimeZone) {
			t.Fatalf("NewTimeZonePreference(%q) should fail, got %v", input, err)
		}
	}
}

// TestPreferencesAreIndependent is the core acceptance criterion: updating one preference must
// never rewrite the other, and neither may change a stored instant.
func TestPreferencesAreIndependent(t *testing.T) {
	base := domain.DefaultProfilePreferences()
	if !base.Locale.IsAuto() || !base.TimeZone.IsAuto() {
		t.Fatalf("defaults should start as auto/auto, got %q/%q", base.Locale.String(), base.TimeZone.String())
	}

	locale := "zh-CN"
	onlyLocale, err := base.Apply(domain.PreferencePatch{Locale: &locale}, nil, fixedNow)
	if err != nil {
		t.Fatalf("Apply(locale): %v", err)
	}
	if onlyLocale.Locale.String() != "zh-CN" {
		t.Fatalf("locale was not applied: %q", onlyLocale.Locale.String())
	}
	if !onlyLocale.TimeZone.IsAuto() {
		t.Fatalf("time zone changed when only locale was updated: %q", onlyLocale.TimeZone.String())
	}

	zone := "Asia/Shanghai"
	onlyZone, err := base.Apply(domain.PreferencePatch{TimeZone: &zone}, nil, fixedNow)
	if err != nil {
		t.Fatalf("Apply(timezone): %v", err)
	}
	if onlyZone.TimeZone.String() != "Asia/Shanghai" {
		t.Fatalf("time zone was not applied: %q", onlyZone.TimeZone.String())
	}
	if !onlyZone.Locale.IsAuto() {
		t.Fatalf("locale changed when only time zone was updated: %q", onlyZone.Locale.String())
	}

	// An empty patch is a valid no-op.
	unchanged, err := base.Apply(domain.PreferencePatch{}, nil, fixedNow)
	if err != nil {
		t.Fatalf("Apply(empty): %v", err)
	}
	if unchanged.Locale.String() != base.Locale.String() || unchanged.TimeZone.String() != base.TimeZone.String() {
		t.Fatalf("empty patch changed preferences")
	}
}

// TestRejectedPreferenceLeavesProfileUnchanged checks that an invalid value never half-applies.
func TestRejectedPreferenceLeavesProfileUnchanged(t *testing.T) {
	base := domain.DefaultProfilePreferences()
	badLocale := "fr-FR"
	zone := "Asia/Shanghai"
	// The time zone is valid, but the locale is not: nothing may be applied.
	if _, err := base.Apply(domain.PreferencePatch{Locale: &badLocale, TimeZone: &zone}, nil, fixedNow); !errors.Is(err, domain.ErrInvalidLocale) {
		t.Fatalf("expected ErrInvalidLocale, got %v", err)
	}
	if !base.TimeZone.IsAuto() {
		t.Fatalf("rejected patch partially applied the time zone: %q", base.TimeZone.String())
	}
}

// TestLocaleExplicitlySetTracksUserChoice drives the "auto detection" UI state.
func TestLocaleExplicitlySetTracksUserChoice(t *testing.T) {
	base := domain.DefaultProfilePreferences()
	if base.LocaleExplicitlySet {
		t.Fatalf("a fresh profile has no explicit locale")
	}
	locale := "zh-CN"
	set, err := base.Apply(domain.PreferencePatch{Locale: &locale}, nil, fixedNow)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !set.LocaleExplicitlySet {
		t.Fatalf("explicit choice should be recorded")
	}
	backToAuto := "auto"
	reverted, err := set.Apply(domain.PreferencePatch{Locale: &backToAuto}, nil, fixedNow)
	if err != nil {
		t.Fatalf("Apply(auto): %v", err)
	}
	if reverted.LocaleExplicitlySet {
		t.Fatalf("returning to auto should clear the explicit flag")
	}
}
