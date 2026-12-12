// Package i18n is the CLI half of the locale contract.
//
// It does exactly two things, and nothing else in the binaries may do them instead:
//
//  1. Resolve the language a human is reading right now: explicit `--lang`, then the POSIX
//     environment (`LC_ALL`, then `LANG`), then the fallback `en-US`. IP geolocation is never
//     consulted, because a datacentre's country says nothing about the person at the keyboard.
//  2. Render human-readable text from a catalog.
//
// Machine output is not localized and does not go through this package: JSON field names,
// exit codes, enum values, IDs and structured logs stay byte-stable in every language. The
// renderer exposes the two paths as separate functions rather than one function with a
// "format" switch, so a field name cannot be translated by accident.
//
// The locale set and the fallback come from the Issue #3 domain contract, so the CLI, the Web
// client and the API cannot disagree about which languages exist.
package i18n

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
)

// ErrUnsupportedLocale marks an explicit language that this instance cannot render.
var ErrUnsupportedLocale = errors.New("unsupported language")

// Environment reads one variable. It is `os.Getenv` in production and a map in tests.
type Environment func(string) string

// shortestLocaleName is the length of a bare language code such as `zh` or `en`.
const shortestLocaleName = 2

// ResolveLocale decides which language human-readable output uses.
//
// Order: an explicit choice, then `LC_ALL`, then `LANG`, then the fallback. An explicit but
// unsupported choice is an error — a user who typed `--lang de-DE` must learn that the instance
// has no German catalog instead of silently getting English. An unusable environment value is
// ignored instead, because a system-wide `LANG=C` is not a user instruction about this tool.
func ResolveLocale(explicit string, getenv Environment, catalog domain.LocaleCatalog) (string, error) {
	trimmed := strings.TrimSpace(explicit)
	if trimmed == "" || strings.EqualFold(trimmed, domain.LocaleAuto) {
		return resolveFromEnvironment(getenv, catalog), nil
	}
	preference, err := domain.NewLocalePreference(trimmed, catalog)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrUnsupportedLocale, err)
	}
	return preference.String(), nil
}

// resolveFromEnvironment applies the POSIX precedence rules.
func resolveFromEnvironment(getenv Environment, catalog domain.LocaleCatalog) string {
	if getenv == nil {
		return domain.FallbackLocale
	}
	accepted := make([]string, 0, 2)
	for _, name := range []string{"LC_ALL", "LANG"} {
		if tag := bcp47FromPOSIX(getenv(name)); tag != "" {
			accepted = append(accepted, tag)
		}
	}
	// `auto` resolves through the accepted list and the domain's fallback, so the CLI cannot
	// invent a fallback the API does not share.
	auto, err := domain.NewLocalePreference(domain.LocaleAuto, catalog)
	if err != nil {
		return domain.FallbackLocale
	}
	return auto.Resolve(accepted, catalog)
}

// bcp47FromPOSIX converts a POSIX locale name such as `zh_CN.UTF-8` into a BCP-47 tag.
//
// It returns "" for `C` and `POSIX`, the two values that mean "no locale preference": treating
// them as tags would make every CI container claim a language it does not have.
func bcp47FromPOSIX(value string) string {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" || strings.EqualFold(trimmed, "C") || strings.EqualFold(trimmed, "POSIX") {
		return ""
	}
	// Drop the codeset and then the modifier: `en_US.UTF-8@euro` -> `en_US`.
	if cut := strings.IndexByte(trimmed, '.'); cut >= 0 {
		trimmed = trimmed[:cut]
	}
	if cut := strings.IndexByte(trimmed, '@'); cut >= 0 {
		trimmed = trimmed[:cut]
	}
	trimmed = strings.ReplaceAll(trimmed, "_", "-")
	language, _, _ := strings.Cut(trimmed, "-")
	if len(language) < shortestLocaleName {
		return ""
	}
	return trimmed
}
