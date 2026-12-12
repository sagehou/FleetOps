// Package i18n is the CLI's seam to the shared localization contract owned by Issue #57.
//
// Issue #13 must render human-readable output in the caller's language without creating a
// second localization mechanism. So this package declares only the two things the CLI
// consumes and nothing else:
//
//   - Resolver: negotiate the locale from an explicit option, then the environment, then the
//     `en-US` fallback. Issue #57 owns this rule set, so the CLI never re-derives it.
//   - Catalog: render one stable message key with arguments.
//
// Machine output never goes through either interface: JSON keys, enum values, error codes
// and exit codes stay language-neutral.
package i18n

import (
	"fmt"
	"strings"
)

// Locale is a BCP-47 tag from the supported set.
type Locale string

// Supported locales for this release. Issue #57 owns the catalog set; adding a language is
// a catalog change, not a CLI change, so the CLI only ever compares against this list.
const (
	// LocaleZHCN is Simplified Chinese.
	LocaleZHCN Locale = "zh-CN"
	// LocaleENUS is US English and the fallback for every unsupported preference.
	LocaleENUS Locale = "en-US"
)

// Fallback is used when nothing better resolves.
const Fallback = LocaleENUS

// Supported lists the locales this build renders.
func Supported() []Locale { return []Locale{LocaleENUS, LocaleZHCN} }

// IsSupported reports whether tag is in the supported set after canonicalization.
func IsSupported(tag string) bool {
	for _, candidate := range Supported() {
		if string(candidate) == canonicalize(tag) {
			return true
		}
	}

	return false
}

// Resolver negotiates the locale for human-readable output.
//
// The contract for an implementation is the one in Issue #1 §9 and Issue #57: an explicit
// selection wins, then the process environment (`LC_ALL`, then `LANG`), then `en-US`. An
// unsupported explicit value is an error rather than a silent fallback, because silent
// substitution hides a missing catalog entry.
type Resolver interface {
	// Resolve returns the locale to render with. explicit is the `--language` value, empty
	// when the flag was not given. env is the process environment as KEY=VALUE entries.
	Resolve(explicit string, env []string) (Locale, error)
}

// Key is a stable, statically checked message identifier.
//
// Keys are never built by string concatenation: a dynamic key would defeat the catalog
// completeness check that Issue #57 runs in CI.
type Key string

// Catalog renders message keys.
type Catalog interface {
	// Translate renders key in locale with args. ok is false when the locale has no entry,
	// which lets the caller fall back to the fallback locale and then to the key itself
	// instead of printing an empty string.
	Translate(locale Locale, key Key, args map[string]string) (text string, ok bool)
}

// canonicalize normalizes a tag so `zh_cn`, `zh-CN` and `ZH-cn` cannot become three
// different preferences: the language is lowercased, a region subtag is uppercased and a
// script subtag is title-cased.
func canonicalize(tag string) string {
	trimmed := strings.ReplaceAll(strings.TrimSpace(tag), "_", "-")
	if trimmed == "" {
		return ""
	}

	parts := strings.Split(trimmed, "-")
	canonical := make([]string, 0, len(parts))
	for i, part := range parts {
		switch {
		case part == "":
			continue
		case i == 0:
			canonical = append(canonical, strings.ToLower(part))
		case len(part) == 4:
			canonical = append(canonical, strings.ToUpper(part[:1])+strings.ToLower(part[1:]))
		case len(part) == 2 || len(part) == 3:
			canonical = append(canonical, strings.ToUpper(part))
		default:
			canonical = append(canonical, part)
		}
	}

	return strings.Join(canonical, "-")
}

// UnsupportedLocaleError reports an explicit locale this build does not render.
type UnsupportedLocaleError struct {
	// Value is the rejected tag.
	Value string
}

// Error implements error.
func (e *UnsupportedLocaleError) Error() string {
	return fmt.Sprintf("unsupported language %q: supported values are %s and %s", e.Value, LocaleENUS, LocaleZHCN)
}
