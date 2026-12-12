package i18n

import (
	"fmt"
	"sort"
	"strings"
)

// Messages is the CLI's own message catalog.
//
// Scope is deliberately narrow. Issue #57 owns the product-wide catalog and the Web console;
// this catalog holds only the strings the CLI itself prints (help, table headers, status
// words). Every string here is human-readable text that is rendered through the resolved
// locale. Nothing here influences JSON output, error codes, enum values or exit codes.
//
// Messages uses explicit placeholders in the form `{name}` and validates that both locales
// declare the same placeholder set for every key, which is the check Issue #57 runs over the
// shared catalog. Duplicating the rule here is what keeps the CLI correct while #57 is still
// in flight; when #57 lands, this catalog is replaced by its loader and Keys stays stable.
type Messages struct {
	locale Locale
	// template is keyed by message key, then by locale, which is the shape the catalog file
	// uses: a translator reads one key's translations together.
	template map[Key]map[Locale]string
	fallback Locale
}

// CatalogCoverageError reports a key whose placeholder set differs between locales, or a key
// missing from a locale. It is a programming error caught by tests, never a runtime fallback.
type CatalogCoverageError struct {
	Key     Key
	Locale  Locale
	Missing []string
	Extra   []string
}

// Error implements error.
func (e *CatalogCoverageError) Error() string {
	switch {
	case len(e.Missing) > 0 && len(e.Extra) > 0:
		return fmt.Sprintf("catalog key %q in %s: missing placeholders %v, unexpected placeholders %v", e.Key, e.Locale, e.Missing, e.Extra)
	case len(e.Missing) > 0:
		return fmt.Sprintf("catalog key %q in %s: missing placeholders %v", e.Key, e.Locale, e.Missing)
	case len(e.Extra) > 0:
		return fmt.Sprintf("catalog key %q in %s: unexpected placeholders %v", e.Key, e.Locale, e.Extra)
	default:
		return fmt.Sprintf("catalog key %q is missing from %s", e.Key, e.Locale)
	}
}

// NewMessages builds a catalog for one locale and validates the whole table.
//
// Validation is unconditional rather than a test-only helper: a catalog that shipped with a
// missing placeholder would print a broken sentence to a user, and an error at construction
// is the cheapest place to stop that.
func NewMessages(locale Locale) (*Messages, error) {
	if !IsSupported(string(locale)) {
		return nil, &UnsupportedLocaleError{Value: string(locale)}
	}
	if err := validate(); err != nil {
		return nil, err
	}

	return &Messages{locale: Locale(canonicalize(string(locale))), template: catalog, fallback: Fallback}, nil
}

// Locale reports the locale this catalog renders.
func (m *Messages) Locale() Locale { return m.locale }

// Translate implements Catalog.
//
// Resolution order inside the catalog is: the requested locale, then the fallback locale,
// then the key itself. Returning the key rather than an empty string means a missing entry
// is visible in output instead of turning a sentence into nothing.
func (m *Messages) Translate(locale Locale, key Key, args map[string]string) (string, bool) {
	for _, candidate := range []Locale{locale, m.locale, m.fallback} {
		template, ok := m.template[key][candidate]
		if !ok {
			continue
		}

		return interpolate(template, args), true
	}

	return string(key), false
}

// T renders key in the catalog's locale with no arguments.
func (m *Messages) T(key Key) string {
	text, _ := m.Translate(m.locale, key, nil)

	return text
}

// Tf renders key in the catalog's locale with named arguments.
func (m *Messages) Tf(key Key, args map[string]string) string {
	text, _ := m.Translate(m.locale, key, args)

	return text
}

// interpolate replaces `{name}` placeholders.
//
// An unknown placeholder is left untouched rather than expanded to an empty string, so a
// template/caller mismatch is visible instead of producing a sentence with a hole in it.
func interpolate(template string, args map[string]string) string {
	if len(args) == 0 {
		return template
	}

	var builder strings.Builder
	builder.Grow(len(template))
	rest := template
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			builder.WriteString(rest)

			break
		}
		closeIdx := strings.IndexByte(rest[open:], '}')
		if closeIdx < 0 {
			builder.WriteString(rest)

			break
		}
		builder.WriteString(rest[:open])
		name := rest[open+1 : open+closeIdx]
		if value, ok := args[name]; ok {
			builder.WriteString(value)
		} else {
			builder.WriteString(rest[open : open+closeIdx+1])
		}
		rest = rest[open+closeIdx+1:]
	}

	return builder.String()
}

// placeholders extracts the `{name}` set from a template.
func placeholders(template string) []string {
	seen := map[string]struct{}{}
	rest := template
	for {
		open := strings.IndexByte(rest, '{')
		if open < 0 {
			break
		}
		closeIdx := strings.IndexByte(rest[open:], '}')
		if closeIdx < 0 {
			break
		}
		seen[rest[open+1:open+closeIdx]] = struct{}{}
		rest = rest[open+closeIdx+1:]
	}

	result := make([]string, 0, len(seen))
	for name := range seen {
		result = append(result, name)
	}
	sort.Strings(result)

	return result
}

// validate checks that every key exists in every supported locale with identical
// placeholders, and that no locale declares a key the others do not have.
func validate() error {
	for key, entries := range catalog {
		var reference []string
		referenceSet := false
		for _, locale := range Supported() {
			template, ok := entries[locale]
			if !ok {
				return &CatalogCoverageError{Key: key, Locale: locale}
			}
			current := placeholders(template)
			if !referenceSet {
				reference, referenceSet = current, true

				continue
			}
			missing, extra := diff(reference, current)
			if len(missing) > 0 || len(extra) > 0 {
				return &CatalogCoverageError{Key: key, Locale: locale, Missing: missing, Extra: extra}
			}
		}
	}

	return nil
}

// diff reports names in want that current lacks, and names current has that want does not.
func diff(want, current []string) (missing, extra []string) {
	wantSet := make(map[string]struct{}, len(want))
	for _, name := range want {
		wantSet[name] = struct{}{}
	}
	currentSet := make(map[string]struct{}, len(current))
	for _, name := range current {
		currentSet[name] = struct{}{}
	}
	for _, name := range want {
		if _, ok := currentSet[name]; !ok {
			missing = append(missing, name)
		}
	}
	for _, name := range current {
		if _, ok := wantSet[name]; !ok {
			extra = append(extra, name)
		}
	}

	return missing, extra
}
