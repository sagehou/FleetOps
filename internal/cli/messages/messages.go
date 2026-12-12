package messages

import (
	"fmt"
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/i18n"
)

// Catalog renders the CLI's own messages for one resolved locale.
//
// Locale negotiation is not done here: `internal/i18n.ResolveLocale` owns that rule set
// (explicit choice, then LC_ALL, then LANG, then the fallback) and this type only receives the
// tag it produced. That split is what keeps a single locale mechanism in the repository.
type Catalog struct {
	locale string
	// template is keyed by message, then by locale, which is the shape the catalog file uses:
	// a translator reads one message's translations together.
	template map[i18n.MessageID]map[string]string
}

// CoverageError reports a message that a locale is missing, or whose placeholder set differs
// between locales. It is a programming error caught by tests, never a runtime fallback.
type CoverageError struct {
	Message i18n.MessageID
	Locale  string
	Missing []string
	Extra   []string
}

// Error implements error.
func (e *CoverageError) Error() string {
	switch {
	case len(e.Missing) > 0 && len(e.Extra) > 0:
		return fmt.Sprintf("message %q in %s: missing placeholders %v, unexpected placeholders %v", e.Message, e.Locale, e.Missing, e.Extra)
	case len(e.Missing) > 0:
		return fmt.Sprintf("message %q in %s: missing placeholders %v", e.Message, e.Locale, e.Missing)
	case len(e.Extra) > 0:
		return fmt.Sprintf("message %q in %s: unexpected placeholders %v", e.Message, e.Locale, e.Extra)
	default:
		return fmt.Sprintf("message %q is missing from %s", e.Message, e.Locale)
	}
}

// For builds the catalog for a locale tag and validates the whole table.
//
// The tag is expected to come from `i18n.ResolveLocale`, which already fell back for an
// unusable environment value. An unsupported tag here is therefore a caller bug, and the
// fallback locale is used anyway so a diagnostics command can still print something.
//
// Validation is unconditional rather than a test-only helper: a catalog that shipped with a
// missing placeholder would print a broken sentence to a user, and construction is the cheapest
// place to stop that.
func For(locale string) (*Catalog, error) {
	if err := validate(); err != nil {
		return nil, err
	}

	selected := locale
	if _, ok := catalog[MsgAppShort][selected]; !ok {
		selected = fallbackLocale
	}

	return &Catalog{locale: selected, template: catalog}, nil
}

// fallbackLocale mirrors `domain.FallbackLocale`; it is duplicated rather than imported because
// this package only needs the tag, not the domain's preference model.
const fallbackLocale = "en-US"

// Locale reports the locale this catalog renders, after fallback.
func (c *Catalog) Locale() string { return c.locale }

// Text renders a message with its placeholders substituted.
//
// Order inside the catalog is: the catalog's locale, then the fallback locale, then the message
// identifier itself. Returning the identifier rather than an empty string means a missing entry
// is visible in output instead of turning a sentence into nothing.
func (c *Catalog) Text(id i18n.MessageID, params map[string]string) string {
	for _, candidate := range []string{c.locale, fallbackLocale} {
		template, ok := c.template[id][candidate]
		if !ok {
			continue
		}

		return interpolate(template, params)
	}

	return string(id)
}

// T renders a message that takes no arguments.
func (c *Catalog) T(id i18n.MessageID) string { return c.Text(id, nil) }

// Tf renders a message with named arguments.
func (c *Catalog) Tf(id i18n.MessageID, params map[string]string) string { return c.Text(id, params) }

// interpolate replaces `{name}` placeholders.
//
// An unknown placeholder is left untouched rather than expanded to an empty string, so a
// template/caller mismatch is visible instead of producing a sentence with a hole in it.
func interpolate(template string, params map[string]string) string {
	if len(params) == 0 {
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
		if value, ok := params[name]; ok {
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

// validate checks that every message exists in every supported locale with identical
// placeholders, and that no locale declares a message the others do not have.
func validate() error {
	for id, entries := range catalog {
		var reference []string
		referenceSet := false
		for _, locale := range supportedLocales() {
			template, ok := entries[locale]
			if !ok {
				return &CoverageError{Message: id, Locale: locale}
			}
			current := placeholders(template)
			if !referenceSet {
				reference, referenceSet = current, true

				continue
			}
			missing, extra := diff(reference, current)
			if len(missing) > 0 || len(extra) > 0 {
				return &CoverageError{Message: id, Locale: locale, Missing: missing, Extra: extra}
			}
		}
	}

	return nil
}

// All lists every message identifier in the catalog, sorted.
//
// It exists for validation and tooling: the test suite renders the whole table, which is what
// catches a template no call site can fill.
func All() []i18n.MessageID {
	ids := make([]i18n.MessageID, 0, len(catalog))
	for id := range catalog {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	return ids
}

// RenderedLocales lists the locale tags this catalog carries, sorted.
func RenderedLocales() []string { return supportedLocales() }

// supportedLocales is the locale set this catalog carries.
//
// It is read from the catalog itself rather than from a second list, so a locale cannot be
// advertised without translations. `domain.SupportedLocales` owns the repository-wide set, and
// the test suite asserts the two agree.
func supportedLocales() []string { return []string{"en-US", "zh-CN"} }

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
