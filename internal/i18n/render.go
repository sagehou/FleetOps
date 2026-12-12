package i18n

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
)

// HumanRenderer renders localized, human-readable text.
//
// Only human output goes through it. JSON output uses WriteJSON, which takes no locale: that
// signature is the guarantee that a field name can never be translated by accident.
type HumanRenderer struct {
	catalog *Catalog
}

// NewHumanRenderer returns a renderer for the locale tag, falling back to `en-US`.
func NewHumanRenderer(locale string) *HumanRenderer {
	return &HumanRenderer{catalog: CatalogFor(locale)}
}

// Locale returns the locale actually in use, after fallback.
func (r *HumanRenderer) Locale() string { return r.catalog.Locale() }

// Text returns the message for id with its placeholders substituted.
//
// A message the catalog lacks renders as its ID: printing `cli.version.header` in a report is an
// obvious bug report, whereas printing an empty line hides it.
func (r *HumanRenderer) Text(id MessageID, params map[string]string) string {
	template, ok := r.catalog.message(id)
	if !ok {
		return string(id)
	}
	return interpolateText(template, params)
}

// interpolateText substitutes `{name}` placeholders.
//
// An unknown placeholder is left in place: it is the cheapest visible signal that a call site
// and a catalog disagree, and it keeps the renderer total so a version report never fails just
// because a translation is incomplete.
func interpolateText(template string, params map[string]string) string {
	var builder strings.Builder
	builder.Grow(len(template))
	for index := 0; index < len(template); {
		open := strings.IndexByte(template[index:], '{')
		if open < 0 {
			builder.WriteString(template[index:])
			break
		}
		open += index
		builder.WriteString(template[index:open])
		closing := strings.IndexByte(template[open:], '}')
		if closing < 0 {
			builder.WriteString(template[open:])
			break
		}
		closing += open
		name := template[open+1 : closing]
		if value, ok := params[name]; ok {
			builder.WriteString(value)
		} else {
			builder.WriteString(template[open : closing+1])
		}
		index = closing + 1
	}
	return builder.String()
}

// WriteJSON writes value as one compact JSON line.
//
// The function has no locale parameter and never will: the machine contract — field names,
// enum values, IDs, numeric types and byte layout — must not depend on the language a human is
// reading. `encoding/json` sorts map keys, so the same value always produces the same bytes and
// a snapshot test is meaningful.
func WriteJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	return nil
}

// joinLines joins non-empty lines with newlines.
func joinLines(lines []string) string {
	var builder strings.Builder
	for index, line := range lines {
		if index > 0 {
			builder.WriteByte('\n')
		}
		builder.WriteString(line)
	}
	return builder.String()
}
