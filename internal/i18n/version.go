package i18n

import (
	"fmt"
	"io"

	"github.com/sagehou/FleetOps/internal/buildinfo"
)

// Field is one label/value row of a human-readable report.
//
// The value is machine data (a version, a commit, a timestamp) and is never translated; only
// the label comes from the catalog. Keeping them apart in the type stops a renderer from
// treating a build identifier as prose.
type Field struct {
	Label string
	Value string
}

// VersionRenderer renders build information for a human.
//
// The JSON report is rendered by WriteJSON instead, which takes no locale, so the machine
// contract cannot drift with the language.
type VersionRenderer struct {
	human *HumanRenderer
}

// NewVersionRenderer returns a version report renderer for the locale tag.
func NewVersionRenderer(locale string) *VersionRenderer {
	return &VersionRenderer{human: NewHumanRenderer(locale)}
}

// Locale returns the locale actually in use, after fallback.
func (r *VersionRenderer) Locale() string { return r.human.Locale() }

// Fields returns the localized label/value rows describing the build.
//
// Order is fixed (version, commit, timestamp, toolchain, platform) so a caller's layout is
// stable regardless of how a catalog orders its entries.
func (r *VersionRenderer) Fields(info buildinfo.Info) []Field {
	values := buildValues(info)
	return []Field{
		{Label: r.human.Text(MsgLabelVersion, nil), Value: values["version"]},
		{Label: r.human.Text(MsgLabelCommit, nil), Value: values["commit"]},
		{Label: r.human.Text(MsgLabelBuildTime, nil), Value: values["buildTime"]},
		{Label: r.human.Text(MsgLabelGoVersion, nil), Value: values["goVersion"]},
		{Label: r.human.Text(MsgLabelPlatform, nil), Value: values["goos"] + "/" + values["goarch"]},
	}
}

// Human renders the report a person reads: a localized header and one localized row per field.
func (r *VersionRenderer) Human(info buildinfo.Info, indent string) string {
	lines := []string{indent + r.human.Text(MsgVersionHeader, nil)}
	for _, field := range r.Fields(info) {
		lines = append(lines, indent+r.human.Text(MsgFieldRow, map[string]string{
			"label": field.Label,
			"value": field.Value,
		}))
	}
	return joinLines(lines)
}

// buildValues maps the machine values a report shows. They are language-neutral by definition.
func buildValues(info buildinfo.Info) map[string]string {
	return map[string]string{
		"version":   info.Version,
		"commit":    info.Commit,
		"buildTime": info.BuildTime,
		"goVersion": info.GoVersion,
		"goos":      info.GOOS,
		"goarch":    info.GOARCH,
	}
}

// Version report formats accepted by `--version-format`.
//
// JSON is the default because the machine contract is the one scripts depend on; `human` is the
// opt-in localized report.
const (
	FormatJSON  = "json"
	FormatHuman = "human"
)

// ValidateVersionFormat rejects an unknown report format.
//
// An unknown value is an error rather than a silent default so a typo cannot change the output
// a deployment script parses.
func ValidateVersionFormat(format string) error {
	switch format {
	case FormatJSON, FormatHuman:
		return nil
	default:
		return fmt.Errorf("unsupported version format %q: want %q or %q", format, FormatJSON, FormatHuman)
	}
}

// WriteHumanVersion writes the localized version report for an already resolved locale.
//
// The caller resolves once — so an unsupported `--lang` fails even when JSON output is requested
// — and this function never re-detects: a report must not use a different language from the one
// the command validated.
func WriteHumanVersion(w io.Writer, locale string) error {
	report := NewVersionRenderer(locale).Human(buildinfo.Current(), "")
	if _, err := io.WriteString(w, report+"\n"); err != nil {
		return fmt.Errorf("write build information: %w", err)
	}
	return nil
}
