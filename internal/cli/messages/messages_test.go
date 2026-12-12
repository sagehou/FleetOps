package messages_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/i18n"
)

func TestCatalogCoversEveryMessageInEveryLocale(t *testing.T) {
	t.Parallel()

	// For validates the whole table, so a message that exists in one locale only, or whose
	// placeholders differ, fails here rather than printing a broken sentence in production.
	for _, locale := range domain.SupportedLocales {
		if _, err := messages.For(locale); err != nil {
			t.Fatalf("catalog is incomplete for %s: %v", locale, err)
		}
	}
}

// The CLI catalog must not advertise a locale the domain does not support, and must not silently
// skip one: the two sets are maintained in different packages, so they are compared here.
func TestCatalogLocalesMatchTheDomain(t *testing.T) {
	t.Parallel()

	catalog := messages.RenderedLocales()
	slices.Sort(catalog)
	want := slices.Clone(domain.SupportedLocales)
	slices.Sort(want)

	if !slices.Equal(catalog, want) {
		t.Errorf("catalog locales = %v, want %v", catalog, want)
	}
}

func TestCatalogRendersBothLanguagesDifferently(t *testing.T) {
	t.Parallel()

	en, err := messages.For("en-US")
	if err != nil {
		t.Fatalf("For(en-US): %v", err)
	}
	zh, err := messages.For("zh-CN")
	if err != nil {
		t.Fatalf("For(zh-CN): %v", err)
	}

	if got := en.T(messages.MsgStatusPending); got != "pending" {
		t.Errorf("en-US pending = %q", got)
	}
	if got := zh.T(messages.MsgStatusPending); got != "待注册" {
		t.Errorf("zh-CN pending = %q", got)
	}
	if en.T(messages.MsgStatusPending) == zh.T(messages.MsgStatusPending) {
		t.Error("the two locales must not render the same text")
	}
}

func TestUnsupportedLocaleFallsBackToEnglish(t *testing.T) {
	t.Parallel()

	// `i18n.ResolveLocale` already rejects an unsupported explicit choice, so reaching the
	// catalog with one is a caller bug; the catalog still renders rather than printing nothing.
	catalog, err := messages.For("fr-FR")
	if err != nil {
		t.Fatalf("For(fr-FR): %v", err)
	}
	if got := catalog.Locale(); got != "en-US" {
		t.Errorf("locale = %q, want the fallback", got)
	}
	if got := catalog.T(messages.MsgStatusActive); got != "active" {
		t.Errorf("text = %q", got)
	}
}

func TestUnknownMessageRendersItsIdentifier(t *testing.T) {
	t.Parallel()

	catalog, err := messages.For("en-US")
	if err != nil {
		t.Fatalf("For: %v", err)
	}

	// A missing entry must be visible: an empty string would turn a sentence into nothing.
	if got := catalog.T(i18n.MessageID("cli.unknown.message")); got != "cli.unknown.message" {
		t.Errorf("text = %q, want the identifier", got)
	}
}

func TestTfSubstitutesPlaceholders(t *testing.T) {
	t.Parallel()

	catalog, err := messages.For("en-US")
	if err != nil {
		t.Fatalf("For: %v", err)
	}

	got := catalog.Tf(messages.MsgNodesCount, map[string]string{"count": "3"})
	if got != "3 node(s)" {
		t.Errorf("text = %q", got)
	}

	// An unknown placeholder stays visible instead of expanding to an empty string.
	partial := catalog.Tf(messages.MsgNodesCount, map[string]string{"other": "3"})
	if !strings.Contains(partial, "{count}") {
		t.Errorf("text = %q, want the unresolved placeholder", partial)
	}
}

func TestTfKeepsMachineValuesVerbatim(t *testing.T) {
	t.Parallel()

	catalog, err := messages.For("zh-CN")
	if err != nil {
		t.Fatalf("For: %v", err)
	}

	// The label is localized; the value is substituted unchanged, which is what keeps an error
	// code or an identifier copy-pasteable from a translated terminal.
	got := catalog.Tf(messages.MsgStatusCredentialElsewhere, map[string]string{"server": "https://fleetops.example.com"})
	if !strings.Contains(got, "https://fleetops.example.com") {
		t.Errorf("text = %q lost the server", got)
	}
	if !strings.Contains(got, "凭据") {
		t.Errorf("text = %q is not localized", got)
	}
}

func TestEveryMessageRendersInBothLocales(t *testing.T) {
	t.Parallel()

	// Rendering the whole table is what catches a template that refers to a placeholder no call
	// site supplies: the row would still be a string, just not a useful one.
	for _, locale := range domain.SupportedLocales {
		catalog, err := messages.For(locale)
		if err != nil {
			t.Fatalf("For(%s): %v", locale, err)
		}
		for _, id := range messages.All() {
			if text := catalog.T(id); text == "" {
				t.Errorf("%s: %s rendered empty", locale, id)
			}
			if text := catalog.T(id); text == string(id) {
				t.Errorf("%s: %s rendered as its identifier", locale, id)
			}
		}
	}
}
