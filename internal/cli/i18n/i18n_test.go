package i18n_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/cli/i18n"
)

func TestCatalogCoversEveryKeyInEveryLocale(t *testing.T) {
	t.Parallel()

	// NewMessages validates the whole table, so a key that exists in one locale only, or whose
	// placeholders differ, fails here rather than printing a broken sentence in production.
	for _, locale := range i18n.Supported() {
		if _, err := i18n.NewMessages(locale); err != nil {
			t.Fatalf("catalog is incomplete for %s: %v", locale, err)
		}
	}
}

func TestCatalogRendersBothLanguagesDifferently(t *testing.T) {
	t.Parallel()

	en, err := i18n.NewMessages(i18n.LocaleENUS)
	if err != nil {
		t.Fatalf("NewMessages(en-US): %v", err)
	}
	zh, err := i18n.NewMessages(i18n.LocaleZHCN)
	if err != nil {
		t.Fatalf("NewMessages(zh-CN): %v", err)
	}

	if got := en.T(i18n.KeyStatusPending); got != "pending" {
		t.Errorf("en-US pending = %q", got)
	}
	if got := zh.T(i18n.KeyStatusPending); got != "待注册" {
		t.Errorf("zh-CN pending = %q", got)
	}
	if en.T(i18n.KeyStatusPending) == zh.T(i18n.KeyStatusPending) {
		t.Error("the two locales must not render the same text")
	}
}

func TestTranslateFallsBackToTheFallbackLocale(t *testing.T) {
	t.Parallel()

	messages, err := i18n.NewMessages(i18n.LocaleENUS)
	if err != nil {
		t.Fatalf("NewMessages: %v", err)
	}

	// Asking for an unsupported locale still returns text rather than an empty string.
	text, ok := messages.Translate(i18n.Locale("fr-FR"), i18n.KeyStatusActive, nil)
	if !ok {
		t.Fatal("expected a fallback translation")
	}
	if text != "active" {
		t.Errorf("text = %q", text)
	}
}

func TestInterpolationReplacesKnownPlaceholdersOnly(t *testing.T) {
	t.Parallel()

	messages, err := i18n.NewMessages(i18n.LocaleENUS)
	if err != nil {
		t.Fatalf("NewMessages: %v", err)
	}

	rendered := messages.Tf(i18n.KeyNodesCount, map[string]string{"count": "3"})
	if !strings.Contains(rendered, "3") {
		t.Errorf("rendered = %q, want the argument substituted", rendered)
	}

	// An unknown placeholder is left in place so a template/caller mismatch is visible.
	rendered = messages.Tf(i18n.KeyNodesCount, map[string]string{"unrelated": "x"})
	if !strings.Contains(rendered, "{count}") {
		t.Errorf("rendered = %q, want the unknown placeholder preserved", rendered)
	}
}

func TestUnknownKeyIsVisibleRatherThanEmpty(t *testing.T) {
	t.Parallel()

	messages, err := i18n.NewMessages(i18n.LocaleENUS)
	if err != nil {
		t.Fatalf("NewMessages: %v", err)
	}

	text, ok := messages.Translate(i18n.LocaleENUS, i18n.Key("cli.does.not.exist"), nil)
	if ok {
		t.Error("expected ok=false for an unknown key")
	}
	if text != "cli.does.not.exist" {
		t.Errorf("text = %q, want the key itself", text)
	}
}

func TestNewMessagesRejectsUnsupportedLocale(t *testing.T) {
	t.Parallel()

	if _, err := i18n.NewMessages(i18n.Locale("de-DE")); err == nil {
		t.Fatal("expected an error for an unsupported locale")
	}
}

// --- resolver ---------------------------------------------------------------

func TestResolvePrefersExplicitThenEnvironmentThenFallback(t *testing.T) {
	t.Parallel()

	resolver := i18n.InterimResolver{}

	cases := []struct {
		name     string
		explicit string
		env      []string
		want     i18n.Locale
	}{
		{"explicit zh wins over env", "zh-CN", []string{"LANG=en_US.UTF-8"}, i18n.LocaleZHCN},
		{"explicit en wins over env", "en-US", []string{"LANG=zh_CN.UTF-8"}, i18n.LocaleENUS},
		{"LC_ALL wins over LANG", "", []string{"LANG=en_US.UTF-8", "LC_ALL=zh_CN.UTF-8"}, i18n.LocaleZHCN},
		{"LANG used when LC_ALL absent", "", []string{"LANG=zh_CN.UTF-8"}, i18n.LocaleZHCN},
		{"unsupported environment falls back", "", []string{"LANG=fr_FR.UTF-8"}, i18n.Fallback},
		{"empty environment falls back", "", nil, i18n.Fallback},
		{"POSIX suffix is stripped", "", []string{"LANG=zh_CN.UTF-8@euro"}, i18n.LocaleZHCN},
		{"bare language matches a region", "", []string{"LANG=zh"}, i18n.LocaleZHCN},
		{"lowercase tag is canonicalized", "zh-cn", nil, i18n.LocaleZHCN},
		{"underscore tag is canonicalized", "zh_cn", nil, i18n.LocaleZHCN},
		{"C locale falls back", "", []string{"LC_ALL=C"}, i18n.Fallback},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got, err := resolver.Resolve(testCase.explicit, testCase.env)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if got != testCase.want {
				t.Errorf("locale = %q, want %q", got, testCase.want)
			}
		})
	}
}

// An explicit request the build cannot render must fail loudly instead of silently printing
// English, because a silent fallback hides a missing catalog.
func TestResolveRejectsUnsupportedExplicitLocale(t *testing.T) {
	t.Parallel()

	resolver := i18n.InterimResolver{}

	_, err := resolver.Resolve("de-DE", nil)

	var unsupported *i18n.UnsupportedLocaleError
	if !errors.As(err, &unsupported) {
		t.Fatalf("error = %v, want *UnsupportedLocaleError", err)
	}
	if unsupported.Value != "de-DE" {
		t.Errorf("reported value = %q", unsupported.Value)
	}
	if !strings.Contains(err.Error(), "zh-CN") || !strings.Contains(err.Error(), "en-US") {
		t.Errorf("error %q must list the supported locales", err)
	}
}

func TestSupportedLocalesAreStable(t *testing.T) {
	t.Parallel()

	supported := i18n.Supported()
	if len(supported) != 2 {
		t.Fatalf("supported = %v, want exactly zh-CN and en-US for this release", supported)
	}
	if !i18n.IsSupported("en-US") || !i18n.IsSupported("zh-CN") {
		t.Error("both release locales must be supported")
	}
	if i18n.IsSupported("fr-FR") {
		t.Error("an undeclared locale must not be supported")
	}
}
