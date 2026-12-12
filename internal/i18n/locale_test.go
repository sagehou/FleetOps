package i18n

import (
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
)

// env builds an Environment from a map so tests state the whole environment they rely on.
func env(values map[string]string) Environment {
	return func(name string) string { return values[name] }
}

func TestResolveLocalePrecedence(t *testing.T) {
	t.Parallel()

	catalog := domain.StaticLocaleCatalog{Tags: []string{"zh-CN", "en-US"}}
	cases := []struct {
		name     string
		explicit string
		env      map[string]string
		want     string
	}{
		{
			name:     "explicit wins over environment",
			explicit: "zh-CN",
			env:      map[string]string{"LC_ALL": "en_US.UTF-8", "LANG": "en_US.UTF-8"},
			want:     "zh-CN",
		},
		{
			name: "LC_ALL wins over LANG",
			env:  map[string]string{"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"},
			want: "zh-CN",
		},
		{
			name: "LANG applies when LC_ALL is unset",
			env:  map[string]string{"LANG": "zh_CN.UTF-8"},
			want: "zh-CN",
		},
		{
			name: "an empty LC_ALL does not mask LANG",
			env:  map[string]string{"LC_ALL": "", "LANG": "zh_CN.UTF-8"},
			want: "zh-CN",
		},
		{
			name: "no environment falls back to en-US",
			env:  map[string]string{},
			want: domain.FallbackLocale,
		},
		{
			name: "an unsupported environment language falls back",
			env:  map[string]string{"LANG": "de_DE.UTF-8"},
			want: domain.FallbackLocale,
		},
		{
			name: "C locale is not a language preference",
			env:  map[string]string{"LANG": "C", "LC_ALL": "POSIX"},
			want: domain.FallbackLocale,
		},
		{
			name:     "explicit auto re-detects from the environment",
			explicit: domain.LocaleAuto,
			env:      map[string]string{"LANG": "zh_CN.UTF-8"},
			want:     "zh-CN",
		},
		{
			name:     "explicit tag is canonicalized",
			explicit: "zh-cn",
			want:     "zh-CN",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			got, err := ResolveLocale(testCase.explicit, env(testCase.env), catalog)
			if err != nil {
				t.Fatalf("ResolveLocale: %v", err)
			}
			if got != testCase.want {
				t.Errorf("ResolveLocale(%q, %v) = %q, want %q", testCase.explicit, testCase.env, got, testCase.want)
			}
		})
	}
}

func TestResolveLocaleRejectsUnsupportedExplicitChoice(t *testing.T) {
	t.Parallel()

	catalog := domain.StaticLocaleCatalog{Tags: []string{"zh-CN", "en-US"}}
	for _, explicit := range []string{"de-DE", "not a tag"} {
		if _, err := ResolveLocale(explicit, env(nil), catalog); !errors.Is(err, ErrUnsupportedLocale) {
			t.Errorf("ResolveLocale(%q) error = %v, want ErrUnsupportedLocale", explicit, err)
		}
	}
}

func TestResolveLocaleWithoutEnvironmentReader(t *testing.T) {
	t.Parallel()

	got, err := ResolveLocale("", nil, nil)
	if err != nil {
		t.Fatalf("ResolveLocale: %v", err)
	}
	if got != domain.FallbackLocale {
		t.Errorf("ResolveLocale = %q, want %q", got, domain.FallbackLocale)
	}
}

func TestBCP47FromPOSIX(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"zh_CN.UTF-8":       "zh-CN",
		"zh_CN.utf8@euro":   "zh-CN",
		"en_US":             "en-US",
		"en_US.UTF-8":       "en-US",
		"sr_RS.UTF-8@latin": "sr-RS",
		"zh-CN":             "zh-CN",
	}
	for input, want := range cases {
		if got := bcp47FromPOSIX(input); got != want {
			t.Errorf("bcp47FromPOSIX(%q) = %q, want %q", input, got, want)
		}
	}

	for _, input := range []string{"", "   ", "C", "POSIX", "@euro", ".UTF-8"} {
		if got := bcp47FromPOSIX(input); got != "" {
			t.Errorf("bcp47FromPOSIX(%q) = %q, want no language preference", input, got)
		}
	}
}
