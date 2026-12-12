package i18n

import (
	"strings"
)

// InterimResolver is the placeholder implementation of Resolver used until Issue #57
// publishes the shared one.
//
// It implements only the order already frozen in Issue #1 §9 — an explicit option, then the
// POSIX environment, then the `en-US` fallback — and nothing else. Issue #57 owns browser and
// profile preference handling, which have no meaning in a CLI process. When #57 lands,
// main.go switches to its resolver and this type is deleted; no caller changes, because both
// satisfy Resolver.
type InterimResolver struct{}

// Resolve implements Resolver.
//
// An explicit value that this build cannot render is an error, never a silent fallback:
// printing English to a caller who asked for Chinese would hide a missing catalog entry.
// An environment value that cannot be rendered is ignored instead, because a machine with an
// unsupported system locale must still work.
func (InterimResolver) Resolve(explicit string, env []string) (Locale, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		if resolved, ok := match(trimmed); ok {
			return resolved, nil
		}

		return "", &UnsupportedLocaleError{Value: trimmed}
	}

	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if value := lookupEnv(env, name); value != "" {
			if resolved, ok := match(value); ok {
				return resolved, nil
			}
		}
	}

	return Fallback, nil
}

// match resolves one tag against the supported set.
//
// An exact match wins. Otherwise the primary language subtag decides, so `zh`,
// `zh_Hans_CN` and `zh-CN.UTF-8` all resolve to `zh-CN` rather than being rejected. This is
// the minimal rule that makes a real machine environment usable; it is intentionally not a
// general negotiation algorithm, which is Issue #57's to own.
func match(raw string) (Locale, bool) {
	tag := canonicalize(stripPOSIX(raw))
	if IsSupported(tag) {
		return Locale(tag), true
	}

	primary, _, _ := strings.Cut(tag, "-")
	if primary == "" {
		return "", false
	}
	for _, candidate := range Supported() {
		candidatePrimary, _, _ := strings.Cut(string(candidate), "-")
		if candidatePrimary == primary {
			return candidate, true
		}
	}

	return "", false
}

// stripPOSIX drops the POSIX locale suffix, so `zh_CN.UTF-8@euro` becomes `zh_CN`.
func stripPOSIX(value string) string {
	trimmed := strings.TrimSpace(value)
	if before, _, found := strings.Cut(trimmed, "."); found {
		trimmed = before
	}
	if before, _, found := strings.Cut(trimmed, "@"); found {
		trimmed = before
	}

	return trimmed
}

// lookupEnv reads one KEY=VALUE entry from an environment snapshot.
//
// The environment is passed in rather than read from the process so the resolver is a pure
// function and its tests do not depend on the machine running them.
func lookupEnv(env []string, name string) string {
	prefix := name + "="
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			return strings.TrimPrefix(entry, prefix)
		}
	}

	return ""
}
