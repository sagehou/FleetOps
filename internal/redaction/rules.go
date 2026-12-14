package redaction

import (
	"sort"
	"strings"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/redactlog"
)

// The versioned redaction rule catalogue.
//
// Each category is one rule shape. The first ten carry a contract RedactionRule identifier and are
// applied under every profile; the profile-dependent categories are Privacy and Strict additions.
// A pass returns counts by category and the contract rule identifiers that matched, never a removed
// value.

// redactionRule is one compiled rule in the catalogue.
type redactionRule struct {
	category domain.RedactionCategory
	// scrub rewrites one input text and reports how many fields it removed or rewrote.
	scrub func(input string) (string, int)
}

// rules is the ordered catalogue. Order matters: a private key block is consumed before its
// header line is matched by a weaker rule, and a credential assignment is consumed before the
// generic secret-value field rule could rewrite only the value.
func rules() []redactionRule {
	return []redactionRule{
		{category: domain.RedactionCategoryPrivateKeyBlock, scrub: scrubPrivateKeyBlock},
		{category: domain.RedactionCategoryConnectionString, scrub: scrubConnectionString},
		{category: domain.RedactionCategoryCookieHeader, scrub: scrubCookieHeader},
		{category: domain.RedactionCategoryBearerToken, scrub: scrubBearer},
		{category: domain.RedactionCategoryBasicAuth, scrub: scrubBasic},
		{category: domain.RedactionCategoryAPIKeyPattern, scrub: scrubAPIKeyShape},
		{category: domain.RedactionCategoryEnvSecretValue, scrub: scrubEnvAssignment},
		{category: domain.RedactionCategorySecretValueField, scrub: scrubSecretField},
		{category: domain.RedactionCategoryCredentialKeyName, scrub: scrubCredentialKeyLine},
		{category: domain.RedactionCategorySessionToken, scrub: scrubSessionToken},
		{category: domain.RedactionCategoryIPAddress, scrub: scrubIPv4},
		{category: domain.RedactionCategoryDomain, scrub: scrubDomain},
		{category: domain.RedactionCategoryUsername, scrub: scrubUsername},
		{category: domain.RedactionCategoryHostname, scrub: scrubHostname},
		{category: domain.RedactionCategoryBusinessID, scrub: scrubBusinessIdentifier},
		{category: domain.RedactionCategorySensitivePath, scrub: scrubSensitivePath},
	}
}

// RunPass scrubs one text under one profile and stage.
//
// It is the single entry point both stages share, so the collection pass and the export pass cannot
// drift into two slightly different rule sets. The profile decides which categories are active;
// the always-redacted categories are active under every profile.
func RunPass(text string, profile domain.RedactionProfile, stage domain.RedactionStage,
	ruleSetVersion string, at domain.Timestamp,
	extraScrub func(string) (string, bool)) (domain.RedactionPass, string) {
	active := make(map[domain.RedactionCategory]struct{})
	for _, category := range domain.RedactionCategoriesForProfile(profile) {
		active[category] = struct{}{}
	}
	counts := make(map[domain.RedactionCategory]int)
	current := text
	// The catalogue runs first so each removal is attributed to the category that names its shape.
	// The shared log scrubber then runs as a backstop for the free-form credential idioms no single
	// category owns; its result is counted under the secret-value category so the total still adds
	// up. Running the backstop first would attribute a bearer token to the generic rule and lose the
	// category a reader needs in order to understand what was removed.
	for _, rule := range rules() {
		if _, isActive := active[rule.category]; !isActive {
			continue
		}
		rewritten, count := rule.scrub(current)
		if count > 0 {
			counts[rule.category] += count
			current = rewritten
		}
	}
	if extraScrub != nil {
		if rewritten, changed := extraScrub(current); changed && rewritten != current {
			current = rewritten
			counts[domain.RedactionCategorySecretValueField]++
		}
	}
	total := 0
	rulesApplied := make([]domain.RedactionRule, 0, len(counts))
	for category, count := range counts {
		total += count
		if rule, named := domain.RedactionRuleForCategory(category); named {
			rulesApplied = append(rulesApplied, rule)
		}
	}
	sort.Slice(rulesApplied, func(i, j int) bool { return rulesApplied[i] < rulesApplied[j] })
	pass := domain.RedactionPass{
		Stage:              stage,
		RuleSetVersion:     ruleSetVersion,
		Profile:            profile,
		Rules:              rulesApplied,
		CategoryCounts:     counts,
		RedactedFieldCount: total,
		Changed:            total > 0,
		At:                 at.UTC(),
	}
	return pass, current
}

// scrubPrivateKeyBlock replaces an entire PEM private key block with the placeholder.
//
// A header without a matching footer is still replaced: a truncated paste of a key is as sensitive
// as a complete one.
func scrubPrivateKeyBlock(input string) (string, int) {
	const header = "-----BEGIN"
	result := input
	count := 0
	for {
		start := strings.Index(result, header)
		if start < 0 {
			break
		}
		lineEnd := strings.IndexByte(result[start:], '\n')
		if lineEnd < 0 {
			lineEnd = len(result) - start
		}
		headerLine := result[start : start+lineEnd]
		if !strings.Contains(headerLine, "PRIVATE KEY") {
			break
		}
		rest := result[start+lineEnd:]
		endMarker := "PRIVATE KEY-----"
		var endRel int
		if endIndex := strings.Index(rest, endMarker); endIndex >= 0 {
			// The marker is on the END line; consume through its newline when present.
			endAbs := endIndex + len(endMarker)
			if nl := strings.IndexByte(rest[endAbs:], '\n'); nl >= 0 {
				endRel = endAbs + nl + 1
			} else {
				endRel = len(rest)
			}
		} else {
			// A header without a matching footer is a truncated paste of a key. There is no safe
			// place to stop: the base64 body runs until the next valid marker or the end of the
			// text, and keeping any of it would keep key material. The block is erased whole, to
			// the end of the document, rather than truncating at the first newline.
			endRel = len(rest)
		}
		result = result[:start] + placeholder + rest[endRel:]
		count++
	}
	return result, count
}

// scrubConnectionString replaces the password in a URL-style connection string.
func scrubConnectionString(input string) (string, int) {
	return replaceAll(input, connectionStringPattern, func(match []string) string {
		return match[1] + placeholder + "@"
	})
}

// scrubCookieHeader replaces a Cookie or Set-Cookie header value.
func scrubCookieHeader(input string) (string, int) {
	return replaceAll(input, cookieHeaderPattern, func(match []string) string {
		return match[1] + placeholder
	})
}

// scrubBearer replaces the value after a Bearer scheme.
func scrubBearer(input string) (string, int) {
	return replaceAll(input, bearerPattern, func(match []string) string {
		return match[1] + placeholder
	})
}

// scrubBasic replaces the value after a Basic scheme.
func scrubBasic(input string) (string, int) {
	return replaceAll(input, basicPattern, func(match []string) string {
		return match[1] + placeholder
	})
}

// scrubAPIKeyShape replaces cloud access key identifiers and GitHub tokens.
func scrubAPIKeyShape(input string) (string, int) {
	return replaceAllCount(input, apiKeyShapePattern)
}

// scrubEnvAssignment replaces the value in an environment or shell assignment whose name says it
// is a credential, keeping the name and separator so the shape stays readable.
func scrubEnvAssignment(input string) (string, int) {
	return replaceAll(input, envAssignmentPattern, func(match []string) string {
		return match[1] + "=" + placeholder
	})
}

// scrubSecretField replaces the value in a JSON, YAML or key-value field with a secret-looking name.
func scrubSecretField(input string) (string, int) {
	return replaceAll(input, secretFieldPattern, func(match []string) string {
		return match[1] + placeholder
	})
}

// scrubCredentialKeyLine replaces a line that names a credential key without a value shape the
// other rules catch, for example a bare `Authorization:` header.
func scrubCredentialKeyLine(input string) (string, int) {
	return replaceAll(input, credentialKeyLinePattern, func(match []string) string {
		return match[1] + placeholder
	})
}

// scrubSessionToken replaces a JSON Web Token or an opaque session token.
func scrubSessionToken(input string) (string, int) {
	rewritten, count := replaceAllCount(input, jwtPattern)
	again, more := replaceAllCount(rewritten, sessionTokenPattern)
	return again, count + more
}

// scrubIPv4 replaces a dotted IPv4 address with the placeholder.
func scrubIPv4(input string) (string, int) {
	return replaceAllCount(input, ipv4Pattern)
}

// scrubDomain replaces a domain name with the placeholder.
func scrubDomain(input string) (string, int) {
	return replaceAllCount(input, domainPattern)
}

// scrubUsername replaces a username-shaped token with the placeholder.
func scrubUsername(input string) (string, int) {
	return replaceAll(input, usernamePattern, func(match []string) string {
		return match[1] + placeholder
	})
}

// scrubHostname replaces a hostname-shaped token with the placeholder.
func scrubHostname(input string) (string, int) {
	return replaceAllCount(input, hostnamePattern)
}

// scrubBusinessIdentifier replaces a ticket, order or invoice identifier with the placeholder.
func scrubBusinessIdentifier(input string) (string, int) {
	return replaceAllCount(input, businessIDPattern)
}

// scrubSensitivePath replaces a sensitive filesystem path with the placeholder.
func scrubSensitivePath(input string) (string, int) {
	return replaceAllCount(input, sensitivePathPattern)
}

// categoryScrubber adapts the log scrubber to the pass entry point.
//
// The shared log scrubber already removes credential shapes from log lines; running it first makes
// an export at stage two catch whatever the stage-one pass missed without a second pattern list.
func categoryScrubber(scrubber *redactlog.Scrubber) func(string) (string, bool) {
	if scrubber == nil {
		return nil
	}
	return scrubber.Scrub
}
