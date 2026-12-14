package redaction

import (
	"regexp"

	"github.com/sagehou/FleetOps/internal/redactlog"
)

// placeholder is the stable marker every rule writes in place of a removed value.
//
// It is the same marker the shared log scrubber uses, so a reader of an exported file sees one
// convention regardless of which pass removed the value.
const placeholder = "[REDACTED]"

// The compiled patterns behind the rule catalogue.
//
// Each group starts with 1-indexed capture groups, and every replacer takes the full submatch
// slice. Patterns are intentionally anchored to credential-shaped names and values; a false
// positive rewrites a harmless token into the placeholder, which is visible, while a false negative
// would export a secret.
var (
	// connectionStringPattern matches scheme://user:password@host. The password is group 2 and
	// the prefix through the colon is group 1.
	connectionStringPattern = mustCompile(`([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@`)
	// cookieHeaderPattern matches a Cookie or Set-Cookie header line through its value.
	cookieHeaderPattern = mustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)[^\r\n]+`)
	// bearerPattern matches a Bearer scheme and its value.
	bearerPattern = mustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}`)
	// basicPattern matches a Basic scheme and its value.
	basicPattern = mustCompile(`(?i)\b(basic\s+)[A-Za-z0-9+/=_-]{6,}`)
	// apiKeyShapePattern matches cloud access key identifiers and GitHub tokens.
	apiKeyShapePattern = mustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b`)
	// envAssignmentPattern matches NAME=value where the name says it is a credential.
	envAssignmentPattern = mustCompile(`(?i)\b([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|COOKIE)[A-Z0-9_]*)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s;]+)`)
	// secretFieldPattern matches a JSON/YAML/key-value field whose name says it holds a secret.
	secretFieldPattern = mustCompile(`(?i)(["']?(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key)["']?\s*[:=]\s*["']?)[^"'\s,;}]+`)
	// credentialKeyLinePattern matches a bare credential header or directive with a value.
	credentialKeyLinePattern = mustCompile(`(?i)\b((?:authorization|proxy-authorization|x-api-key|api-key)\s*:\s*)[^\r\n]+`)
	// jwtPattern matches a JSON Web Token.
	jwtPattern = mustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	// sessionTokenPattern matches an opaque session identifier value.
	sessionTokenPattern = mustCompile(`(?i)\b(session[_-]?(?:id|token)\s*[:=]\s*["']?)[A-Za-z0-9._~+/=-]{8,}`)
	// ipv4Pattern matches a dotted IPv4 address with octets in range.
	ipv4Pattern = mustCompile(`\b(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\b`)
	// domainPattern matches a multi-label domain name ending in a common TLD.
	domainPattern = mustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|dev|app|cloud|internal|local|lan|corp|example|test|invalid)\b`)
	// usernamePattern matches a user= or username= assignment, keeping the key.
	usernamePattern = mustCompile(`(?i)\b((?:user(?:name)?)\s*[:=]\s*["']?)[A-Za-z0-9._-]{2,}`)
	// hostnamePattern matches a host label followed by a node-style suffix.
	hostnamePattern = mustCompile(`(?i)\b(?:host(?:name)?\s*[:=]\s*["']?)[a-z0-9][a-z0-9.-]{1,253}`)
	// businessIDPattern matches a ticket, order or invoice identifier shaped like a prefixed number.
	businessIDPattern = mustCompile(`\b(?:TICKET|ORDER|INVOICE|CASE|INC|REQ)[-_]?[0-9]{3,}\b`)
	// sensitivePathPattern matches a filesystem path below a sensitive root.
	//
	// The leading boundary is an explicit character-class alternative rather than \b: a slash is
	// not a word character, so \b fails between a space and "/etc/shadow" and would silently miss
	// every path that starts a token.
	sensitivePathPattern = mustCompile(`(?i)(?:^|[\s"'=:(])/(?:etc/(?:shadow|passwd|gshadow|ssl/private)|root|home/[^/\s]+/\.(?:ssh|aws|gnupg)|var/lib/fleetops)[^\s"'` + "`" + `]*`)
)

// mustCompile compiles a rule pattern at package initialisation.
func mustCompile(expression string) *regexp.Regexp {
	return regexp.MustCompile(expression)
}

// replaceAll rewrites every match using a replacer that receives the submatch slice.
func replaceAll(input string, pattern *regexp.Regexp, replace func(match []string) string) (string, int) {
	matches := pattern.FindAllStringSubmatch(input, -1)
	if len(matches) == 0 {
		return input, 0
	}
	return pattern.ReplaceAllStringFunc(input, func(found string) string {
		sub := pattern.FindStringSubmatch(found)
		if sub == nil {
			return found
		}
		return replace(sub)
	}), len(matches)
}

// replaceAllCount rewrites every match with the placeholder and counts the matches.
func replaceAllCount(input string, pattern *regexp.Regexp) (string, int) {
	matches := pattern.FindAllStringIndex(input, -1)
	if len(matches) == 0 {
		return input, 0
	}
	return pattern.ReplaceAllString(input, placeholder), len(matches)
}

// defaultScrubber returns the shared log scrubber used by both stages.
//
// It is exposed through a constructor rather than a package variable so a caller cannot mutate a
// shared instance.
func defaultScrubber() *redactlog.Scrubber { return redactlog.New() }
