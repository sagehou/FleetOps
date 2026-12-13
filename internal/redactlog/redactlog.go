// Package redactlog removes credential shapes from log lines.
//
// It is shared by the Agent and the Control Plane because redaction is a security invariant,
// not a transport detail: the Agent scrubs before upload and the Control Plane scrubs again
// before returning content, so neither side can be the single point that makes a token
// appear in an API response or an audit artifact.
package redactlog

import (
	"regexp"
	"strings"

	"github.com/sagehou/FleetOps/internal/harness/redact"
)

// Scrubber replaces registered secrets and credential-shaped substrings.
//
// The base redactor is the existing harness implementation, so the shapes covered by the
// integration tests are the same shapes covered here. The extra patterns target log idioms
// the harness rarely sees: environment dumps, shell assignments, JWTs and cloud keys.
type Scrubber struct {
	base     *redact.Redactor
	patterns []*regexp.Regexp
}

// New builds a scrubber with no registered secrets. Literal registered secrets are a harness
// feature; the Control Plane does not know a node's runtime tokens, so it relies on shapes.
func New() *Scrubber {
	return &Scrubber{
		base: redact.New(),
		patterns: []*regexp.Regexp{
			// Environment and shell assignments whose name says the value is a credential.
			regexp.MustCompile(`(?i)\b([A-Z][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIAL|COOKIE)[A-Z0-9_]*)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s;]+)`),
			// JSON and key-value shapes, including a quoted key.
			regexp.MustCompile(`(?i)(["']?(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|id[_-]?token)["']?\s*[:=]\s*["']?)[^"'\s,;}]+`),
			// Any Bearer/Basic value, including short test tokens the harness deliberately
			// does not register.
			regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}`),
			// JSON Web Tokens.
			regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
			// AWS access key identifiers and GitHub tokens.
			regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`),
			regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{20,}\b`),
		},
	}
}

// Scrub returns the redacted line and whether anything was replaced.
func (s *Scrubber) Scrub(message string) (string, bool) {
	if message == "" {
		return message, false
	}
	cleaned := s.base.String(message)
	for index, pattern := range s.patterns {
		replacement := "${1}" + redact.Placeholder
		if index == 0 {
			// The first pattern consumes NAME=value; keep the separator so the shape stays
			// readable as an assignment.
			replacement = "${1}=" + redact.Placeholder
		}
		cleaned = pattern.ReplaceAllString(cleaned, replacement)
	}
	return cleaned, cleaned != message
}

// Truncate bounds one line and keeps valid UTF-8.
//
// A log line can be arbitrarily long and need not be valid UTF-8. Cutting at a byte boundary
// inside a multi-byte rune would make the JSON encoder replace the tail, so the prefix is
// trimmed to the last complete rune and the caller marks the line truncated.
func Truncate(message string, limit int) (string, bool) {
	message = strings.ToValidUTF8(message, "\uFFFD")
	if limit <= 0 || len(message) <= limit {
		return message, false
	}
	cut := limit
	for cut > 0 && (message[cut]&0xC0) == 0x80 {
		cut--
	}
	return message[:cut], true
}
