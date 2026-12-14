// Package redact removes credential material from harness logs, reports and
// artifacts.
//
// Every byte the harness captures is untrusted: component logs, mock service
// responses and failure messages can all contain tokens the topology issued.
// Redaction happens on the way to disk, so an artifact never contains a
// registered secret or a credential-shaped substring.
package redact

import (
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Placeholder replaces every redacted value.
const Placeholder = "[REDACTED]"

// minSecretLength is the shortest registered secret that is replaced. Shorter
// values would rewrite ordinary words and make logs unreadable.
const minSecretLength = 8

// Redactor replaces registered secrets and credential-shaped substrings.
//
// Registration happens while the topology starts; String and Bytes are safe for
// concurrent use afterwards.
type Redactor struct {
	mu      sync.Mutex
	secrets []string
}

// New returns a Redactor with no registered secrets.
func New() *Redactor {
	return &Redactor{}
}

// Register remembers a literal secret such as a mock-issued token. Values
// shorter than minSecretLength are ignored.
func (r *Redactor) Register(secret string) {
	secret = strings.TrimSpace(secret)
	if len(secret) < minSecretLength {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.secrets = append(r.secrets, secret)
	// Longest first, so a secret that contains another one is replaced whole.
	sort.Slice(r.secrets, func(i, j int) bool {
		return len(r.secrets[i]) > len(r.secrets[j])
	})
}

// Secrets reports how many secrets are registered.
func (r *Redactor) Secrets() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.secrets)
}

// String redacts a single string.
func (r *Redactor) String(s string) string {
	if s == "" {
		return s
	}

	r.mu.Lock()
	secrets := append([]string(nil), r.secrets...)
	r.mu.Unlock()

	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, Placeholder)
	}
	s = EraseTruncatedPrivateKeys(s)
	for _, pattern := range patterns {
		s = pattern.re.ReplaceAllString(s, pattern.replace)
	}

	return s
}

// privateKeyHeader marks the start of a PEM private-key block.
const privateKeyHeader = "-----BEGIN "

// privateKeyFooter marks the end of the matching block on its own line.
const privateKeyFooter = "PRIVATE KEY-----"

// EraseTruncatedPrivateKeys replaces every private-key block, complete or truncated.
//
// The pattern catalogue can only match a `BEGIN ... END` pair, so a paste cut off mid-key — the
// header and the base64 body with no footer — would survive it and keep key material in a log.
// A header without a valid matching footer is therefore erased from the header to the end of the
// text: there is no safe place to stop, because the body runs until the footer or the end.
//
// It is exported because the log scrubber in internal/redactlog and the evidence rule catalogue in
// internal/redaction apply the same rule to free-form text; sharing one function keeps the shape
// covered once, on the log path as well as the evidence path.
func EraseTruncatedPrivateKeys(input string) string {
	cleaned, _ := ErasePrivateKeys(input)
	return cleaned
}

// ErasePrivateKeys is EraseTruncatedPrivateKeys returning how many blocks were erased.
func ErasePrivateKeys(input string) (string, int) {
	if !strings.Contains(input, privateKeyHeader) {
		return input, 0
	}
	var out strings.Builder
	rest := input
	count := 0
	for {
		start := strings.Index(rest, privateKeyHeader)
		if start < 0 {
			out.WriteString(rest)
			break
		}
		lineEnd := strings.IndexByte(rest[start:], '\n')
		if lineEnd < 0 {
			lineEnd = len(rest) - start
		}
		if headerLine := rest[start : start+lineEnd]; !strings.Contains(headerLine, "PRIVATE KEY") {
			// A different BEGIN block (a certificate, a public key) is not a secret block. Keep
			// scanning after it: a private key may follow a certificate in the same text.
			out.WriteString(rest[:start+len(privateKeyHeader)])
			rest = rest[start+len(privateKeyHeader):]
			continue
		}
		// Everything before the header is ordinary text; the block itself is replaced.
		out.WriteString(rest[:start])
		body := rest[start+lineEnd:]
		if endIndex := strings.Index(body, privateKeyFooter); endIndex >= 0 {
			after := endIndex + len(privateKeyFooter)
			if nl := strings.IndexByte(body[after:], '\n'); nl >= 0 {
				rest = body[after+nl+1:]
			} else {
				rest = ""
			}
			out.WriteString(Placeholder)
			count++
			continue
		}
		// Truncated: there is no safe place to stop, so the header and everything after it is erased.
		out.WriteString(Placeholder)
		count++
		break
	}
	return out.String(), count
}

// Bytes redacts a byte slice.
func (r *Redactor) Bytes(b []byte) []byte {
	if len(b) == 0 {
		return b
	}

	return []byte(r.String(string(b)))
}

// patterns covers credential shapes that appear before a value is registered,
// for example a token echoed by a third-party error message.
var patterns = []struct {
	re      *regexp.Regexp
	replace string
}{
	{
		re:      regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`),
		replace: Placeholder,
	},
	{
		re:      regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]+`),
		replace: "${1}" + Placeholder,
	},
	{
		// Keyword-value pairs: `"access_token":"..."`, `client_secret=...` and
		// similar shapes emitted by mock services and error messages.
		re:      regexp.MustCompile(`(?i)(["']?(?:password|passwd|client_secret|access_token|refresh_token|id_token|api_key|apikey)["']?\s*[:=]\s*["']?)[^"'\s,;}]+`),
		replace: "${1}" + Placeholder,
	},
	{
		re:      regexp.MustCompile(`([a-z][a-z0-9+.-]*://[^/\s:@]+:)[^@\s/]+@`),
		replace: "${1}" + Placeholder + "@",
	},
	{
		re:      regexp.MustCompile(`(?i)\b(cookie|set-cookie)\s*:\s*[^\r\n]+`),
		replace: "${1}: " + Placeholder,
	},
	{
		re:      regexp.MustCompile(`(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}`),
		replace: "${1}" + Placeholder,
	},
}
