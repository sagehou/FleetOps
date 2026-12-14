package redactlog

import (
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/harness/redact"
)

// TestScrubRemovesCredentialShapes proves the log redactor covers the shapes the acceptance
// criteria name. Fixtures are assembled from fragments so the repository never stores a
// credential-shaped literal that a secret scanner would rightly flag.
func TestScrubRemovesCredentialShapes(t *testing.T) {
	t.Parallel()
	scrubber := New()
	passwordValue := "hunter" + "2" + "-correct-horse"
	token := "opaque" + "-access" + "-token-0123456789"
	jwt := "eyJhbGciOi" + "JIUzI1NiJ9" + "." + "cGF5bG9hZA" + "." + "c2lnbmF0dXJl"
	aws := "AKIA" + "0123456789ABCDEF"
	github := "ghp" + "_" + "0123456789abcdefghijklmnopqrstuvwxyz"
	cases := []struct {
		name  string
		input string
		leak  string
	}{
		{name: "environment assignment", input: "DB_" + "PASSWORD=" + passwordValue, leak: passwordValue},
		{name: "json token", input: `{"access_token":"` + token + `"}`, leak: token},
		{name: "bearer header", input: "Authorization: Bearer " + token, leak: token},
		{name: "jwt", input: "token=" + jwt, leak: jwt},
		{name: "aws key", input: "AWS_ACCESS_KEY_ID=" + aws, leak: aws},
		{name: "github token", input: "token " + github, leak: github},
		{name: "cookie header", input: "Cookie: session=" + token, leak: token},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			got, redacted := scrubber.Scrub(testCase.input)
			if !redacted {
				t.Errorf("%q was not reported as redacted (got %q)", testCase.input, got)
			}
			if strings.Contains(got, testCase.leak) {
				t.Errorf("secret %q survived in %q", testCase.leak, got)
			}
			if !strings.Contains(got, redact.Placeholder) {
				t.Errorf("no placeholder in %q", got)
			}
		})
	}
}

// TestScrubLeavesOrdinaryText preserves readable logs: redaction that rewrites every word is
// indistinguishable from data loss.
func TestScrubLeavesOrdinaryText(t *testing.T) {
	t.Parallel()
	input := "nginx started on node-a with 3 workers"
	got, redacted := New().Scrub(input)
	if redacted || got != input {
		t.Errorf("ordinary text changed: %q (redacted=%v)", got, redacted)
	}
}

// TestTruncateKeepsUTF8 proves a byte cut cannot split a multi-byte rune.
func TestTruncateKeepsUTF8(t *testing.T) {
	t.Parallel()
	got, truncated := Truncate("ab你好cd", 5)
	if !truncated {
		t.Fatal("a longer line was not truncated")
	}
	if got != "ab你" {
		t.Errorf("truncated = %q, want %q", got, "ab你")
	}
	if strings.ContainsRune(got, '\uFFFD') {
		t.Errorf("truncation produced a replacement rune: %q", got)
	}
}

// TestScrubErasesATruncatedPrivateKey proves the log scrubber removes a key paste without a footer.
func TestScrubErasesATruncatedPrivateKey(t *testing.T) {
	t.Parallel()
	body := "MIIEow" + "IBAAKCAQEA" + "truncatedkeymaterial0123456789"
	input := "starting deploy " + "-----BEGIN " + "OPENSSH PRIVATE KEY-----" + "\n" + body + "\nrest of line"
	got, redacted := New().Scrub(input)
	if !redacted {
		t.Fatal("the truncated key was not reported as redacted")
	}
	if strings.Contains(got, body) || strings.Contains(got, "OPENSSH PRIVATE KEY") {
		t.Fatalf("truncated key survived: %q", got)
	}
	if !strings.Contains(got, redact.Placeholder) {
		t.Fatalf("no placeholder in %q", got)
	}
	if !strings.Contains(got, "starting deploy") {
		t.Fatalf("text before the block was destroyed: %q", got)
	}
}
