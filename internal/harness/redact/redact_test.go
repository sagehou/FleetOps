package redact

import (
	"strings"
	"sync"
	"testing"
)

// Test inputs are assembled from fragments rather than written as one literal. A
// credential-shaped literal in a committed test file is exactly what secret
// scanning exists to catch, so these tests build the shape without storing one.

func TestRegisterReplacesEveryOccurrence(t *testing.T) {
	t.Parallel()

	r := New()
	secret := "tok" + "_live" + "_0123456789abcdef"
	r.Register(secret)

	got := r.String("first " + secret + " second " + secret)
	if strings.Contains(got, secret) {
		t.Fatalf("registered secret survived redaction: %q", got)
	}
	if count := strings.Count(got, Placeholder); count != 2 {
		t.Errorf("placeholders = %d, want 2 (%q)", count, got)
	}
}

func TestRegisterIgnoresShortValues(t *testing.T) {
	t.Parallel()

	r := New()
	r.Register("abc")

	if r.String("abc is an ordinary word") != "abc is an ordinary word" {
		t.Error("a short value must not be treated as a secret")
	}
	if r.Secrets() != 0 {
		t.Errorf("Secrets() = %d, want 0", r.Secrets())
	}
}

func TestRegisterPrefersLongestSecret(t *testing.T) {
	t.Parallel()

	r := New()
	base := "prefix-value-0123456789"
	r.Register(base)
	r.Register(base + "-suffix")

	got := r.String("value=" + base + "-suffix")
	if got != "value="+Placeholder {
		t.Errorf("got %q, want the whole longer secret replaced", got)
	}
}

func TestPatternsCoverCredentialShapes(t *testing.T) {
	t.Parallel()

	r := New()
	// Built from fragments so the repository never stores a credential shape.
	bearer := "eyJhbGciOi" + "JIUzI1NiJ9" + "." + "cGF5bG9hZA" + "." + "c2lnbmF0dXJl"
	privateKey := "-----BEGIN " + "PRIVATE" + " KEY-----" + "MIIEow" + "-----END " + "PRIVATE" + " KEY-----"
	urlCredential := "url-" + "pass" + "word-" + "1234"
	cookieValue := "cookie-" + "value-" + "1234"
	accessToken := "opaque-" + "access-" + "token-value"
	clientSecret := "opaque-" + "client-" + "secret-value"

	cases := []struct {
		name  string
		input string
		leak  string
	}{
		{name: "authorization header", input: "Authorization: Bearer " + bearer, leak: bearer},
		{name: "json access token", input: `{"access_token":"` + accessToken + `"}`, leak: accessToken},
		{name: "client secret assignment", input: "client_secret=" + clientSecret, leak: clientSecret},
		{name: "credentials in a url", input: "postgres://user:" + urlCredential + "@db.example.test/app", leak: urlCredential},
		{name: "cookie header", input: "Cookie: session=" + cookieValue, leak: cookieValue},
		{name: "private key block", input: privateKey, leak: "MIIEow"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			got := r.String(testCase.input)
			if !strings.Contains(got, Placeholder) {
				t.Errorf("pattern did not redact %q (got %q)", testCase.input, got)
			}
			if strings.Contains(got, testCase.leak) {
				t.Errorf("secret %q survived in %q", testCase.leak, got)
			}
		})
	}
}

func TestOrdinaryTextSurvives(t *testing.T) {
	t.Parallel()

	r := New()
	input := "controlplane started on node-a with 3 tasks pending"

	if got := r.String(input); got != input {
		t.Errorf("ordinary text was rewritten: %q", got)
	}
}

func TestBytesRedacts(t *testing.T) {
	t.Parallel()

	r := New()
	secret := "registered-" + "secret-" + "value"
	r.Register(secret)

	if got := string(r.Bytes([]byte("x " + secret + " y"))); strings.Contains(got, secret) {
		t.Errorf("Bytes did not redact: %q", got)
	}
}

func TestEmptyInputIsUnchanged(t *testing.T) {
	t.Parallel()

	r := New()
	if got := r.String(""); got != "" {
		t.Errorf(`String("") = %q, want empty`, got)
	}
	if got := r.Bytes(nil); len(got) != 0 {
		t.Errorf("Bytes(nil) = %q, want empty", got)
	}
}

func TestConcurrentUseIsSafe(t *testing.T) {
	t.Parallel()

	r := New()
	secret := "concurrent-secret-value"
	r.Register(secret)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if strings.Contains(r.String("value "+secret), secret) {
					t.Error("redaction missed a secret under concurrency")

					return
				}
				r.Register("another-secret-value")
			}
		}()
	}
	wg.Wait()
}

func TestEraseTruncatedPrivateKey(t *testing.T) {
	t.Parallel()

	r := New()
	// A header and body with no footer: the pattern catalogue cannot match this pair, so it used to
	// survive as key material.
	body := "MIIEow" + "IBAAKCAQEA" + "truncatedkeymaterial0123456789"
	input := "before " + "-----BEGIN " + "OPENSSH PRIVATE KEY-----" + "\n" + body + "\nafter"

	got := r.String(input)
	if strings.Contains(got, body) || strings.Contains(got, "OPENSSH PRIVATE KEY") {
		t.Fatalf("truncated key survived redaction: %q", got)
	}
	if !strings.Contains(got, Placeholder) {
		t.Fatalf("no placeholder in %q", got)
	}
	if !strings.Contains(got, "before ") {
		t.Fatalf("the text before the block was destroyed: %q", got)
	}
	// The body runs to the end of the text when no footer exists, so nothing after the header is
	// kept as if it were ordinary text.
	if strings.Contains(got, "after") {
		t.Fatalf("text after an unterminated key block survived: %q", got)
	}
}

func TestEraseTruncatedPrivateKeyLeavesCertificatesAlone(t *testing.T) {
	t.Parallel()

	r := New()
	cert := "-----BEGIN " + "CERTIFICATE-----" + "MIIBcertbody" + "-----END " + "CERTIFICATE-----"
	if got := r.String(cert); got != cert {
		t.Fatalf("a certificate was rewritten: %q", got)
	}
}
