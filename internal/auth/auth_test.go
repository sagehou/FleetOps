package auth_test

import (
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/auth"
)

func cheapHasher() auth.PasswordHasher {
	return auth.PasswordHasher{Memory: 64, Time: 1, Threads: 1, KeyLen: 16, SaltLen: 8}
}

func TestPasswordHasherRoundTripAndRehash(t *testing.T) {
	t.Parallel()
	hasher := cheapHasher()
	encoded, err := hasher.Hash("correct horse battery staple")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	if !strings.HasPrefix(encoded, "$argon2id$v=19$") {
		t.Fatalf("hash = %q, want the Argon2id PHC prefix", encoded)
	}
	matches, needsRehash, err := hasher.Verify(encoded, "correct horse battery staple")
	if err != nil || !matches {
		t.Fatalf("Verify(correct) = %v, %v, %v", matches, needsRehash, err)
	}
	if needsRehash {
		t.Error("needsRehash = true for a hash produced with the current parameters")
	}
	matches, _, err = hasher.Verify(encoded, "wrong credential")
	if err != nil {
		t.Fatalf("Verify(wrong): %v", err)
	}
	if matches {
		t.Error("Verify(wrong) matched")
	}
	stronger := hasher
	stronger.Memory = 128
	if _, needsRehash, _ = stronger.Verify(encoded, "correct horse battery staple"); !needsRehash {
		t.Error("needsRehash = false for a weaker stored hash")
	}
	if _, _, err := hasher.Verify(encoded[:len(encoded)-2], "correct horse battery staple"); err == nil {
		t.Error("a truncated hash must be rejected, not compared")
	}
	if _, err := hasher.Hash(""); err == nil {
		t.Error("hashing an empty credential must fail")
	}
}

func TestTOTPWindowAndRejection(t *testing.T) {
	t.Parallel()
	secret, err := auth.NewTOTPSecret()
	if err != nil {
		t.Fatalf("NewTOTPSecret: %v", err)
	}
	at := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	step := auth.TOTPStep(at)
	code, err := auth.TOTPCode(secret, step)
	if err != nil {
		t.Fatalf("TOTPCode: %v", err)
	}
	if len(code) != 6 {
		t.Fatalf("code = %q, want six digits", code)
	}
	if got, ok := auth.VerifyTOTP(secret, code, at); !ok || got != step {
		t.Fatalf("VerifyTOTP(current) = %d, %v", got, ok)
	}
	if _, ok := auth.VerifyTOTP(secret, code, at.Add(30*time.Second)); !ok {
		t.Error("the previous step must be accepted within the skew window")
	}
	if _, ok := auth.VerifyTOTP(secret, code, at.Add(90*time.Second)); ok {
		t.Error("a code two steps away must be rejected")
	}
	if _, ok := auth.VerifyTOTP(secret, "000000", at); ok && code != "000000" {
		t.Error("an unrelated code matched")
	}
}

func TestRecoveryCodesAreUniqueAndHashed(t *testing.T) {
	t.Parallel()
	codes, digests, err := auth.NewRecoveryCodes(auth.RecoveryCodeCount)
	if err != nil {
		t.Fatalf("NewRecoveryCodes: %v", err)
	}
	if len(codes) != auth.RecoveryCodeCount || len(digests) != auth.RecoveryCodeCount {
		t.Fatalf("got %d codes and %d digests", len(codes), len(digests))
	}
	seen := map[string]bool{}
	for index, code := range codes {
		if seen[code] {
			t.Fatalf("duplicate recovery code %q", code)
		}
		seen[code] = true
		if len(code) != 11 || code[5] != '-' {
			t.Fatalf("code %q is not formatted XXXXX-XXXXX", code)
		}
		if len(digests[index]) != 64 {
			t.Fatalf("digest %q is not a SHA-256 hex value", digests[index])
		}
		if auth.DigestRecoveryCode(strings.ToLower(code)) != digests[index] {
			t.Errorf("digest is not case-insensitive for %q", code)
		}
	}
}

func TestRateLimiterProgressiveBackoff(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	limiter := auth.NewLimiter(auth.LimitPolicy{
		Free: 2, InitialBlock: 30 * time.Second, MaxBlock: 5 * time.Minute, Window: time.Hour,
	}, clock)
	key := "account:owner"
	for attempt := 0; attempt < 2; attempt++ {
		if allowed, _ := limiter.Allow(key); !allowed {
			t.Fatalf("attempt %d should be allowed before the free limit", attempt)
		}
		limiter.Fail(key)
	}
	if allowed, _ := limiter.Allow(key); !allowed {
		t.Fatal("the free limit itself must not block")
	}
	limiter.Fail(key)
	if allowed, retry := limiter.Allow(key); allowed || retry <= 0 {
		t.Fatalf("first block = allowed %v, retry %s", allowed, retry)
	}
	now = now.Add(31 * time.Second)
	if allowed, _ := limiter.Allow(key); !allowed {
		t.Fatal("the block must expire")
	}
	limiter.Fail(key)
	if allowed, retry := limiter.Allow(key); allowed || retry != 60*time.Second {
		t.Fatalf("second block = allowed %v, retry %s; want 60s", allowed, retry)
	}
	limiter.Succeed(key)
	if allowed, _ := limiter.Allow(key); !allowed {
		t.Fatal("a success must clear the counter")
	}
}

func TestPKCEAndCSRF(t *testing.T) {
	t.Parallel()
	verifier, challenge, err := auth.NewPKCE()
	if err != nil {
		t.Fatalf("NewPKCE: %v", err)
	}
	sum := sha256.Sum256([]byte(verifier))
	if challenge != base64.RawURLEncoding.EncodeToString(sum[:]) {
		t.Error("challenge is not base64url(SHA-256(verifier))")
	}
	secret, err := auth.NewCSRFSecret()
	if err != nil {
		t.Fatalf("NewCSRFSecret: %v", err)
	}
	token := auth.CSRFToken(secret, "session-1")
	if !auth.VerifyCSRF(secret, "session-1", token) {
		t.Fatal("CSRF token did not verify")
	}
	if auth.VerifyCSRF(secret, "session-1", token+"x") {
		t.Error("a modified CSRF token verified")
	}
	if auth.VerifyCSRF(secret, "session-2", token) {
		t.Error("a CSRF token issued for another session verified")
	}
}

func TestReadSecretFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "client-secret")
	if err := os.WriteFile(path, []byte("test-client-secret\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	secret, err := auth.ReadSecretFile(path)
	if err != nil {
		t.Fatalf("ReadSecretFile: %v", err)
	}
	if secret != "test-client-secret" {
		t.Fatalf("secret = %q, want the newline trimmed", secret)
	}
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := auth.ReadSecretFile(path); err == nil {
		t.Error("a world-writable secret file must be refused")
	}
}

func TestValidateProviderURL(t *testing.T) {
	t.Parallel()
	if err := auth.ValidateProviderURL("https://idp.example.com", false); err != nil {
		t.Errorf("valid https issuer rejected: %v", err)
	}
	if err := auth.ValidateProviderURL("http://idp.example.com", false); err == nil {
		t.Error("plain http must be refused when insecure mode is off")
	}
	if err := auth.ValidateProviderURL("http://idp.example.com", true); err != nil {
		t.Errorf("plain http rejected in test mode: %v", err)
	}
	for _, invalid := range []string{
		"https://idp.example.com/path?query=1",
		"https://user:secret@idp.example.com",
		"https://idp.example.com/#fragment",
		"ftp://idp.example.com",
		"",
	} {
		if err := auth.ValidateProviderURL(invalid, false); err == nil {
			t.Errorf("invalid provider URL %q accepted", invalid)
		}
	}
}

func TestOTPAuthURIEscapesLabel(t *testing.T) {
	t.Parallel()
	uri := auth.OTPAuthURI("FleetOps", "owner@example.com", "JBSWY3DPEHPK3PXP")
	if !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("uri = %q", uri)
	}
	if !strings.Contains(uri, "issuer=FleetOps") {
		t.Errorf("uri = %q, want the issuer parameter", uri)
	}
	if strings.Contains(uri, "owner@example.com:") {
		t.Errorf("uri = %q, want the account escaped, not used as a raw label", uri)
	}
}
