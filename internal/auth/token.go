package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
)

// TokenBytes is the entropy of a session, challenge or state token.
//
// 256 bits makes an online guess infeasible even at a very high request rate. The plaintext is
// handed to the client once; storage keeps only Digest(plaintext).
const TokenBytes = 32

// NewToken returns a URL-safe random token with n bytes of entropy.
//
// A caller never chooses the length from user input: all call sites pass TokenBytes.
func NewToken(n int) (string, error) {
	if n < 16 {
		return "", fmt.Errorf("token entropy must be at least 16 bytes, got %d", n)
	}
	buffer := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// Digest returns the lowercase hex SHA-256 of a token.
//
// Tokens are high-entropy random values, so a fast digest is sufficient and avoids a slow hash on
// every authenticated request. Passwords are different and always use Argon2id.
func Digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// Equal compares two values without leaking their contents through timing.
//
// It is intended for equal-length values such as digests. Comparing raw tokens is also supported,
// but callers normally compare digests.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NewCSRFSecret returns the per-session CSRF key. It is stored server-side and never exposed.
func NewCSRFSecret() (string, error) {
	buffer := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "", fmt.Errorf("read CSRF entropy: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buffer), nil
}

// CSRFToken derives the value a browser must echo on a mutation.
//
// Binding the token to the session id means a token from another session never validates even if a
// response body leaks. The value is safe to expose to the session owner; the secret stays server-side.
func CSRFToken(secret, sessionID string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("fleetops-csrf\x00"))
	mac.Write([]byte(sessionID))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyCSRF compares a presented token with the derived value in constant time.
func VerifyCSRF(secret, sessionID, presented string) bool {
	if secret == "" || sessionID == "" || presented == "" {
		return false
	}
	return Equal(CSRFToken(secret, sessionID), presented)
}

// NewPKCE returns an S256 code verifier and challenge.
//
// The verifier is 32 random bytes, which is the RFC 7636 maximum length class; the challenge is
// base64url(SHA-256(verifier)) without padding.
func NewPKCE() (verifier, challenge string, err error) {
	verifier, err = NewToken(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	return verifier, base64.RawURLEncoding.EncodeToString(sum[:]), nil
}
