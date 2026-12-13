// Package credential builds and hashes the opaque values used by MCP Agent credentials.
//
// The server never stores a plaintext value: it hashes the presented token with SHA-256 and
// compares the digest through a database lookup. The values are 256 bits of CSPRNG output, so a
// salt would add no meaningful resistance; the fixed prefix only makes a leaked value
// recognisable to a secret scanner.
package credential

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strings"
)

// Prefixes are wire-visible type markers. They are not secrets and never form part of a lookup.
const (
	PrefixStaticToken  = "fms_"
	PrefixClientID     = "fmcid_"
	PrefixClientSecret = "fmcs_"
	PrefixAccessToken  = "fmo_"
)

// BytesPerValue is the entropy of every generated value: 256 bits.
const BytesPerValue = 32

// Generate returns prefix followed by 256 bits of CSPRNG output in unpadded base64url.
func Generate(prefix string) (string, error) {
	return GenerateFrom(rand.Reader, prefix)
}

// GenerateFrom is the deterministic-reader seam used by tests. Production always calls Generate.
func GenerateFrom(reader io.Reader, prefix string) (string, error) {
	if strings.TrimSpace(prefix) == "" {
		return "", errors.New("credential prefix is required")
	}
	raw := make([]byte, BytesPerValue)
	if _, err := io.ReadFull(reader, raw); err != nil {
		return "", err
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// Hash returns the lowercase SHA-256 hex digest of value.
func Hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// Fingerprint returns a short, non-reversible digest prefix for display and audit. It is not a
// credential and cannot be presented as one.
func Fingerprint(hash string) string {
	const length = 16
	if len(hash) < length {
		return hash
	}
	return hash[:length]
}

// LooksLikeStaticToken reports whether the value carries the static-token prefix. It is a
// diagnostic aid, never an authorization decision.
func LooksLikeStaticToken(value string) bool {
	return strings.HasPrefix(value, PrefixStaticToken)
}

// LooksLikeAccessToken reports whether the value carries the access-token prefix.
func LooksLikeAccessToken(value string) bool {
	return strings.HasPrefix(value, PrefixAccessToken)
}
