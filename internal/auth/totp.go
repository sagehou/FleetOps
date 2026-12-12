package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
)

// TOTP configuration. SHA-1 is the RFC 6238 default and the only algorithm universally supported by
// authenticator applications; it is a MAC construction, not a signature, so the SHA-1 collision
// concern does not apply here.
const (
	TOTPSecretBytes = 20
	TOTPDigits      = 6
	TOTPPeriod      = 30 * time.Second
	TOTPSkew        = 1
)

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a base32 secret without padding.
func NewTOTPSecret() (string, error) {
	buffer := make([]byte, TOTPSecretBytes)
	if _, err := io.ReadFull(rand.Reader, buffer); err != nil {
		return "", fmt.Errorf("read TOTP entropy: %w", err)
	}
	return totpEncoding.EncodeToString(buffer), nil
}

// DecodeTOTPSecret validates and decodes a stored secret.
func DecodeTOTPSecret(secret string) ([]byte, error) {
	normalized := strings.ToUpper(strings.TrimSpace(secret))
	normalized = strings.ReplaceAll(normalized, " ", "")
	if normalized == "" {
		return nil, errors.New("TOTP secret is empty")
	}
	decoded, err := totpEncoding.DecodeString(normalized)
	if err != nil {
		return nil, fmt.Errorf("decode TOTP secret: %w", err)
	}
	if len(decoded) < 10 {
		return nil, errors.New("TOTP secret is shorter than 80 bits")
	}
	return decoded, nil
}

// TOTPStep is the time-step counter for an instant.
func TOTPStep(at time.Time) int64 {
	return at.UTC().Unix() / int64(TOTPPeriod/time.Second)
}

// TOTPCode computes the code for one step.
func TOTPCode(secret string, step int64) (string, error) {
	key, err := DecodeTOTPSecret(secret)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha1.New, key)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac.Write(counter[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	binaryCode := (uint32(sum[offset])&0x7f)<<24 |
		uint32(sum[offset+1])<<16 |
		uint32(sum[offset+2])<<8 |
		uint32(sum[offset+3])
	code := binaryCode % 1_000_000
	return fmt.Sprintf("%06d", code), nil
}

// VerifyTOTP checks a presented code against the accepted window.
//
// It returns the matched step so the caller can enforce single use: a code that was already used is
// rejected even inside its validity window. Comparison is constant time.
func VerifyTOTP(secret, code string, at time.Time) (int64, bool) {
	normalized := strings.TrimSpace(code)
	if len(normalized) != TOTPDigits {
		return 0, false
	}
	for _, r := range normalized {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	current := TOTPStep(at)
	for offset := int64(-TOTPSkew); offset <= int64(TOTPSkew); offset++ {
		step := current + offset
		if step < 0 {
			continue
		}
		candidate, err := TOTPCode(secret, step)
		if err != nil {
			return 0, false
		}
		if subtle.ConstantTimeCompare([]byte(candidate), []byte(normalized)) == 1 {
			return step, true
		}
	}
	return 0, false
}

// OTPAuthURI builds the otpauth:// URI an authenticator application imports.
//
// The issuer and account label are URL-escaped, so an account name containing ':' or '/' cannot
// change the URI's meaning.
func OTPAuthURI(issuer, account, secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	query := url.Values{}
	query.Set("secret", secret)
	query.Set("issuer", issuer)
	query.Set("algorithm", "SHA1")
	query.Set("digits", fmt.Sprintf("%d", TOTPDigits))
	query.Set("period", fmt.Sprintf("%d", int(TOTPPeriod/time.Second)))
	return "otpauth://totp/" + label + "?" + query.Encode()
}

// RecoveryCodeCount is the number of one-time codes issued per set.
const RecoveryCodeCount = 10

// NewRecoveryCodes returns plaintext codes and their storage digests.
//
// Codes are 50-bit base32 values shown as XXXXX-XXXXX. They are single use and only their digests
// are stored. The plaintext is returned once to the caller and never persisted.
func NewRecoveryCodes(count int) (codes []string, digests []string, err error) {
	if count <= 0 {
		return nil, nil, errors.New("recovery code count must be positive")
	}
	seen := make(map[string]struct{}, count)
	for len(codes) < count {
		buffer := make([]byte, 10)
		if _, readErr := io.ReadFull(rand.Reader, buffer); readErr != nil {
			return nil, nil, fmt.Errorf("read recovery code entropy: %w", readErr)
		}
		raw := totpEncoding.EncodeToString(buffer)[:10]
		formatted := raw[:5] + "-" + raw[5:]
		if _, duplicate := seen[formatted]; duplicate {
			continue
		}
		seen[formatted] = struct{}{}
		codes = append(codes, formatted)
		digests = append(digests, DigestRecoveryCode(formatted))
	}
	return codes, digests, nil
}

// NormalizeRecoveryCode is the comparison form: uppercase without separators.
func NormalizeRecoveryCode(code string) string {
	replacer := strings.NewReplacer("-", "", " ", "", "\t", "")
	return strings.ToUpper(replacer.Replace(strings.TrimSpace(code)))
}

// DigestRecoveryCode returns the stored digest of a recovery code.
func DigestRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(NormalizeRecoveryCode(code)))
	return hex.EncodeToString(sum[:])
}
