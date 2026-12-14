package evidencepkg

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
)

// AES-256 ZIP password generation.
//
// Every AES package carries its own password: 24 CSPRNG bytes rendered as 32 Base64URL characters,
// which is exactly 192 bits of entropy and exactly the shape the baseline names. The
// password is generated in-process and handed to the caller that displays it once. It is not
// accepted from argv, an environment variable or a log line, and this package never stores it:
// the Package result has no field able to carry it, so a caller cannot accidentally persist it
// along with the archive metadata.

const (
	// PasswordCharacters is the length of a package password (32 Base64URL characters).
	PasswordCharacters = 32
	// passwordEntropyBytes is the CSPRNG output behind one password (192 bits).
	passwordEntropyBytes = 24
)

// NewPassword generates one independent package password.
//
// The encoded form is Base64URL without padding, which is safe to show in a URL, a form field
// and a clipboard, and decodes back to 192 bits.
func NewPassword() (string, error) {
	entropy := make([]byte, passwordEntropyBytes)
	if _, err := rand.Read(entropy); err != nil {
		return "", fmt.Errorf("generate evidence package password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(entropy), nil
}

// ValidatePassword checks a caller-supplied password has the declared shape.
//
// It refuses anything that is not exactly 32 Base64URL characters carrying 24 bytes. A shorter
// password would silently lower the entropy the baseline promises, and a password with
// characters outside the URL-safe alphabet would not survive the copy/paste path the Web UI
// uses.
func ValidatePassword(passphrase string) error {
	if len(passphrase) != PasswordCharacters {
		return fmt.Errorf("%w: the password must be exactly %d Base64URL characters",
			ErrPassword, PasswordCharacters)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(passphrase)
	if err != nil {
		return fmt.Errorf("%w: the password is not unpadded Base64URL text", ErrPassword)
	}
	if len(decoded) != passwordEntropyBytes {
		return fmt.Errorf("%w: the password carries %d bytes, not the declared %d",
			ErrPassword, len(decoded), passwordEntropyBytes)
	}
	return nil
}
