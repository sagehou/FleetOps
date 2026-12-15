package evidencepkg

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"fmt"

	"golang.org/x/crypto/pbkdf2"
)

// WinZip AES-256 (AE-2) entry encryption.
//
// The ZIP format has no AES mode of its own: the interoperable answer is the WinZip AES
// specification, which stores compression method 99, adds the 0x9901 extra field naming the real
// compression method, and lays each entry out as
//
//	salt (16 bytes) | password verification value (2) | ciphertext | authentication code (10)
//
// The keys are PBKDF2-HMAC-SHA1 over the password and the password salt: 1000 iterations producing
// an AES-256 key, a separate HMAC-SHA1 authentication key and the 2-byte verifier. Encryption is
// AES-CTR with a little-endian 32-bit counter that starts at 1; the authentication code is
// HMAC-SHA1 over the ciphertext, truncated to 10 bytes. AE-2 stores CRC 0 because the CRC of the
// plaintext would leak information about the content; integrity is the HMAC instead.
//
// Only the primitive construction lives here. The key material is the per-package password the
// caller generated; this package never derives a second, persistent key.

const (
	// aesCompressionMethod is the ZIP method id that marks a WinZip AES entry.
	aesCompressionMethod = 99
	// aesVendorVersionAE2 selects AE-2 (CRC 0, HMAC over ciphertext).
	aesVendorVersionAE2 = 2
	// aesVendorID is the two-byte vendor identifier the specification fixes.
	aesVendorID = "AE"
	// aesStrengthAES256 is the strength byte for AES-256.
	aesStrengthAES256 = 3
	// aesSaltBytes is the salt length for AES-256.
	aesSaltBytes = 16
	// aesKeyBytes is the AES-256 key length.
	aesKeyBytes = 32
	// aesVerifierBytes is the password verification value length.
	aesVerifierBytes = 2
	// aesAuthCodeBytes is the truncated HMAC-SHA1 authentication code length.
	aesAuthCodeBytes = 10
	// aesKDFIterations is the WinZip AES PBKDF2 iteration count.
	aesKDFIterations = 1000
	// aesExtraHeaderID is the extra-field identifier that carries the AES parameters.
	aesExtraHeaderID = 0x9901
)

// aesKeys is the key material one entry uses.
type aesKeys struct {
	// block is the AES-256 block cipher used in CTR mode.
	block cipher.Block
	// authentication is the separate HMAC-SHA1 key.
	authentication []byte
	// verifier is the two-byte password check value stored before the ciphertext.
	verifier [aesVerifierBytes]byte
}

// deriveAESKeys expands one password and salt into the entry's keys.
func deriveAESKeys(passphrase string, salt []byte) (aesKeys, error) {
	if err := ValidatePassword(passphrase); err != nil {
		return aesKeys{}, err
	}
	if len(salt) != aesSaltBytes {
		return aesKeys{}, fmt.Errorf("%w: the AES salt must be %d bytes", ErrIntegrity, aesSaltBytes)
	}
	material := pbkdf2.Key([]byte(passphrase), salt, aesKDFIterations,
		aesKeyBytes*2+aesVerifierBytes, sha1.New)
	block, err := aes.NewCipher(material[:aesKeyBytes])
	if err != nil {
		return aesKeys{}, fmt.Errorf("initialize AES-256: %w", err)
	}
	keys := aesKeys{
		block:          block,
		authentication: material[aesKeyBytes : aesKeyBytes*2],
	}
	copy(keys.verifier[:], material[aesKeyBytes*2:])
	return keys, nil
}

// sealAES256 encrypts one compressed entry into the WinZip AES-256 stored layout.
func sealAES256(plain []byte, passphrase string) ([]byte, error) {
	salt := make([]byte, aesSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate AES salt: %w", err)
	}
	keys, err := deriveAESKeys(passphrase, salt)
	if err != nil {
		return nil, err
	}
	ciphertext := make([]byte, len(plain))
	newWinZipCTR(keys.block).XORKeyStream(ciphertext, plain)
	mac := hmac.New(sha1.New, keys.authentication)
	mac.Write(ciphertext)

	stored := make([]byte, 0, aesSaltBytes+aesVerifierBytes+len(ciphertext)+aesAuthCodeBytes)
	stored = append(stored, salt...)
	stored = append(stored, keys.verifier[:]...)
	stored = append(stored, ciphertext...)
	stored = append(stored, mac.Sum(nil)[:aesAuthCodeBytes]...)
	return stored, nil
}

// openAES256 decrypts and authenticates one WinZip AES-256 entry.
//
// The password verifier is checked first (a wrong password is reported as such), then the
// authentication code over the ciphertext. Only after both match is any plaintext produced, so a
// tampered entry never yields a partial result.
func openAES256(stored []byte, passphrase string) ([]byte, error) {
	minimum := aesSaltBytes + aesVerifierBytes + aesAuthCodeBytes
	if len(stored) < minimum {
		return nil, integrityFailure("aes_entry_truncated",
			"the encrypted entry is %d bytes, shorter than the %d byte AES header", len(stored), minimum)
	}
	if passphrase == "" {
		return nil, fmt.Errorf("%w: the archive is encrypted and no password was supplied", ErrPassword)
	}
	salt := stored[:aesSaltBytes]
	verifier := stored[aesSaltBytes : aesSaltBytes+aesVerifierBytes]
	ciphertext := stored[aesSaltBytes+aesVerifierBytes : len(stored)-aesAuthCodeBytes]
	authentication := stored[len(stored)-aesAuthCodeBytes:]

	keys, err := deriveAESKeys(passphrase, salt)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(verifier, keys.verifier[:]) != 1 {
		return nil, fmt.Errorf("%w: the password verification value does not match", ErrPassword)
	}
	mac := hmac.New(sha1.New, keys.authentication)
	mac.Write(ciphertext)
	if subtle.ConstantTimeCompare(authentication, mac.Sum(nil)[:aesAuthCodeBytes]) != 1 {
		return nil, integrityFailure("aes_authentication_failed",
			"the entry authentication code does not match its ciphertext")
	}
	plain := make([]byte, len(ciphertext))
	newWinZipCTR(keys.block).XORKeyStream(plain, ciphertext)
	return plain, nil
}

// aesExtraField renders the 0x9901 extra field that describes an AES entry.
func aesExtraField(actualMethod uint16) []byte {
	extra := make([]byte, 4+7)
	binary.LittleEndian.PutUint16(extra[0:], aesExtraHeaderID)
	binary.LittleEndian.PutUint16(extra[2:], 7)
	binary.LittleEndian.PutUint16(extra[4:], aesVendorVersionAE2)
	copy(extra[6:8], aesVendorID)
	extra[8] = aesStrengthAES256
	binary.LittleEndian.PutUint16(extra[9:], actualMethod)
	return extra
}

// parseAESExtra reads the AES parameters from an entry's extra field.
func parseAESExtra(extra []byte) (version uint16, strength byte, actualMethod uint16, err error) {
	position := 0
	for position+4 <= len(extra) {
		headerID := binary.LittleEndian.Uint16(extra[position:])
		size := int(binary.LittleEndian.Uint16(extra[position+2:]))
		start := position + 4
		end := start + size
		if end > len(extra) {
			return 0, 0, 0, integrityFailure("aes_extra_truncated",
				"the extra field declares %d bytes but only %d remain", size, len(extra)-start)
		}
		if headerID == aesExtraHeaderID {
			if size != 7 {
				return 0, 0, 0, integrityFailure("aes_extra_invalid",
					"the AES extra field is %d bytes, not the declared 7", size)
			}
			if string(extra[start+2:start+4]) != aesVendorID {
				return 0, 0, 0, integrityFailure("aes_vendor_invalid",
					"the AES extra field names vendor %q, not %q",
					string(extra[start+2:start+4]), aesVendorID)
			}
			return binary.LittleEndian.Uint16(extra[start:]),
				extra[start+4], binary.LittleEndian.Uint16(extra[start+5:]), nil
		}
		position = end
	}
	return 0, 0, 0, integrityFailure("aes_extra_missing",
		"an encrypted entry has no AES extra field")
}

// winZipCTR is the AES-CTR construction WinZip AES specifies.
//
// crypto/cipher's CTR starts the counter at zero and increments all 128 bits; WinZip starts a
// 32-bit little-endian counter at one with the remaining twelve bytes zero, so the standard
// stream cannot be used.
type winZipCTR struct {
	block     cipher.Block
	counter   [aesBlockBytes]byte
	keystream [aesBlockBytes]byte
	// used counts how many keystream bytes the current block has produced. It starts at the
	// block size so the first byte read generates the counter=1 block.
	used int
}

// aesBlockBytes is the AES block size.
const aesBlockBytes = 16

// newWinZipCTR creates the stream for one entry.
//
// The counter starts at 1, not 0: WinZip AES numbers its keystream blocks from one, so the
// first block must be AES(counter=1).
func newWinZipCTR(block cipher.Block) *winZipCTR {
	stream := &winZipCTR{block: block, used: aesBlockBytes}
	stream.counter[0] = 1
	return stream
}

// XORKeyStream implements cipher.Stream.
func (s *winZipCTR) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("evidencepkg: output smaller than input")
	}
	for index := 0; index < len(src); index++ {
		if s.used == aesBlockBytes {
			s.block.Encrypt(s.keystream[:], s.counter[:])
			// Increment the little-endian 32-bit counter; the remaining twelve bytes stay zero.
			for offset := 0; offset < 4; offset++ {
				s.counter[offset]++
				if s.counter[offset] != 0 {
					break
				}
			}
			s.used = 0
		}
		dst[index] = src[index] ^ s.keystream[s.used]
		s.used++
	}
}
