// Package auth implements the cryptographic and token mechanics behind human authentication.
//
// It contains no business decisions: which role may administer an account, how long a session may
// live and whether an account may link an external identity belong to internal/domain and
// internal/app. Keeping the mechanics here means the domain layer never imports a crypto library
// and every primitive comes from a maintained implementation.
//
// Secrets handled here are never logged, never embedded in an error and never formatted into a
// string that leaves this package.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters.
//
// These follow the OWASP password-storage recommendation: 64 MiB, three iterations and four
// lanes. They are stored inside each hash, so raising them later rehashes on the next successful
// login instead of locking anyone out.
const (
	argonMemory  uint32 = 64 * 1024
	argonTime    uint32 = 3
	argonThreads uint8  = 4
	argonKeyLen  uint32 = 32
	argonSaltLen uint32 = 16
)

// ErrMalformedHash reports a stored hash this build cannot parse.
var ErrMalformedHash = errors.New("stored credential hash is malformed")

// PasswordHasher hashes and verifies passwords with a maintained library implementation.
//
// The zero value is valid and uses the documented parameters. Rand is injectable for a test that
// needs a deterministic salt; production uses crypto/rand.
type PasswordHasher struct {
	Memory  uint32
	Time    uint32
	Threads uint8
	KeyLen  uint32
	SaltLen uint32
	Rand    io.Reader
}

// NewPasswordHasher returns the production parameters.
func NewPasswordHasher() PasswordHasher {
	return PasswordHasher{
		Memory:  argonMemory,
		Time:    argonTime,
		Threads: argonThreads,
		KeyLen:  argonKeyLen,
		SaltLen: argonSaltLen,
		Rand:    rand.Reader,
	}
}

func (h PasswordHasher) normalized() PasswordHasher {
	if h.Memory == 0 {
		h.Memory = argonMemory
	}
	if h.Time == 0 {
		h.Time = argonTime
	}
	if h.Threads == 0 {
		h.Threads = argonThreads
	}
	if h.KeyLen == 0 {
		h.KeyLen = argonKeyLen
	}
	if h.SaltLen == 0 {
		h.SaltLen = argonSaltLen
	}
	if h.Rand == nil {
		h.Rand = rand.Reader
	}
	return h
}

// Hash returns a PHC-formatted Argon2id hash:
//
//	$argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
//
// The encoding uses unpadded base64 as PHC specifies. The plaintext is never retained.
func (h PasswordHasher) Hash(plain string) (string, error) {
	h = h.normalized()
	if plain == "" {
		return "", errors.New("refusing to hash an empty credential")
	}
	salt := make([]byte, h.SaltLen)
	if _, err := io.ReadFull(h.Rand, salt); err != nil {
		return "", fmt.Errorf("read salt: %w", err)
	}
	key := argon2.IDKey([]byte(plain), salt, h.Time, h.Memory, h.Threads, h.KeyLen)
	encoded := fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		19, h.Memory, h.Time, h.Threads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key))
	return encoded, nil
}

// Verify reports whether plain matches the encoded hash.
//
// It also reports whether the hash used weaker parameters than this build's current policy, so a
// successful login can transparently upgrade it. A malformed hash is an error, never a match.
func (h PasswordHasher) Verify(encoded, plain string) (bool, bool, error) {
	h = h.normalized()
	decoded, err := decodePHC(encoded)
	if err != nil {
		return false, false, err
	}
	if len(plain) > 1024 {
		// The service rejects longer values before this point; this is defence in depth.
		return false, false, nil
	}
	key := argon2.IDKey([]byte(plain), decoded.salt, decoded.time, decoded.memory, decoded.threads, uint32(len(decoded.hash)))
	match := subtle.ConstantTimeCompare(key, decoded.hash) == 1
	needsRehash := decoded.memory < h.Memory || decoded.time < h.Time || decoded.threads < h.Threads || decoded.keyLen < h.KeyLen
	return match, needsRehash, nil
}

type phcHash struct {
	salt    []byte
	hash    []byte
	memory  uint32
	time    uint32
	threads uint8
	keyLen  uint32
}

func decodePHC(encoded string) (phcHash, error) {
	parts := strings.Split(encoded, "$")
	// ["", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash]
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return phcHash{}, ErrMalformedHash
	}
	if parts[2] != "v=19" {
		return phcHash{}, fmt.Errorf("%w: unsupported version", ErrMalformedHash)
	}
	var memory, iterations uint32
	var threads uint8
	for _, field := range strings.Split(parts[3], ",") {
		name, value, ok := strings.Cut(field, "=")
		if !ok {
			return phcHash{}, ErrMalformedHash
		}
		parsed, err := strconv.ParseUint(value, 10, 32)
		if err != nil {
			return phcHash{}, ErrMalformedHash
		}
		switch name {
		case "m":
			memory = uint32(parsed)
		case "t":
			iterations = uint32(parsed)
		case "p":
			threads = uint8(parsed)
		default:
			return phcHash{}, ErrMalformedHash
		}
	}
	if memory == 0 || iterations == 0 || threads == 0 {
		return phcHash{}, ErrMalformedHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return phcHash{}, ErrMalformedHash
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) < 16 {
		return phcHash{}, ErrMalformedHash
	}
	return phcHash{
		salt: salt, hash: hash,
		memory: memory, time: iterations, threads: threads,
		keyLen: uint32(len(hash)),
	}, nil
}
