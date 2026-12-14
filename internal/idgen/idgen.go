// Package idgen produces the random identifiers the telemetry path needs.
//
// Batch, sample and server-generated event identifiers are all UUIDs in the frozen
// contract. They are generated here, once, so the Agent and the Control Plane use the
// same format instead of each inventing a prefix scheme. Randomness comes from
// crypto/rand: an identifier is also the deduplication key, so a predictable sequence
// would let one Agent collide with another.
package idgen

import (
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

// UUID returns a random RFC 4122 version 4 UUID in canonical lowercase form.
//
// It returns an error instead of falling back to a weak source. A caller that cannot get
// randomness must fail the report, because a duplicated or predictable batch ID would
// silently corrupt the at-least-once contract.
func UUID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("read random bytes: %w", err)
	}
	// Version 4 and RFC 4122 variant bits, as the contract's `format: uuid` expects.
	raw[6] = (raw[6] & 0x0f) | 0x40
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16]), nil
}

// NamespacedUUID returns a deterministic RFC 4122 version-5-shaped UUID for one key.
//
// It exists for identifiers that must be stable across retries, for example the deduplication
// id of a Watchtower update correlation (#23): the same scan and container must produce the
// same event id, so a re-read of the same log line is a duplicate rather than a second update.
// The digest is SHA-256 truncated to 16 bytes with the version and variant bits stamped, matching
// the presentation the discovery resource ids already use.
func NamespacedUUID(namespace, key string) string {
	digest := sha256.New()
	digest.Write([]byte(namespace))
	digest.Write([]byte{0})
	digest.Write([]byte(key))
	sum := digest.Sum(nil)
	var raw [16]byte
	copy(raw[:], sum[:16])
	raw[6] = (raw[6] & 0x0f) | 0x50
	raw[8] = (raw[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", raw[0:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
}
