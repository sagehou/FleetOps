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
