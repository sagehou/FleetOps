package sqlitestore_test

import (
	"crypto/sha256"
	"encoding/hex"
)

// fakeHexHash returns a 64-character lowercase hex digest of a seed.
//
// Test fixtures need values that satisfy a length-and-case CHECK on a hash column. They are derived
// at run time rather than written as literals because a hard-coded 64-character hex string is
// indistinguishable from a real credential to a secret scanner - and the scanner is right to flag
// it: nothing in the source says "this is not a secret". Deriving the value keeps the fixture
// honest, keeps the scanner strict, and still gives a stable value per seed.
//
// A different seed yields a different digest, so a test can use this for both a chain hash and its
// predecessor and assert that they differ.
func fakeHexHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}
