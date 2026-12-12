package sqlitestore_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/sagehou/FleetOps/internal/storage/sqliteconn"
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

// usersInFile reads every user identifier from a database file, in order, and returns the list with
// a digest over it.
//
// The digest is what makes a restore comparison meaningful: matching row counts alone would pass
// even if the restored copy held a different set of rows.
func usersInFile(t *testing.T, path string) ([]string, string) {
	t.Helper()
	ctx := context.Background()
	db, err := sqliteconn.OpenReadOnly(ctx, path)
	if err != nil {
		t.Fatalf("open %s read-only: %v", path, err)
	}
	defer func() { _ = db.Close() }()

	rows, err := db.QueryContext(ctx, "SELECT id FROM users ORDER BY id")
	if err != nil {
		t.Fatalf("read users from %s: %v", path, err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan user id from %s: %v", path, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate users from %s: %v", path, err)
	}
	hasher := sha256.New()
	for _, id := range ids {
		_, _ = hasher.Write([]byte(id))
		_, _ = hasher.Write([]byte{0})
	}
	return ids, hex.EncodeToString(hasher.Sum(nil))
}

// containsID reports whether an identifier is present in a list.
func containsID(ids []string, want string) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
