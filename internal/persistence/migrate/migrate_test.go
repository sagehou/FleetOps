package migrate_test

import (
	"errors"
	"testing"
	"testing/fstest"

	"github.com/sagehou/FleetOps/internal/persistence/migrate"
)

// TestLoadAllAllowsInterleavedFeatureDirectories proves a feature directory may own a
// non-contiguous slice of the global sequence while another directory fills the gap. The
// packages directory owns 0021 and 0024, maintenance owns 0022-0023, healthchecks owns 0025 and
// watchtower owns 0026; validating after each individual root would reject that history even
// though the final merged set is contiguous.
func TestLoadAllAllowsInterleavedFeatureDirectories(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"alpha/0001_alpha.sql":   {Data: []byte("CREATE TABLE alpha (id INTEGER);\n")},
		"alpha/0003_charlie.sql": {Data: []byte("CREATE TABLE charlie (id INTEGER);\n")},
		"beta/0002_bravo.sql":    {Data: []byte("CREATE TABLE bravo (id INTEGER);\n")},
	}
	set, err := migrate.LoadAll(fsys, "alpha", "beta")
	if err != nil {
		t.Fatalf("LoadAll with interleaved roots: %v", err)
	}
	if set.Latest() != 3 {
		t.Fatalf("latest = %d, want 3", set.Latest())
	}
	for version := int64(1); version <= 3; version++ {
		if _, ok := set.Lookup(version); !ok {
			t.Errorf("merged set is missing version %d", version)
		}
	}
}

func TestLoadAllStillRejectsAFinalGap(t *testing.T) {
	t.Parallel()

	fsys := fstest.MapFS{
		"alpha/0001_alpha.sql": {Data: []byte("CREATE TABLE alpha (id INTEGER);\n")},
		"beta/0003_bravo.sql":  {Data: []byte("CREATE TABLE bravo (id INTEGER);\n")},
	}
	if _, err := migrate.LoadAll(fsys, "alpha", "beta"); !errors.Is(err, migrate.ErrInvalidMigration) {
		t.Fatalf("LoadAll error = %v, want ErrInvalidMigration for the missing version 2", err)
	}
}
