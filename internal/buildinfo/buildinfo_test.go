package buildinfo

import (
	"encoding/json"
	"strings"
	"testing"
)

// testVersion is assigned only in the serial test that mutates package state.
const testVersion = "v9.9.9"

func TestCurrentReportsLinkerValues(t *testing.T) {
	// Not parallel: it temporarily mutates the package-level linker variables.
	oldVersion, oldCommit, oldBuildTime := Version, Commit, BuildTime
	t.Cleanup(func() {
		Version, Commit, BuildTime = oldVersion, oldCommit, oldBuildTime
	})

	Version, Commit, BuildTime = testVersion, "abc1234", "2026-12-12T00:00:00Z"

	got := Current()
	if got.Version != Version {
		t.Errorf("Version = %q, want %q", got.Version, Version)
	}
	if got.Commit != Commit {
		t.Errorf("Commit = %q, want %q", got.Commit, Commit)
	}
	if got.BuildTime != BuildTime {
		t.Errorf("BuildTime = %q, want %q", got.BuildTime, BuildTime)
	}
	if !strings.HasPrefix(got.GoVersion, "go1.") {
		t.Errorf("GoVersion = %q, want a go1.x toolchain version", got.GoVersion)
	}
	if got.GOOS == "" || got.GOARCH == "" {
		t.Errorf("GOOS/GOARCH must not be empty, got %q/%q", got.GOOS, got.GOARCH)
	}
}

func TestCurrentJSONFieldNamesAreStable(t *testing.T) {
	t.Parallel()

	raw, err := json.Marshal(Current())
	if err != nil {
		t.Fatalf("marshal Info: %v", err)
	}

	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("unmarshal Info: %v", err)
	}

	want := []string{"version", "commit", "buildTime", "goVersion", "goos", "goarch"}
	for _, key := range want {
		if _, ok := fields[key]; !ok {
			t.Errorf("JSON key %q missing from %s", key, raw)
		}
	}
	if len(fields) != len(want) {
		t.Errorf("unexpected JSON keys in %s", raw)
	}
}

func TestModuleVersionIsNotEmpty(t *testing.T) {
	t.Parallel()

	if got := ModuleVersion(); got == "" {
		t.Error("ModuleVersion returned an empty string")
	}
}
