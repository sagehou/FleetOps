package main

import (
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/redaction"
)

// TestBuildArchiveLimitsUsesTheDefaults proves an unset configuration keeps the baseline bounds.
func TestBuildArchiveLimitsUsesTheDefaults(t *testing.T) {
	t.Parallel()
	limits, err := buildArchiveLimits(archiveConfig{})
	if err != nil {
		t.Fatalf("empty configuration refused: %v", err)
	}
	if limits.Depth != redaction.DefaultArchiveDepth ||
		limits.ExpandedBytes != redaction.DefaultArchiveExpandedBytes ||
		limits.Files != redaction.DefaultArchiveFiles ||
		limits.Time != redaction.DefaultArchiveTime {
		t.Fatalf("limits = %+v, want the baseline defaults", limits)
	}
}

// TestBuildArchiveLimitsAcceptsAnAdjustedConfiguration proves an operator can raise a bound within
// the ceiling.
func TestBuildArchiveLimitsAcceptsAnAdjustedConfiguration(t *testing.T) {
	t.Parallel()
	limits, err := buildArchiveLimits(archiveConfig{
		Depth: 8, ExpandedBytes: 1 << 30, Files: 10_000, Timeout: 2 * time.Minute,
	})
	if err != nil {
		t.Fatalf("an in-range configuration was refused: %v", err)
	}
	if limits.Depth != 8 || limits.ExpandedBytes != 1<<30 ||
		limits.Files != 10_000 || limits.Time != 2*time.Minute {
		t.Fatalf("limits = %+v, want the configured values", limits)
	}
}

// TestBuildArchiveLimitsRefusesABoundAboveTheCeiling proves the ceiling is enforced, not clamped:
// a silently lowered bound would misdescribe the configuration and a silently raised one would
// remove the protection the bound exists for.
func TestBuildArchiveLimitsRefusesABoundAboveTheCeiling(t *testing.T) {
	t.Parallel()
	cases := map[string]archiveConfig{
		"depth":          {Depth: 100},
		"expanded bytes": {ExpandedBytes: 9 << 30},
		"files":          {Files: 1_000_001},
		"time":           {Timeout: 11 * time.Minute},
		"negative depth": {Depth: -1},
	}
	for name, config := range cases {
		if _, err := buildArchiveLimits(config); err == nil {
			t.Errorf("%s bound above the ceiling was accepted", name)
		}
	}
}
