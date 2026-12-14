package redaction

import (
	"github.com/sagehou/FleetOps/internal/domain"
)

// Collector applies the collection-stage rules to one line at a time.
//
// It is the Agent-side entry point: the same catalogue, the same version and the same profile are
// used while evidence is collected, so the export pass in the Control Plane is a second application
// of one rule set rather than a different one. A line result carries no record of its own; the
// aggregate pass record is produced where the evidence set is known, which is the export
// preparation in the Control Plane.
type Collector struct {
	profile domain.RedactionProfile
	version string
	at      func() domain.Timestamp
}

// NewCollector builds a collection-stage scrubber for one profile.
func NewCollector(profile domain.RedactionProfile, clock domain.Clock) *Collector {
	if clock == nil {
		clock = domain.SystemClock{}
	}
	return &Collector{
		profile: profile,
		version: domain.CurrentRedactionRuleSetVersion,
		at:      clock.Now,
	}
}

// Profile reports the profile the collector applies.
func (c *Collector) Profile() domain.RedactionProfile { return c.profile }

// RuleSetVersion reports the version the collector applies.
func (c *Collector) RuleSetVersion() string { return c.version }

// Scrub redacts one line and reports whether anything was removed.
//
// The signature matches the shared log scrubber so a caller can swap one for the other without
// changing its bounds handling. A pass with no match reports false, which is not a failure: it means
// the line is already safe to store as far as this catalogue can tell.
func (c *Collector) Scrub(line string) (string, bool) {
	at := c.at().UTC()
	if at.IsZero() {
		at = domain.SystemClock{}.Now()
	}
	_, rewritten := RunPass(line, c.profile, domain.RedactionStageCollection, c.version, at,
		categoryScrubber(defaultScrubber()))
	return rewritten, rewritten != line
}
