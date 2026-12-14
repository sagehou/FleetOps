package main

import (
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/redaction"
)

// archiveConfig is the operator-supplied archive inspection configuration.
//
// Zero means "use the baseline default". A value outside the documented ceiling is an operator
// error rather than something to clamp: silently lowering a bound the operator raised would make
// the configured limit a lie, and silently raising one would remove the resource protection the
// bound exists for.
type archiveConfig struct {
	Depth         int
	ExpandedBytes int64
	Files         int
	Timeout       time.Duration
}

// buildArchiveLimits normalizes the defaults and refuses a configuration outside the ceiling.
func buildArchiveLimits(config archiveConfig) (redaction.ArchiveLimits, error) {
	limits := redaction.ArchiveLimits{
		Depth:         config.Depth,
		ExpandedBytes: config.ExpandedBytes,
		Files:         config.Files,
		Time:          config.Timeout,
	}.Normalize()
	if err := limits.Validate(); err != nil {
		return redaction.ArchiveLimits{}, fmt.Errorf("archive limits: %w", err)
	}
	return limits, nil
}
