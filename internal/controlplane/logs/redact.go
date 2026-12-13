package logs

import (
	"github.com/sagehou/FleetOps/internal/redactlog"
)

// scrubber is the shared log redactor, kept under a local name so the service reads as one
// cohesive unit.
type scrubber = redactlog.Scrubber

// newScrubber builds the shared redactor.
func newScrubber() *scrubber { return redactlog.New() }

// truncateLine bounds one line with the shared UTF-8-safe helper.
func truncateLine(message string, limit int) (string, bool) {
	return redactlog.Truncate(message, limit)
}
