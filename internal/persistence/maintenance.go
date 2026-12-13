package persistence

import (
	"context"
	"fmt"

	"github.com/sagehou/FleetOps/internal/domain"
)

// RetentionCategory names one independently configurable retention class.
//
// The values are stable machine identifiers, not display text: they appear in the maintenance
// status document an operator reads and in a test assertion, so renaming one is a breaking change.
// A category never implies "delete a table": deleting a row is only one of the operations below,
// and the protected-state rules are part of each implementation.
type RetentionCategory string

const (
	// RetentionMetricSamples covers raw metric samples. The age column is sample time, not
	// receive time, so a delayed Agent report cannot extend evidence past its own window.
	RetentionMetricSamples RetentionCategory = "metric_samples"
	// RetentionMetricAggregates covers aggregated metric rollups. The age column is window end.
	RetentionMetricAggregates RetentionCategory = "metric_aggregates"
	// RetentionHeartbeats covers the per-heartbeat deduplication ledger. Current node liveness
	// lives in node_connectivity and is never touched by this category.
	RetentionHeartbeats RetentionCategory = "heartbeats"
	// RetentionEvents covers the event log. Drift notices are events, so they expire with this
	// category instead of having a second policy.
	RetentionEvents RetentionCategory = "events"
	// RetentionTaskResults clears the result payload of finished tasks. The task row is audit
	// evidence and remains; an unfinished task is never selected.
	RetentionTaskResults RetentionCategory = "task_results"
	// RetentionNotificationDeliveries removes terminal notification queue rows together with
	// their attempt ledger. Pending notifications are never selected.
	RetentionNotificationDeliveries RetentionCategory = "notification_deliveries"
	// RetentionResourceGraphHistory removes relationship revision history. Current
	// relationships, conflict candidates and tombstones are current state and remain.
	RetentionResourceGraphHistory RetentionCategory = "resource_graph_history"
	// RetentionExportMetadata reserves the export metadata category for #47. The switch and
	// configuration exist now so the policy is complete; this build refuses to delete it because
	// the evidence export lifecycle owns the rows.
	RetentionExportMetadata RetentionCategory = "export_metadata"
	// RetentionDownloadRecords reserves the download-record category for #47/#48.
	RetentionDownloadRecords RetentionCategory = "download_records"
	// RetentionEvidenceArtifacts reserves the evidence-artifact category for #46/#47/#49. Legal
	// Hold (#49) is part of that owner's rule.
	RetentionEvidenceArtifacts RetentionCategory = "evidence_artifacts"
)

// Valid reports whether the category is one this build can delete.
func (c RetentionCategory) Valid() bool {
	switch c {
	case RetentionMetricSamples, RetentionMetricAggregates, RetentionHeartbeats,
		RetentionEvents, RetentionTaskResults, RetentionNotificationDeliveries,
		RetentionResourceGraphHistory, RetentionExportMetadata, RetentionDownloadRecords,
		RetentionEvidenceArtifacts:
		return true
	default:
		return false
	}
}

// MaxRetentionBatch is the largest row count one retention call may remove.
//
// The bound is enforced by the repository rather than trusted from a scheduler: a bug that passed
// a huge limit would otherwise turn the "small batches, no long write lock" rule into a comment.
const MaxRetentionBatch = 10000

// MaintenanceRepository exposes the storage operations the maintenance scheduler needs.
//
// It is deliberately narrow. Retention is the only bulk delete path in the system, and keeping it
// in one interface makes it reviewable: an application service cannot reach the telemetry,
// notification or graph tables through a generic "delete anything" method.
type MaintenanceRepository interface {
	// DeleteRetentionBatch removes at most limit expired rows of one category.
	//
	// cutoff selects the rows; now is the maintenance instant recorded in an explainable
	// deletion segment. The two are separate so a catch-up sweep can prove why old evidence was
	// removed without pretending the cutoff was the wall-clock deletion time.
	//
	// The operation is idempotent: a re-run after a crash or a cancelled context simply continues
	// with the rows that are still expired. It reports the number of category rows removed (for
	// notification deliveries, queue rows, not ledger rows). A missing category, a zero cutoff,
	// a zero maintenance instant or an out-of-range limit is an invalid-record error.
	DeleteRetentionBatch(ctx context.Context, category RetentionCategory, cutoff, now domain.Timestamp, limit int) (int64, error)
}

// DatabaseSize is a read-only storage footprint report.
//
// The values come from the filesystem and from SQLite's own page counters. They are what makes
// "the WAL is not unbounded" or "vacuum reclaimed space" checkable without shelling out to `du`.
type DatabaseSize struct {
	// SizeBytes is the main database file size.
	SizeBytes int64
	// WALSizeBytes is the current -wal sidecar size, or zero when it is absent.
	WALSizeBytes int64
	// SHMSizeBytes is the shared-memory index size, or zero when it is absent.
	SHMSizeBytes int64
	// PageCount, PageSize and FreePages come from SQLite and describe logical usage.
	PageCount int64
	PageSize  int64
	FreePages int64
}

// IntegrityResult describes one integrity check.
type IntegrityResult struct {
	// OK is true only when both integrity_check and foreign_key_check passed.
	OK bool
	// DurationMS is how long the check took.
	DurationMS int64
}

// VacuumResult describes one online VACUUM.
type VacuumResult struct {
	// BeforeBytes and AfterBytes are the main file sizes around the operation.
	BeforeBytes int64
	AfterBytes  int64
	// DurationMS is how long VACUUM took.
	DurationMS int64
}

// ValidateRetentionBatch checks the arguments every implementation must share.
func ValidateRetentionBatch(category RetentionCategory, cutoff domain.Timestamp, limit int) error {
	if !category.Valid() {
		return fmt.Errorf("%w: unknown retention category %q", ErrInvalidRecord, category)
	}
	if cutoff.IsZero() {
		return fmt.Errorf("%w: retention cutoff is required", ErrInvalidRecord)
	}
	if limit < 1 || limit > MaxRetentionBatch {
		return fmt.Errorf("%w: retention batch %d is outside [1, %d]", ErrInvalidRecord, limit, MaxRetentionBatch)
	}
	return nil
}
