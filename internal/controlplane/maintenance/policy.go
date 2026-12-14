// Package maintenance implements the Control Plane's data-retention, SQLite-operations and
// backup scheduler.
//
// It is the single owner of retention switches. The telemetry service records samples; it does
// not decide how long they live. The audit service owns *how* a checkpointed segment may be
// removed; this package owns *when* the sweep runs and how its result is reported.
//
// # Why bounded batches
//
// SQLite has one writer. A single `DELETE FROM metric_samples WHERE sampled_at < ?` on a large
// installation takes the writer for the whole scan, blocks ingestion, grows the WAL and can be
// interrupted half way with no explanation. Every category here is deleted by primary key with a
// LIMIT, inside one short transaction, and the cutoff makes the next batch idempotent. A crash or
// cancellation therefore leaves a resumable state instead of a half-finished table.
//
// # Why a status file rather than a table
//
// Retention state and backup results must be readable when the database is the thing being
// investigated. Writing them to a small JSON document next to the database keeps them available
// during corruption or a restore, and avoids making the maintenance history part of the schema
// every feature has to migrate. The document is written atomically with mode 0600.
package maintenance

import (
	"fmt"
	"time"

	"github.com/sagehou/FleetOps/internal/persistence"
)

// Defaults for a policy that has not lowered or raised the batch bounds.
const (
	// DefaultBatchSize is the number of rows one category call removes.
	DefaultBatchSize = 500
	// DefaultMaxBatchesPerRun bounds the work one tick may do. A backlog larger than
	// DefaultBatchSize*DefaultMaxBatchesPerRun is drained over several ticks, so a long backlog
	// cannot monopolize the writer.
	DefaultMaxBatchesPerRun = 100
	// MaxMaxBatchesPerRun is the hard ceiling accepted from configuration.
	MaxMaxBatchesPerRun = 1000
)

// RetentionPolicy is the Control Plane's category-specific retention configuration.
//
// A zero duration keeps that category forever. That polarity matches the audit policy and the
// safe operational default: a missing or mistyped flag must not silently delete evidence.
// Negative durations are rejected rather than treated as "delete everything".
//
// The categories are deliberately independent. Raw samples are high-volume evidence around an
// incident, aggregates are the normal low-density history, events explain what happened, task
// results are the outcome of accepted work, and notification deliveries are operator-facing
// messages. An installation can keep task results and events longer than raw samples without
// keeping every counter sample.
type RetentionPolicy struct {
	// MetricSamples applies to metric_samples, judged by sample time.
	MetricSamples time.Duration
	// MetricAggregates applies to metric_aggregates, judged by window end.
	MetricAggregates time.Duration
	// Heartbeats applies to the heartbeat deduplication ledger, judged by receive time. Current
	// node liveness lives in node_connectivity and is never touched.
	Heartbeats time.Duration
	// Events applies to the event log, judged by occurrence time. Drift records are events, so
	// they expire here rather than through a second policy.
	Events time.Duration
	// TaskResults clears the result payload of finished tasks, judged by finish time.
	TaskResults time.Duration
	// NotificationDeliveries removes terminal notification queue rows and their attempt ledger,
	// judged by update time. Pending notifications are never selected.
	NotificationDeliveries time.Duration
	// ResourceGraphHistory removes relationship revision history, judged by record time.
	// Current relationships, conflict candidates and tombstones remain.
	ResourceGraphHistory time.Duration
	// ExportMetadata reserves the export metadata window for the evidence-export owner (#47).
	// The switch exists so one policy describes every category; this build records the value and
	// refuses to delete the rows until that owner lands its lifecycle.
	ExportMetadata time.Duration
	// DownloadRecords reserves the download-record window for #47/#48.
	DownloadRecords time.Duration
	// EvidenceArtifacts reserves the evidence-artifact window for #46/#47/#49, including Legal
	// Hold. This build does not delete artifact or export rows.
	EvidenceArtifacts time.Duration
	// BatchSize is the maximum rows one delete call removes. Zero uses DefaultBatchSize.
	BatchSize int
	// MaxBatchesPerRun bounds one scheduler tick. Zero uses DefaultMaxBatchesPerRun.
	MaxBatchesPerRun int
}

// Normalize fills the documented defaults.
func (p RetentionPolicy) Normalize() RetentionPolicy {
	if p.BatchSize == 0 {
		p.BatchSize = DefaultBatchSize
	}
	if p.MaxBatchesPerRun == 0 {
		p.MaxBatchesPerRun = DefaultMaxBatchesPerRun
	}
	return p
}

// Validate rejects a policy that cannot be run safely.
func (p RetentionPolicy) Validate() error {
	for name, value := range map[string]time.Duration{
		"metric_samples":          p.MetricSamples,
		"metric_aggregates":       p.MetricAggregates,
		"heartbeats":              p.Heartbeats,
		"events":                  p.Events,
		"task_results":            p.TaskResults,
		"notification_deliveries": p.NotificationDeliveries,
		"resource_graph_history":  p.ResourceGraphHistory,
		"export_metadata":         p.ExportMetadata,
		"download_records":        p.DownloadRecords,
		"evidence_artifacts":      p.EvidenceArtifacts,
	} {
		if value < 0 {
			return fmt.Errorf("%s retention must not be negative", name)
		}
	}
	if p.BatchSize < 0 || p.BatchSize > persistence.MaxRetentionBatch {
		return fmt.Errorf("retention batch size %d is outside [1, %d]", p.BatchSize, persistence.MaxRetentionBatch)
	}
	if p.MaxBatchesPerRun < 0 || p.MaxBatchesPerRun > MaxMaxBatchesPerRun {
		return fmt.Errorf("retention batch count %d is outside [1, %d]", p.MaxBatchesPerRun, MaxMaxBatchesPerRun)
	}
	return nil
}

// Enabled reports whether any category has a retention window.
func (p RetentionPolicy) Enabled() bool {
	return p.MetricSamples > 0 || p.MetricAggregates > 0 || p.Heartbeats > 0 ||
		p.Events > 0 || p.TaskResults > 0 || p.NotificationDeliveries > 0 ||
		p.ResourceGraphHistory > 0 || p.ExportMetadata > 0 || p.DownloadRecords > 0 ||
		p.EvidenceArtifacts > 0
}

// DeferredCategory is a configured window whose cleanup is owned by another Issue.
//
// The switch is real: an operator can state the intended window now, and the status document
// says who will act on it. It is not a silent no-op, because an enabled deferred category appears
// in the status as "deferred" rather than "succeeded".
type DeferredCategory struct {
	Category persistence.RetentionCategory
	Window   time.Duration
	Owner    string
	Reason   string
}

// DeferredCategories returns the configured evidence-lifecycle windows.
//
// Issue #28's final alignment requires Export metadata, download records and evidence artifacts
// to be distinct categories. Issues #46/#47/#48/#49 own their files, queues, quotas, Legal Hold
// and deletion rules; this package owns only the policy surface until those repositories exist.
func (p RetentionPolicy) DeferredCategories() []DeferredCategory {
	candidates := []DeferredCategory{
		{
			Category: persistence.RetentionExportMetadata,
			Window:   p.ExportMetadata,
			Owner:    "#47",
			Reason:   "export task lifecycle, quotas and cleanup own the export rows",
		},
		{
			Category: persistence.RetentionDownloadRecords,
			Window:   p.DownloadRecords,
			Owner:    "#47/#48",
			Reason:   "download authorization and delivery records own the download rows",
		},
		{
			Category: persistence.RetentionEvidenceArtifacts,
			Window:   p.EvidenceArtifacts,
			Owner:    "#46/#47/#49",
			Reason:   "artifact packaging, temporary storage and Legal Hold own the artifact rows",
		},
	}
	enabled := make([]DeferredCategory, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.Window > 0 {
			enabled = append(enabled, candidate)
		}
	}
	return enabled
}

// CategoryWindow names one enabled category and its window.
type CategoryWindow struct {
	Category persistence.RetentionCategory
	Window   time.Duration
}

// Categories returns the enabled categories in a stable order.
//
// The order is fixed rather than map iteration order so a status document and a test assertion do
// not change between runs. High-volume evidence is drained first; a failed category stops the run,
// and the next tick retries from the same point.
func (p RetentionPolicy) Categories() []CategoryWindow {
	candidates := []CategoryWindow{
		{persistence.RetentionMetricSamples, p.MetricSamples},
		{persistence.RetentionMetricAggregates, p.MetricAggregates},
		{persistence.RetentionHeartbeats, p.Heartbeats},
		{persistence.RetentionEvents, p.Events},
		{persistence.RetentionTaskResults, p.TaskResults},
		{persistence.RetentionNotificationDeliveries, p.NotificationDeliveries},
		{persistence.RetentionResourceGraphHistory, p.ResourceGraphHistory},
	}
	enabled := make([]CategoryWindow, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.Window > 0 {
			enabled = append(enabled, candidate)
		}
	}
	return enabled
}
