package sqlitestore_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func maintenanceTime() time.Time {
	return time.Date(2026, 1, 8, 12, 0, 0, 0, time.UTC)
}

func maintenanceDBTime(value time.Time) string {
	return value.UTC().Format("2006-01-02T15:04:05.000000000Z")
}

// TestRetentionBatchValidatesItsArguments pins the bound every caller relies on.
func TestRetentionBatchValidatesItsArguments(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := maintenanceTime()
	cases := []struct {
		name     string
		category persistence.RetentionCategory
		cutoff   time.Time
		at       time.Time
		limit    int
	}{
		{"unknown category", "metric_everything", now.Add(-time.Hour), now, 10},
		{"missing cutoff", persistence.RetentionMetricSamples, time.Time{}, now, 10},
		{"missing maintenance instant", persistence.RetentionMetricSamples, now.Add(-time.Hour), time.Time{}, 10},
		{"zero batch", persistence.RetentionMetricSamples, now.Add(-time.Hour), now, 0},
		{"oversized batch", persistence.RetentionMetricSamples, now.Add(-time.Hour), now, persistence.MaxRetentionBatch + 1},
	}
	for _, testCase := range cases {
		if _, err := store.Maintenance().DeleteRetentionBatch(ctx, testCase.category, testCase.cutoff, testCase.at, testCase.limit); !errors.Is(err, persistence.ErrInvalidRecord) {
			t.Errorf("%s returned %v, want ErrInvalidRecord", testCase.name, err)
		}
	}
}

// TestNotificationRetentionSegmentExplainsDeletion proves the append-only attempt ledger is only
// removable after a segment records which notification and attempt range disappeared.
func TestNotificationRetentionSegmentExplainsDeletion(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := maintenanceTime()
	node, err := domain.NewNode("82222222-2222-2222-2222-222222222222", "maintenance-host", now)
	if err != nil {
		t.Fatalf("construct node: %v", err)
	}
	if err := store.Nodes().CreateNode(ctx, *node); err != nil {
		t.Fatalf("create node: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO notifications (id, dedup_key, kind, node_id, resource_id, event_type, severity,
                           event_id, locale, title, message, state, attempts, next_attempt_at,
                           created_at, updated_at, delivered_at, last_error_code, last_error,
                           terminal_reason)
VALUES ('n-retained', 'dedup', 'alert', ?, '', 'node.unreachable', 'error', 'event', 'en-US',
        'title', 'message', 'delivered', 1, NULL, ?, ?, ?, '', '', '')`,
		node.ID, maintenanceDBTime(now.Add(-3*time.Hour)), maintenanceDBTime(now.Add(-3*time.Hour)),
		maintenanceDBTime(now.Add(-3*time.Hour))); err != nil {
		t.Fatalf("insert notification: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO notification_attempts (notification_id, attempt, attempted_at, outcome,
                                   status_code, error_code, latency_ms)
VALUES ('n-retained', 1, ?, 'delivered', 200, '', 1)`, maintenanceDBTime(now.Add(-3*time.Hour))); err != nil {
		t.Fatalf("insert attempt: %v", err)
	}
	removed, err := store.Maintenance().DeleteRetentionBatch(ctx,
		persistence.RetentionNotificationDeliveries, now.Add(-time.Hour), now, 10)
	if err != nil {
		t.Fatalf("delete notification: %v", err)
	}
	if removed != 1 {
		t.Fatalf("removed = %d, want 1", removed)
	}
	for _, query := range []string{
		`SELECT COUNT(*) FROM notifications`,
		`SELECT COUNT(*) FROM notification_attempts`,
	} {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx, query).Scan(&count); err != nil {
			t.Fatalf("count %s: %v", query, err)
		}
		if count != 0 {
			t.Errorf("%s = %d, want 0", query, count)
		}
	}
	var segmentAttempts int
	var reason string
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT last_attempt, reason FROM notification_retention_segments WHERE notification_id = 'n-retained'`).
		Scan(&segmentAttempts, &reason); err != nil {
		t.Fatalf("read retention segment: %v", err)
	}
	if segmentAttempts != 1 || reason == "" {
		t.Fatalf("retention segment = attempt %d reason %q", segmentAttempts, reason)
	}
}

// TestSizeIntegrityAndVacuum reports a footprint, passes both checks and keeps data after vacuum.
func TestSizeIntegrityAndVacuum(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	size, err := store.Size(ctx)
	if err != nil {
		t.Fatalf("size: %v", err)
	}
	if size.SizeBytes == 0 || size.PageCount == 0 || size.PageSize == 0 {
		t.Fatalf("size = %+v", size)
	}
	integrity, err := store.IntegrityCheck(ctx)
	if err != nil {
		t.Fatalf("integrity: %v", err)
	}
	if !integrity.OK || integrity.DurationMS < 0 {
		t.Fatalf("integrity = %+v", integrity)
	}
	vacuum, err := store.Vacuum(ctx)
	if err != nil {
		t.Fatalf("vacuum: %v", err)
	}
	if vacuum.AfterBytes == 0 || vacuum.DurationMS < 0 {
		t.Fatalf("vacuum = %+v", vacuum)
	}
	after, err := store.Size(ctx)
	if err != nil {
		t.Fatalf("size after vacuum: %v", err)
	}
	if after.SizeBytes != vacuum.AfterBytes {
		t.Fatalf("reported after size %d, measured %d", vacuum.AfterBytes, after.SizeBytes)
	}
}

// TestRetentionIndexesExist pins the indexes the bounded sweep relies on. A missing index turns
// every batch into a table scan, which is the long writer hold the batch design exists to avoid.
func TestRetentionIndexesExist(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	required := []string{
		"metric_samples_sampled_at_idx",
		"metric_aggregates_window_end_idx",
		"metric_batches_received_at_idx",
		"event_batches_received_at_idx",
		"tasks_finished_at_idx",
		"notifications_retention_idx",
	}
	for _, name := range required {
		var count int
		if err := store.Database().Reader().QueryRowContext(ctx,
			`SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND name = ?`, name).Scan(&count); err != nil {
			t.Fatalf("read index %s: %v", name, err)
		}
		if count != 1 {
			t.Errorf("retention index %s is missing", name)
		}
	}
}

// TestDeferredEvidenceRetentionIsRefused proves the evidence lifecycle switches cannot delete an
// export row from this package before #46/#47/#48/#49 own the rule.
func TestDeferredEvidenceRetentionIsRefused(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := maintenanceTime()
	for _, category := range []persistence.RetentionCategory{
		persistence.RetentionExportMetadata,
		persistence.RetentionDownloadRecords,
		persistence.RetentionEvidenceArtifacts,
	} {
		if _, err := store.Maintenance().DeleteRetentionBatch(ctx, category, now.Add(-time.Hour), now, 10); !errors.Is(err, persistence.ErrInvalidRecord) {
			t.Errorf("deferred category %s returned %v, want ErrInvalidRecord", category, err)
		}
	}
}

// TestVerifyRestoreRefusesForeignWorkspace proves the restore primitive distinguishes a bad
// workspace from a bad snapshot: it refuses to clear a foreign file and leaves the snapshot in
// place for a later verification.
func TestVerifyRestoreRefusesForeignWorkspace(t *testing.T) {
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	backupPath := filepath.Join(t.TempDir(), "snapshot.sqlite")
	if _, err := store.Backup(ctx, persistence.BackupRequest{Destination: backupPath}); err != nil {
		t.Fatalf("backup: %v", err)
	}
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	foreign := filepath.Join(workspace, "foreign.txt")
	if err := os.WriteFile(foreign, []byte("foreign"), 0o600); err != nil {
		t.Fatalf("write foreign file: %v", err)
	}
	_, err := store.VerifyRestore(ctx, persistence.RestoreRequest{BackupPath: backupPath, Workspace: workspace})
	if !errors.Is(err, persistence.ErrRestoreVerificationFailed) {
		t.Fatalf("verify returned %v, want ErrRestoreVerificationFailed", err)
	}
	if !errors.Is(err, persistence.ErrRestoreWorkspaceNotOwned) {
		t.Fatalf("verify returned %v, want ErrRestoreWorkspaceNotOwned", err)
	}
	if _, statErr := os.Stat(foreign); statErr != nil {
		t.Fatalf("foreign file was removed: %v", statErr)
	}
	if _, statErr := os.Stat(backupPath); statErr != nil {
		t.Fatalf("snapshot was removed: %v", statErr)
	}
}
