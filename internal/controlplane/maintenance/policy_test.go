package maintenance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/persistence"
)

// TestRetentionPolicyRejectsNegativeWindows proves a sign typo cannot delete everything.
func TestRetentionPolicyRejectsNegativeWindows(t *testing.T) {
	policy := RetentionPolicy{MetricSamples: -time.Second}.Normalize()
	if err := policy.Validate(); err == nil {
		t.Fatal("negative retention window was accepted")
	}
	policy = RetentionPolicy{BatchSize: persistence.MaxRetentionBatch + 1}.Normalize()
	if err := policy.Validate(); err == nil {
		t.Fatal("oversized batch was accepted")
	}
	policy = RetentionPolicy{MaxBatchesPerRun: MaxMaxBatchesPerRun + 1}.Normalize()
	if err := policy.Validate(); err == nil {
		t.Fatal("oversized batch count was accepted")
	}
	if err := (RetentionPolicy{}).Normalize().Validate(); err != nil {
		t.Fatalf("zero policy: %v", err)
	}
}

// TestRetentionPolicyCategoriesAreStable keeps the status document and batch order from drifting.
func TestRetentionPolicyCategoriesAreStable(t *testing.T) {
	policy := RetentionPolicy{
		MetricSamples:          time.Hour,
		MetricAggregates:       time.Hour,
		Heartbeats:             time.Hour,
		Events:                 time.Hour,
		TaskResults:            time.Hour,
		NotificationDeliveries: time.Hour,
		ResourceGraphHistory:   time.Hour,
	}.Normalize()
	categories := policy.Categories()
	if len(categories) != 7 {
		t.Fatalf("categories = %d, want 7", len(categories))
	}
	want := []persistence.RetentionCategory{
		persistence.RetentionMetricSamples,
		persistence.RetentionMetricAggregates,
		persistence.RetentionHeartbeats,
		persistence.RetentionEvents,
		persistence.RetentionTaskResults,
		persistence.RetentionNotificationDeliveries,
		persistence.RetentionResourceGraphHistory,
	}
	for index, category := range want {
		if categories[index].Category != category {
			t.Errorf("category %d = %s, want %s", index, categories[index].Category, category)
		}
	}
}

// TestMaintenanceErrorCodesClassifyTheRecoverableFailures pins the values an operator filters on.
func TestMaintenanceErrorCodesClassifyTheRecoverableFailures(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{persistence.ErrDiskFull, "disk_full"},
		{persistence.ErrBusy, "busy"},
		{persistence.ErrCorrupt, "corrupt"},
		{persistence.ErrClosed, "closed"},
		{persistence.ErrBackupFailed, "backup_failed"},
		{persistence.ErrRestoreVerificationFailed, "restore_verification_failed"},
		{context.Canceled, "canceled"},
		{context.DeadlineExceeded, "timeout"},
		{errors.New("something else"), "unknown"},
		{nil, ""},
	}
	for _, testCase := range cases {
		if got := errorCode(testCase.err); got != testCase.want {
			t.Errorf("errorCode(%v) = %q, want %q", testCase.err, got, testCase.want)
		}
	}
}

// TestDeferredEvidenceCategoriesAreConfiguredButNotCleaned proves the Issue #28 alignment has
// distinct switches for export metadata, download records and evidence artifacts while their
// deletion remains owned by #46/#47/#48/#49.
func TestDeferredEvidenceCategoriesAreConfiguredButNotCleaned(t *testing.T) {
	policy := RetentionPolicy{
		ExportMetadata:    24 * time.Hour,
		DownloadRecords:   48 * time.Hour,
		EvidenceArtifacts: 72 * time.Hour,
	}.Normalize()
	if err := policy.Validate(); err != nil {
		t.Fatalf("deferred policy: %v", err)
	}
	if len(policy.Categories()) != 0 {
		t.Fatalf("deferred categories were added to the cleanup set: %+v", policy.Categories())
	}
	deferred := policy.DeferredCategories()
	if len(deferred) != 3 {
		t.Fatalf("deferred categories = %d, want 3", len(deferred))
	}
	owners := map[persistence.RetentionCategory]string{
		persistence.RetentionExportMetadata:    "#47",
		persistence.RetentionDownloadRecords:   "#47/#48",
		persistence.RetentionEvidenceArtifacts: "#46/#47/#49",
	}
	for _, category := range deferred {
		if owners[category.Category] == "" || category.Owner != owners[category.Category] || category.Reason == "" {
			t.Errorf("deferred category = %+v", category)
		}
	}
	negative := RetentionPolicy{EvidenceArtifacts: -time.Second}.Normalize()
	if err := negative.Validate(); err == nil {
		t.Fatal("negative evidence-artifact retention was accepted")
	}
}
