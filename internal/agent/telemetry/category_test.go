package telemetry_test

import (
	"context"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/config"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestMetricSamplesHonourEnabledCategories proves the policy category gate reaches the
// collector, not just the scheduling loop.
func TestMetricSamplesHonourEnabledCategories(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newAgentFixture(t, func(c *agenttelemetry.Config) {
		revision := config.DefaultRevision(instant())
		revision.Revision = 1
		revision.EnabledCategories = []contract.MetricCategory{contract.MetricCategoryBasic}
		if err := c.Store.Apply(ctx, revision, instant()); err != nil {
			t.Fatalf("apply category revision: %v", err)
		}
	})
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload: %v", err)
	}
	batches := f.up.metricCalls()
	if len(batches) != 1 {
		t.Fatalf("accepted batches = %d, want 1", len(batches))
	}
	if len(batches[0].Samples) != 7 {
		t.Errorf("basic-only samples = %d, want 7", len(batches[0].Samples))
	}
	for _, sample := range batches[0].Samples {
		if sample.Category == nil || *sample.Category != generated.MetricCategoryBasic {
			t.Errorf("sample %s has category %v, want basic", sample.SeriesKey, sample.Category)
		}
	}

	// An empty category list is the pre-policy state and must not gate anything.
	f = newAgentFixture(t, nil)
	if err := f.manager.Collect(ctx); err != nil {
		t.Fatalf("collect without a policy: %v", err)
	}
	if err := f.manager.Upload(ctx); err != nil {
		t.Fatalf("upload without a policy: %v", err)
	}
	batches = f.up.metricCalls()
	samples := 0
	for _, batch := range batches {
		samples += len(batch.Samples)
	}
	if len(batches) != 2 || samples != 13 {
		t.Errorf("ungated samples = %d across %d batches, want the full 13 in 2 batches",
			samples, len(batches))
	}
}
