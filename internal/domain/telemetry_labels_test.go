package domain_test

import (
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func metricLabelTestInstant() time.Time {
	return time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)
}

func metricLabelTestAggregate(labels map[string]string) domain.MetricAggregate {
	minimum, maximum, average, last := 1.0, 2.0, 1.5, 2.0
	return domain.MetricAggregate{
		SeriesKey:   "system.cpu.usage_percent",
		Kind:        contract.MetricKindGauge,
		Unit:        contract.MetricUnitPercent,
		Labels:      labels,
		WindowStart: metricLabelTestInstant().Add(-time.Minute),
		WindowEnd:   metricLabelTestInstant(),
		SampleCount: 2,
		Min:         &minimum,
		Max:         &maximum,
		Avg:         &average,
		Last:        &last,
	}
}

// TestMetricAggregateValidatesLabelBounds proves the domain rejects over-limit dimensions on
// rollups as well as samples, so neither direct service calls nor storage bypasses the contract.
func TestMetricAggregateValidatesLabelBounds(t *testing.T) {
	t.Parallel()

	tooMany := make(map[string]string, domain.MaxMetricLabels+1)
	for index := 0; index <= domain.MaxMetricLabels; index++ {
		tooMany[string(rune('a'+index%26))+strings.Repeat("x", index)] = "value"
	}
	if err := metricLabelTestAggregate(tooMany).Validate(); err == nil {
		t.Fatal("an aggregate with 33 labels passed validation")
	}
	if err := metricLabelTestAggregate(map[string]string{"": "value"}).Validate(); err == nil {
		t.Fatal("an aggregate with an empty label key passed validation")
	}
	if err := metricLabelTestAggregate(map[string]string{"interface": strings.Repeat("x", domain.MaxMetricLabelLength+1)}).Validate(); err == nil {
		t.Fatal("an aggregate with an over-long label value passed validation")
	}
	if err := metricLabelTestAggregate(map[string]string{strings.Repeat("k", domain.MaxMetricLabelLength+1): "v"}).Validate(); err == nil {
		t.Fatal("an aggregate with an over-long label key passed validation")
	}
	if err := metricLabelTestAggregate(map[string]string{"interface": "eth0"}).Validate(); err != nil {
		t.Fatalf("a bounded labelled aggregate was rejected: %v", err)
	}
	if err := metricLabelTestAggregate(map[string]string{"interface": "eth\x00"}).Validate(); err == nil {
		t.Fatal("a label value containing a control byte passed validation")
	}

	sample := domain.MetricSample{
		SampleID:  "sample-labels",
		SeriesKey: "system.cpu.usage_percent",
		Kind:      contract.MetricKindGauge,
		Unit:      contract.MetricUnitPercent,
		Value:     1,
		Labels:    tooMany,
		SampledAt: metricLabelTestInstant(),
	}
	if err := sample.Validate(); err == nil {
		t.Fatal("a sample with 33 labels passed validation")
	}
}

// TestMetricBatchAggregateIdentityIncludesLabels proves the duplicate check and the canonical
// dimension key (series_key, labels) are aligned: same labels/window collide, different labels
// or map insertion order do not.
func TestMetricBatchAggregateIdentityIncludesLabels(t *testing.T) {
	t.Parallel()

	now := metricLabelTestInstant()
	batch := domain.MetricBatch{
		BatchID: "batch-labels",
		NodeID:  "node-labels",
		AgentID: "agent-labels",
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{{
			SampleID:  "sample-labels",
			SeriesKey: "system.network.received_bytes",
			Kind:      contract.MetricKindCounter,
			Unit:      contract.MetricUnitBytes,
			Value:     1,
			SampledAt: now,
		}},
		Aggregates: []domain.MetricAggregate{
			metricLabelTestAggregate(map[string]string{"interface": "eth0"}),
			metricLabelTestAggregate(map[string]string{"interface": "eth1"}),
		},
	}
	if err := batch.Validate(100); err != nil {
		t.Fatalf("two dimensions of one series/window were rejected: %v", err)
	}
	batch.Aggregates = append(batch.Aggregates, metricLabelTestAggregate(map[string]string{"interface": "eth0"}))
	if err := batch.Validate(100); err == nil {
		t.Fatal("a duplicate (series, labels, window) aggregate passed validation")
	}

	batch.Aggregates = []domain.MetricAggregate{
		metricLabelTestAggregate(nil),
		metricLabelTestAggregate(map[string]string{}),
	}
	if err := batch.Validate(100); err == nil {
		t.Fatal("nil labels and an empty label map were treated as different identities")
	}

	left := domain.MetricDimensionKey("system.network.received_bytes", map[string]string{"interface": "eth0"})
	right := domain.MetricDimensionKey("system.network.received_bytes", map[string]string{"interface": "eth0"})
	if left != right {
		t.Fatalf("the same label set produced different keys: %q != %q", left, right)
	}
	different := domain.MetricDimensionKey("system.network.received_bytes", map[string]string{"interface": "eth1"})
	if left == different {
		t.Fatal("two label sets produced the same dimension key")
	}
	if got := domain.MetricDimensionKey("system.network.received_bytes", nil); got != "system.network.received_bytes" {
		t.Fatalf("label-free dimension key = %q, want the series key unchanged", got)
	}
	if got := domain.MetricDimensionKey("system.network.received_bytes", map[string]string{}); got != "system.network.received_bytes" {
		t.Fatalf("empty-map dimension key = %q, want the series key unchanged", got)
	}
	// Length-prefixed encoding must separate sets whose "=" joins would collide in a naive key.
	naiveA := domain.MetricDimensionKey("s", map[string]string{"a": "b=c"})
	naiveB := domain.MetricDimensionKey("s", map[string]string{"a=b": "c"})
	if naiveA == naiveB {
		t.Fatalf("dimension keys collided: %q", naiveA)
	}
	orderA := domain.MetricDimensionKey("s", map[string]string{"z": "1", "a": "2"})
	orderB := domain.MetricDimensionKey("s", map[string]string{"a": "2", "z": "1"})
	if orderA != orderB {
		t.Fatalf("label map order changed the dimension key: %q != %q", orderA, orderB)
	}
}
