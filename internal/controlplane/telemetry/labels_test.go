package telemetry_test

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// aggregateLabelsFixture builds n distinct label keys, for bound tests.
func aggregateLabelsFixture(n int) map[string]string {
	labels := make(map[string]string, n)
	for index := 0; index < n; index++ {
		labels["key"+strings.Repeat("k", index)] = "value"
	}
	return labels
}

func serviceLabelAggregate(series string, kind contract.MetricKind, unit contract.MetricUnit, labels map[string]string, windowEnd time.Time) domain.MetricAggregate {
	start := windowEnd.Add(-time.Minute)
	aggregate := domain.MetricAggregate{
		SeriesKey:   series,
		Kind:        kind,
		Unit:        unit,
		Labels:      labels,
		WindowStart: start,
		WindowEnd:   windowEnd,
		SampleCount: 2,
	}
	switch kind {
	case contract.MetricKindGauge:
		minimum, maximum, average, last := 1.0, 3.0, 2.0, 3.0
		aggregate.Min, aggregate.Max, aggregate.Avg, aggregate.Last = &minimum, &maximum, &average, &last
	case contract.MetricKindCounter:
		delta, rate := 50.0, 0.5
		aggregate.Delta, aggregate.RatePerSecond = &delta, &rate
	case contract.MetricKindState:
		aggregate.StateValue = "active"
		aggregate.Transitions = 0
	}
	return aggregate
}

// TestMetricBatchValidatesAggregateLabels proves aggregate labels are bounded exactly like
// sample labels and a rejection carries a stable validation code and field name. It also
// proves labels are part of the aggregate identity, so two dimensions of one series/window
// coexist in one batch.
func TestMetricBatchValidatesAggregateLabels(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	now := instant()
	batch := f.metricBatch("batch-labels", metricSample("sample-labels", now))
	batch.Aggregates = []domain.MetricAggregate{
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, now),
		serviceLabelAggregate("systemd.unit.active_state", contract.MetricKindState,
			contract.MetricUnitCount, map[string]string{"unit": "nginx.service"}, now),
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatalf("submit labelled aggregate batch: %v", err)
	}
	var storedLabels []string
	rows, err := f.store.Database().Reader().QueryContext(ctx,
		`SELECT labels FROM metric_aggregates ORDER BY series_key`)
	if err != nil {
		t.Fatalf("read stored aggregate labels: %v", err)
	}
	for rows.Next() {
		var labels string
		if err := rows.Scan(&labels); err != nil {
			t.Fatalf("scan aggregate labels: %v", err)
		}
		storedLabels = append(storedLabels, labels)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("close aggregate labels rows: %v", err)
	}
	if len(storedLabels) != 2 || storedLabels[0] != `{"interface":"eth0"}` || storedLabels[1] != `{"unit":"nginx.service"}` {
		t.Fatalf("stored aggregate labels = %v, want canonical JSON for each dimension", storedLabels)
	}

	// One batch may carry the same series/window twice when the label sets differ.
	dimensionBatch := f.metricBatch("batch-dimensions", metricSample("sample-dimensions", now))
	dimensionBatch.Aggregates = []domain.MetricAggregate{
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, now),
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth1"}, now),
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), dimensionBatch); err != nil {
		t.Fatalf("two dimensions of one series/window were rejected: %v", err)
	}
	var stored int
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_aggregates`).Scan(&stored); err != nil {
		t.Fatalf("count aggregates: %v", err)
	}
	if stored != 4 {
		t.Fatalf("stored aggregates = %d, want 4 after the two-dimensional batch", stored)
	}

	cases := []struct {
		name  string
		batch func() domain.MetricBatch
		field string
		code  string
	}{
		{
			name: "too many aggregate labels",
			batch: func() domain.MetricBatch {
				value := f.metricBatch("batch-too-many", metricSample("sample-too-many", now))
				value.Aggregates = []domain.MetricAggregate{
					serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
						contract.MetricUnitBytesPerSecond, aggregateLabelsFixture(domain.MaxMetricLabels+1), now),
				}
				return value
			},
			field: "aggregates[0].labels",
			code:  "out_of_range",
		},
		{
			name: "over-long aggregate label key",
			batch: func() domain.MetricBatch {
				value := f.metricBatch("batch-long-key", metricSample("sample-long-key", now))
				value.Aggregates = []domain.MetricAggregate{
					serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
						contract.MetricUnitBytesPerSecond,
						map[string]string{strings.Repeat("k", domain.MaxMetricLabelLength+1): "v"}, now),
				}
				return value
			},
			field: "aggregates[0].labels",
			code:  "out_of_range",
		},
		{
			name: "over-long aggregate label value",
			batch: func() domain.MetricBatch {
				value := f.metricBatch("batch-long-value", metricSample("sample-long-value", now))
				value.Aggregates = []domain.MetricAggregate{
					serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
						contract.MetricUnitBytesPerSecond,
						map[string]string{"interface": strings.Repeat("v", domain.MaxMetricLabelLength+1)}, now),
				}
				return value
			},
			field: "aggregates[0].labels",
			code:  "out_of_range",
		},
		{
			name: "empty aggregate label key",
			batch: func() domain.MetricBatch {
				value := f.metricBatch("batch-empty-key", metricSample("sample-empty-key", now))
				value.Aggregates = []domain.MetricAggregate{
					serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
						contract.MetricUnitBytesPerSecond, map[string]string{"": "v"}, now),
				}
				return value
			},
			field: "aggregates[0].labels",
			code:  "invalid_format",
		},
		{
			name: "too many sample labels",
			batch: func() domain.MetricBatch {
				sample := metricSample("sample-many-labels", now)
				sample.Labels = aggregateLabelsFixture(domain.MaxMetricLabels + 1)
				return f.metricBatch("batch-sample-many", sample)
			},
			field: "samples[0].labels",
			code:  "out_of_range",
		},
		{
			name: "too many aggregate combinations",
			batch: func() domain.MetricBatch {
				value := f.metricBatch("batch-too-many-aggregates", metricSample("sample-too-many-aggregates", now))
				value.Aggregates = make([]domain.MetricAggregate, 0, domain.MaxMetricAggregates+1)
				for index := 0; index <= domain.MaxMetricAggregates; index++ {
					value.Aggregates = append(value.Aggregates,
						serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
							contract.MetricUnitBytesPerSecond,
							map[string]string{"interface": "eth" + strings.Repeat("i", index)}, now))
				}
				return value
			},
			field: "aggregates",
			code:  "out_of_range",
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), testCase.batch())
			if !errors.Is(err, controltelemetry.ErrInvalidReport) {
				t.Fatalf("error = %v, want ErrInvalidReport", err)
			}
			var validationErr *controltelemetry.ValidationError
			if !errors.As(err, &validationErr) {
				t.Fatalf("error = %v, want a ValidationError with field metadata", err)
			}
			if validationErr.Field != testCase.field || validationErr.Code != testCase.code {
				t.Fatalf("validation = %s/%s, want %s/%s",
					validationErr.Field, validationErr.Code, testCase.field, testCase.code)
			}
		})
	}
	var after int
	if err := f.store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_aggregates`).Scan(&after); err != nil {
		t.Fatalf("count aggregates after rejections: %v", err)
	}
	if after != stored {
		t.Fatalf("rejected batches wrote aggregates: %d != %d", after, stored)
	}
}

// TestMetricAggregatesReadBackByDimension proves the server-side read path filters and returns
// the (node, series_key, labels, window_end) tuple, including labels, and enforces the
// nodes.metrics.read permission plus node scope before the page is cut.
func TestMetricAggregatesReadBackByDimension(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	f := newFixture(t, nil)
	now := instant()
	batch := f.metricBatch("batch-read-labels", metricSample("sample-read-labels", now))
	batch.Aggregates = []domain.MetricAggregate{
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, now),
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth1"}, now),
		serviceLabelAggregate("systemd.unit.active_state", contract.MetricKindState,
			contract.MetricUnitCount, map[string]string{"unit": "nginx.service"}, now),
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatalf("submit batch: %v", err)
	}

	nodeScope, err := domain.NewResourceScope(contract.ScopeTypeNode, f.nodeID)
	if err != nil {
		t.Fatalf("build node scope: %v", err)
	}
	operator := f.humanActor(nodeScope)
	operator.Role = domain.RoleOperator

	result, err := f.service.ListMetricAggregates(ctx, operator, app.MetricAggregateFilter{
		NodeID:    f.nodeID,
		SeriesKey: "system.network.received_bytes",
		Labels:    map[string]string{"interface": "eth1"},
		WindowEnd: &now,
	}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("read labelled aggregate: %v", err)
	}
	if len(result.Items) != 1 {
		t.Fatalf("filtered items = %d, want 1", len(result.Items))
	}
	item := result.Items[0]
	if item.Labels["interface"] != "eth1" || item.Delta == nil || math.Abs(*item.Delta-50) > 1e-9 {
		t.Fatalf("read item = %+v, want labels interface=eth1 and delta=50", item)
	}
	if !item.WindowEnd.Equal(now) {
		t.Fatalf("read window end = %s, want %s", item.WindowEnd, now)
	}

	all, err := f.service.ListMetricAggregates(ctx, operator, app.MetricAggregateFilter{
		NodeID:    f.nodeID,
		SeriesKey: "system.network.received_bytes",
	}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("read all dimensions: %v", err)
	}
	if len(all.Items) != 2 {
		t.Fatalf("unfiltered dimension items = %d, want 2", len(all.Items))
	}
	unlabelled, err := f.service.ListMetricAggregates(ctx, operator, app.MetricAggregateFilter{
		NodeID:    f.nodeID,
		SeriesKey: "system.network.received_bytes",
		Labels:    map[string]string{},
	}, app.PageRequest{Limit: 10})
	if err != nil {
		t.Fatalf("read unlabelled dimension: %v", err)
	}
	if len(unlabelled.Items) != 0 {
		t.Fatalf("empty-label exact read returned %d labelled rows", len(unlabelled.Items))
	}

	// Deny-by-default checks: viewer role, no scope, Agent principal and out-of-scope node.
	if _, err := f.service.ListMetricAggregates(ctx, f.humanActor(nodeScope), app.MetricAggregateFilter{
		NodeID: f.nodeID,
	}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("viewer read returned %v, want ErrForbidden", err)
	}
	if _, err := f.service.ListMetricAggregates(ctx, func() app.Actor {
		actor := f.humanActor()
		actor.Role = domain.RoleOperator
		return actor
	}(), app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("scope-less read returned %v, want ErrForbidden", err)
	}
	agentRead := f.agentActor()
	agentRead.Permissions = []domain.Permission{domain.PermissionNodesMetricsRead}
	agentRead.Scopes = []domain.ResourceScope{nodeScope}
	if _, err := f.service.ListMetricAggregates(ctx, agentRead, app.MetricAggregateFilter{
		NodeID: f.nodeID,
	}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("Agent read returned %v, want ErrForbidden", err)
	}
	otherScope, err := domain.NewResourceScope(contract.ScopeTypeNode, domain.NodeID("99999999-9999-9999-9999-999999999999"))
	if err != nil {
		t.Fatalf("build other scope: %v", err)
	}
	otherOperator := f.humanActor(otherScope)
	otherOperator.Role = domain.RoleOperator
	if _, err := f.service.ListMetricAggregates(ctx, otherOperator, app.MetricAggregateFilter{
		NodeID: f.nodeID,
	}, app.PageRequest{}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("out-of-scope read returned %v, want ErrForbidden", err)
	}

	// Missing node and over-limit filter labels are validation errors with stable metadata.
	_, err = f.service.ListMetricAggregates(ctx, operator, app.MetricAggregateFilter{}, app.PageRequest{})
	if !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("missing node read returned %v, want ErrInvalidReport", err)
	}
	_, err = f.service.ListMetricAggregates(ctx, operator, app.MetricAggregateFilter{
		NodeID: f.nodeID,
		Labels: aggregateLabelsFixture(domain.MaxMetricLabels + 1),
	}, app.PageRequest{})
	if !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("over-limit filter labels returned %v, want ErrInvalidReport", err)
	}
	var validationErr *controltelemetry.ValidationError
	if !errors.As(err, &validationErr) || validationErr.Field != "labels" || validationErr.Code != "out_of_range" {
		t.Fatalf("filter validation = %+v, want labels/out_of_range", validationErr)
	}
}
