package telemetry_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func TestMetricAggregateRange(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	end := instant().Add(-time.Minute)
	start := end.Add(-24 * time.Hour).In(time.FixedZone("offset", 8*3600))
	const series = "system.network.received_bytes"
	batch := f.metricBatch("range", metricSample("range-sample", end))
	for _, at := range []time.Time{end.Add(time.Nanosecond), start, end, start.Add(-time.Nanosecond)} {
		for _, device := range []string{"eth0", "eth1"} {
			row := serviceLabelAggregate(series, contract.MetricKindCounter, contract.MetricUnitBytesPerSecond,
				map[string]string{"interface": device}, at.UTC())
			batch.Aggregates = append(batch.Aggregates, row)
		}
	}
	for _, name := range []string{"a", "b"} {
		state := serviceLabelAggregate("systemd.unit.active_state", contract.MetricKindState, contract.MetricUnitCount,
			map[string]string{"unit": name + ".service"}, end)
		state.Transitions = 1
		gauge := serviceLabelAggregate("disk.usage", contract.MetricKindGauge, contract.MetricUnitPercent,
			map[string]string{"mount": "/" + name}, end)
		batch.Aggregates = append(batch.Aggregates, state, gauge)
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatal(err)
	}
	actor := f.humanActor(domain.ResourceScope{Type: contract.ScopeTypeNode, ID: f.nodeID})
	actor.Role = domain.RoleOperator
	filter := app.MetricAggregateFilter{
		NodeID: f.nodeID, SeriesKey: series, Labels: map[string]string{"interface": "eth1"},
		WindowEndFrom: &start, WindowEndTo: &end,
	}
	page := app.PageRequest{Limit: 1, Order: "desc"}
	first, err := f.service.ListMetricAggregates(ctx, actor, filter, page)
	if err != nil || len(first.Items) != 1 || !first.Items[0].WindowEnd.Equal(end) ||
		first.Items[0].Labels["interface"] != "eth1" || !first.Page.HasMore || first.Page.NextCursor == "" {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	page.Cursor = first.Page.NextCursor
	path := f.store.Path()
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(filepath.Dir(path))
	store, err := sqlitestore.New(ctx, sqlitestore.Config{
		Path:             path,
		BackupDirectory:  filepath.Join(dir, "backups"),
		RestoreWorkspace: filepath.Join(dir, "restore"),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := store.Close(); err != nil {
			t.Error(err)
		}
	})
	service, err := controltelemetry.New(controltelemetry.Config{Repository: store.Telemetry(), Clock: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	revoked := actor
	revoked.Scopes = nil
	if _, err := service.ListMetricAggregates(ctx, revoked, filter, page); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("revoked continuation: %v", err)
	}
	last, err := service.ListMetricAggregates(ctx, actor, filter, page)
	if err != nil || len(last.Items) != 1 || !last.Items[0].WindowEnd.Equal(start) ||
		last.Items[0].Labels["interface"] != "eth1" || last.Items[0].Delta == nil || *last.Items[0].Delta != 50 ||
		last.Page.HasMore || last.Page.NextCursor != "" {
		t.Fatalf("restart continuation: %+v, %v", last, err)
	}

	point := app.MetricAggregateFilter{NodeID: f.nodeID, WindowEndFrom: &end, WindowEndTo: &end}
	all, err := service.ListMetricAggregates(ctx, actor, point, app.PageRequest{Limit: 999})
	if err != nil || len(all.Items) != 6 || all.Page.Limit != persistence.MaxPageLimit {
		t.Fatalf("point interval: %+v, %v", all, err)
	}
	seen := make(map[string]bool)
	for _, row := range all.Items {
		if !row.WindowEnd.Equal(end) {
			t.Fatalf("unexpected end: %s", row.WindowEnd)
		}
		switch row.Kind {
		case contract.MetricKindCounter:
			seen[row.Labels["interface"]] = true
		case contract.MetricKindState:
			seen[row.Labels["unit"]] = true
			if row.Transitions != 1 || row.StateValue != "active" || row.Labels["unit"] == "" {
				t.Fatalf("state: %+v", row)
			}
		case contract.MetricKindGauge:
			seen[row.Labels["mount"]] = true
			if row.Avg == nil || *row.Avg != 2 || row.Labels["mount"] == "" {
				t.Fatalf("gauge: %+v", row)
			}
		}
	}
	for _, dimension := range []string{"eth0", "eth1", "a.service", "b.service", "/a", "/b"} {
		if !seen[dimension] {
			t.Fatalf("missing dimension %q", dimension)
		}
	}
	empty := end.Add(-time.Minute)
	point.WindowEndFrom, point.WindowEndTo = &empty, &empty
	none, err := service.ListMetricAggregates(ctx, actor, point, app.PageRequest{})
	if err != nil || len(none.Items) != 0 || none.Page.HasMore || none.Page.NextCursor != "" {
		t.Fatalf("empty interval: %+v, %v", none, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := service.ListMetricAggregates(cancelled, actor, filter, page); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled range: %v", err)
	}

	zero, late := time.Time{}, end.Add(time.Nanosecond)
	for _, invalid := range []app.MetricAggregateFilter{
		{WindowEndFrom: &start}, {WindowEndTo: &end},
		{WindowEndFrom: &zero, WindowEndTo: &zero},
		{WindowEndFrom: &end, WindowEndTo: &start},
		{WindowEndFrom: &start, WindowEndTo: &late},
		{WindowEndFrom: &start, WindowEndTo: &end, WindowEnd: &end},
	} {
		invalid.NodeID = f.nodeID
		if _, err := service.ListMetricAggregates(ctx, actor, invalid, page); !errors.Is(err, controltelemetry.ErrInvalidReport) {
			t.Fatalf("invalid filter %+v: %v", invalid, err)
		}
		query := persistence.MetricAggregateFilter{
			NodeID: &f.nodeID, WindowEnd: invalid.WindowEnd,
			WindowEndFrom: invalid.WindowEndFrom, WindowEndTo: invalid.WindowEndTo,
		}
		if _, err := store.Telemetry().ListMetricAggregates(ctx, query, persistence.Page{}); !errors.Is(err, persistence.ErrInvalidRecord) {
			t.Fatalf("invalid storage filter %+v: %v", invalid, err)
		}
	}
}
