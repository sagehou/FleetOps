package telemetry_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

func nodeMetricsOperator(t *testing.T, f *fixture) app.Actor {
	t.Helper()
	actor := f.humanActor(domain.ResourceScope{Type: contract.ScopeTypeNode, ID: f.nodeID})
	actor.Role = domain.RoleOperator
	return actor
}

func TestListNodeMetricsPagesAndBindsCursor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	now := f.clock.now
	series := "system.network.received_bytes"
	firstEnd := now.Add(-10 * time.Minute)
	secondEnd := now.Add(-20 * time.Minute)
	batch := f.metricBatch("node-metrics-pages", metricSample("node-metrics-sample", now))
	batch.Aggregates = []domain.MetricAggregate{
		serviceLabelAggregate(series, contract.MetricKindCounter, contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, firstEnd),
		serviceLabelAggregate(series, contract.MetricKindCounter, contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth1"}, firstEnd),
		serviceLabelAggregate(series, contract.MetricKindCounter, contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, secondEnd),
		serviceLabelAggregate("disk.usage", contract.MetricKindGauge, contract.MetricUnitPercent, map[string]string{"mount": "/"}, firstEnd),
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatal(err)
	}
	actor := nodeMetricsOperator(t, f)
	from, to := secondEnd, firstEnd
	filter := app.MetricAggregateFilter{
		NodeID: f.nodeID, SeriesKey: series, Labels: map[string]string{"interface": "eth0"},
		WindowEndFrom: &from, WindowEndTo: &to,
	}
	page := app.PageRequest{Limit: 1, Order: "desc"}
	first, err := f.service.ListNodeMetrics(ctx, actor, filter, page)
	if err != nil || len(first.Items) != 1 || !first.Items[0].WindowEnd.Equal(firstEnd) ||
		!first.Page.HasMore || first.Page.NextCursor == "" || first.Page.Limit != 1 {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	cursor := first.Page.NextCursor
	if !strings.HasPrefix(cursor, "mc_") || strings.Contains(cursor, "eth0") || strings.Contains(cursor, "interface") ||
		strings.Contains(cursor, "batch") || strings.ContainsAny(cursor, "/+=") {
		t.Fatalf("public cursor %q is not opaque", cursor)
	}

	// Continuation with the same explicit query works, and omitted filters reuse the
	// bound first-page values.
	second, err := f.service.ListNodeMetrics(ctx, actor, filter, app.PageRequest{Cursor: cursor, Limit: 1, Order: "desc"})
	if err != nil || len(second.Items) != 1 || !second.Items[0].WindowEnd.Equal(secondEnd) ||
		second.Page.HasMore || second.Page.NextCursor != "" {
		t.Fatalf("second page: %+v, %v", second, err)
	}
	secondAgain, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID},
		app.PageRequest{Cursor: cursor})
	if err != nil || len(secondAgain.Items) != 1 || !secondAgain.Items[0].WindowEnd.Equal(secondEnd) {
		t.Fatalf("cursor-only continuation: %+v, %v", secondAgain, err)
	}

	// Every query field is bound to the handle; changing one returns the cursor refresh error.
	changedFrom, changedTo := firstEnd.Add(-time.Hour), firstEnd
	otherActor := actor
	otherActor.Principal.ID = "99999999-9999-9999-9999-999999999999"
	instanceActor := actor
	instanceActor.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeInstance}}
	for name, tc := range map[string]struct {
		actor  app.Actor
		filter app.MetricAggregateFilter
		page   app.PageRequest
	}{
		"series":       {actor, app.MetricAggregateFilter{NodeID: f.nodeID, SeriesKey: "other.series"}, app.PageRequest{Cursor: cursor}},
		"labels":       {actor, app.MetricAggregateFilter{NodeID: f.nodeID, Labels: map[string]string{"interface": "eth1"}}, app.PageRequest{Cursor: cursor}},
		"empty labels": {actor, app.MetricAggregateFilter{NodeID: f.nodeID, Labels: map[string]string{}}, app.PageRequest{Cursor: cursor}},
		"order":        {actor, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Cursor: cursor, Order: "asc"}},
		"from":         {actor, app.MetricAggregateFilter{NodeID: f.nodeID, WindowEndFrom: &changedFrom, WindowEndTo: &changedTo}, app.PageRequest{Cursor: cursor}},
		"node":         {instanceActor, app.MetricAggregateFilter{NodeID: domain.NodeID("99999999-9999-9999-9999-999999999999")}, app.PageRequest{Cursor: cursor}},
		"user":         {otherActor, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Cursor: cursor}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := f.service.ListNodeMetrics(ctx, tc.actor, tc.filter, tc.page)
			var validation *controltelemetry.ValidationError
			if !errors.Is(err, controltelemetry.ErrInvalidReport) || !errors.As(err, &validation) ||
				validation.Field != "cursor" {
				t.Fatalf("changed %s continuation error = %v, want cursor validation error", name, err)
			}
		})
	}

	// A revoked permission fails authorization rather than consuming the handle.
	revoked := actor
	revoked.Permissions = []domain.Permission{}
	if _, err := f.service.ListNodeMetrics(ctx, revoked, filter, app.PageRequest{Cursor: cursor}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("revoked continuation = %v, want ErrForbidden", err)
	}
	// Expiry invalidates the handle.
	f.clock.now = now.Add(6 * time.Minute)
	if _, err := f.service.ListNodeMetrics(ctx, actor, filter, app.PageRequest{Cursor: cursor}); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("expired continuation = %v, want cursor validation error", err)
	}
}

func TestListNodeMetricsWindowDefaultsAndBounds(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	now := f.clock.now
	series := "system.network.received_bytes"
	inside := now.Add(-30 * time.Minute)
	outside := now.Add(-2 * time.Hour)
	batch := f.metricBatch("node-metrics-window", metricSample("node-metrics-window-sample", now))
	batch.Aggregates = []domain.MetricAggregate{
		serviceLabelAggregate(series, contract.MetricKindCounter, contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, inside),
		serviceLabelAggregate(series, contract.MetricKindCounter, contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, outside),
		serviceLabelAggregate("systemd.unit.active_state", contract.MetricKindState, contract.MetricUnitCount, map[string]string{}, inside),
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatal(err)
	}
	actor := nodeMetricsOperator(t, f)
	all, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Limit: 10})
	if err != nil || len(all.Items) != 2 {
		t.Fatalf("default window: %+v, %v", all, err)
	}
	for _, item := range all.Items {
		if item.WindowEnd.Equal(outside) {
			t.Fatalf("default window included an old row: %+v", item)
		}
	}
	// One explicit endpoint fills the other by one hour.
	from := now.Add(-90 * time.Minute)
	onlyFrom, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID, WindowEndFrom: &from},
		app.PageRequest{Limit: 10})
	if err != nil || len(onlyFrom.Items) != 2 {
		t.Fatalf("from-only window: %+v, %v", onlyFrom, err)
	}
	to := now.Add(-2*time.Hour + time.Minute)
	onlyTo, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID, WindowEndTo: &to},
		app.PageRequest{Limit: 10})
	if err != nil || len(onlyTo.Items) != 1 || !onlyTo.Items[0].WindowEnd.Equal(outside) {
		t.Fatalf("to-only window: %+v, %v", onlyTo, err)
	}
	// Exact empty labels match only the unlabelled state row; nil labels match every dimension.
	unlabelled, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID, Labels: map[string]string{}},
		app.PageRequest{Limit: 10})
	if err != nil || len(unlabelled.Items) != 1 || len(unlabelled.Items[0].Labels) != 0 {
		t.Fatalf("empty-label exact read: %+v, %v", unlabelled, err)
	}
	// Window and limit bounds are rejected without touching data.
	tooWideFrom := now.Add(-26 * time.Hour)
	badTo := now.Add(-time.Hour)
	for name, tc := range map[string]struct {
		filter app.MetricAggregateFilter
		page   app.PageRequest
	}{
		"reversed": {app.MetricAggregateFilter{NodeID: f.nodeID, WindowEndFrom: &now, WindowEndTo: &inside}, app.PageRequest{}},
		"too wide": {app.MetricAggregateFilter{NodeID: f.nodeID, WindowEndFrom: &tooWideFrom, WindowEndTo: &badTo}, app.PageRequest{}},
		"limit":    {app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Limit: 201}},
		"order":    {app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Order: "sideways"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.service.ListNodeMetrics(ctx, actor, tc.filter, tc.page); !errors.Is(err, controltelemetry.ErrInvalidReport) {
				t.Fatalf("invalid %s = %v, want ErrInvalidReport", name, err)
			}
		})
	}
}

func TestListNodeMetricsRestartInvalidatesPublicCursor(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	now := f.clock.now
	series := "system.network.received_bytes"
	batch := f.metricBatch("node-metrics-restart", metricSample("node-metrics-restart-sample", now))
	for _, end := range []time.Time{now.Add(-time.Minute), now.Add(-2 * time.Minute)} {
		batch.Aggregates = append(batch.Aggregates, serviceLabelAggregate(series, contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, end))
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatal(err)
	}
	actor := nodeMetricsOperator(t, f)
	from, to := now.Add(-3*time.Minute), now
	first, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{
		NodeID: f.nodeID, WindowEndFrom: &from, WindowEndTo: &to,
	}, app.PageRequest{Limit: 1, Order: "desc"})
	if err != nil || !first.Page.HasMore || first.Page.NextCursor == "" {
		t.Fatalf("first page: %+v, %v", first, err)
	}
	// A new Service over the same database has a fresh ephemeral handle table.
	restarted, err := controltelemetry.New(controltelemetry.Config{Repository: f.store.Telemetry(), Clock: f.clock})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID},
		app.PageRequest{Cursor: first.Page.NextCursor}); !errors.Is(err, controltelemetry.ErrInvalidReport) {
		t.Fatalf("restart continuation = %v, want cursor validation error", err)
	}
}

func TestListNodeMetricsGroupScopeAndEmptyVisibility(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, nil)
	now := f.clock.now
	group, err := domain.NewNodeGroup("51515151-5151-5151-5151-515151515151", "metrics-group", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.NodeGroups().CreateNodeGroup(ctx, *group); err != nil {
		t.Fatal(err)
	}
	node, err := f.store.Nodes().GetNode(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	node.NodeGroupID = &group.ID
	if err := f.store.Nodes().UpdateNode(ctx, node); err != nil {
		t.Fatal(err)
	}
	batch := f.metricBatch("node-metrics-group", metricSample("node-metrics-group-sample", now))
	batch.Aggregates = []domain.MetricAggregate{
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, now.Add(-time.Minute)),
		serviceLabelAggregate("system.network.received_bytes", contract.MetricKindCounter,
			contract.MetricUnitBytesPerSecond, map[string]string{"interface": "eth0"}, now.Add(-2*time.Minute)),
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatal(err)
	}
	actor := f.humanActor(domain.ResourceScope{Type: contract.ScopeTypeNodeGroup, ID: group.ID})
	actor.Role = domain.RoleOperator
	allowed, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Limit: 1})
	if err != nil || len(allowed.Items) != 1 || !allowed.Page.HasMore || allowed.Page.NextCursor == "" {
		t.Fatalf("group-scoped first page: %+v, %v", allowed, err)
	}
	cursor := allowed.Page.NextCursor
	if _, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Cursor: cursor}); err != nil {
		t.Fatalf("group-scoped continuation: %v", err)
	}
	other := actor
	other.Scopes = []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: "61616161-6161-6161-6161-616161616161"}}
	if _, err := f.service.ListNodeMetrics(ctx, other, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Cursor: cursor}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("other-group continuation = %v, want ErrForbidden", err)
	}
	revoked := actor
	revoked.Scopes = nil
	if _, err := f.service.ListNodeMetrics(ctx, revoked, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Cursor: cursor}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("scope-revoked continuation = %v, want ErrForbidden", err)
	}
	// Moving the node out of the caller's group between pages also revokes continuation.
	otherGroup, err := domain.NewNodeGroup("61616161-6161-6161-6161-616161616161", "moved-group", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.NodeGroups().CreateNodeGroup(ctx, *otherGroup); err != nil {
		t.Fatal(err)
	}
	moved, err := f.store.Nodes().GetNode(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	moved.NodeGroupID = &otherGroup.ID
	if err := f.store.Nodes().UpdateNode(ctx, moved); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.ListNodeMetrics(ctx, actor, app.MetricAggregateFilter{NodeID: f.nodeID}, app.PageRequest{Cursor: cursor}); !errors.Is(err, controltelemetry.ErrForbidden) {
		t.Fatalf("moved-node continuation = %v, want ErrForbidden", err)
	}
}
