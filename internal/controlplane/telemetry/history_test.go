package telemetry_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestMetricHistoryScopeAndWindow(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	h := telemetry.History{Source: f.store}
	actor := f.humanActor(domain.InstanceScope())
	actor.Role = domain.RoleOperator
	end := instant()
	begin := end.Add(-time.Hour)
	first := metricSample("first", begin)
	a := metricSample("a", end)
	a.Labels = map[string]string{"interface": "eth0"}
	b := metricSample("b", end)
	b.Labels = map[string]string{"interface": "eth1"}
	b.Value = 2
	state := metricSample("state", begin.Add(time.Minute))
	state.Kind, state.SeriesKey, state.StateValue = contract.MetricKindState, "service.state", "active"
	state.Category = contract.MetricCategorySystemd
	batch := f.metricBatch("history", b, state, first, a, metricSample("old", begin.Add(-time.Second)))
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), batch); err != nil {
		t.Fatal(err)
	}
	q := telemetry.HistoryQuery{NodeID: f.nodeID, From: begin, To: end, Limit: 500}
	rows, cut, err := h.Read(ctx, actor, q)
	if err != nil || cut || len(rows) != 4 || rows[0].SampleID != "first" || rows[1].StateValue != "active" ||
		rows[2].Labels["interface"] != "eth0" || rows[3].Value != 2 {
		t.Fatalf("ordered history: %d points truncated=%t err=%v", len(rows), cut, err)
	}
	filtered := q
	filtered.Categories = []domain.MetricCategory{contract.MetricCategoryBasic, contract.MetricCategoryBasic}
	filtered.Limit = 2
	rows, cut, err = h.Read(ctx, actor, filtered)
	if err != nil || !cut || len(rows) != 2 || rows[0].SampleID != "first" || rows[1].SampleID != "b" {
		t.Fatalf("downsample: %v truncated=%t err=%v", rows, cut, err)
	}
	filtered.Limit = 1
	filtered.From = end
	rows, cut, err = h.Read(ctx, actor, filtered)
	if err != nil || !cut || len(rows) != 1 || rows[0].SampleID != "b" {
		t.Fatalf("newest point: %v truncated=%t err=%v", rows, cut, err)
	}
	filtered.Categories = []domain.MetricCategory{contract.MetricCategoryCPU}
	rows, cut, err = h.Read(ctx, actor, filtered)
	if err != nil || cut || len(rows) != 0 {
		t.Fatal("unmatched category must yield an empty window")
	}
	for _, change := range []func(*telemetry.HistoryQuery){
		func(v *telemetry.HistoryQuery) { v.Limit = 0 },
		func(v *telemetry.HistoryQuery) { v.Limit = 501 },
		func(v *telemetry.HistoryQuery) { v.Categories = []domain.MetricCategory{"unknown"} },
		func(v *telemetry.HistoryQuery) { v.From = end.Add(time.Second) },
		func(v *telemetry.HistoryQuery) { v.From = end.Add(-24*time.Hour - time.Second) },
	} {
		invalid := q
		change(&invalid)
		if _, _, err := h.Read(ctx, actor, invalid); !errors.Is(err, telemetry.ErrInvalidReport) {
			t.Fatalf("invalid history query: %v", err)
		}
	}
	other, err := domain.NewResourceScope(contract.ScopeTypeNode, "99999999-9999-9999-9999-999999999999")
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*app.Actor){
		func(a *app.Actor) { a.Permissions = []domain.Permission{} },
		func(a *app.Actor) { a.Scopes = nil },
		func(a *app.Actor) { a.Scopes = []domain.ResourceScope{other} },
		func(a *app.Actor) { a.Principal.Kind = contract.PrincipalKindService },
		func(a *app.Actor) {
			a.Principal.Kind = contract.PrincipalKindAgent
			a.Permissions = []domain.Permission{domain.PermissionNodesMetricsRead}
		},
	} {
		denied := actor
		change(&denied)
		if _, _, err := h.Read(ctx, denied, q); !errors.Is(err, telemetry.ErrForbidden) {
			t.Fatalf("unauthorized history query: %v", err)
		}
	}
	missing := q
	missing.NodeID = "nonexistent"
	if _, _, err := h.Read(ctx, actor, missing); !errors.Is(err, telemetry.ErrForbidden) {
		t.Fatalf("missing node exposed: %v", err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := h.Read(cancelled, actor, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled query: %v", err)
	}
	if _, err := f.store.Telemetry().DeleteMetricSamplesBefore(ctx, end.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if rows, cut, err := h.Read(ctx, actor, q); err != nil || cut || len(rows) != 0 {
		t.Fatalf("retained stale history: points=%d err=%v", len(rows), err)
	}
}

func TestMetricHistoryBudget(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	actor := f.humanActor(domain.InstanceScope())
	actor.Role = domain.RoleOperator
	samples := make([]domain.MetricSample, persistence.MetricHistoryBudget+1)
	for i := range samples {
		samples[i] = metricSample(fmt.Sprintf("sample-%04d", i), instant())
	}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), f.metricBatch("budget", samples...)); err != nil {
		t.Fatal(err)
	}
	h := telemetry.History{Source: f.store}
	rows, cut, err := h.Read(ctx, actor, telemetry.HistoryQuery{
		NodeID: f.nodeID, From: instant().Add(-24 * time.Hour), To: instant(), Limit: 500,
	})
	if err != nil || !cut || len(rows) != 500 || rows[0].SampleID != "sample-0001" || rows[499].SampleID != "sample-2000" {
		t.Fatalf("history bound: %d samples truncated=%t err=%v", len(rows), cut, err)
	}
}

func TestMetricHistoryGroupChange(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, nil)
	group, err := domain.NewNodeGroup("94444444-4444-4444-8444-444444444444", "history", instant())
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
	scope, err := domain.NewResourceScope(contract.ScopeTypeNodeGroup, group.ID)
	if err != nil {
		t.Fatal(err)
	}
	actor := f.humanActor(scope)
	actor.Role = domain.RoleOperator
	h := telemetry.History{Source: f.store}
	q := telemetry.HistoryQuery{NodeID: f.nodeID, From: instant(), To: instant(), Limit: 1}
	if _, err := f.service.SubmitMetricBatch(ctx, f.agentActor(), f.metricBatch("group", metricSample("sample", instant()))); err != nil {
		t.Fatal(err)
	}
	if rows, _, err := h.Read(ctx, actor, q); err != nil || len(rows) != 1 {
		t.Fatalf("group read: %d rows err=%v", len(rows), err)
	}
	node.NodeGroupID = nil
	if err := f.store.Nodes().UpdateNode(ctx, node); err != nil {
		t.Fatal(err)
	}
	if rows, _, err := h.Read(ctx, actor, q); !errors.Is(err, telemetry.ErrForbidden) || len(rows) != 0 {
		t.Fatalf("group removal: %d rows err=%v", len(rows), err)
	}
}
