package sqlitestore_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
	"github.com/sagehou/FleetOps/internal/persistence/migrate"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

func labelledCounterAggregate(labels map[string]string, windowEnd time.Time, delta, rate float64) domain.MetricAggregate {
	return domain.MetricAggregate{
		SeriesKey:     "system.network.received_bytes",
		Kind:          contract.MetricKindCounter,
		Unit:          contract.MetricUnitBytesPerSecond,
		Labels:        labels,
		WindowStart:   windowEnd.Add(-time.Minute),
		WindowEnd:     windowEnd,
		SampleCount:   2,
		Delta:         &delta,
		RatePerSecond: &rate,
	}
}

// TestMetricAggregatesWithLabelsPersistAndReadByDimension proves labels are part of the
// aggregate primary key, survive the JSON column round trip, filter the read path by
// (node, series_key, labels, window_end), and page deterministically in both directions.
func TestMetricAggregatesWithLabelsPersistAndReadByDimension(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"84111111-1111-1111-1111-111111111111",
		"84222222-2222-2222-2222-222222222222",
		"84333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("84333333-3333-3333-3333-333333333333")
	now := timeAt(t)
	earlier := now.Add(-time.Minute)
	stateValue := "active"
	stateTransitions := int64(0)
	batch := domain.MetricBatch{
		BatchID: "batch-labels-read",
		NodeID:  nodeID,
		AgentID: agentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{
			metricSample("label-read-sample", "system.network.received_bytes", 1, now),
		},
		Aggregates: []domain.MetricAggregate{
			labelledCounterAggregate(map[string]string{"interface": "eth0"}, now, 10, 0.2),
			labelledCounterAggregate(map[string]string{"interface": "eth1"}, now, 20, 0.4),
			labelledCounterAggregate(map[string]string{"interface": "eth1"}, earlier, 5, 0.1),
			labelledCounterAggregate(nil, now, 30, 0.6),
			{
				SeriesKey:   "systemd.unit.active_state",
				Kind:        contract.MetricKindState,
				Unit:        contract.MetricUnitCount,
				Labels:      map[string]string{"unit": "nginx.service"},
				WindowStart: now.Add(-time.Minute),
				WindowEnd:   now,
				SampleCount: 1,
				StateValue:  stateValue,
				Transitions: stateTransitions,
			},
		},
	}
	result, err := store.Telemetry().ApplyMetricBatch(ctx, batch, now)
	if err != nil {
		t.Fatalf("apply labelled batch: %v", err)
	}
	if result.AcceptedAggregates != 5 {
		t.Fatalf("accepted aggregates = %d, want 5 dimensions", result.AcceptedAggregates)
	}
	replay, err := store.Telemetry().ApplyMetricBatch(ctx, batch, now.Add(time.Second))
	if err != nil {
		t.Fatalf("replay labelled batch: %v", err)
	}
	if !replay.Duplicate {
		t.Fatalf("replay = %+v, want duplicate", replay)
	}
	var total int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM metric_aggregates`).Scan(&total); err != nil {
		t.Fatalf("count aggregates: %v", err)
	}
	if total != 5 {
		t.Fatalf("stored aggregates after replay = %d, want 5", total)
	}

	exact, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.network.received_bytes",
		Labels:    map[string]string{"interface": "eth1"},
		WindowEnd: &now,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read exact dimension: %v", err)
	}
	if len(exact.Items) != 1 {
		t.Fatalf("exact dimension items = %d, want 1", len(exact.Items))
	}
	item := exact.Items[0]
	if item.Labels["interface"] != "eth1" || item.Delta == nil || *item.Delta != 20 ||
		item.RatePerSecond == nil || *item.RatePerSecond != 0.4 || !item.WindowEnd.Equal(now) {
		t.Fatalf("exact item = %+v, want eth1 delta=20 rate=0.4 window_end=%s", item, now)
	}

	unlabelled, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.network.received_bytes",
		Labels:    map[string]string{},
		WindowEnd: &now,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read unlabelled dimension: %v", err)
	}
	if len(unlabelled.Items) != 1 || len(unlabelled.Items[0].Labels) != 0 || *unlabelled.Items[0].Delta != 30 {
		t.Fatalf("unlabelled read = %+v, want the empty-label row with delta=30", unlabelled.Items)
	}

	all, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.network.received_bytes",
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read all dimensions: %v", err)
	}
	if len(all.Items) != 4 {
		t.Fatalf("all dimension items = %d, want 4", len(all.Items))
	}

	// The exact dimension lookup must use the new dimension index, and the batch replay /
	// conflict target must match the primary-key autoindex rather than scanning the table.
	assertMetricAggregatePlanUses(t, store,
		"SELECT batch_id FROM metric_aggregates WHERE node_id = ? AND series_key = ? AND labels = ? AND window_end = ? ORDER BY series_key, labels, window_end, batch_id LIMIT ?",
		[]any{nodeID, "system.network.received_bytes", `{"interface":"eth1"}`,
			now.Format("2006-01-02T15:04:05.000000000Z07:00"), 10},
		"metric_aggregates_dimension_idx")
	assertMetricAggregatePlanUses(t, store,
		"SELECT batch_id FROM metric_aggregates WHERE batch_id = ? AND series_key = ? AND labels = ? AND window_start = ? AND window_end = ?",
		[]any{"batch-labels-read", "system.network.received_bytes", `{"interface":"eth1"}`,
			earlier.Format("2006-01-02T15:04:05.000000000Z07:00"),
			now.Format("2006-01-02T15:04:05.000000000Z07:00")},
		"sqlite_autoindex_metric_aggregates")

	pageOne, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.network.received_bytes",
		Labels:    map[string]string{"interface": "eth1"},
	}, persistence.Page{Limit: 1})
	if err != nil {
		t.Fatalf("first page: %v", err)
	}
	if len(pageOne.Items) != 1 || !pageOne.HasMore || pageOne.NextCursor == "" ||
		!pageOne.Items[0].WindowEnd.Equal(earlier) {
		t.Fatalf("first page = %+v, want the earlier eth1 window with a cursor", pageOne)
	}
	pageTwo, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.network.received_bytes",
		Labels:    map[string]string{"interface": "eth1"},
	}, persistence.Page{Limit: 1, Cursor: pageOne.NextCursor})
	if err != nil {
		t.Fatalf("second page: %v", err)
	}
	if len(pageTwo.Items) != 1 || pageTwo.HasMore || !pageTwo.Items[0].WindowEnd.Equal(now) {
		t.Fatalf("second page = %+v, want the newer eth1 window and no more pages", pageTwo)
	}

	otherNode := domain.NodeID("99999999-9999-9999-9999-999999999999")
	wrongNode, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID: &otherNode,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read other node: %v", err)
	}
	if len(wrongNode.Items) != 0 {
		t.Fatalf("other node read returned %d rows", len(wrongNode.Items))
	}
	scopedEmpty, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID: &nodeID,
		Scoped: true,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read with empty scope: %v", err)
	}
	if len(scopedEmpty.Items) != 0 {
		t.Fatalf("empty scoped read returned %d rows, want fail-closed", len(scopedEmpty.Items))
	}
}

// assertMetricAggregatePlanUses checks the SQLite planner picks the named index and never
// falls back to a full table scan for the aggregate read/lookup predicates.
func assertMetricAggregatePlanUses(t *testing.T, store *sqlitestore.Store, query string, args []any, index string) {
	t.Helper()
	rows, err := store.Database().Reader().QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("explain query plan: %v", err)
	}
	defer func() { _ = rows.Close() }()
	foundIndex := false
	for rows.Next() {
		var id, parent, notUsed int
		var detail string
		if err := rows.Scan(&id, &parent, &notUsed, &detail); err != nil {
			t.Fatalf("scan query plan: %v", err)
		}
		if strings.Contains(detail, "SCAN metric_aggregates") {
			t.Fatalf("query plan scans metric_aggregates: %s", detail)
		}
		if strings.Contains(detail, index) {
			foundIndex = true
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate query plan: %v", err)
	}
	if !foundIndex {
		t.Fatalf("query plan did not use %s", index)
	}
}

// TestMetricAggregatesMigrationPreservesUnlabelledRows proves migration 0036 rebuilds the
// aggregate table without losing pre-#84 rows: the old row gains labels = {}, stays readable
// through the exact empty-label filter, and a new labelled row with the same series and window
// can coexist because the primary key now includes labels.
func TestMetricAggregatesMigrationPreservesUnlabelledRows(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	full, err := sqlitestore.Migrations()
	if err != nil {
		t.Fatalf("load migrations: %v", err)
	}
	preFiles := fstest.MapFS{}
	for _, migration := range full.Migrations() {
		if migration.Version > 35 {
			continue
		}
		preFiles[fmt.Sprintf("pre/%04d_pre.sql", migration.Version)] = &fstest.MapFile{
			Data: []byte(migration.Statements),
		}
	}
	preSet, err := migrate.Load(preFiles, "pre")
	if err != nil {
		t.Fatalf("build pre-0036 set: %v", err)
	}

	store := openEmptyStore(t)
	if _, err := preSet.Apply(ctx, store.Database().Writer(), migrate.Options{}); err != nil {
		t.Fatalf("apply pre-0036 set: %v", err)
	}
	nodeID := seedTelemetryAgent(t, store,
		"85111111-1111-1111-1111-111111111111",
		"85222222-2222-2222-2222-222222222222",
		"85333333-3333-3333-3333-333333333333")
	agentID := domain.AgentIdentityID("85333333-3333-3333-3333-333333333333")
	now := timeAt(t)
	stamp := now.Format("2006-01-02T15:04:05.000000000Z07:00")
	windowStart := now.Add(-time.Minute).Format("2006-01-02T15:04:05.000000000Z07:00")
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO metric_batches (batch_id, node_id, agent_id, tier, config_revision, sample_count, received_at)
VALUES (?, ?, ?, 'normal', 0, 1, ?)`,
		"batch-pre-0036", nodeID, agentID, stamp); err != nil {
		t.Fatalf("seed pre-0036 metric batch: %v", err)
	}
	if _, err := store.Database().Writer().ExecContext(ctx, `
INSERT INTO metric_aggregates (
	batch_id, node_id, agent_id, series_key, kind, unit, window_start, window_end,
	sample_count, min, max, avg, last, received_at
) VALUES (?, ?, ?, ?, 'gauge', 'percent', ?, ?, 3, 1.0, 3.0, 2.0, 3.0, ?)`,
		"batch-pre-0036", nodeID, agentID, "system.cpu.usage_percent", windowStart, stamp, stamp); err != nil {
		t.Fatalf("seed pre-0036 aggregate: %v", err)
	}

	result, err := store.Migrate(ctx)
	if err != nil {
		t.Fatalf("upgrade through 0036: %v", err)
	}
	applied := false
	for _, version := range result.Applied {
		if version == 36 {
			applied = true
		}
	}
	if !applied {
		t.Fatalf("applied = %v, want 0036", result.Applied)
	}

	oldRows, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.cpu.usage_percent",
		Labels:    map[string]string{},
		WindowEnd: &now,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read pre-0036 row after upgrade: %v", err)
	}
	if len(oldRows.Items) != 1 {
		t.Fatalf("pre-0036 rows after upgrade = %d, want 1", len(oldRows.Items))
	}
	oldItem := oldRows.Items[0]
	if len(oldItem.Labels) != 0 || oldItem.Last == nil || *oldItem.Last != 3 ||
		oldItem.SampleCount != 3 {
		t.Fatalf("pre-0036 row = %+v, want empty labels and preserved gauge rollup", oldItem)
	}

	delta, rate := 50.0, 0.5
	after := domain.MetricBatch{
		BatchID: "batch-after-0036",
		NodeID:  nodeID,
		AgentID: agentID,
		Tier:    contract.UploadTierNormal,
		Samples: []domain.MetricSample{
			metricSample("post-0036-sample", "system.cpu.usage_percent", 3, now),
		},
		Aggregates: []domain.MetricAggregate{
			{
				SeriesKey:     "system.cpu.usage_percent",
				Kind:          contract.MetricKindCounter,
				Unit:          contract.MetricUnitBytesPerSecond,
				Labels:        map[string]string{"mount": "/"},
				WindowStart:   now.Add(-time.Minute),
				WindowEnd:     now,
				SampleCount:   2,
				Delta:         &delta,
				RatePerSecond: &rate,
			},
		},
	}
	if _, err := store.Telemetry().ApplyMetricBatch(ctx, after, now.Add(time.Second)); err != nil {
		t.Fatalf("apply post-0036 labelled aggregate: %v", err)
	}
	labelledRows, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.cpu.usage_percent",
		Labels:    map[string]string{"mount": "/"},
		WindowEnd: &now,
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read labelled row after migration: %v", err)
	}
	if len(labelledRows.Items) != 1 || labelledRows.Items[0].Labels["mount"] != "/" {
		t.Fatalf("labelled rows after migration = %+v, want mount=/", labelledRows.Items)
	}
	bothRows, err := store.Telemetry().ListMetricAggregates(ctx, persistence.MetricAggregateFilter{
		NodeID:    &nodeID,
		SeriesKey: "system.cpu.usage_percent",
	}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("read both dimensions after migration: %v", err)
	}
	if len(bothRows.Items) != 2 {
		t.Fatalf("rows for same series/window after migration = %d, want old and labelled rows", len(bothRows.Items))
	}

	var indexColumns int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_index_info('metric_aggregates_dimension_idx')`).Scan(&indexColumns); err != nil {
		t.Fatalf("read dimension index columns: %v", err)
	}
	if indexColumns != 4 {
		t.Fatalf("metric_aggregates_dimension_idx columns = %d, want 4 (node_id, series_key, labels, window_end)", indexColumns)
	}
	var statRows int
	if err := store.Database().Reader().QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sqlite_stat1 WHERE tbl = 'metric_aggregates'`).Scan(&statRows); err != nil {
		t.Fatalf("read metric aggregate planner statistics: %v", err)
	}
	if statRows == 0 {
		t.Fatal("migration 0036 rebuilt metric_aggregates without refreshing sqlite_stat1")
	}
}
