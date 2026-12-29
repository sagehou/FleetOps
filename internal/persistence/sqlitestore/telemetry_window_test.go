package sqlitestore_test

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

func TestMetricAggregateWindowPagination(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := openStore(t)
	if _, err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	const agentID = "84333333-3333-3333-3333-333333333333"
	nodeID := seedTelemetryAgent(t, store,
		"84111111-1111-1111-1111-111111111111",
		"84222222-2222-2222-2222-222222222222", agentID)
	end := timeAt(t)
	const series = "network\x1fbytes"
	window := func(label string, minutes int, delta float64) domain.MetricAggregate {
		row := labelledCounterAggregate(map[string]string{"interface": label}, end, delta, 1)
		row.SeriesKey = series
		row.WindowStart = end.Add(-time.Duration(minutes) * time.Minute)
		return row
	}
	repo := store.Telemetry()
	write := func(id string, rows ...domain.MetricAggregate) {
		t.Helper()
		result, err := repo.ApplyMetricBatch(ctx, domain.MetricBatch{
			BatchID:    id,
			NodeID:     nodeID,
			AgentID:    agentID,
			Tier:       contract.UploadTierNormal,
			Samples:    []domain.MetricSample{metricSample(id+"-sample", "system.network.received_bytes", 1, end)},
			Aggregates: rows,
		}, end)
		if err != nil || int(result.AcceptedAggregates) != len(rows) {
			t.Fatalf("store %s: accepted %d, error %v", id, result.AcceptedAggregates, err)
		}
	}
	// Deliberately use a different insertion order from the cursor order.
	write("b", window("eth0", 4, 4))
	write("a", window("eth0", 1, 3), window("eth1", 1, 5), window("eth0", 3, 1), window("eth0", 2, 2))
	filter := persistence.MetricAggregateFilter{
		NodeID: &nodeID, SeriesKey: series, WindowEnd: &end,
		Scoped: true, AllowedNodeIDs: []domain.NodeID{nodeID},
	}
	for _, descending := range []bool{false, true} {
		for _, size := range []int{1, 2} {
			page := persistence.Page{Limit: size, Descending: descending}
			for seen := 0; seen < 5; {
				result, err := repo.ListMetricAggregates(ctx, filter, page)
				if err != nil || len(result.Items) != min(size, 5-seen) {
					t.Fatalf("descending=%t size=%d seen=%d rows=%d err=%v", descending, size, seen, len(result.Items), err)
				}
				for _, item := range result.Items {
					want := seen + 1
					if descending {
						want = 5 - seen
					}
					if item.Delta == nil || *item.Delta != float64(want) || item.SeriesKey != series {
						t.Fatalf("descending=%t row %d: got %+v, want delta %d", descending, seen, item, want)
					}
					seen++
				}
				if result.HasMore != (seen < 5) || (result.NextCursor != "") != result.HasMore {
					t.Fatalf("invalid page boundary after row %d", seen)
				}
				page.Cursor = result.NextCursor
				if seen == size {
					revoked := filter
					revoked.AllowedNodeIDs = nil
					hidden, err := repo.ListMetricAggregates(ctx, revoked, page)
					if err != nil || len(hidden.Items) != 0 || hidden.HasMore || hidden.NextCursor != "" {
						t.Fatalf("continuation after scope removal: %+v, %v", hidden, err)
					}
				}
			}
		}
	}
	for _, raw := range []string{
		"series\x1f{}\x1f" + end.String() + "\x1fbatch",
		`["series","{}","bad","batch","bad"]`,
		`["series","{}","end","batch"]`,
		`null`,
	} {
		cursor := base64.RawURLEncoding.EncodeToString([]byte(raw))
		if _, err := repo.ListMetricAggregates(ctx, filter, persistence.Page{Cursor: cursor}); !errors.Is(err, persistence.ErrEmptyPage) {
			t.Fatalf("invalid cursor returned %v, want ErrEmptyPage", err)
		}
	}
}
