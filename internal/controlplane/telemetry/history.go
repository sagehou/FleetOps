package telemetry

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// HistorySource reads a bounded set of retained observations, newest first.
type HistorySource interface {
	RecentMetricSamples(context.Context, persistence.MetricHistoryFilter) ([]domain.MetricSample, error)
}

// History reads raw samples independently of the human-only rollup query.
type History struct {
	Source HistorySource
}

// HistoryQuery selects a closed interval on one node.
type HistoryQuery struct {
	NodeID     domain.NodeID
	From, To   time.Time
	Categories []domain.MetricCategory
	Limit      int
}

// Read returns chronological observations and signals any omitted points.
func (h History) Read(ctx context.Context, actor app.Actor, q HistoryQuery) ([]domain.MetricSample, bool, error) {
	scope := actor.NodeScope()
	if actor.Principal.ID == "" || !actor.Can(domain.PermissionNodesMetricsRead) || scope.Empty() ||
		(actor.Principal.IsAgent() && (actor.OwningUserID == nil || *actor.OwningUserID == "")) {
		return nil, false, ErrForbidden
	}
	if q.NodeID == "" || q.From.IsZero() || q.To.Before(q.From) || q.To.Sub(q.From) > 24*time.Hour ||
		q.Limit < 1 || q.Limit > 500 || len(q.Categories) > len(contract.MetricCategoryValues) {
		return nil, false, ErrInvalidReport
	}
	var categories []domain.MetricCategory
	for _, category := range q.Categories {
		if !slices.Contains(contract.MetricCategoryValues, category) {
			return nil, false, ErrInvalidReport
		}
		if !slices.Contains(categories, category) {
			categories = append(categories, category)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := h.Source.RecentMetricSamples(ctx, persistence.MetricHistoryFilter{
		NodeID: q.NodeID, Scope: scope, From: q.From.UTC(), To: q.To.UTC(), Categories: categories,
	})
	if errors.Is(err, persistence.ErrNotFound) {
		return nil, false, ErrForbidden
	}
	if err != nil {
		return nil, false, err
	}
	if len(rows) <= q.Limit {
		slices.Reverse(rows)
		return rows, false, nil
	}
	// Select actual observations at evenly spaced ranks. Never average
	// unrelated series, label sets, counters or state transitions together.
	n := min(len(rows), persistence.MetricHistoryBudget)
	points := make([]domain.MetricSample, q.Limit)
	for i := range points {
		points[q.Limit-1-i] = rows[i*(n-1)/max(q.Limit-1, 1)]
	}
	return points, true, nil
}

// MetricGroupAllows checks current direct group membership without exposing
// the group or requiring nodes.read. History.Read checks again at read time.
func (s *Service) MetricGroupAllows(ctx context.Context, actor app.Actor, id domain.NodeID) (bool, error) {
	scope := actor.NodeScope()
	if id == "" || actor.Principal.ID == "" || len(scope.GroupIDs) == 0 ||
		!actor.Can(domain.PermissionNodesMetricsRead) ||
		(actor.Principal.IsAgent() && (actor.OwningUserID == nil || *actor.OwningUserID == "")) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	group, err := s.repository.NodeGroupID(ctx, id)
	if errors.Is(err, persistence.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return group != "" && slices.Contains(scope.GroupIDs, group), nil
}
