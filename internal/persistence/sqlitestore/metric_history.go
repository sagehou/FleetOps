package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// RecentMetricSamples reads newest first. One extra row detects truncation.
// Node membership and samples come from the same read-only snapshot.
func (s *Store) RecentMetricSamples(ctx context.Context, f persistence.MetricHistoryFilter) ([]domain.MetricSample, error) {
	if f.NodeID == "" || f.Scope.Empty() {
		return nil, persistence.ErrNotFound
	}
	if f.From.IsZero() || f.To.Before(f.From) || f.To.Sub(f.From) > 24*time.Hour ||
		len(f.Categories) > len(contract.MetricCategoryValues) {
		return nil, persistence.ErrInvalidRecord
	}
	tx, err := s.db.Reader().BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var group *domain.NodeGroupID
	err = tx.QueryRowContext(ctx, "SELECT node_group_id FROM nodes WHERE id = ?", f.NodeID).Scan(&group)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && !f.Scope.AllowsNode(f.NodeID, group)) {
		return nil, persistence.ErrNotFound
	}
	if err != nil {
		return nil, err
	}

	query := `SELECT sample_id, series_key, kind, category, unit, value, state_value, labels, sampled_at
		FROM metric_samples WHERE node_id = ? AND sampled_at >= ? AND sampled_at <= ?`
	args := []any{f.NodeID, formatTime(f.From), formatTime(f.To)}
	if len(f.Categories) > 0 {
		query += " AND category IN (?" + strings.Repeat(",?", len(f.Categories)-1) + ")"
		for _, category := range f.Categories {
			args = append(args, category)
		}
	}
	// Both primary key columns are required for ties across Agent replacement.
	query += " ORDER BY sampled_at DESC, agent_id DESC, sample_id DESC LIMIT ?"
	args = append(args, persistence.MetricHistoryBudget+1)
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var samples []domain.MetricSample
	for rows.Next() {
		var sample domain.MetricSample
		var labels, sampledAt string
		var value sql.NullFloat64
		if err := rows.Scan(&sample.SampleID, &sample.SeriesKey, &sample.Kind, &sample.Category,
			&sample.Unit, &value, &sample.StateValue, &labels, &sampledAt); err != nil {
			return nil, err
		}
		sample.SampledAt, err = parseTime(sampledAt)
		if err != nil || unmarshalJSON(labels, &sample.Labels) != nil || sample.Validate() != nil {
			return nil, persistence.ErrCorrupt
		}
		if sample.Kind != contract.MetricKindState {
			if !value.Valid {
				return nil, persistence.ErrCorrupt
			}
			sample.Value = value.Float64
			sample.StateValue = ""
		}
		samples = append(samples, sample)
	}
	return samples, rows.Err()
}
