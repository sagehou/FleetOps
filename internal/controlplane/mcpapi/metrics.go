package mcpapi

import (
	"context"
	"errors"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/redaction"
)

// MetricReader maps authorized history to the existing MCP metric tool.
type MetricReader struct {
	History telemetry.History
}

// ReadNodeMetrics projects retained samples for one authorized MCP call.
func (r MetricReader) ReadNodeMetrics(ctx context.Context, actor app.Actor, q mcp.MetricQuery) (mcp.NodeMetrics, error) {
	if !actor.Can(domain.PermissionMCPRead) {
		return mcp.NodeMetrics{}, app.NewAuthError(app.AuthCodePermissionDenied, "metric read denied")
	}
	rows, truncated, err := r.History.Read(ctx, actor, telemetry.HistoryQuery{
		NodeID: q.NodeID, From: q.From, To: q.To, Categories: q.Categories, Limit: q.Limit,
	})
	switch {
	case errors.Is(err, telemetry.ErrForbidden):
		return mcp.NodeMetrics{}, app.NewAuthError(app.AuthCodePermissionDenied, "metric read denied")
	case errors.Is(err, telemetry.ErrInvalidReport):
		return mcp.NodeMetrics{}, app.NewAuthError(app.AuthCodeValidationFailed, "invalid metric query")
	case err != nil:
		return mcp.NodeMetrics{}, app.NewAuthError(app.AuthCodeDependencyUnavailable, "metric history unavailable")
	}
	out := mcp.NodeMetrics{
		NodeID: q.NodeID, From: q.From.UTC(), To: q.To.UTC(), Truncated: truncated,
		Points: make([]mcp.MetricPoint, 0, len(rows)), Untrusted: true,
	}
	// Distinguish dimensions within this response without exposing raw label
	// names, values, sample IDs or Agent IDs.
	dimensions := make(map[string]int)
	scrubber := redaction.NewCollector(contract.RedactionProfileStrict, nil)
	for _, row := range rows {
		key := domain.MetricDimensionKey(row.SeriesKey, row.Labels)
		if dimensions[key] == 0 {
			dimensions[key] = len(dimensions) + 1
		}
		series, _ := scrubber.Scrub(row.SeriesKey)
		point := mcp.MetricPoint{
			SeriesKey: series, Kind: string(row.Kind), Unit: string(row.Unit),
			Value: row.Value, SampledAt: row.SampledAt, Dimension: dimensions[key],
		}
		if row.Kind == contract.MetricKindState {
			state, _ := scrubber.Scrub(row.StateValue)
			point.StateValue = &state
		}
		out.Points = append(out.Points, point)
	}
	return out, nil
}
