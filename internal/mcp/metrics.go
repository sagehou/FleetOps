package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Node metric reads.
//
// The REST contract for v1 publishes metric *ingestion* (`/api/v1/agent/metrics/batches`)
// and no metric *query* operation, and `app.TelemetryService` exposes no read method for
// history. `fleetops_get_node_metrics` is nevertheless one of the three tools Issue #14
// requires, so this package declares the read port it needs and leaves the wiring to the
// Issue that owns the data:
//
//   - #10 persists metric batches and the current state/history, and owns the query surface.
//   - #35 owns cache/prefer-live/require-live freshness, timeout budgets and the
//     permission-filtered completion/catalogue behaviour built on top of it.
//
// Until one of them is merged, `Metrics` is nil and the tool returns a stable
// `dependency_unavailable` result. This is deliberate: inventing a storage interface, a
// query shape or a second metric schema here would fork the contract #3 froze.

// MetricPoint is one downsampled metric observation.
//
// `Value` is numeric only. A state metric is expressed through `StateValue` so a caller
// never has to interpret an enum value as a number.
type MetricPoint struct {
	SeriesKey  string    `json:"series_key"`
	Kind       string    `json:"kind"`
	Unit       string    `json:"unit"`
	Value      float64   `json:"value"`
	StateValue *string   `json:"state_value,omitempty"`
	SampledAt  time.Time `json:"sampled_at"`
}

// NodeMetrics is one node's metric history over a closed time window.
type NodeMetrics struct {
	NodeID domain.NodeID `json:"node_id"`
	From   time.Time     `json:"from"`
	To     time.Time     `json:"to"`
	Points []MetricPoint `json:"points"`
	// Truncated reports that the window held more points than the returned limit, so a
	// caller can narrow the range instead of assuming it saw everything.
	Truncated bool `json:"truncated"`
}

// MetricQuery is a validated metric read request.
type MetricQuery struct {
	NodeID domain.NodeID
	// Categories restricts the read to declared metric categories.
	Categories []contract.MetricCategory
	From       time.Time
	To         time.Time
	Limit      int
}

// NodeMetricsReader reads bounded metric history for one node.
//
// Implementations must enforce the same resource-scope authorization the rest of the
// application does: this package authorizes the request, but the reader owns the data and
// therefore the last word on whether the window is visible.
type NodeMetricsReader interface {
	ReadNodeMetrics(ctx context.Context, actor app.Actor, query MetricQuery) (NodeMetrics, error)
}

// defaultMetricWindow is the history returned when the caller gives no time range.
//
// One hour matches the documented normal upload cadence of 15 minutes without turning a
// single tool call into an unbounded scan.
const defaultMetricWindow = time.Hour

// maxMetricWindow bounds how far back one call may read.
//
// The bound exists because a metric query is a scan: an unbounded range would let one
// authorized caller turn a read-only surface into a load generator.
const maxMetricWindow = 24 * time.Hour

// maxMetricPoints bounds how many points one call returns.
const maxMetricPoints = 500

// allowedMetricCategories is the filter vocabulary of the metric tool.
var allowedMetricCategories = contract.MetricCategoryValues

// parseMetricQuery validates the metric tool arguments against `now`.
//
// The window is validated rather than silently corrected: a caller that asks for a range in
// the future or a reversed range has a bug, and answering it with a default window would
// hide that bug behind plausible data.
func parseMetricQuery(arguments map[string]any, now time.Time) (MetricQuery, error) {
	query := MetricQuery{From: now.Add(-defaultMetricWindow), To: now.UTC(), Limit: maxMetricPoints}
	if raw, ok := arguments["from"]; ok && raw != nil {
		text, err := stringValue("from", raw)
		if err != nil {
			return MetricQuery{}, err
		}
		parsed, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return MetricQuery{}, errors.New("from must be an RFC 3339 UTC instant")
		}
		query.From = parsed.UTC()
	}
	if raw, ok := arguments["to"]; ok && raw != nil {
		text, err := stringValue("to", raw)
		if err != nil {
			return MetricQuery{}, err
		}
		parsed, err := time.Parse(time.RFC3339, text)
		if err != nil {
			return MetricQuery{}, errors.New("to must be an RFC 3339 UTC instant")
		}
		query.To = parsed.UTC()
	}
	if query.From.After(query.To) {
		return MetricQuery{}, errors.New("from must not be after to")
	}
	if query.To.Sub(query.From) > maxMetricWindow {
		return MetricQuery{}, errors.New("the requested time range is longer than the 24h limit")
	}
	if raw, ok := arguments["limit"]; ok && raw != nil {
		limit, err := numberValue("limit", raw)
		if err != nil {
			return MetricQuery{}, err
		}
		if limit <= 0 || limit > maxMetricPoints {
			return MetricQuery{}, errors.New("limit must be between 1 and 500")
		}
		query.Limit = limit
	}
	if raw, ok := arguments["categories"]; ok && raw != nil {
		values, ok := raw.([]any)
		if !ok {
			return MetricQuery{}, errors.New("categories must be an array of declared metric categories")
		}
		if len(values) > len(allowedMetricCategories) {
			return MetricQuery{}, errors.New("categories carries more values than the contract declares")
		}
		categories := make([]contract.MetricCategory, 0, len(values))
		for _, value := range values {
			text, err := stringValue("categories", value)
			if err != nil {
				return MetricQuery{}, err
			}
			category, err := contract.ParseMetricCategory(text)
			if err != nil {
				return MetricQuery{}, errors.New("categories contains an undeclared metric category: " + text)
			}
			categories = append(categories, category)
		}
		query.Categories = categories
	}
	return query, nil
}
