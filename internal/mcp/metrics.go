package mcp

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Node metric reads.
//
// The REST contract for v1 publishes metric *ingestion* (`/api/v1/agent/metrics/batches`)
// and no metric *query* operation. `app.TelemetryService` exposes the Issue #84 aggregate
// rollup read (`ListMetricAggregates`), not raw sample history, so this tool still needs a
// dedicated `MetricPoint` read port. `fleetops_get_node_metrics` is one of the three tools #14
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
// The window is validated rather than silently corrected: a reversed range or one wider than
// the limit is a caller bug, and answering with a plausible default would hide it behind data
// that looks right. The single derived value is the omitted endpoint, and it is derived from
// the endpoint the caller did give — `{"to": T}` means the hour before T, not the hour before
// *now*, which would serve a window nobody asked for.
func parseMetricQuery(arguments map[string]any, now time.Time) (MetricQuery, error) {
	from, hasFrom, err := optionalInstant("from", arguments)
	if err != nil {
		return MetricQuery{}, err
	}
	to, hasTo, err := optionalInstant("to", arguments)
	if err != nil {
		return MetricQuery{}, err
	}

	query := MetricQuery{Limit: maxMetricPoints}
	switch {
	case hasFrom && hasTo:
		query.From, query.To = from, to
	case hasTo:
		query.To = to
		query.From = to.Add(-defaultMetricWindow)
	case hasFrom:
		query.From = from
		query.To = from.Add(defaultMetricWindow)
	default:
		query.To = now.UTC()
		query.From = query.To.Add(-defaultMetricWindow)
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

// optionalInstant reads an optional RFC 3339 instant argument.
//
// The presence flag is returned separately from the value so "absent" and "present but
// zero" stay distinguishable: the default window depends on which endpoint the caller gave.
func optionalInstant(name string, arguments map[string]any) (time.Time, bool, error) {
	raw, ok := arguments[name]
	if !ok || raw == nil {
		return time.Time{}, false, nil
	}
	text, err := stringValue(name, raw)
	if err != nil {
		return time.Time{}, false, err
	}
	parsed, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, false, errors.New(name + " must be an RFC 3339 UTC instant")
	}
	// The contract requires a mandatory `Z`: an offset is a different instant than it looks
	// once a reader assumes UTC, so a local-offset timestamp is refused rather than converted.
	if !strings.HasSuffix(text, "Z") {
		return time.Time{}, false, errors.New(name + " must be a UTC instant ending in Z")
	}
	return parsed.UTC(), true, nil
}
