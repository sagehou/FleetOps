package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// handleListNodeMetrics returns one human-only page of stored metric rollups for one node.
//
// Query parsing is deliberately strict: duplicate or unknown parameters are rejected rather
// than merged, labels must be one URL-encoded JSON object with unique string values, and the
// public cursor is only ever an opaque server-side handle. Labels and cursors never appear in
// errors, logs or denial records.
func (s *Server) handleListNodeMetrics(w http.ResponseWriter, r *http.Request, actx app.AuthContext) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		problem(w, r, metricQueryError("query", "invalid_format", "the query string is malformed"))
		return
	}
	allowed := map[string]bool{
		"from": true, "to": true, "series": true, "labels": true,
		"limit": true, "order": true, "cursor": true,
	}
	for name, values := range query {
		if !allowed[name] {
			problem(w, r, metricQueryError("query", "unknown_field", "the query contains an unknown parameter"))
			return
		}
		if len(values) != 1 {
			problem(w, r, metricQueryError(name, "duplicate", "the query contains a duplicate parameter"))
			return
		}
	}
	filter := app.MetricAggregateFilter{NodeID: r.PathValue("nodeId")}
	if query.Has("from") {
		from, parseErr := parseMetricTimestamp(query.Get("from"))
		if parseErr != nil {
			problem(w, r, metricQueryError("from", "invalid_format", "from must be a UTC RFC 3339 Timestamp"))
			return
		}
		filter.WindowEndFrom = &from
	}
	if query.Has("to") {
		to, parseErr := parseMetricTimestamp(query.Get("to"))
		if parseErr != nil {
			problem(w, r, metricQueryError("to", "invalid_format", "to must be a UTC RFC 3339 Timestamp"))
			return
		}
		filter.WindowEndTo = &to
	}
	if query.Has("series") {
		series := query.Get("series")
		if series == "" {
			problem(w, r, metricQueryError("series", "invalid_format", "series must not be empty"))
			return
		}
		if len(series) > 256 {
			problem(w, r, metricQueryError("series", "out_of_range", "series exceeds 256 characters"))
			return
		}
		filter.SeriesKey = series
	}
	if query.Has("labels") {
		labels, parseErr := parseMetricLabelsQuery(query.Get("labels"))
		if parseErr != nil {
			problem(w, r, parseErr)
			return
		}
		filter.Labels = labels
	}
	limit := 0
	if query.Has("limit") {
		raw := query.Get("limit")
		if raw == "" {
			problem(w, r, metricQueryError("limit", "invalid_format", "limit must be an integer between 1 and 200"))
			return
		}
		parsed, parseErr := strconv.Atoi(raw)
		if parseErr != nil {
			problem(w, r, metricQueryError("limit", "invalid_format", "limit must be an integer between 1 and 200"))
			return
		}
		if parsed < 1 || parsed > 200 {
			problem(w, r, metricQueryError("limit", "out_of_range", "limit must be between 1 and 200"))
			return
		}
		limit = parsed
	}
	order := ""
	if query.Has("order") {
		order = query.Get("order")
		if order != "asc" && order != "desc" {
			problem(w, r, metricQueryError("order", "invalid_format", "order must be asc or desc"))
			return
		}
	}
	cursor := ""
	if query.Has("cursor") {
		cursor = query.Get("cursor")
		if cursor == "" || len(cursor) > 512 || !metricCursorPattern.MatchString(cursor) {
			problem(w, r, metricQueryError("cursor", "invalid_format", "the cursor is invalid or expired"))
			return
		}
	}
	result, err := s.cfg.Telemetry.ListNodeMetrics(r.Context(), actx.Actor(domain.TransportREST), filter,
		app.PageRequest{Cursor: cursor, Limit: limit, Order: order})
	if err != nil {
		problem(w, r, serviceError(err))
		return
	}
	response := generated.NodeMetricList{
		Items:    make([]generated.MetricBatchItem, 0, len(result.Items)),
		PageInfo: apiPageInfo(result.Page),
	}
	for _, aggregate := range result.Items {
		response.Items = append(response.Items, apiMetricBatchItem(aggregate))
	}
	writeJSON(w, http.StatusOK, response)
}

func metricQueryError(field, code, detail string) error {
	authErr := app.NewAuthError(app.AuthCodeValidationFailed, detail)
	authErr.Field = field
	authErr.InvalidParamCode = code
	return authErr
}

var metricCursorPattern = regexp.MustCompile(`^[A-Za-z0-9_.:+-]+$`)

var metricTimestampPattern = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$`)

func parseMetricTimestamp(raw string) (domain.Timestamp, error) {
	if raw == "" || raw != strings.TrimSpace(raw) || !metricTimestampPattern.MatchString(raw) {
		return time.Time{}, errors.New("timestamp must be UTC RFC 3339 with Z")
	}
	parsed, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

// parseMetricLabelsQuery parses one JSON object of string labels while rejecting duplicate
// keys, non-string values and trailing data. It never echoes label keys or values in errors.
func parseMetricLabelsQuery(raw string) (map[string]string, error) {
	if raw == "" || len(raw) > 4096 {
		return nil, metricQueryError("labels", "invalid_format", "labels must be one URL-encoded JSON object of string values")
	}
	decoder := json.NewDecoder(strings.NewReader(raw))
	token, err := decoder.Token()
	if err != nil {
		return nil, metricQueryError("labels", "invalid_format", "labels must be one URL-encoded JSON object of string values")
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, metricQueryError("labels", "invalid_format", "labels must be one URL-encoded JSON object of string values")
	}
	labels := make(map[string]string)
	for decoder.More() {
		keyToken, keyErr := decoder.Token()
		key, ok := keyToken.(string)
		if keyErr != nil || !ok {
			return nil, metricQueryError("labels", "invalid_format", "labels must contain string keys and values")
		}
		if _, duplicate := labels[key]; duplicate {
			return nil, metricQueryError("labels", "duplicate", "labels must not contain duplicate keys")
		}
		valueToken, valueErr := decoder.Token()
		value, ok := valueToken.(string)
		if valueErr != nil || !ok {
			return nil, metricQueryError("labels", "invalid_format", "labels values must be strings")
		}
		labels[key] = value
	}
	closing, err := decoder.Token()
	if err != nil {
		return nil, metricQueryError("labels", "invalid_format", "labels must be one URL-encoded JSON object of string values")
	}
	if delim, ok := closing.(json.Delim); !ok || delim != '}' {
		return nil, metricQueryError("labels", "invalid_format", "labels must be one URL-encoded JSON object of string values")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, metricQueryError("labels", "invalid_format", "labels must contain exactly one JSON object")
	}
	if len(labels) > domain.MaxMetricLabels {
		return nil, metricQueryError("labels", "out_of_range", "labels exceeds 32 entries")
	}
	for key, value := range labels {
		if key == "" || strings.ContainsRune(key, '\x00') || strings.ContainsRune(value, '\x00') {
			return nil, metricQueryError("labels", "invalid_format", "labels contains an empty key or unsupported control byte")
		}
		if len(key) > domain.MaxMetricLabelLength || len(value) > domain.MaxMetricLabelLength {
			return nil, metricQueryError("labels", "out_of_range", "a label key or value exceeds 128 characters")
		}
	}
	return labels, nil
}

func apiMetricBatchItem(aggregate domain.MetricAggregate) generated.MetricBatchItem {
	item := generated.MetricBatchItem{
		SeriesKey:     aggregate.SeriesKey,
		Kind:          generated.MetricKind(aggregate.Kind),
		Unit:          generated.MetricUnit(aggregate.Unit),
		WindowStart:   aggregate.WindowStart,
		WindowEnd:     aggregate.WindowEnd,
		SampleCount:   int64(aggregate.SampleCount),
		Min:           aggregate.Min,
		Max:           aggregate.Max,
		Avg:           aggregate.Avg,
		Last:          aggregate.Last,
		Delta:         aggregate.Delta,
		RatePerSecond: aggregate.RatePerSecond,
	}
	if aggregate.Labels != nil {
		labels := make(map[string]string, len(aggregate.Labels))
		for key, value := range aggregate.Labels {
			labels[key] = value
		}
		item.Labels = labels
	}
	if aggregate.StateValue != "" {
		state := aggregate.StateValue
		item.StateValue = &state
	}
	if aggregate.Kind == contract.MetricKindState || aggregate.Transitions != 0 {
		transitions := aggregate.Transitions
		item.Transitions = &transitions
	}
	return item
}
