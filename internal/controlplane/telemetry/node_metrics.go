package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"maps"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence"
)

const (
	// maxMetricQueryWindow is the public query's maximum closed window span.
	maxMetricQueryWindow = 24 * time.Hour
	// defaultMetricQueryWindow is used when both endpoints are omitted or one is filled.
	defaultMetricQueryWindow = time.Hour
	// metricCursorCapacity bounds the number of ephemeral public cursor handles.
	metricCursorCapacity = 1024
	// metricCursorTTL bounds how long one public cursor handle remains valid.
	metricCursorTTL = 5 * time.Minute
)

// metricCursorEntry is the server-side state behind one opaque public cursor handle.
type metricCursorEntry struct {
	principal string
	nodeID    domain.NodeID
	series    string
	labels    map[string]string
	order     string
	from      time.Time
	to        time.Time
	internal  string
	expires   time.Time
}

// metricCursorStore is a bounded in-memory handle table. It is deliberately not persisted:
// a Control Plane restart invalidates public handles and clients refresh their query.
type metricCursorStore struct {
	mu      sync.Mutex
	entries map[string]metricCursorEntry
	order   []string
}

func metricCursorPrincipal(actor app.Actor) string {
	return string(actor.Principal.Kind) + "|" + actor.Principal.ID
}

func cloneMetricLabels(labels map[string]string) map[string]string {
	if labels == nil {
		return nil
	}
	out := make(map[string]string, len(labels))
	maps.Copy(out, labels)
	return out
}

func sameMetricLabels(left, right map[string]string) bool {
	if (left == nil) != (right == nil) {
		return false
	}
	return maps.Equal(left, right)
}

func metricQueryValidation(field, code, detail string) error {
	return fmt.Errorf("%w: %w", ErrInvalidReport, &ValidationError{Field: field, Code: code, Detail: detail})
}

func metricCursorValidation(detail string) error {
	return metricQueryValidation("cursor", "invalid_format", detail)
}

func normalizeMetricOrder(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "desc":
		return "desc", nil
	case "asc":
		return "asc", nil
	default:
		return "", metricQueryValidation("order", "invalid_format", "order must be asc or desc")
	}
}

// resolveMetricWindow resolves the first request's closed UTC window and validates its bounds.
func resolveMetricWindow(from, to *domain.Timestamp, now time.Time) (time.Time, time.Time, error) {
	now = now.UTC()
	fromSet := from != nil
	toSet := to != nil
	if fromSet && from.IsZero() {
		return time.Time{}, time.Time{}, metricQueryValidation("from", "invalid_format", "from must not be zero")
	}
	if toSet && to.IsZero() {
		return time.Time{}, time.Time{}, metricQueryValidation("to", "invalid_format", "to must not be zero")
	}
	var start, end time.Time
	switch {
	case !fromSet && !toSet:
		end = now
		start = end.Add(-defaultMetricQueryWindow)
	case fromSet && !toSet:
		start = from.UTC()
		end = start.Add(defaultMetricQueryWindow)
	case !fromSet && toSet:
		end = to.UTC()
		start = end.Add(-defaultMetricQueryWindow)
	default:
		start = from.UTC()
		end = to.UTC()
	}
	if end.Before(start) {
		return time.Time{}, time.Time{}, metricQueryValidation("to", "out_of_range", "to must not be before from")
	}
	if end.Sub(start) > maxMetricQueryWindow {
		return time.Time{}, time.Time{}, metricQueryValidation("to", "out_of_range", "the window must not exceed 24 hours")
	}
	return start, end, nil
}

func (s *Service) metricCursorStore() *metricCursorStore {
	return &s.metricCursors
}

func (c *metricCursorStore) put(entry metricCursorEntry, now time.Time) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[string]metricCursorEntry)
	}
	c.pruneLocked(now)
	if len(c.entries) >= metricCursorCapacity {
		// The table is bounded. Drop the oldest live handle rather than growing without bound;
		// its holder receives the standard refresh_cursor validation response.
		for len(c.order) > 0 && len(c.entries) >= metricCursorCapacity {
			oldest := c.order[0]
			c.order = c.order[1:]
			delete(c.entries, oldest)
		}
	}
	var handle string
	for {
		raw := make([]byte, 24)
		if _, err := rand.Read(raw); err != nil {
			return "", fmt.Errorf("generate metric cursor: %w", err)
		}
		handle = "mc_" + hex.EncodeToString(raw)
		if _, exists := c.entries[handle]; !exists {
			break
		}
	}
	c.entries[handle] = entry
	c.order = append(c.order, handle)
	return handle, nil
}

func (c *metricCursorStore) pruneLocked(now time.Time) {
	if len(c.entries) == 0 {
		return
	}
	kept := c.order[:0]
	for _, handle := range c.order {
		entry, exists := c.entries[handle]
		if !exists || !now.Before(entry.expires) {
			delete(c.entries, handle)
			continue
		}
		kept = append(kept, handle)
	}
	c.order = kept
}

func (c *metricCursorStore) get(handle string, now time.Time) (metricCursorEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, exists := c.entries[handle]
	if !exists {
		return metricCursorEntry{}, false
	}
	if !now.Before(entry.expires) {
		delete(c.entries, handle)
		for index, candidate := range c.order {
			if candidate == handle {
				c.order = append(c.order[:index], c.order[index+1:]...)
				break
			}
		}
		return metricCursorEntry{}, false
	}
	return entry, true
}

// ListNodeMetrics returns one page of stored rollups for a human caller using an ephemeral,
// bounded public cursor handle. The first page resolves the closed UTC window (default latest
// hour; one endpoint fills the other by one hour; maximum span 24 hours). Every continuation
// rechecks the caller's current permission and scope and validates that the handle belongs to
// the same caller, node, filters, order and resolved interval. The internal keyset cursor is
// stored only in the server-side handle table and never returned to the client.
func (s *Service) ListNodeMetrics(ctx context.Context, actor app.Actor, filter app.MetricAggregateFilter, page app.PageRequest) (app.ListResult[domain.MetricAggregate], error) {
	if actor.Principal.ID == "" || actor.Principal.Kind != contract.PrincipalKindUser ||
		!actor.Can(domain.PermissionNodesMetricsRead) {
		return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
	}
	scope := actor.NodeScope()
	if scope.Empty() {
		return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
	}
	if filter.NodeID == "" {
		return app.ListResult[domain.MetricAggregate]{}, metricQueryValidation("node_id", "missing", "node_id is required")
	}
	if !scope.Unrestricted && !containsNode(scope.NodeIDs, filter.NodeID) {
		allowed, err := s.MetricGroupAllows(ctx, actor, filter.NodeID)
		if err != nil {
			return app.ListResult[domain.MetricAggregate]{}, err
		}
		if !allowed {
			return app.ListResult[domain.MetricAggregate]{}, ErrForbidden
		}
	}
	if filter.WindowEnd != nil {
		return app.ListResult[domain.MetricAggregate]{}, metricQueryValidation("window_end", "invalid_format", "use from and to for the metrics query")
	}
	if len(filter.SeriesKey) > maxSeriesKeyLength {
		return app.ListResult[domain.MetricAggregate]{}, metricQueryValidation("series", "out_of_range", fmt.Sprintf("series exceeds %d characters", maxSeriesKeyLength))
	}
	if err := validateMetricLabelBounds("labels", filter.Labels); err != nil {
		return app.ListResult[domain.MetricAggregate]{}, err
	}
	if page.Limit < 0 || page.Limit > persistence.MaxPageLimit {
		return app.ListResult[domain.MetricAggregate]{}, metricQueryValidation("limit", "out_of_range", "limit must be between 1 and 200")
	}
	limit := page.Limit
	if limit == 0 {
		limit = 50
	}
	now := s.now()
	principal := metricCursorPrincipal(actor)
	var entry metricCursorEntry
	if page.Cursor != "" {
		stored, ok := s.metricCursorStore().get(page.Cursor, now)
		if !ok {
			return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor is unknown or expired")
		}
		if stored.principal != principal || stored.nodeID != filter.NodeID {
			return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor does not belong to this caller or node")
		}
		if filter.SeriesKey != "" && filter.SeriesKey != stored.series {
			return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor does not match the series filter")
		}
		if filter.Labels != nil && !sameMetricLabels(filter.Labels, stored.labels) {
			return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor does not match the labels filter")
		}
		if strings.TrimSpace(page.Order) != "" {
			order, err := normalizeMetricOrder(page.Order)
			if err != nil {
				return app.ListResult[domain.MetricAggregate]{}, err
			}
			if order != stored.order {
				return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor does not match the order")
			}
		}
		if filter.WindowEndFrom != nil && !filter.WindowEndFrom.UTC().Equal(stored.from) {
			return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor does not match the first resolved window")
		}
		if filter.WindowEndTo != nil && !filter.WindowEndTo.UTC().Equal(stored.to) {
			return app.ListResult[domain.MetricAggregate]{}, metricCursorValidation("the cursor does not match the first resolved window")
		}
		entry = stored
	} else {
		order, err := normalizeMetricOrder(page.Order)
		if err != nil {
			return app.ListResult[domain.MetricAggregate]{}, err
		}
		from, to, err := resolveMetricWindow(filter.WindowEndFrom, filter.WindowEndTo, now)
		if err != nil {
			return app.ListResult[domain.MetricAggregate]{}, err
		}
		entry = metricCursorEntry{
			principal: principal,
			nodeID:    filter.NodeID,
			series:    filter.SeriesKey,
			labels:    cloneMetricLabels(filter.Labels),
			order:     order,
			from:      from,
			to:        to,
		}
	}
	resolved := filter
	resolved.SeriesKey = entry.series
	resolved.Labels = cloneMetricLabels(entry.labels)
	resolved.WindowEnd = nil
	from, to := entry.from, entry.to
	resolved.WindowEndFrom = &from
	resolved.WindowEndTo = &to
	result, err := s.ListMetricAggregates(ctx, actor, resolved, app.PageRequest{
		Cursor: entry.internal,
		Limit:  limit,
		Order:  entry.order,
	})
	if err != nil {
		return app.ListResult[domain.MetricAggregate]{}, err
	}
	nextCursor := ""
	if result.Page.HasMore && result.Page.NextCursor != "" {
		nextEntry := entry
		nextEntry.internal = result.Page.NextCursor
		nextEntry.expires = now.Add(metricCursorTTL)
		nextCursor, err = s.metricCursorStore().put(nextEntry, now)
		if err != nil {
			return app.ListResult[domain.MetricAggregate]{}, err
		}
	}
	return app.ListResult[domain.MetricAggregate]{
		Items: result.Items,
		Page: app.Page{
			NextCursor: nextCursor,
			HasMore:    result.Page.HasMore,
			Limit:      limit,
		},
	}, nil
}
