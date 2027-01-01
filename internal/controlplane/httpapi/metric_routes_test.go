package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/persistence/sqlitestore"
)

type metricsRouteService struct {
	app.TelemetryService
	calls  int
	actor  app.Actor
	filter app.MetricAggregateFilter
	page   app.PageRequest
	result app.ListResult[domain.MetricAggregate]
	err    error
}

func (s *metricsRouteService) ListNodeMetrics(_ context.Context, actor app.Actor, filter app.MetricAggregateFilter, page app.PageRequest) (app.ListResult[domain.MetricAggregate], error) {
	s.calls++
	s.actor = actor
	s.filter = filter
	s.page = page
	return s.result, s.err
}

func newMetricsRouteServer(t *testing.T, service *metricsRouteService) (*httpapi.Server, ownerHTTPState) {
	t.Helper()
	server, authService, clock := newHTTPFixture(t, func(config *httpapi.Config, _ *sqlitestore.Store) {
		config.Telemetry = service
	})
	return server, setupOwnerHTTP(t, server, authService, clock)
}

func TestNodeMetricsRouteParsesQueryAndMapsResponse(t *testing.T) {
	service := &metricsRouteService{}
	delta, rate := 50.0, 0.5
	service.result = app.ListResult[domain.MetricAggregate]{
		Items: []domain.MetricAggregate{{
			SeriesKey: "system.network.received_bytes", Kind: contract.MetricKindCounter,
			Unit: contract.MetricUnitBytesPerSecond, Labels: map[string]string{"interface": "eth0"},
			WindowStart: time.Date(2026, 1, 2, 11, 59, 0, 0, time.UTC),
			WindowEnd:   time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
			SampleCount: 2, Delta: &delta, RatePerSecond: &rate,
		}},
		Page: app.Page{NextCursor: "mc_next", HasMore: true, Limit: 2},
	}
	server, owner := newMetricsRouteServer(t, service)
	nodeID := "11111111-1111-1111-1111-111111111111"
	query := url.Values{}
	query.Set("from", "2026-01-02T11:00:00Z")
	query.Set("to", "2026-01-02T12:00:00Z")
	query.Set("series", "system.network.received_bytes")
	query.Set("labels", `{"interface":"eth0"}`)
	query.Set("limit", "2")
	query.Set("order", "desc")
	query.Set("cursor", "mc_previous")
	request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/nodes/"+nodeID+"/metrics?"+query.Encode(), nil)
	request.Host = "fleetops.test"
	request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", recorder.Code, recorder.Body.String())
	}
	if service.calls != 1 || service.actor.Principal.Kind != contract.PrincipalKindUser ||
		service.filter.NodeID != nodeID ||
		service.filter.SeriesKey != "system.network.received_bytes" ||
		service.filter.Labels["interface"] != "eth0" ||
		service.filter.WindowEndFrom == nil || !service.filter.WindowEndFrom.Equal(time.Date(2026, 1, 2, 11, 0, 0, 0, time.UTC)) ||
		service.filter.WindowEndTo == nil || !service.filter.WindowEndTo.Equal(time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC)) ||
		service.page.Limit != 2 || service.page.Order != "desc" || service.page.Cursor != "mc_previous" {
		t.Fatalf("service call = %+v actor=%+v", service.filter, service.actor)
	}
	var response generated.NodeMetricList
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Items) != 1 || response.Items[0].SeriesKey != "system.network.received_bytes" ||
		response.Items[0].Kind != generated.MetricKindCounter || response.Items[0].Labels["interface"] != "eth0" ||
		response.Items[0].Delta == nil || *response.Items[0].Delta != delta ||
		response.Items[0].RatePerSecond == nil || *response.Items[0].RatePerSecond != rate ||
		!response.PageInfo.HasMore || response.PageInfo.NextCursor == nil || *response.PageInfo.NextCursor != "mc_next" ||
		response.PageInfo.Limit != 2 {
		t.Fatalf("response = %+v", response)
	}
}

func TestNodeMetricsRouteRejectsInvalidQueryWithoutServiceCall(t *testing.T) {
	service := &metricsRouteService{}
	server, owner := newMetricsRouteServer(t, service)
	nodeID := "11111111-1111-1111-1111-111111111111"
	tooManyLabels := "{"
	for i := 0; i < 33; i++ {
		if i > 0 {
			tooManyLabels += ","
		}
		tooManyLabels += `"k` + strconv.Itoa(i) + `":"v"`
	}
	tooManyLabels += "}"
	allowedCodes := map[string]bool{
		"missing": true, "invalid_format": true, "out_of_range": true,
		"unsupported_value": true, "duplicate": true, "immutable": true, "unknown_field": true,
	}
	cases := []struct {
		name  string
		query string
		field string
		code  string
	}{
		{"duplicate limit", "limit=1&limit=2", "limit", "duplicate"},
		{"unknown parameter", "unknown=1", "query", "unknown_field"},
		{"bad from", "from=2026-01-02T11:00:00%2B08:00", "from", "invalid_format"},
		{"offset to", "to=2026-01-02T12:00:00%2B08:00", "to", "invalid_format"},
		{"empty series", "series=", "series", "invalid_format"},
		{"duplicate labels key", "labels=" + url.QueryEscape(`{"interface":"a","interface":"b"}`), "labels", "duplicate"},
		{"non-string label", "labels=" + url.QueryEscape(`{"interface":1}`), "labels", "invalid_format"},
		{"array labels", "labels=" + url.QueryEscape(`["a"]`), "labels", "invalid_format"},
		{"trailing labels", "labels=" + url.QueryEscape(`{"interface":"a"} {}`), "labels", "invalid_format"},
		{"too many labels", "labels=" + url.QueryEscape(tooManyLabels), "labels", "out_of_range"},
		{"control label", "labels=" + url.QueryEscape(`{"interface":"a\u0000b"}`), "labels", "invalid_format"},
		{"limit zero", "limit=0", "limit", "out_of_range"},
		{"limit high", "limit=201", "limit", "out_of_range"},
		{"bad order", "order=sideways", "order", "invalid_format"},
		{"empty cursor", "cursor=", "cursor", "invalid_format"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/nodes/"+nodeID+"/metrics?"+tc.query, nil)
			request.Host = "fleetops.test"
			request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
			recorder := httptest.NewRecorder()
			server.ServeHTTP(recorder, request)
			if recorder.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422 (body %s)", recorder.Code, recorder.Body.String())
			}
			var problem generated.Problem
			if err := json.Unmarshal(recorder.Body.Bytes(), &problem); err != nil ||
				string(problem.Code) != "validation_failed" || problem.InvalidParams == nil ||
				len(problem.InvalidParams) != 1 || problem.InvalidParams[0].Name != tc.field ||
				problem.InvalidParams[0].Code != tc.code || !allowedCodes[tc.code] ||
				strings.Contains(recorder.Body.String(), "private-label") ||
				strings.Contains(recorder.Body.String(), "a\u0000b") {
				t.Fatalf("problem = %+v err=%v body=%s", problem, err, recorder.Body.String())
			}
			if tc.field == "cursor" && (problem.Recovery == nil || *problem.Recovery != "refresh_cursor") {
				t.Fatalf("cursor problem recovery = %v", problem.Recovery)
			}
		})
	}
	if service.calls != 0 {
		t.Fatalf("invalid queries reached the service %d times", service.calls)
	}
}

func TestNodeMetricsRouteMapsServiceErrorsAndEmptyPage(t *testing.T) {
	service := &metricsRouteService{result: app.ListResult[domain.MetricAggregate]{Page: app.Page{Limit: 50}}}
	server, owner := newMetricsRouteServer(t, service)
	nodeID := "11111111-1111-1111-1111-111111111111"
	do := func() *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/nodes/"+nodeID+"/metrics", nil)
		request.Host = "fleetops.test"
		request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder
	}
	empty := do()
	if empty.Code != http.StatusOK || !strings.Contains(empty.Body.String(), `"items":[]`) {
		t.Fatalf("empty page = %d %s", empty.Code, empty.Body.String())
	}
	service.err = controltelemetry.ErrForbidden
	if got := do(); got.Code != http.StatusForbidden {
		t.Fatalf("forbidden = %d, want 403", got.Code)
	}
	service.err = errors.Join(controltelemetry.ErrInvalidReport, &controltelemetry.ValidationError{
		Field: "cursor", Code: "invalid_format", Detail: "the cursor is unknown or expired",
	})
	got := do()
	var problem generated.Problem
	if got.Code != http.StatusUnprocessableEntity || json.Unmarshal(got.Body.Bytes(), &problem) != nil ||
		problem.Recovery == nil || *problem.Recovery != "refresh_cursor" || len(problem.InvalidParams) != 1 ||
		problem.InvalidParams[0].Name != "cursor" || problem.InvalidParams[0].Code != "invalid_format" {
		t.Fatalf("cursor error = %d %s", got.Code, got.Body.String())
	}
	service.err = nil
}

func TestNodeMetricsRouteMapsEveryRollupShapeAndLabelPresence(t *testing.T) {
	service := &metricsRouteService{}
	minimum, maximum, average, last := 1.0, 3.0, 2.0, 3.0
	delta, rate := 50.0, 0.5
	state := "active"
	transitions := int64(2)
	service.result = app.ListResult[domain.MetricAggregate]{
		Items: []domain.MetricAggregate{
			{
				SeriesKey: "system.cpu.usage_percent", Kind: contract.MetricKindGauge, Unit: contract.MetricUnitPercent,
				Labels: map[string]string{}, WindowStart: time.Date(2026, 1, 2, 11, 59, 0, 0, time.UTC),
				WindowEnd: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC), SampleCount: 4,
				Min: &minimum, Max: &maximum, Avg: &average, Last: &last,
			},
			{
				SeriesKey: "system.network.received_bytes", Kind: contract.MetricKindCounter, Unit: contract.MetricUnitBytesPerSecond,
				Labels: map[string]string{"interface": "eth0"}, WindowStart: time.Date(2026, 1, 2, 11, 59, 0, 0, time.UTC),
				WindowEnd: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC), SampleCount: 2,
				Delta: &delta, RatePerSecond: &rate,
			},
			{
				SeriesKey: "systemd.unit.active_state", Kind: contract.MetricKindState, Unit: contract.MetricUnitCount,
				Labels: map[string]string{"unit": "nginx.service"}, WindowStart: time.Date(2026, 1, 2, 11, 59, 0, 0, time.UTC),
				WindowEnd: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC), SampleCount: 2,
				StateValue: state, Transitions: transitions,
			},
		},
		Page: app.Page{Limit: 50},
	}
	server, owner := newMetricsRouteServer(t, service)
	nodeID := "11111111-1111-1111-1111-111111111111"
	do := func(query string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/nodes/"+nodeID+"/metrics"+query, nil)
		request.Host = "fleetops.test"
		request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		return recorder
	}
	omitted := do("")
	if omitted.Code != http.StatusOK {
		t.Fatalf("omitted labels status = %d body=%s", omitted.Code, omitted.Body.String())
	}
	if service.filter.Labels != nil || service.filter.WindowEndFrom != nil || service.filter.WindowEndTo != nil {
		t.Fatalf("omitted query filter = %+v, want nil labels/window", service.filter)
	}
	var pages generated.NodeMetricList
	if err := json.Unmarshal(omitted.Body.Bytes(), &pages); err != nil {
		t.Fatal(err)
	}
	if len(pages.Items) != 3 || pages.Items[0].Min == nil || *pages.Items[0].Min != minimum ||
		pages.Items[0].Max == nil || *pages.Items[0].Max != maximum ||
		pages.Items[0].Avg == nil || *pages.Items[0].Avg != average ||
		pages.Items[0].Last == nil || *pages.Items[0].Last != last ||
		len(pages.Items[0].Labels) != 0 ||
		pages.Items[1].Delta == nil || *pages.Items[1].Delta != delta ||
		pages.Items[1].RatePerSecond == nil || *pages.Items[1].RatePerSecond != rate ||
		pages.Items[2].StateValue == nil || *pages.Items[2].StateValue != state ||
		pages.Items[2].Transitions == nil || *pages.Items[2].Transitions != transitions {
		t.Fatalf("mapped response = %+v", pages.Items)
	}
	emptyLabels := do("?labels=%7B%7D")
	if emptyLabels.Code != http.StatusOK || service.filter.Labels == nil || len(service.filter.Labels) != 0 {
		t.Fatalf("explicit empty labels filter = %+v status=%d", service.filter.Labels, emptyLabels.Code)
	}
}

func TestNodeMetricsRouteRedactsSensitiveQueryValues(t *testing.T) {
	service := &metricsRouteService{}
	server, owner := newMetricsRouteServer(t, service)
	nodeID := "11111111-1111-1111-1111-111111111111"
	cursor := "mc_private/cursor_value"
	queries := []string{
		"?cursor=" + url.QueryEscape(cursor),
		"?labels=" + url.QueryEscape(`{"interface":"private-label-value","interface":"second"}`),
	}
	for _, query := range queries {
		request := httptest.NewRequest(http.MethodGet, testServerURL+"/api/v1/nodes/"+nodeID+"/metrics"+query, nil)
		request.Host = "fleetops.test"
		request.AddCookie(&http.Cookie{Name: "fleetops_session", Value: owner.sessionCookie})
		recorder := httptest.NewRecorder()
		server.ServeHTTP(recorder, request)
		body := recorder.Body.String()
		if recorder.Code != http.StatusUnprocessableEntity || strings.Contains(body, cursor) ||
			strings.Contains(body, "private-label-value") {
			t.Fatalf("query %q leaked or returned wrong status: %d %s", query, recorder.Code, body)
		}
	}
}
