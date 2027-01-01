package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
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
	cases := []struct {
		name  string
		query string
		field string
	}{
		{"duplicate limit", "limit=1&limit=2", "limit"},
		{"unknown parameter", "unknown=1", "query"},
		{"bad from", "from=2026-01-02T11:00:00%2B08:00", "from"},
		{"empty series", "series=", "series"},
		{"duplicate labels key", "labels=" + url.QueryEscape(`{"interface":"a","interface":"b"}`), "labels"},
		{"non-string label", "labels=" + url.QueryEscape(`{"interface":1}`), "labels"},
		{"array labels", "labels=" + url.QueryEscape(`["a"]`), "labels"},
		{"trailing labels", "labels=" + url.QueryEscape(`{"interface":"a"} {}`), "labels"},
		{"limit zero", "limit=0", "limit"},
		{"limit high", "limit=201", "limit"},
		{"bad order", "order=sideways", "order"},
		{"empty cursor", "cursor=", "cursor"},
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
				len(problem.InvalidParams) != 1 || problem.InvalidParams[0].Name != tc.field {
				t.Fatalf("problem = %+v err=%v", problem, err)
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
		Field: "cursor", Code: "expired", Detail: "the cursor is unknown or expired",
	})
	got := do()
	var problem generated.Problem
	if got.Code != http.StatusUnprocessableEntity || json.Unmarshal(got.Body.Bytes(), &problem) != nil ||
		problem.Recovery == nil || *problem.Recovery != "refresh_cursor" {
		t.Fatalf("cursor error = %d %s", got.Code, got.Body.String())
	}
}
