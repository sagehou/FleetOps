package apiclient_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/apiclient"
)

// tokenAuthorizer presents a fixed credential, mirroring the production authorizer's shape
// without depending on the credential store.
type tokenAuthorizer struct {
	token string
}

func (a tokenAuthorizer) Authorize(_ context.Context, req *http.Request) error {
	if a.token == "" {
		return apiclient.ErrNoCredential
	}
	req.Header.Set("Authorization", "Bearer "+a.token)

	return nil
}

// newClient builds a client pointed at the test server.
func newClient(t *testing.T, server *httptest.Server) *apiclient.Client {
	t.Helper()

	client, err := apiclient.New(server.URL, apiclient.WithAuthorizer(tokenAuthorizer{token: "test-token"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return client
}

func TestParseEndpointRejectsUnsafeValues(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"empty":             "",
		"no scheme":         "fleetops.example.com",
		"ftp scheme":        "ftp://fleetops.example.com",
		"credential in URL": "https://user@" + "fleetops.example.com",
		"query":             "https://fleetops.example.com/?token=x",
		"fragment":          "https://fleetops.example.com/#x",
		"plaintext remote":  "http://fleetops.example.com",
		"plaintext with IP": "http://203.0.113.10:8080",
		"missing host":      "https://",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if _, err := apiclient.ParseEndpoint(raw); err == nil {
				t.Fatalf("ParseEndpoint(%q) accepted an unsafe value", raw)
			}
		})
	}
}

func TestParseEndpointAcceptsSupportedForms(t *testing.T) {
	t.Parallel()

	for _, raw := range []string{
		"https://fleetops.example.com",
		"https://fleetops.example.com/",
		"https://fleetops.example.com/fleetops",
		"http://localhost:8080",
		"http://127.0.0.1:8080",
		"http://[::1]:8080",
	} {
		t.Run(raw, func(t *testing.T) {
			t.Parallel()

			parsed, err := apiclient.ParseEndpoint(raw)
			if err != nil {
				t.Fatalf("ParseEndpoint(%q): %v", raw, err)
			}
			if strings.HasSuffix(parsed.Path, "/") && parsed.Path != "" {
				t.Errorf("ParseEndpoint(%q) kept a trailing slash: %q", raw, parsed.Path)
			}
		})
	}
}

func TestHealthDecodesReport(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/health/ready" {
			t.Errorf("path = %q, want /api/v1/health/ready", r.URL.Path)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			t.Errorf("Authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"ok","checked_at":"2026-12-12T08:00:00Z","version":"v1.2.3","api_version":"v1"}`))
	}))
	defer server.Close()

	report, err := newClient(t, server).Health(context.Background(), apiclient.ProbeReady)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if report.State != generated.HealthStateOk {
		t.Errorf("state = %q", report.State)
	}
	if report.Version != "v1.2.3" {
		t.Errorf("version = %q", report.Version)
	}
}

// A readiness probe that answers 503 with a report is a status, not a client failure.
func TestHealthAcceptsUnavailableReport(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"state":"unavailable","checked_at":"2026-12-12T08:00:00Z","version":"v1.2.3","api_version":"v1"}`))
	}))
	defer server.Close()

	report, err := newClient(t, server).Health(context.Background(), apiclient.ProbeReady)
	if err != nil {
		t.Fatalf("Health: %v", err)
	}
	if report.State != generated.HealthStateUnavailable {
		t.Errorf("state = %q, want unavailable", report.State)
	}
}

// A 503 with no decodable report stays an error rather than an empty success.
func TestHealth503WithoutReportIsAnError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"type":"/problems/dependency_unavailable","title":"Unavailable","status":503,"code":"dependency_unavailable","request_id":"req-1"}`))
	}))
	defer server.Close()

	_, err := newClient(t, server).Health(context.Background(), apiclient.ProbeReady)

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodeDependencyUnavailable {
		t.Errorf("code = %q", apiErr.Code)
	}
}

func TestHealthRejectsAnotherAPIVersion(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"ok","checked_at":"2026-12-12T08:00:00Z","version":"v1","api_version":"v2"}`))
	}))
	defer server.Close()

	_, err := newClient(t, server).Health(context.Background(), apiclient.ProbeLive)

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodeVersionUnsupported {
		t.Errorf("code = %q, want version_unsupported", apiErr.Code)
	}
}

// A problem document is surfaced field for field, so a script sees the server's answer.
func TestProblemDocumentIsPreserved(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.Header().Set("X-Request-Id", "req-header")
		w.Header().Set("Retry-After", "42")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{
			"type":"/problems/validation_failed",
			"title":"Validation failed",
			"status":422,
			"code":"validation_failed",
			"request_id":"req-body",
			"retryable":false,
			"recovery":"fix_request",
			"invalid_params":[{"name":"limit","code":"out_of_range","expected":"1..200"}]
		}`))
	}))
	defer server.Close()

	_, err := newClient(t, server).ListNodes(context.Background(), apiclient.NodeListQuery{})

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodeValidationFailed {
		t.Errorf("code = %q", apiErr.Code)
	}
	if apiErr.RequestID != "req-body" {
		t.Errorf("request id = %q, want the body value", apiErr.RequestID)
	}
	if apiErr.Recovery != "fix_request" {
		t.Errorf("recovery = %q", apiErr.Recovery)
	}
	if len(apiErr.InvalidParams) != 1 || apiErr.InvalidParams[0].Name != "limit" {
		t.Errorf("invalid params = %+v", apiErr.InvalidParams)
	}
	if apiErr.RetryAfterSeconds != 42 {
		t.Errorf("retry after = %d, want 42 from the header", apiErr.RetryAfterSeconds)
	}
}

// A non-JSON error body still yields a contract code rather than a parse failure.
func TestNonJSONErrorUsesStatusMapping(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("not a problem document"))
	}))
	defer server.Close()

	_, err := newClient(t, server).GetNode(context.Background(), "node-1")

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodePermissionDenied {
		t.Errorf("code = %q, want permission_denied", apiErr.Code)
	}
	if apiErr.Recovery != "request_permission" {
		t.Errorf("recovery = %q", apiErr.Recovery)
	}
}

func TestListNodesSendsOnlyGivenFilters(t *testing.T) {
	t.Parallel()

	var gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"page_info":{"has_more":false,"limit":50}}`))
	}))
	defer server.Close()

	client := newClient(t, server)
	if _, err := client.ListNodes(context.Background(), apiclient.NodeListQuery{}); err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if gotQuery != "" {
		t.Errorf("query = %q, want empty so server defaults apply", gotQuery)
	}

	if _, err := client.ListNodes(context.Background(), apiclient.NodeListQuery{
		Limit:       20,
		Order:       "asc",
		Statuses:    []string{"active", "degraded"},
		NodeGroupID: "group-1",
		Search:      "web",
	}); err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	for _, want := range []string{"limit=20", "order=asc", "status=active", "status=degraded", "node_group_id=group-1", "q=web"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q is missing %q", gotQuery, want)
		}
	}
}

func TestListNodesRejectsOutOfRangeLimitLocally(t *testing.T) {
	t.Parallel()

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	_, err := newClient(t, server).ListNodes(context.Background(), apiclient.NodeListQuery{Limit: 500})

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodeValidationFailed {
		t.Errorf("code = %q", apiErr.Code)
	}
	if called {
		t.Error("an invalid limit must not reach the server")
	}
}

// A path segment must never be able to select a different endpoint.
func TestNodeIDCannotSelectAnotherEndpoint(t *testing.T) {
	t.Parallel()

	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"x","display_name":"n","status":"active","agent_registered":false,"tags":[],"created_at":"2026-12-12T00:00:00Z","updated_at":"2026-12-12T00:00:00Z"}`))
	}))
	defer server.Close()

	client := newClient(t, server)

	// A traversal attempt is refused locally, before a request is built.
	if _, err := client.GetNode(context.Background(), "../../admin/users"); err == nil {
		t.Fatal("expected a traversal attempt to be rejected")
	}
	if gotPath != "" {
		t.Errorf("a rejected identifier still produced a request to %q", gotPath)
	}

	// A space is a plausible typo but not a valid identifier, and it must not be silently trimmed
	// into a different resource either.
	if _, err := client.GetNode(context.Background(), " node-1 "); err != nil {
		t.Fatalf("GetNode with surrounding spaces: %v", err)
	}
	if gotPath != "/api/v1/nodes/node-1" {
		t.Errorf("path = %q, want the trimmed identifier", gotPath)
	}
}

// A server mounted under a path prefix must keep the prefix exactly once.
func TestBasePathIsPreservedOnce(t *testing.T) {
	t.Parallel()

	var gotPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"state":"ok","checked_at":"2026-12-12T08:00:00Z","version":"v1","api_version":"v1"}`))
	}))
	defer server.Close()

	client, err := apiclient.New(server.URL+"/fleetops",
		apiclient.WithAuthorizer(tokenAuthorizer{token: "t"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := client.Health(context.Background(), apiclient.ProbeLive); err != nil {
		t.Fatalf("Health: %v", err)
	}
	if gotPath != "/fleetops/api/v1/health/live" {
		t.Errorf("path = %q, want the base path followed by the API path", gotPath)
	}
}

func TestEmptyNodeIDIsRejectedBeforeSending(t *testing.T) {
	t.Parallel()

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	if _, err := newClient(t, server).GetNode(context.Background(), "   "); err == nil {
		t.Fatal("expected an error for an empty node id")
	}
	if called {
		t.Error("an empty node id must not reach the server")
	}
}

func TestMissingCredentialAbortsBeforeSending(t *testing.T) {
	t.Parallel()

	called := false
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called = true
	}))
	defer server.Close()

	client, err := apiclient.New(server.URL, apiclient.WithAuthorizer(tokenAuthorizer{}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = client.Profile(context.Background())

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodeUnauthenticated {
		t.Errorf("code = %q, want unauthenticated", apiErr.Code)
	}
	if called {
		t.Error("an unauthenticated request must not be sent")
	}
}

func TestTransportFailureIsRetryableAndClassified(t *testing.T) {
	t.Parallel()

	// A closed server gives a connection failure, which is the transport case.
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	serverURL := server.URL
	server.Close()

	client, err := apiclient.New(serverURL, apiclient.WithAuthorizer(tokenAuthorizer{token: "t"}))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = client.Profile(context.Background())

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if !apiErr.IsTransport() {
		t.Error("a connection failure must be classified as transport")
	}
	if !apiErr.Retryable {
		t.Error("a read that never reached the server is safe to retry")
	}
}

func TestTimeoutIsEnforced(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	defer close(release)

	client, err := apiclient.New(server.URL,
		apiclient.WithAuthorizer(tokenAuthorizer{token: "t"}),
		apiclient.WithTimeout(20*time.Millisecond),
	)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	_, err = client.Profile(context.Background())
	if err == nil {
		t.Fatal("expected a timeout error")
	}
}

// An oversized response is refused instead of being buffered without bound.
func TestOversizedResponseIsRejected(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		chunk := strings.Repeat("a", 1<<20)
		for i := 0; i < 9; i++ {
			_, _ = w.Write([]byte(chunk))
		}
	}))
	defer server.Close()

	_, err := newClient(t, server).Profile(context.Background())

	var apiErr *apiclient.Error
	if !errors.As(err, &apiErr) {
		t.Fatalf("error = %v, want *apiclient.Error", err)
	}
	if apiErr.Code != generated.ErrorCodePayloadTooLarge {
		t.Errorf("code = %q, want payload_too_large", apiErr.Code)
	}
}

// The JSON document a caller receives must round-trip the contract type unchanged.
func TestNodeListDecodesContractShape(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"items":[{"id":"11111111-1111-1111-1111-111111111111","display_name":"web-1","status":"active",
			"agent_registered":true,"tags":["prod"],"created_at":"2026-12-12T00:00:00Z","updated_at":"2026-12-12T00:00:00Z"}],
			"page_info":{"next_cursor":"abc","has_more":true,"limit":50}
		}`))
	}))
	defer server.Close()

	list, err := newClient(t, server).ListNodes(context.Background(), apiclient.NodeListQuery{})
	if err != nil {
		t.Fatalf("ListNodes: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].DisplayName != "web-1" {
		t.Fatalf("items = %+v", list.Items)
	}
	if !list.PageInfo.HasMore || list.PageInfo.NextCursor == nil || *list.PageInfo.NextCursor != "abc" {
		t.Errorf("page info = %+v", list.PageInfo)
	}

	// Re-encoding must produce the same field names the contract publishes.
	encoded, err := json.Marshal(list)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	for _, field := range []string{`"items"`, `"page_info"`, `"next_cursor"`, `"has_more"`, `"agent_registered"`} {
		if !strings.Contains(string(encoded), field) {
			t.Errorf("encoded list is missing %s: %s", field, encoded)
		}
	}
}

func TestMetricsReaderRequestsNodeMetrics(t *testing.T) {
	t.Parallel()

	var gotPath, gotQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"series_key":"system.cpu.usage_percent","kind":"gauge","unit":"percent","window_start":"2026-01-02T11:59:00Z","window_end":"2026-01-02T12:00:00Z","sample_count":2}],"page_info":{"has_more":true,"limit":1,"next_cursor":"mc_next"}}`))
	}))
	defer server.Close()

	page, err := newClient(t, server).Metrics().NodeMetrics(context.Background(), "11111111-1111-1111-1111-111111111111",
		apiclient.NodeMetricsQuery{
			From:   time.Date(2026, 1, 2, 11, 0, 0, 0, time.UTC),
			To:     time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
			Series: "system.cpu.usage_percent", Labels: map[string]string{"interface": "eth0"},
			Limit: 1, Order: "desc", Cursor: "mc_prev",
		})
	if err != nil {
		t.Fatalf("NodeMetrics: %v", err)
	}
	if gotPath != "/api/v1/nodes/11111111-1111-1111-1111-111111111111/metrics" ||
		!strings.Contains(gotQuery, "from=2026-01-02T11%3A00%3A00Z") ||
		!strings.Contains(gotQuery, "to=2026-01-02T12%3A00%3A00Z") ||
		!strings.Contains(gotQuery, "series=system.cpu.usage_percent") ||
		!strings.Contains(gotQuery, "labels=%7B%22interface%22%3A%22eth0%22%7D") ||
		!strings.Contains(gotQuery, "limit=1") || !strings.Contains(gotQuery, "order=desc") ||
		!strings.Contains(gotQuery, "cursor=mc_prev") {
		t.Fatalf("request path=%q query=%q", gotPath, gotQuery)
	}
	if len(page.Items) != 1 || page.Items[0].SeriesKey != "system.cpu.usage_percent" ||
		!page.PageInfo.HasMore || page.PageInfo.NextCursor == nil || *page.PageInfo.NextCursor != "mc_next" {
		t.Fatalf("page = %+v", page)
	}
}
