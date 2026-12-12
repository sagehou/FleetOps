package mock

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/redact"
	"github.com/sagehou/FleetOps/internal/harness/report"
)

func newRecorder(t *testing.T) *report.Recorder {
	t.Helper()

	recorder, err := report.New(report.Options{Dir: t.TempDir(), SuiteName: "mock-test", Redactor: redact.New()})
	if err != nil {
		t.Fatalf("create recorder: %v", err)
	}

	return recorder
}

func TestServerRecordsRequests(t *testing.T) {
	t.Parallel()

	server, err := Start("test-mock", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), newRecorder(t))
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
	})

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL()+"/path?x=1", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	_ = resp.Body.Close()

	requests := server.Requests()
	if len(requests) != 1 {
		t.Fatalf("requests = %d, want 1", len(requests))
	}
	if requests[0].Status != http.StatusNoContent {
		t.Errorf("status = %d, want 204", requests[0].Status)
	}
	if server.RequestsTo("/path") != 1 {
		t.Errorf("RequestsTo = %d, want 1", server.RequestsTo("/path"))
	}

	server.Reset()
	if len(server.Requests()) != 0 {
		t.Error("Reset did not clear the recorded requests")
	}
}

func TestOIDCDiscoveryAndIssuer(t *testing.T) {
	t.Parallel()

	provider, err := StartOIDC(OIDCOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartOIDC: %v", err)
	}
	t.Cleanup(func() {
		_ = provider.Close()
	})

	doc := getJSON(t, provider.Issuer()+"/.well-known/openid-configuration")
	if doc["issuer"] != provider.Issuer() {
		t.Errorf("issuer = %v, want %s", doc["issuer"], provider.Issuer())
	}
	for _, field := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
		if doc[field] == "" || doc[field] == nil {
			t.Errorf("discovery document is missing %s", field)
		}
	}
}

func TestOIDCCodeIsSingleUse(t *testing.T) {
	t.Parallel()

	provider, err := StartOIDC(OIDCOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartOIDC: %v", err)
	}
	t.Cleanup(func() {
		_ = provider.Close()
	})

	code := provider.IssueCode("user-1", "user-1@example.test", []string{"mfa"}, "acr")

	token := postForm(t, provider.Issuer()+"/token", url.Values{
		"grant_type": {"authorization_code"},
		"code":       {code},
	})
	if token["access_token"] == nil {
		t.Fatal("first exchange returned no access token")
	}

	replay := postFormExpectingFailure(t, provider.Issuer()+"/token", url.Values{
		"grant_type": {"authorization_code"},
		"code":       {code},
	})
	if replay == "" {
		t.Fatal("a replayed authorization code must be rejected")
	}
}

func TestOIDCTokenEndpointOutage(t *testing.T) {
	t.Parallel()

	provider, err := StartOIDC(OIDCOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartOIDC: %v", err)
	}
	t.Cleanup(func() {
		_ = provider.Close()
	})

	provider.FailTokenEndpoint(1)
	code := provider.IssueCode("user-1", "user-1@example.test", nil, "")

	if err := postFormStatus(t, provider.Issuer()+"/token", url.Values{
		"grant_type": {"authorization_code"},
		"code":       {code},
	}); err != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", err)
	}

	// The outage was one request only; the same code must now be exchangeable.
	token := postForm(t, provider.Issuer()+"/token", url.Values{
		"grant_type": {"authorization_code"},
		"code":       {code},
	})
	if token["access_token"] == nil {
		t.Error("the provider did not recover after the simulated outage")
	}
}

func TestOIDCRevocation(t *testing.T) {
	t.Parallel()

	provider, err := StartOIDC(OIDCOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartOIDC: %v", err)
	}
	t.Cleanup(func() {
		_ = provider.Close()
	})

	code := provider.IssueCode("user-1", "user-1@example.test", nil, "")
	token := postForm(t, provider.Issuer()+"/token", url.Values{
		"grant_type": {"authorization_code"},
		"code":       {code},
	})
	accessToken, _ := token["access_token"].(string)
	if accessToken == "" {
		t.Fatal("no access token issued")
	}

	if _, _, _, ok := provider.Introspect(accessToken); !ok {
		t.Fatal("a fresh token must introspect successfully")
	}

	provider.RevokeAccessToken(accessToken)
	if _, _, _, ok := provider.Introspect(accessToken); ok {
		t.Error("a revoked token must not introspect successfully")
	}
}

func TestGotifyAcceptsAndDeduplicates(t *testing.T) {
	t.Parallel()

	gotify, err := StartGotify(GotifyOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartGotify: %v", err)
	}
	t.Cleanup(func() {
		_ = gotify.Close()
	})

	body := `{"title":"task failed","message":"task-1 failed","priority":5}`
	if status := postJSON(t, gotify.URL()+"/message?token="+gotify.Token(), body); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if status := postJSON(t, gotify.URL()+"/message?token="+gotify.Token(), body); status != http.StatusConflict {
		t.Fatalf("duplicate status = %d, want 409", status)
	}
	if len(gotify.Messages()) != 1 {
		t.Errorf("messages = %d, want 1", len(gotify.Messages()))
	}
}

func TestGotifyRejectsWrongToken(t *testing.T) {
	t.Parallel()

	gotify, err := StartGotify(GotifyOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartGotify: %v", err)
	}
	t.Cleanup(func() {
		_ = gotify.Close()
	})

	status := postJSON(t, gotify.URL()+"/message?token=wrong-token-value", `{"title":"x","message":"y"}`)
	if status != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", status)
	}
	if gotify.Failures() != 0 {
		t.Error("an authorization failure must not consume a retry budget")
	}
}

func TestGotifyOutageThenRecovery(t *testing.T) {
	t.Parallel()

	gotify, err := StartGotify(GotifyOptions{}, newRecorder(t))
	if err != nil {
		t.Fatalf("StartGotify: %v", err)
	}
	t.Cleanup(func() {
		_ = gotify.Close()
	})

	gotify.FailNext(1)
	body := `{"title":"task failed","message":"task-1 failed"}`

	if status := postJSON(t, gotify.URL()+"/message?token="+gotify.Token(), body); status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", status)
	}
	if gotify.Failures() != 1 {
		t.Errorf("failures = %d, want 1", gotify.Failures())
	}
	if status := postJSON(t, gotify.URL()+"/message?token="+gotify.Token(), body); status != http.StatusOK {
		t.Fatalf("status after recovery = %d, want 200", status)
	}
}

func TestHealthchecksRecordsPings(t *testing.T) {
	t.Parallel()

	healthchecks, err := StartHealthchecks(newRecorder(t))
	if err != nil {
		t.Fatalf("StartHealthchecks: %v", err)
	}
	t.Cleanup(func() {
		_ = healthchecks.Close()
	})

	if status := postJSON(t, healthchecks.PingURL("check-1"), ""); status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if status := postJSON(t, healthchecks.PingURL("check-1")+"/fail", ""); status != http.StatusOK {
		t.Fatalf("failure ping status = %d, want 200", status)
	}

	if healthchecks.PingsFor("check-1") != 2 {
		t.Errorf("pings = %d, want 2", healthchecks.PingsFor("check-1"))
	}

	pings := healthchecks.Pings()
	if len(pings) != 2 || pings[0].Kind != "success" || pings[1].Kind != "fail" {
		t.Errorf("pings = %+v, want one success then one fail", pings)
	}
}

func TestHealthchecksRejectsUnknownKind(t *testing.T) {
	t.Parallel()

	healthchecks, err := StartHealthchecks(newRecorder(t))
	if err != nil {
		t.Fatalf("StartHealthchecks: %v", err)
	}
	t.Cleanup(func() {
		_ = healthchecks.Close()
	})

	if status := postJSON(t, healthchecks.PingURL("check-1")+"/nonsense", ""); status != http.StatusNotFound {
		t.Errorf("status = %d, want 404", status)
	}
}

func TestMCP2026RequiresRoutingHeaders(t *testing.T) {
	t.Parallel()

	server, err := StartMCP(newRecorder(t))
	if err != nil {
		t.Fatalf("StartMCP: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
	})

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	// Without the routing headers the 2026 profile must refuse the request.
	req := newPost(t, server.URL(), body)
	req.Header.Set(HeaderProtocolRev, MCPRevision2026)
	resp := doRequest(t, req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status without routing headers = %d, want 400", resp.StatusCode)
	}

	// With them it must succeed.
	req = newPost(t, server.URL(), body)
	req.Header.Set(HeaderProtocolRev, MCPRevision2026)
	req.Header.Set(HeaderMcpMethod, "tools/list")
	req.Header.Set(HeaderMcpName, "tools/list")
	resp = doRequest(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("status with routing headers = %d, want 200", resp.StatusCode)
	}
}

func TestMCP2025NeedsSession(t *testing.T) {
	t.Parallel()

	server, err := StartMCP(newRecorder(t))
	if err != nil {
		t.Fatalf("StartMCP: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
	})

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	req := newPost(t, server.URL(), initBody)
	req.Header.Set(HeaderProtocolRev, MCPRevision2025)
	resp := doRequest(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}
	session := resp.Header.Get(HeaderSessionID)
	if session == "" {
		t.Fatal("initialize did not return a session id")
	}

	listBody := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`

	req = newPost(t, server.URL(), listBody)
	req.Header.Set(HeaderProtocolRev, MCPRevision2025)
	if status := doRequest(t, req).StatusCode; status != http.StatusBadRequest {
		t.Errorf("status without session = %d, want 400", status)
	}

	req = newPost(t, server.URL(), listBody)
	req.Header.Set(HeaderProtocolRev, MCPRevision2025)
	req.Header.Set(HeaderSessionID, session)
	if status := doRequest(t, req).StatusCode; status != http.StatusOK {
		t.Errorf("status with session = %d, want 200", status)
	}
}

func TestMCPLegacySSEIsRefused(t *testing.T) {
	t.Parallel()

	server, err := StartMCP(newRecorder(t))
	if err != nil {
		t.Fatalf("StartMCP: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
	})

	base := strings.TrimSuffix(server.URL(), "/mcp")
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, base+"/sse", nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	if status := doRequest(t, req).StatusCode; status != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want 405", status)
	}
}

func TestNormalizeRevision(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		MCPRevision2026:        MCPRevision2026,
		MCPRevision2025:        MCPRevision2025,
		"  " + MCPRevision2026: MCPRevision2026,
		"1999-01-01":           "",
		"":                     "",
	}
	for input, want := range cases {
		if got := NormalizeRevision(input); got != want {
			t.Errorf("NormalizeRevision(%q) = %q, want %q", input, got, want)
		}
	}
}

// --- helpers ---------------------------------------------------------------

func getJSON(t *testing.T, endpoint string) map[string]any {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, endpoint, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp := doRequest(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s answered %d", endpoint, resp.StatusCode)
	}

	return decodeJSON(t, resp)
}

func decodeJSON(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()

	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("decode response: %v", err)
	}

	return doc
}

func newPost(t *testing.T, endpoint, body string) *http.Request {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	return req
}

func doRequest(t *testing.T, req *http.Request) *http.Response {
	t.Helper()

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}

	return resp
}

func postJSON(t *testing.T, endpoint, body string) int {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp := doRequest(t, req)
	defer func() {
		_ = resp.Body.Close()
	}()

	return resp.StatusCode
}

func postForm(t *testing.T, endpoint string, form url.Values) map[string]any {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp := doRequest(t, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s answered %d", endpoint, resp.StatusCode)
	}

	return decodeJSON(t, resp)
}

func postFormExpectingFailure(t *testing.T, endpoint string, form url.Values) string {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp := doRequest(t, req)
	defer func() {
		_ = resp.Body.Close()
	}()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		t.Fatalf("read response: %v", err)
	}

	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		return ""
	}
	message, _ := doc["error"].(string)

	return message
}

func postFormStatus(t *testing.T, endpoint string, form url.Values) int {
	t.Helper()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp := doRequest(t, req)
	defer func() {
		_ = resp.Body.Close()
	}()

	return resp.StatusCode
}
