package command_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/cli/command"
	"github.com/sagehou/FleetOps/internal/cli/creds"
	"github.com/sagehou/FleetOps/internal/cli/messages"
	"github.com/sagehou/FleetOps/internal/cli/output"
	"github.com/sagehou/FleetOps/internal/cli/render"
)

// syntheticToken is a distinctive value so a leak assertion can search for it.
const syntheticToken = "synthetic-cli-token-value"

const syntheticCSRF = "synthetic-csrf-token"

// harness is one CLI invocation against a mock Control Plane.
type harness struct {
	t           *testing.T
	server      *httptest.Server
	stdout      bytes.Buffer
	stderr      bytes.Buffer
	credentials creds.Store
	credPath    string
	configPath  string
	env         []string
	stdin       io.Reader
}

// newHarness starts a mock Control Plane with the given handler and an empty credential store.
func newHarness(t *testing.T, handler http.Handler) *harness {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	return newHarnessWithServer(t, server)
}

// newHarnessWithServer builds a harness around an already-running server, so a test that needs
// several commands against one instance can share it.
func newHarnessWithServer(t *testing.T, server *httptest.Server) *harness {
	t.Helper()

	dir := t.TempDir()
	credPath := filepath.Join(dir, "credentials.json")

	return &harness{
		t:           t,
		server:      server,
		credentials: creds.NewStore(credPath),
		credPath:    credPath,
		configPath:  filepath.Join(dir, "config.json"),
	}
}

// withCredential stores a credential for the mock server.
func (h *harness) withCredential() *harness {
	h.t.Helper()

	if err := h.credentials.Save(creds.Credential{
		Method:    creds.MethodSession,
		Server:    h.server.URL,
		Token:     creds.Secret(syntheticToken),
		CSRFToken: creds.Secret(syntheticCSRF),
		CreatedAt: time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC),
	}); err != nil {
		h.t.Fatalf("Save credential: %v", err)
	}

	return h
}

// run executes one command line and returns its exit code.
func (h *harness) run(args ...string) int {
	h.t.Helper()

	env := command.Environment{
		Stdout:           &h.stdout,
		Stderr:           &h.stderr,
		Env:              h.env,
		Now:              func() time.Time { return time.Date(2026, 12, 12, 8, 0, 0, 0, time.UTC) },
		CredentialStore:  h.credentials,
		ConfigPath:       h.configPath,
		CredentialStream: h.stdin,
	}

	return command.Run(h.t.Context(), env, args)
}

// defaultArgs prepends the server flag so a command reaches the mock server.
func (h *harness) defaultArgs(args ...string) []string {
	return append([]string{"--server", h.server.URL}, args...)
}

// nodeJSON is a contract-shaped node document.
const nodeJSON = `{
	"id":"11111111-1111-1111-1111-111111111111",
	"display_name":"web-1",
	"hostname":"web-1.internal",
	"status":"active",
	"agent_registered":true,
	"tags":["prod"],
	"platform":{"os":"linux","architecture":"amd64","kernel":"6.8.0"},
	"last_heartbeat_at":"2026-12-12T07:59:00Z",
	"created_at":"2026-12-01T00:00:00Z",
	"updated_at":"2026-12-12T07:59:00Z"
}`

// nodeListJSON is a contract-shaped node list document.
const nodeListJSON = `{"items":[` + nodeJSON + `],"page_info":{"has_more":false,"limit":50}}`

// jsonHandler serves the given documents by path.
//
// A request for an undeclared path gets the contract's 404 shape. The handler never calls
// t.Errorf: it runs on the server goroutine, and a failure reported from there races with the
// test's own assertions. An unexpected path instead surfaces as a wrong exit code, which the
// caller already asserts.
func jsonHandler(t *testing.T, routes map[string]string) http.Handler {
	t.Helper()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		document, ok := routes[r.URL.Path]
		if !ok {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"type":"/problems/not_found","title":"Not found","status":404,"code":"not_found","request_id":"req-404"}`))

			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", "req-mock")
		_, _ = w.Write([]byte(document))
	})
}

// --- health -----------------------------------------------------------------

func TestHealthJSONIsStableAndLanguageNeutral(t *testing.T) {
	t.Parallel()

	document := `{"state":"ok","checked_at":"2026-12-12T08:00:00Z","version":"v1.2.3","api_version":"v1"}`
	h := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/health/ready": document})).withCredential()

	code := h.run(h.defaultArgs("health", "--output", "json")...)
	if code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}

	// The same command in both locales must produce identical bytes.
	en := h.stdout.String()
	h.stdout.Reset()
	h.env = []string{"LANG=zh_CN.UTF-8"}
	if code := h.run(h.defaultArgs("health", "--output", "json")...); code != output.ExitOK {
		t.Fatalf("exit code = %d", code)
	}
	if h.stdout.String() != en {
		t.Errorf("JSON output changed with the locale:\nen: %s\nzh: %s", en, h.stdout.String())
	}

	var report map[string]any
	if err := json.Unmarshal([]byte(en), &report); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	for _, field := range []string{"state", "checked_at", "version", "api_version"} {
		if _, ok := report[field]; !ok {
			t.Errorf("output is missing the contract field %q: %s", field, en)
		}
	}
}

func TestHealthHumanOutputIsLocalized(t *testing.T) {
	t.Parallel()

	document := `{"state":"ok","checked_at":"2026-12-12T08:00:00Z","version":"v1.2.3","api_version":"v1"}`

	en := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/health/ready": document})).withCredential()
	if code := en.run(en.defaultArgs("health")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, en.stderr.String())
	}

	zh := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/health/ready": document})).withCredential()
	zh.env = []string{"LANG=zh_CN.UTF-8"}
	if code := zh.run(zh.defaultArgs("health")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, zh.stderr.String())
	}

	if !strings.Contains(en.stdout.String(), "State") {
		t.Errorf("en-US output is missing the localized label: %s", en.stdout.String())
	}
	if !strings.Contains(zh.stdout.String(), "状态") {
		t.Errorf("zh-CN output is missing the localized label: %s", zh.stdout.String())
	}
	// The machine state value is never translated, in either language.
	for _, buffer := range []string{en.stdout.String(), zh.stdout.String()} {
		if !strings.Contains(buffer, "(ok)") {
			t.Errorf("output does not show the machine state: %s", buffer)
		}
	}
}

func TestHealthUnavailableExitsWithUnavailableCode(t *testing.T) {
	t.Parallel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"state":"unavailable","checked_at":"2026-12-12T08:00:00Z","version":"v1","api_version":"v1"}`))
	})
	h := newHarness(t, handler).withCredential()

	if code := h.run(h.defaultArgs("health", "--output", "json")...); code != output.ExitUnavailable {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUnavailable)
	}
}

// --- nodes ------------------------------------------------------------------

func TestNodesListJSONMatchesContractShape(t *testing.T) {
	t.Parallel()

	h := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/nodes": nodeListJSON})).withCredential()

	if code := h.run(h.defaultArgs("nodes", "list", "--output", "json")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}

	var list struct {
		Items []struct {
			ID          string   `json:"id"`
			DisplayName string   `json:"display_name"`
			Status      string   `json:"status"`
			Tags        []string `json:"tags"`
		} `json:"items"`
		PageInfo struct {
			HasMore bool `json:"has_more"`
			Limit   int  `json:"limit"`
		} `json:"page_info"`
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &list); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if len(list.Items) != 1 || list.Items[0].DisplayName != "web-1" {
		t.Fatalf("items = %+v", list.Items)
	}
	if list.Items[0].Status != "active" {
		t.Errorf("status = %q, want the machine enum value", list.Items[0].Status)
	}
	if list.PageInfo.Limit != 50 {
		t.Errorf("page limit = %d", list.PageInfo.Limit)
	}
}

func TestNodesListHumanOutputIsLocalized(t *testing.T) {
	t.Parallel()

	zh := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/nodes": nodeListJSON})).withCredential()
	zh.env = []string{"LANG=zh_CN.UTF-8"}
	if code := zh.run(zh.defaultArgs("nodes", "list")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, zh.stderr.String())
	}

	if !strings.Contains(zh.stdout.String(), "正常") {
		t.Errorf("zh-CN output does not localize the status word: %s", zh.stdout.String())
	}
	// The machine value stays visible next to the localized word.
	if !strings.Contains(zh.stdout.String(), "(active)") {
		t.Errorf("zh-CN output lost the machine status: %s", zh.stdout.String())
	}
	// Identifiers are never translated.
	if !strings.Contains(zh.stdout.String(), "11111111-1111-1111-1111-111111111111") {
		t.Errorf("zh-CN output lost the node id: %s", zh.stdout.String())
	}
}

func TestNodesListEmptyResultExplainsItself(t *testing.T) {
	t.Parallel()

	h := newHarness(t, jsonHandler(t, map[string]string{
		"/api/v1/nodes": `{"items":[],"page_info":{"has_more":false,"limit":50}}`,
	})).withCredential()

	if code := h.run(h.defaultArgs("nodes", "list")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "No nodes") {
		t.Errorf("output does not explain the empty state: %s", h.stdout.String())
	}
}

func TestNodesListForwardsFilters(t *testing.T) {
	t.Parallel()

	var gotQuery string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"page_info":{"has_more":false,"limit":50}}`))
	})
	h := newHarness(t, handler).withCredential()

	if code := h.run(h.defaultArgs("nodes", "list", "--limit", "20", "--status", "active", "--status", "degraded", "--search", "web")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	for _, want := range []string{"limit=20", "status=active", "status=degraded", "q=web"} {
		if !strings.Contains(gotQuery, want) {
			t.Errorf("query %q is missing %q", gotQuery, want)
		}
	}
}

func TestNodeGetSendsTheAuthenticatedRequest(t *testing.T) {
	t.Parallel()

	var gotCookie, gotCSRF, gotAuthorization string
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("fleetops_session")
		if cookie != nil {
			gotCookie = cookie.Value
		}
		gotCSRF = r.Header.Get("X-CSRF-Token")
		gotAuthorization = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nodeJSON))
	})
	h := newHarness(t, handler).withCredential()

	if code := h.run(h.defaultArgs("node", "get", "11111111-1111-1111-1111-111111111111", "--output", "json")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if gotCookie != syntheticToken || gotCSRF != syntheticCSRF || gotAuthorization != "" {
		t.Errorf("cookie=%q csrf=%q authorization=%q", gotCookie, gotCSRF, gotAuthorization)
	}
	if strings.Contains(h.stdout.String(), syntheticToken) || strings.Contains(h.stderr.String(), syntheticToken) {
		t.Error("the credential must never appear in command output")
	}
}

// --- collection policy ------------------------------------------------------

func TestCollectionPolicyJSONMatchesContractShape(t *testing.T) {
	t.Parallel()

	document := `{
		"resolved_from":"node",
		"policy_id":"22222222-2222-2222-2222-222222222222",
		"revision":3,
		"revision_id":"33333333-3333-3333-3333-333333333333",
		"categories":["basic","cpu"],
		"sampling":{"normal_seconds":60,"anomaly_seconds":15,"severe_anomaly_seconds":5},
		"upload":{"normal_seconds":900,"anomaly_seconds":300,"severe_anomaly_initial_seconds":60,"critical_events_immediate":true},
		"current_tier":"normal"
	}`
	h := newHarness(t, jsonHandler(t, map[string]string{
		"/api/v1/nodes/11111111-1111-1111-1111-111111111111/collection-policy": document,
	})).withCredential()

	if code := h.run(h.defaultArgs("collection-policy", "get", "11111111-1111-1111-1111-111111111111", "--output", "json")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}

	var policy map[string]any
	if err := json.Unmarshal(h.stdout.Bytes(), &policy); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	for _, field := range []string{"resolved_from", "revision", "revision_id", "categories", "sampling", "upload"} {
		if _, ok := policy[field]; !ok {
			t.Errorf("output is missing the contract field %q: %s", field, h.stdout.String())
		}
	}
}

func TestCollectionPolicyHumanOutputShowsResolvedSource(t *testing.T) {
	t.Parallel()

	document := `{
		"resolved_from":"node_group","revision":2,"revision_id":"33333333-3333-3333-3333-333333333333",
		"categories":["basic"],
		"sampling":{"normal_seconds":60,"anomaly_seconds":15,"severe_anomaly_seconds":5},
		"upload":{"normal_seconds":900,"anomaly_seconds":300,"severe_anomaly_initial_seconds":60}
	}`
	h := newHarness(t, jsonHandler(t, map[string]string{
		"/api/v1/nodes/11111111-1111-1111-1111-111111111111/collection-policy": document,
	})).withCredential()

	if code := h.run(h.defaultArgs("node", "collection-policy", "11111111-1111-1111-1111-111111111111")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	// The scope is a contract enum and is printed unchanged.
	if !strings.Contains(h.stdout.String(), "node_group") {
		t.Errorf("output lost the resolved scope: %s", h.stdout.String())
	}
}

// --- node metrics ------------------------------------------------------------

func TestNodeMetricsRequestsOnePageAndPreservesPageInfo(t *testing.T) {
	t.Parallel()

	var gotPath, gotQuery string
	requests := 0
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"page_info":{"has_more":true,"limit":2,"next_cursor":"mc_next"}}`))
	})
	h := newHarness(t, handler).withCredential()

	code := h.run(h.defaultArgs("node", "metrics",
		"--from", "2026-01-02T11:00:00Z", "--to", "2026-01-02T12:00:00Z",
		"--series", "system.cpu.usage_percent", "--labels", `{"interface":"eth0"}`,
		"--limit", "2", "--order", "desc", "--cursor", "mc_prev", "--output", "json",
		"11111111-1111-1111-1111-111111111111")...)
	if code != output.ExitOK {
		t.Fatalf("exit code = %d, want %d; stdout=%s stderr=%s", code, output.ExitOK, h.stdout.String(), h.stderr.String())
	}
	if requests != 1 || gotPath != "/api/v1/nodes/11111111-1111-1111-1111-111111111111/metrics" ||
		!strings.Contains(gotQuery, "from=2026-01-02T11%3A00%3A00Z") ||
		!strings.Contains(gotQuery, "series=system.cpu.usage_percent") ||
		!strings.Contains(gotQuery, "labels=%7B%22interface%22%3A%22eth0%22%7D") ||
		!strings.Contains(gotQuery, "limit=2") || !strings.Contains(gotQuery, "order=desc") ||
		!strings.Contains(gotQuery, "cursor=mc_prev") {
		t.Fatalf("requests=%d path=%q query=%q", requests, gotPath, gotQuery)
	}
	var page generated.NodeMetricList
	if err := json.Unmarshal(h.stdout.Bytes(), &page); err != nil {
		t.Fatalf("output is not a NodeMetricList: %v", err)
	}
	if page.Items == nil || !page.PageInfo.HasMore || page.PageInfo.NextCursor == nil ||
		*page.PageInfo.NextCursor != "mc_next" || page.PageInfo.Limit != 2 {
		t.Fatalf("output lost page_info: %+v", page)
	}
}

// --- error handling ---------------------------------------------------------

func TestAPIProblemIsRenderedInBothFormats(t *testing.T) {
	t.Parallel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"type":"/problems/permission_denied","title":"Forbidden","status":403,"code":"permission_denied","request_id":"req-9","recovery":"request_permission"}`))
	})

	jsonHarness := newHarness(t, handler).withCredential()
	if code := jsonHarness.run(jsonHarness.defaultArgs("nodes", "list", "--output", "json")...); code != output.ExitPermissionDenied {
		t.Fatalf("exit code = %d, want %d", code, output.ExitPermissionDenied)
	}
	if !strings.Contains(jsonHarness.stdout.String(), `"permission_denied"`) {
		t.Errorf("JSON error document = %s", jsonHarness.stdout.String())
	}
	if !strings.Contains(jsonHarness.stdout.String(), `"req-9"`) {
		t.Errorf("JSON error document lost the request id: %s", jsonHarness.stdout.String())
	}

	humanHarness := newHarness(t, handler).withCredential()
	if code := humanHarness.run(humanHarness.defaultArgs("nodes", "list")...); code != output.ExitPermissionDenied {
		t.Fatalf("exit code = %d", code)
	}
	// A human error goes to stderr so it never mixes with data on stdout.
	if humanHarness.stdout.String() != "" {
		t.Errorf("human error wrote to stdout: %s", humanHarness.stdout.String())
	}
	if !strings.Contains(humanHarness.stderr.String(), "permission_denied") {
		t.Errorf("stderr = %s", humanHarness.stderr.String())
	}
	if !strings.Contains(humanHarness.stderr.String(), "req-9") {
		t.Errorf("stderr lost the request id: %s", humanHarness.stderr.String())
	}
}

func TestUnauthenticatedWithoutCredentialExitsWithAuthCode(t *testing.T) {
	t.Parallel()

	// With no credential the CLI sends no Authorization header and lets the server answer; the
	// contract's 401 is what produces exit code 4. The CLI never invents a credential.
	var authorizations []string
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorizations = append(authorizations, r.Header.Get("Cookie"))
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"/problems/unauthenticated","title":"Unauthorized","status":401,"code":"unauthenticated","request_id":"req-401"}`))
	}))

	if code := h.run(h.defaultArgs("nodes", "list")...); code != output.ExitUnauthenticated {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUnauthenticated)
	}
	if len(authorizations) != 1 {
		t.Fatalf("%d requests were sent, want exactly one", len(authorizations))
	}
	if authorizations[0] != "" {
		t.Errorf("Authorization = %q, want no header without a stored credential", authorizations[0])
	}
	if !strings.Contains(h.stderr.String(), "unauthenticated") {
		t.Errorf("stderr = %s", h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "req-401") {
		t.Errorf("stderr lost the request id: %s", h.stderr.String())
	}
}

func TestMissingServerIsAConfigError(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if code := h.run("nodes", "list"); code != output.ExitConfig {
		t.Fatalf("exit code = %d, want %d", code, output.ExitConfig)
	}
	if !strings.Contains(h.stderr.String(), "FLEETOPS_SERVER") {
		t.Errorf("stderr does not name the environment variable: %s", h.stderr.String())
	}
}

func TestInsecureCredentialFileIsRefused(t *testing.T) {
	t.Parallel()

	var requests int
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	h.withCredential()
	if err := os.Chmod(h.credPath, 0o644); err != nil {
		t.Fatalf("Chmod: %v", err)
	}

	// An insecure credential file is a local configuration failure, not an authentication one.
	if code := h.run(h.defaultArgs("nodes", "list")...); code != output.ExitConfig {
		t.Fatalf("exit code = %d, want %d", code, output.ExitConfig)
	}
	if requests != 0 {
		t.Errorf("%d requests were sent with an unusable credential", requests)
	}
	if strings.Contains(h.stderr.String(), syntheticToken) {
		t.Error("the permission error must not print the credential")
	}
}

func TestUnknownCommandIsAUsageError(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	if code := h.run("teleport"); code != output.ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUsage)
	}
	if !strings.Contains(h.stderr.String(), "teleport") {
		t.Errorf("stderr does not name the rejected command: %s", h.stderr.String())
	}
}

// A misspelled command is the most common script failure, so `--output json` must still produce a
// parseable document on stdout rather than prose on stderr.
func TestUnknownCommandHonoursJSONOutput(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	if code := h.run("teleport", "--output", "json"); code != output.ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUsage)
	}
	if h.stderr.String() != "" {
		t.Errorf("JSON mode wrote to stderr: %s", h.stderr.String())
	}

	var document struct {
		Error struct {
			Code    string `json:"code"`
			Detail  string `json:"detail"`
			Title   string `json:"title"`
			Status  int    `json:"status"`
			Message string `json:"message"`
		} `json:"error"`
		ExitCode int `json:"exit_code"`
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &document); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, h.stdout.String())
	}
	if document.ExitCode != output.ExitUsage {
		t.Errorf("exit_code in the document = %d, want %d", document.ExitCode, output.ExitUsage)
	}
	// The rejected command is visible to a script that only reads the document.
	if !strings.Contains(h.stdout.String(), "teleport") {
		t.Errorf("document does not name the rejected command: %s", h.stdout.String())
	}
	if document.Error.Code == "" {
		t.Errorf("document has no stable code: %s", h.stdout.String())
	}
}

// The same rule applies when the command line fails before dispatch, for example an unknown flag.
func TestUnknownFlagHonoursJSONOutput(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	if code := h.run("--output", "json", "--nope"); code != output.ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUsage)
	}
	if h.stderr.String() != "" {
		t.Errorf("JSON mode wrote to stderr: %s", h.stderr.String())
	}
	var document map[string]any
	if err := json.Unmarshal(h.stdout.Bytes(), &document); err != nil {
		t.Fatalf("output is not JSON: %v (%s)", err, h.stdout.String())
	}
	if document["exit_code"] != float64(output.ExitUsage) {
		t.Errorf("exit_code = %v, want %d", document["exit_code"], output.ExitUsage)
	}
}

func TestUnknownOutputFormatIsRejected(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	if code := h.run(h.defaultArgs("nodes", "list", "--output", "yaml")...); code != output.ExitUsage {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUsage)
	}
}

// The documented rule is exact matching on the canonical tag. These cases pin the behaviour the
// documentation describes, so the prose and the resolver cannot drift apart again.
func TestLanguageMatchingIsExactOnTheCanonicalTag(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		env      []string
		language string
		wantOK   bool
		want     string
	}{
		{name: "lower-case region is the same tag", language: "zh-cn", wantOK: true, want: "zh-CN"},
		{name: "bare language is not expanded", language: "zh", wantOK: false},
		{name: "another region is not approximated", language: "zh-TW", wantOK: false},
		{name: "POSIX form is normalized", env: []string{"LANG=zh_CN.UTF-8"}, wantOK: true, want: "zh-CN"},
		{name: "bare environment language falls back", env: []string{"LANG=zh"}, wantOK: true, want: "en-US"},
		{name: "C locale means no preference", env: []string{"LC_ALL=C"}, wantOK: true, want: "en-US"},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()

			h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
			h.env = testCase.env

			args := []string{"status", "--output", "json"}
			if testCase.language != "" {
				args = append(args, "--language", testCase.language)
			}
			code := h.run(args...)

			if !testCase.wantOK {
				if code != output.ExitConfig {
					t.Fatalf("exit code = %d, want %d (stdout %s)", code, output.ExitConfig, h.stdout.String())
				}
				// JSON mode puts the error document on stdout, so that is where the rejected tag
				// must be readable.
				if !strings.Contains(h.stdout.String(), testCase.language) {
					t.Errorf("the error document does not name the rejected tag: %s", h.stdout.String())
				}

				return
			}

			if code != output.ExitOK {
				t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
			}
			var document struct {
				Language string `json:"language"`
			}
			if err := json.Unmarshal(h.stdout.Bytes(), &document); err != nil {
				t.Fatalf("output is not JSON: %v", err)
			}
			if document.Language != testCase.want {
				t.Errorf("language = %q, want %q", document.Language, testCase.want)
			}
		})
	}
}

func TestUnsupportedExplicitLanguageIsRejected(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).withCredential()

	if code := h.run(h.defaultArgs("nodes", "list", "--language", "de-DE")...); code != output.ExitConfig {
		t.Fatalf("exit code = %d, want %d", code, output.ExitConfig)
	}
	if !strings.Contains(h.stderr.String(), "de-DE") {
		t.Errorf("stderr does not name the rejected language: %s", h.stderr.String())
	}
}

func TestTransportFailureExitsWithUnavailable(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := server.URL
	server.Close()

	dir := t.TempDir()
	credPath := filepath.Join(dir, "credentials.json")
	store := creds.NewStore(credPath)
	if err := store.Save(creds.Credential{Method: creds.MethodSession, Server: url, Token: creds.Secret(syntheticToken)}); err != nil {
		t.Fatalf("Save: %v", err)
	}

	var stdout, stderr bytes.Buffer
	code := command.Run(t.Context(), command.Environment{
		Stdout:          &stdout,
		Stderr:          &stderr,
		Env:             nil,
		CredentialStore: store,
		ConfigPath:      filepath.Join(dir, "config.json"),
	}, []string{"--server", url, "nodes", "list", "--output", "json"})

	if code != output.ExitUnavailable {
		t.Fatalf("exit code = %d, want %d (stderr %s)", code, output.ExitUnavailable, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"transport":true`) {
		t.Errorf("JSON error document does not flag the transport failure: %s", stdout.String())
	}
}

// --- login / logout / status ------------------------------------------------

func TestLoginVerifiesThenStoresCredential(t *testing.T) {
	t.Parallel()

	h := newHarness(t, jsonHandler(t, map[string]string{
		"/api/v1/auth/session": `{"user":{"id":"44444444-4444-4444-4444-444444444444","username":"sage"},"session":{},"csrf_token":"synthetic-csrf-response"}`,
	}))
	h.env = []string{"FLEETOPS_SESSION=" + syntheticToken}

	if code := h.run(h.defaultArgs("login", "--output", "json")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}

	var document struct {
		Username string `json:"username"`
		Stored   bool   `json:"stored"`
		Source   string `json:"token_source"`
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &document); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if document.Username != "sage" {
		t.Errorf("username = %q", document.Username)
	}
	// An environment credential is already available to every command, so it is not written.
	if document.Stored {
		t.Error("an environment credential must not be written to disk")
	}
	if document.Source != "environment" {
		t.Errorf("source = %q", document.Source)
	}
	if _, err := h.credentials.Load(); err == nil {
		t.Error("an environment credential must not create a credential file")
	}
	if strings.Contains(h.stdout.String(), syntheticToken) {
		t.Error("login output must not contain the credential")
	}
}

func TestLoginRejectsTokenOnTheCommandLine(t *testing.T) {
	t.Parallel()

	var requests int
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))

	if code := h.run(h.defaultArgs("login", "--token", syntheticToken)...); code != output.ExitConfig {
		t.Fatalf("exit code = %d, want %d", code, output.ExitConfig)
	}
	if requests != 0 {
		t.Errorf("%d requests were sent despite a rejected --token", requests)
	}
	if strings.Contains(h.stdout.String(), syntheticToken) || strings.Contains(h.stderr.String(), syntheticToken) {
		t.Error("the rejected credential must not be echoed")
	}

	// The message must not send the reader back to the flag it just refused, and it must not
	// mention a `--stdin` flag that does not exist.
	message := h.stderr.String()
	if strings.Contains(message, "--token") {
		t.Errorf("the rejection points at the flag it rejected: %s", message)
	}
	if strings.Contains(message, "--stdin") {
		t.Errorf("the rejection invents a --stdin flag: %s", message)
	}
	for _, want := range []string{"FLEETOPS_SESSION", "stdin"} {
		if !strings.Contains(message, want) {
			t.Errorf("the rejection does not mention %q: %s", want, message)
		}
	}
}

// An empty pipe is not a credential, and the hint must describe the pipe rather than a flag.
func TestLoginWithEmptyStdinExplainsStdin(t *testing.T) {
	t.Parallel()

	var requests int
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))
	h.stdin = strings.NewReader("   \n")

	if code := h.run(h.defaultArgs("login")...); code != output.ExitConfig {
		t.Fatalf("exit code = %d, want %d", code, output.ExitConfig)
	}
	if requests != 0 {
		t.Errorf("%d requests were sent without a credential", requests)
	}

	message := h.stderr.String()
	if strings.Contains(message, "--stdin") || strings.Contains(message, "--token") {
		t.Errorf("the hint names a flag that does not exist: %s", message)
	}
	if !strings.Contains(message, "stdin") {
		t.Errorf("the hint does not mention stdin: %s", message)
	}
	if !strings.Contains(message, "FLEETOPS_SESSION") {
		t.Errorf("the hint does not offer the environment variable: %s", message)
	}
}

// A credential piped on stdin is accepted and stored, which is the supported interactive path.
func TestLoginReadsTheCredentialFromStdin(t *testing.T) {
	t.Parallel()

	h := newHarness(t, jsonHandler(t, map[string]string{
		"/api/v1/auth/session": `{"user":{"id":"44444444-4444-4444-4444-444444444444","username":"sage"},"session":{},"csrf_token":"synthetic-csrf-response"}`,
	}))
	h.stdin = strings.NewReader(syntheticToken + "\n")

	if code := h.run(h.defaultArgs("login", "--output", "json")...); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}

	credential, err := h.credentials.Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if credential.Token.Reveal() != syntheticToken || credential.Method != creds.MethodSession ||
		credential.CSRFToken.Reveal() != "synthetic-csrf-response" {
		t.Error("the stored session credential does not match the verified session")
	}
	// The stored credential is bound to the server that verified it.
	if credential.Server != h.server.URL {
		t.Errorf("credential server = %q, want %q", credential.Server, h.server.URL)
	}
	if strings.Contains(h.stdout.String(), syntheticToken) {
		t.Error("login output must not contain the credential")
	}
}

// A credential is bound to the server it was issued for. Using it against another server would
// hand one deployment's token to a different deployment, so it must simply not be sent.
func TestStoredCredentialIsNotSentToAnotherServer(t *testing.T) {
	t.Parallel()

	const profile = `{"user":{"id":"44444444-4444-4444-4444-444444444444","username":"sage"},"session":{},"csrf_token":"synthetic-csrf-response"}`

	// Server A issues the credential. It arrives on stdin rather than in the environment: an
	// environment credential is deliberately never written to disk, so only the piped form leaves a
	// stored credential behind, which is the case under test here.
	serverA := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/auth/session": profile}))
	serverA.stdin = strings.NewReader(syntheticToken + "\n")
	if code := serverA.run(serverA.defaultArgs("login")...); code != output.ExitOK {
		t.Fatalf("login against A: exit code = %d, stderr = %s", code, serverA.stderr.String())
	}
	if _, err := serverA.credentials.Load(); err != nil {
		t.Fatalf("login did not store a credential: %v", err)
	}

	// Server B must not receive it.
	var cookies []string
	serverB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookies = append(cookies, r.Header.Get("Cookie"))
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"/problems/unauthenticated","title":"Unauthorized","status":401,"code":"unauthenticated","request_id":"req-b"}`))
	}))
	t.Cleanup(serverB.Close)

	// The same credential file is reused, which is exactly the "switch --server" scenario.
	other := newHarnessWithServer(t, serverB)
	other.credentials = serverA.credentials
	other.credPath = serverA.credPath

	if code := other.run(other.defaultArgs("nodes", "list")...); code != output.ExitUnauthenticated {
		t.Fatalf("exit code = %d, want %d (stderr %s)", code, output.ExitUnauthenticated, other.stderr.String())
	}
	if len(cookies) != 1 {
		t.Fatalf("%d requests reached server B, want exactly one", len(cookies))
	}
	if cookies[0] != "" {
		t.Errorf("server B received Cookie %q; a session issued for %s must never be sent to %s",
			cookies[0], serverA.server.URL, serverB.URL)
	}

	// The operator is told why, rather than being left with a bare 401.
	if !strings.Contains(other.stderr.String(), serverA.server.URL) {
		t.Errorf("the failure does not name the server that holds the credential: %s", other.stderr.String())
	}
	if strings.Contains(other.stderr.String(), syntheticToken) || strings.Contains(other.stdout.String(), syntheticToken) {
		t.Error("the credential leaked into command output")
	}
}

// The same credential is used for the server that issued it, including a trailing-slash spelling.
func TestStoredCredentialIsSentToItsOwnServer(t *testing.T) {
	t.Parallel()

	var cookies, csrfTokens []string
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, _ := r.Cookie("fleetops_session")
		if cookie != nil {
			cookies = append(cookies, cookie.Value)
		} else {
			cookies = append(cookies, "")
		}
		csrfTokens = append(csrfTokens, r.Header.Get("X-CSRF-Token"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(nodeListJSON))
	}))
	h.withCredential()

	if code := h.run("--server", h.server.URL+"/", "nodes", "list", "--output", "json"); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if len(cookies) != 1 || cookies[0] != syntheticToken || csrfTokens[0] != syntheticCSRF {
		t.Errorf("cookies=%v csrf=%v, want the stored browser session", cookies, csrfTokens)
	}
}

func TestLoginFailsWhenTheCredentialIsRejected(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"type":"/problems/unauthenticated","title":"Unauthenticated","status":401,"code":"unauthenticated","request_id":"req-1"}`))
	}))
	h.env = []string{"FLEETOPS_SESSION=" + syntheticToken}

	if code := h.run(h.defaultArgs("login")...); code != output.ExitUnauthenticated {
		t.Fatalf("exit code = %d, want %d", code, output.ExitUnauthenticated)
	}
	if _, err := h.credentials.Load(); err == nil {
		t.Error("a rejected credential must not be stored")
	}
}

func TestLogoutRemovesTheCredential(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).withCredential()

	if code := h.run("logout", "--output", "json"); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if _, err := h.credentials.Load(); err == nil {
		t.Error("logout must remove the stored credential")
	}
	if !strings.Contains(h.stdout.String(), `"removed":true`) {
		t.Errorf("output = %s", h.stdout.String())
	}
}

func TestStatusReportsWithoutACredential(t *testing.T) {
	t.Parallel()

	var requests int
	h := newHarness(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests++
		w.WriteHeader(http.StatusOK)
	}))

	if code := h.run("--server", h.server.URL, "status", "--output", "json"); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if requests != 0 {
		t.Errorf("status sent %d requests; it must report local state only", requests)
	}

	var document struct {
		Server            string `json:"server"`
		CredentialPresent bool   `json:"credential_present"`
		Language          string `json:"language"`
		APIVersion        string `json:"api_version"`
	}
	if err := json.Unmarshal(h.stdout.Bytes(), &document); err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if document.CredentialPresent {
		t.Error("status reports a credential that does not exist")
	}
	if document.APIVersion != "v1" {
		t.Errorf("api_version = %q", document.APIVersion)
	}
	if document.Language != "en-US" {
		t.Errorf("language = %q", document.Language)
	}
}

func TestStatusHumanOutputIsLocalized(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	h.env = []string{"LANG=zh_CN.UTF-8"}

	if code := h.run("--server", h.server.URL, "status"); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "未登录") {
		t.Errorf("zh-CN status does not explain the signed-out state: %s", h.stdout.String())
	}
}

// --- help -------------------------------------------------------------------

func TestHelpIsLocalized(t *testing.T) {
	t.Parallel()

	en := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if code := en.run("--help"); code != output.ExitOK {
		t.Fatalf("exit code = %d", code)
	}
	zh := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	zh.env = []string{"LANG=zh_CN.UTF-8"}
	if code := zh.run("--help"); code != output.ExitOK {
		t.Fatalf("exit code = %d", code)
	}

	if !strings.Contains(en.stdout.String(), "Commands") {
		t.Errorf("en-US help is missing the command heading: %s", en.stdout.String())
	}
	if !strings.Contains(zh.stdout.String(), "命令") {
		t.Errorf("zh-CN help is missing the localized heading: %s", zh.stdout.String())
	}
	// The command lines themselves are never localized.
	for _, usage := range []string{"nodes list", "collection-policy get", "node metrics"} {
		if !strings.Contains(zh.stdout.String(), usage) {
			t.Errorf("zh-CN help lost the usage line %q", usage)
		}
	}
}

func TestVersionIsMachineReadableJSON(t *testing.T) {
	t.Parallel()

	h := newHarness(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	if code := h.run("--version"); code != output.ExitOK {
		t.Fatalf("exit code = %d", code)
	}

	var info map[string]any
	if err := json.Unmarshal(h.stdout.Bytes(), &info); err != nil {
		t.Fatalf("version output is not JSON: %v", err)
	}
	for _, field := range []string{"version", "goVersion", "goos", "goarch"} {
		if _, ok := info[field]; !ok {
			t.Errorf("version output is missing %q: %s", field, h.stdout.String())
		}
	}
	// The document is written by i18n.WriteJSON, the same encoder the other binaries use, so it
	// must not HTML-escape and must end with exactly one newline.
	if strings.Contains(h.stdout.String(), `\u003c`) {
		t.Errorf("version output HTML-escapes: %s", h.stdout.String())
	}
	if !strings.HasSuffix(h.stdout.String(), "}\n") {
		t.Errorf("version output must be one line ending in a newline: %q", h.stdout.String())
	}
}

// Every command documented in help must be dispatched rather than rejected as unknown.
func TestDocumentedCommandsAreDispatchable(t *testing.T) {
	t.Parallel()

	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[],"page_info":{"has_more":false,"limit":50}}`))
	})

	cases := [][]string{
		{"nodes", "list", "--help"},
		{"node", "get", "--help"},
		{"node", "metrics", "--help"},
		{"collection-policy", "get", "--help"},
		{"login", "--help"},
		{"logout", "--help"},
		{"status", "--help"},
		{"health", "--help"},
	}
	for _, args := range cases {
		h := newHarness(t, handler)
		if code := h.run(args...); code != output.ExitOK {
			t.Errorf("%v exit code = %d, want help to succeed (stderr %s)", args, code, h.stderr.String())
		}
	}
}

// The renderer is exercised directly too, because a formatting regression is invisible to a
// JSON-only assertion.
func TestRendererAlignsLabelsAndLocalizesValues(t *testing.T) {
	t.Parallel()

	catalog, err := messages.For("zh-CN")
	if err != nil {
		t.Fatalf("messages.For: %v", err)
	}
	var buffer bytes.Buffer
	render.New(catalog).Node(&buffer, generated.Node{
		ID:              "11111111-1111-1111-1111-111111111111",
		DisplayName:     "web-1",
		Status:          generated.NodeStatusActive,
		AgentRegistered: true,
		Tags:            []string{"prod"},
		CreatedAt:       time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		UpdatedAt:       time.Date(2026, 12, 12, 7, 59, 0, 0, time.UTC),
	})

	rendered := buffer.String()
	if !strings.Contains(rendered, "正常") {
		t.Errorf("renderer did not localize the status: %s", rendered)
	}
	if !strings.Contains(rendered, "(active)") {
		t.Errorf("renderer lost the machine status: %s", rendered)
	}
	if !strings.Contains(rendered, "2026-12-12T07:59:00Z") {
		t.Errorf("renderer did not keep the UTC timestamp: %s", rendered)
	}
	// Every label line must start its value at the same column. The block pads after the colon,
	// so the colon is not the alignment point; the offset is counted in runes, which is the unit
	// fmt pads with and a zh-CN label is multi-byte.
	var valueColumns []int
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.HasPrefix(line, "  ") {
			continue
		}
		colon := strings.Index(line, ":")
		if colon < 0 {
			continue
		}
		rest := line[colon+1:]
		trimmed := strings.TrimLeft(rest, " ")
		if trimmed == "" || len(trimmed) == len(rest) {
			// The colon belongs to the value, not to a label.
			continue
		}
		valueColumns = append(valueColumns, utf8.RuneCountInString(line[:len(line)-len(trimmed)]))
	}
	if len(valueColumns) < 3 {
		t.Fatalf("expected several label lines, got %d: %s", len(valueColumns), rendered)
	}
	for _, column := range valueColumns {
		if column != valueColumns[0] {
			t.Errorf("values are not aligned: %v (rendered %s)", valueColumns, rendered)

			break
		}
	}
}

// A local configuration file must be able to supply the server, so no flag is required.
func TestServerCanComeFromConfigFile(t *testing.T) {
	t.Parallel()

	h := newHarness(t, jsonHandler(t, map[string]string{"/api/v1/nodes": nodeListJSON})).withCredential()
	if err := os.WriteFile(h.configPath, []byte(`{"server":"`+h.server.URL+`"}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	if code := h.run("nodes", "list", "--output", "json"); code != output.ExitOK {
		t.Fatalf("exit code = %d, stderr = %s", code, h.stderr.String())
	}
	if !strings.Contains(h.stdout.String(), "web-1") {
		t.Errorf("output = %s", h.stdout.String())
	}
}
