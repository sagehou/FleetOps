package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/agents"
	"github.com/sagehou/FleetOps/internal/controlplane/mcphttp"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/mcp"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// Capture registrations before delegating to the standard mux. Looking up only
// paths in the bundle would miss handlers that have no OpenAPI operation.
type contractMux struct {
	*http.ServeMux
	patterns []string
}

func (m *contractMux) Handle(pattern string, h http.Handler) {
	m.patterns = append(m.patterns, pattern)
	m.ServeMux.Handle(pattern, h)
}

func (m *contractMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(h))
}

type contractAuth struct {
	app.AuthService
	sessions   int
	signatures int
	bearers    int
}

func (a *contractAuth) Authenticate(context.Context, string, string) (app.AuthContext, error) {
	a.sessions++
	return app.AuthContext{}, app.SessionExpired("test session expired")
}

func (a *contractAuth) AuthenticateAgentRequest(context.Context, *http.Request, []byte) (app.Actor, error) {
	a.signatures++
	return app.Actor{}, errors.New("missing test signature")
}

func (a *contractAuth) AuthenticateBearer(context.Context, string) (app.Actor, error) {
	a.bearers++
	return app.Actor{}, errors.New("invalid test credential")
}

type contractSetup struct{ app.SetupService }

func (contractSetup) Status(context.Context) (app.SetupStatus, error) {
	return app.SetupStatus{}, nil
}

type contractOIDC struct{ app.OIDCService }

func (contractOIDC) ListEnabledProviders(context.Context) ([]app.OIDCProviderSummary, error) {
	return nil, nil
}

func contractServer(t *testing.T, mux *contractMux, auth *contractAuth) *Server {
	t.Helper()
	agentService, err := agents.New(agents.Config{Store: struct{ persistence.Store }{}})
	if err != nil {
		t.Fatal(err)
	}
	transport, err := mcphttp.New(mcphttp.Config{
		Core:       struct{ mcp.Handler }{},
		Sessions:   auth,
		AgentAuth:  auth,
		BearerAuth: auth,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Enable the adapter's optional surfaces. A request reaching an unimplemented
	// service method produces a 500, which fails the denial checks below.
	cfg := Config{
		Nodes:            struct{ app.NodeService }{},
		Agents:           agentService,
		AgentAuth:        auth,
		Telemetry:        struct{ app.TelemetryService }{},
		Discovery:        struct{ app.DiscoveryService }{},
		Logs:             struct{ app.LogService }{},
		Heartbeat:        struct{ app.HeartbeatService }{},
		Policies:         struct{ app.PolicyService }{},
		AgentConfig:      struct{ app.AgentConfigService }{},
		Tasks:            struct{ app.TaskService }{},
		Plans:            struct{ app.PlanService }{},
		TaskEngine:       struct{ app.TaskEngineService }{},
		Credentials:      struct{ app.CredentialService }{},
		MCPClientConfigs: struct{ app.MCPClientConfigService }{},
		Services: app.Services{
			Drift:      struct{ app.DriftService }{},
			Watchtower: struct{ app.WatchtowerService }{},
			Skills:     struct{ app.SkillService }{},
		},
		MCP: transport,
	}
	server, err := newServer(auth, contractSetup{}, contractOIDC{}, cfg, mux)
	if err != nil {
		t.Fatal(err)
	}
	return server
}

type routeSecurity []map[string][]string

func (requirements routeSecurity) alternatives(t *testing.T) string {
	t.Helper()
	if len(requirements) == 0 {
		return "public"
	}
	var names []string
	for _, requirement := range requirements {
		if len(requirement) != 1 {
			t.Fatalf("review anonymous or compound security requirement: %v", requirement)
		}
		for name, scopes := range requirement {
			if len(scopes) != 0 {
				t.Fatalf("review security scopes for %s", name)
			}
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return strings.Join(names, "|")
}

type routeSurface map[string]string

func declaredRoutes(t *testing.T) (routeSurface, []string) {
	t.Helper()
	data, err := os.ReadFile("../../../contracts/generated/fleetops.v1.bundle.json")
	if err != nil {
		t.Fatal(err)
	}
	var bundle struct {
		Security   routeSecurity
		Paths      map[string]map[string]json.RawMessage
		Components struct {
			Schemas struct {
				ErrorCode struct{ Enum []string }
			}
			Responses struct {
				Unauthorized struct {
					Content map[string]struct {
						Schema map[string]string
					}
				}
			}
		}
	}
	if err := json.Unmarshal(data, &bundle); err != nil {
		t.Fatal(err)
	}
	content := bundle.Components.Responses.Unauthorized.Content
	if content["application/problem+json"].Schema["$ref"] != "#/components/schemas/Problem" {
		t.Fatal("Unauthorized must reference the shared Problem schema")
	}
	routes := routeSurface{}
	for path, item := range bundle.Paths {
		for method, raw := range item {
			switch method {
			case "get", "post", "put", "patch", "delete", "head", "options", "trace":
			case "parameters", "description", "summary", "servers":
				continue
			default:
				if strings.HasPrefix(method, "x-") {
					continue
				}
				t.Fatalf("unhandled path item %s %s", method, path)
			}
			var op struct {
				Security  routeSecurity
				Responses map[string]struct {
					Ref     string `json:"$ref"`
					Content map[string]struct {
						Schema struct {
							Ref string `json:"$ref"`
						}
					}
				}
			}
			if err := json.Unmarshal(raw, &op); err != nil {
				t.Fatal(err)
			}
			if op.Security == nil {
				op.Security = bundle.Security
			}
			key := strings.ToUpper(method) + " " + path
			routes[key] = op.Security.alternatives(t)
			if path == "/mcp" {
				if op.Responses["401"].Content["application/problem+json"].Schema.Ref != "#/components/schemas/McpTransportProblem" {
					t.Error("MCP must declare its 401 transport problem")
				}
				continue
			}
			if routes[key] != "public" && op.Responses["401"].Ref != "#/components/responses/Unauthorized" {
				t.Errorf("%s missing shared 401 response", key)
			}
		}
	}
	return routes, bundle.Components.Schemas.ErrorCode.Enum
}

func routeGuard(key string) string {
	switch key {
	case "GET /api/v1/version", "GET /api/v1/capabilities", "GET /api/v1/health/live", "GET /api/v1/health/ready",
		"GET /api/v1/auth/setup/status", "POST /api/v1/auth/setup/begin", "POST /api/v1/auth/setup/complete",
		"POST /api/v1/auth/login", "POST /api/v1/auth/mfa/verify", "POST /api/v1/auth/mfa/enroll/complete",
		"GET /api/v1/auth/oidc/providers", "POST /api/v1/auth/oidc/providers/{providerId}/authorize",
		"GET /api/v1/auth/oidc/callback", "POST /api/v1/oauth/token", "POST /api/v1/oauth/rotate":
		return "public"
	case "POST /api/v1/agent/enroll":
		return "bootstrapToken"
	case "POST /api/v1/agents/{agentId}/rotate-credential":
		return "agentSignature"
	}
	if strings.Contains(key, " /api/v1/agent/") {
		return "agentSignature"
	}
	return "sessionCookie"
}

func checkRouteDenial(t *testing.T, server *Server, auth *contractAuth, key, guard string, codes []string) {
	t.Helper()
	method, path, _ := strings.Cut(key, " ")
	code := app.AuthCodeUnauthenticated
	if guard == "sessionCookie" {
		code = app.AuthCodeSessionExpired
	}
	if !slices.Contains(codes, code) {
		t.Fatalf("unknown ErrorCode %s", code)
	}
	probes := []string{"absent", "cookie", "bearer"}
	if guard == "bootstrapToken" {
		probes = append(probes, "oversize")
	}
	for _, probe := range probes {
		body := "{}"
		if probe == "oversize" {
			body = `{"bootstrap_token":"` + strings.Repeat("x", 257) + `"}`
		}
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-Id", "contract-probe")
		if probe == "cookie" {
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "synthetic"})
		}
		if probe == "bearer" {
			req.Header.Set("Authorization", "Bearer synthetic")
		}
		auth.sessions, auth.signatures = 0, 0
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		if guard == "bootstrapToken" {
			t.Logf("enrollment (%s): HTTP %d", probe, w.Code)
		}
		var problemBody generated.Problem
		if err := json.Unmarshal(w.Body.Bytes(), &problemBody); err != nil ||
			w.Code != http.StatusUnauthorized || problemBody.Status != http.StatusUnauthorized ||
			w.Header().Get("Content-Type") != "application/problem+json" ||
			w.Header().Get("X-Request-Id") != "contract-probe" || problemBody.RequestID != "contract-probe" ||
			string(problemBody.Code) != code || problemBody.Type != "/problems/"+code || problemBody.Title == "" {
			t.Errorf("%s (%s): want 401 Problem %s with request ID, got %d %s", key, probe, code, w.Code, problemBody.Code)
		}
		wantSignatures := 0
		if guard == "agentSignature" && probe == "absent" {
			wantSignatures = 1
		}
		if auth.sessions > 1 || auth.signatures > 1 ||
			(auth.sessions == 1) != (probe == "cookie" && guard == "sessionCookie") ||
			auth.signatures != wantSignatures {
			t.Errorf("%s (%s): session calls %d, signature calls %d", key, probe, auth.sessions, auth.signatures)
		}
	}
}

// Public means no pre-existing browser session is required. A challenge or
// setup cookie can still be required by the operation itself.
func checkPublicRoute(t *testing.T, server *Server, key string) {
	t.Helper()
	method, path, _ := strings.Cut(key, " ")
	req := httptest.NewRequest(method, path, strings.NewReader("{"))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	server.ServeHTTP(w, req)
	t.Logf("anonymous %s: HTTP %d", key, w.Code)
	want := app.AuthCodeValidationFailed
	switch key {
	case "GET /api/v1/version", "GET /api/v1/capabilities", "GET /api/v1/health/live", "GET /api/v1/health/ready", "GET /api/v1/auth/setup/status", "GET /api/v1/auth/oidc/providers":
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" {
			t.Errorf("%s anonymous read: got %d", key, w.Code)
		}
		return
	case "GET /api/v1/auth/oidc/callback":
		want = app.AuthCodeOIDCFailed
	case "POST /api/v1/auth/setup/complete", "POST /api/v1/auth/mfa/verify", "POST /api/v1/auth/mfa/enroll/complete":
		want = app.AuthCodeUnauthenticated
	}
	var result generated.Problem
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil ||
		w.Code != app.NewAuthError(want, "").Status || string(result.Code) != want {
		t.Errorf("%s anonymous probe: got %d %s, want %s", key, w.Code, result.Code, want)
	}
}

func checkTransportRoutes(t *testing.T, server *Server, auth *contractAuth) {
	t.Helper()
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		for _, path := range []string{"/sse", "/sse/", "/sse/messages"} {
			w := httptest.NewRecorder()
			server.ServeHTTP(w, httptest.NewRequest(method, path, nil))
			if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Content-Type") != "application/problem+json" {
				t.Errorf("%s %s: want explicit legacy transport rejection, got %d", method, path, w.Code)
			}
		}
	}
	t.Log("MCP: six legacy SSE probes checked")
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		checkTransportDenials(t, server, auth, method)
	}
}

func checkTransportDenials(t *testing.T, server *Server, auth *contractAuth, method string) {
	t.Helper()
	for _, probe := range []string{"absent", "cookie", "bearer", "signature"} {
		req := httptest.NewRequest(method, "http://localhost/mcp", nil)
		if method == http.MethodPost {
			req = httptest.NewRequest(method, "http://localhost/mcp", strings.NewReader("{}"))
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Request-Id", "contract-probe")
		var expected [3]int
		switch probe {
		case "cookie":
			req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "synthetic"})
			expected[0]++
		case "bearer":
			req.Header.Set("Authorization", "Bearer synthetic")
			expected[1]++
		case "signature":
			req.Header.Set(identity.HeaderAgentID, "synthetic")
			expected[2]++
		}
		auth.sessions, auth.bearers, auth.signatures = 0, 0, 0
		w := httptest.NewRecorder()
		server.ServeHTTP(w, req)
		calls := [3]int{auth.sessions, auth.bearers, auth.signatures}
		var result generated.MCPTransportProblem
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil || calls != expected ||
			w.Code != http.StatusUnauthorized || result.Status != http.StatusUnauthorized ||
			result.Code != app.AuthCodeUnauthenticated || result.RequestID != "contract-probe" ||
			w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s /mcp (%s): got %d %s, calls %v, want 401 with calls %v", method, probe, w.Code, result.Code, calls, expected)
		}
	}
	t.Logf("MCP: %s missing, session, bearer and signature denials checked", method)
}

func registeredRoutes(t *testing.T, codes []string) routeSurface {
	t.Helper()
	mux := &contractMux{ServeMux: http.NewServeMux()}
	auth := &contractAuth{}
	server := contractServer(t, mux, auth)
	routes := routeSurface{}
	for _, key := range mux.patterns {
		switch key {
		case "/", "/sse", "/sse/", "/mcp/":
			continue
		case "/mcp":
			checkTransportRoutes(t, server, auth)
			routes["POST /mcp"] = "agentSignature|bearerAuth|sessionCookie"
			routes["DELETE /mcp"] = "agentSignature|bearerAuth|sessionCookie"
			continue
		}
		method, path, ok := strings.Cut(key, " ")
		if !ok || !strings.HasPrefix(path, "/api/v1/") {
			t.Fatalf("unclassified registration %q", key)
		}
		if _, pattern := mux.Handler(httptest.NewRequest(method, path, nil)); pattern != key {
			t.Errorf("%s resolved to %s", key, pattern)
		}
		guard := routeGuard(key)
		routes[key] = guard
		if guard == "public" {
			checkPublicRoute(t, server, key)
		} else {
			checkRouteDenial(t, server, auth, key, guard, codes)
		}
	}
	return routes
}

type routeGap struct {
	key      string
	declared string
	guard    string
}

func knownRouteGaps(t *testing.T) map[routeGap]string {
	t.Helper()
	data, err := os.ReadFile("testdata/route-gaps.txt")
	if err != nil {
		t.Fatal(err)
	}
	gaps := map[routeGap]string{}
	for i, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] == "#" {
			continue
		}
		if len(fields) != 5 || !strings.Contains(fields[0], "/#") || fields[1] == fields[2] {
			t.Fatalf("invalid route gap on line %d", i+1)
		}
		gap := routeGap{key: fields[3] + " " + fields[4], declared: fields[1], guard: fields[2]}
		if _, exists := gaps[gap]; exists {
			t.Fatalf("duplicate gap on line %d", i+1)
		}
		gaps[gap] = fields[0]
	}
	return gaps
}

func routeDrift(declared, registered routeSurface, known map[routeGap]string) ([]string, []string) {
	keys := maps.Clone(declared)
	maps.Copy(keys, registered)
	remaining := maps.Clone(known)
	var report, violations []string
	for _, key := range slices.Sorted(maps.Keys(keys)) {
		spec, handler := declared[key], registered[key]
		if spec == "" {
			spec = "-"
		}
		if handler == "" {
			handler = "-"
		}
		gap := routeGap{key: key, declared: spec, guard: handler}
		status := "aligned"
		if spec != handler {
			status = known[gap]
			if status == "" {
				status = "unexpected"
				violations = append(violations, fmt.Sprintf("new gap %s: %s vs %s", key, spec, handler))
			}
			delete(remaining, gap)
		}
		report = append(report, fmt.Sprintf("%s | %s | %s | %s", key, spec, handler, status))
	}
	for gap := range remaining {
		violations = append(violations, fmt.Sprintf("stale gap %s: %s vs %s", gap.key, gap.declared, gap.guard))
	}
	slices.Sort(violations)
	return report, violations
}

func TestRouteContractInventory(t *testing.T) {
	declared, codes := declaredRoutes(t)
	registered := registeredRoutes(t, codes)
	if declared["POST /mcp"] == "" || registered["POST /mcp"] == "" {
		t.Error("POST /mcp must be declared and mounted")
	}
	known := knownRouteGaps(t)
	report, violations := routeDrift(declared, registered, known)
	t.Logf("OpenAPI=%d registered=%d union=%d known gaps=%d (including MCP)", len(declared), len(registered), len(report), len(known))
	t.Log("method path | OpenAPI security | adapter guard | status or follow-up")
	for _, row := range report {
		t.Log(row)
	}
	for _, violation := range violations {
		t.Error(violation)
	}
}

func TestRouteContractDetectsDrift(t *testing.T) {
	const key = "GET /api/v1/example/{id}"
	base := routeSurface{key: "sessionCookie"}
	missing := routeGap{key: key, declared: "sessionCookie", guard: "-"}
	allow := map[routeGap]string{missing: "example"}
	for _, tc := range []struct {
		name       string
		declared   routeSurface
		registered routeSurface
		known      map[routeGap]string
		want       int
	}{
		{"aligned", base, base, nil, 0},
		{"known", base, routeSurface{}, allow, 0},
		{"missing route", base, routeSurface{}, nil, 1},
		{"missing spec", routeSurface{}, base, nil, 1},
		{"wrong method", base, routeSurface{"POST /api/v1/example/{id}": "sessionCookie"}, nil, 2},
		{"renamed parameter", base, routeSurface{"GET /api/v1/example/{name}": "sessionCookie"}, nil, 2},
		{"wrong guard", base, routeSurface{key: "public"}, nil, 1},
		{"public now requires login", routeSurface{key: "public"}, base, nil, 1},
		{"resolved exception", base, base, allow, 1},
		{"removed exception", routeSurface{}, routeSurface{}, allow, 1},
		{"reversed difference", routeSurface{}, base, allow, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, violations := routeDrift(tc.declared, tc.registered, tc.known)
			if len(violations) != tc.want {
				t.Fatalf("want %d violations, got %v", tc.want, violations)
			}
		})
	}
}

func TestAgentRouteRejectsMixedCredentials(t *testing.T) {
	auth := &contractAuth{}
	server := contractServer(t, &contractMux{ServeMux: http.NewServeMux()}, auth)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/agents/00000000-0000-0000-0000-000000000001/rotate-credential", strings.NewReader("{}"))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-Request-Id", "mixed-agent")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "synthetic"})
	request.Header.Set("Authorization", "Bearer synthetic")
	request.Header.Set(identity.HeaderAgentID, "synthetic")
	recorder := httptest.NewRecorder()
	server.ServeHTTP(recorder, request)
	var problemBody generated.Problem
	if err := json.Unmarshal(recorder.Body.Bytes(), &problemBody); err != nil ||
		recorder.Code != http.StatusUnauthorized || problemBody.Code != app.AuthCodeUnauthenticated ||
		problemBody.RequestID != "mixed-agent" || auth.signatures != 0 || auth.sessions != 0 || auth.bearers != 0 {
		t.Fatalf("mixed Agent request: status=%d body=%s signatures=%d sessions=%d bearers=%d",
			recorder.Code, recorder.Body.String(), auth.signatures, auth.sessions, auth.bearers)
	}
}
