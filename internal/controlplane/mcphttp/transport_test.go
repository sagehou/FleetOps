package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/mcpcompat"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// stubCore records every dispatched call and answers with a stable result.
type stubCore struct {
	mu    sync.Mutex
	calls []mcp.Call
	reply *mcp.Reply
}

// Handle implements mcp.Handler.
func (s *stubCore) Handle(_ context.Context, call mcp.Call) mcp.Reply {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, call)
	if s.reply != nil {
		return *s.reply
	}
	return mcp.Reply{Status: http.StatusOK, Body: &mcp.ResponseBody{JSONRPC: "2.0", ID: requestIDFromBody(call.Body), Result: map[string]any{"ok": true}}}
}

// requestIDFromBody reads the JSON-RPC id so a stub response echoes the request.
func requestIDFromBody(body []byte) json.RawMessage {
	var request struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(body, &request); err != nil {
		return nil
	}
	return request.ID
}

// stubSessions authenticates one cookie token for one origin.
type stubSessions struct {
	user   domain.User
	origin string
	err    error
}

// Authenticate implements SessionAuthenticator.
func (s *stubSessions) Authenticate(_ context.Context, token, origin string) (app.AuthContext, error) {
	if s.err != nil {
		return app.AuthContext{}, s.err
	}
	if token != "session-token" {
		return app.AuthContext{}, errors.New("invalid session")
	}
	if s.origin != "" && origin != s.origin {
		return app.AuthContext{}, errors.New("the session is bound to another origin")
	}
	user := s.user
	if user.ID == "" {
		user = ownerUser()
	}
	return app.AuthContext{User: user}, nil
}

// multiSessions authenticates several users by token.
type multiSessions struct {
	users  map[string]domain.User
	origin string
}

// Authenticate implements SessionAuthenticator.
func (s *multiSessions) Authenticate(_ context.Context, token, origin string) (app.AuthContext, error) {
	user, ok := s.users[token]
	if !ok || origin != s.origin {
		return app.AuthContext{}, errors.New("invalid session")
	}
	return app.AuthContext{User: user}, nil
}

// stubAgents authenticates one signed Agent request.
type stubAgents struct {
	actor app.Actor
	body  []byte
	err   error
}

// AuthenticateAgentRequest implements AgentAuthenticator.
func (s *stubAgents) AuthenticateAgentRequest(_ context.Context, _ *http.Request, body []byte) (app.Actor, error) {
	s.body = append([]byte(nil), body...)
	if s.err != nil {
		return app.Actor{}, s.err
	}
	return s.actor, nil
}

// ownerUser is a human owner with instance scope.
func ownerUser() domain.User {
	return domain.User{
		ID:       domain.UserID("user-1"),
		Username: "owner",
		Role:     domain.RoleOwner,
		Scopes:   []domain.ResourceScope{domain.InstanceScope()},
	}
}

// agentActor is an enrolled Agent bound to one node and one owning user.
func agentActor() app.Actor {
	owner := domain.UserID("user-1")
	return app.Actor{
		Principal:    domain.Principal{Kind: contract.PrincipalKindAgent, ID: "agent-1"},
		OwningUserID: &owner,
		Scopes:       []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}},
	}
}

// newTestHandler builds a handler with stubs unless the test overrides them.
func newTestHandler(t *testing.T, cfg Config) (*Handler, *stubCore) {
	t.Helper()
	core, ok := cfg.Core.(*stubCore)
	if !ok {
		core = &stubCore{}
		cfg.Core = core
	}
	if cfg.Sessions == nil && cfg.AgentAuth == nil {
		cfg.Sessions = &stubSessions{origin: "http://127.0.0.1:8080"}
	}
	handler, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return handler, core
}

// jsonRequest builds one request. The caller decides whether to attach a cookie.
func jsonRequest(t *testing.T, method, path, body string, headers map[string]string) *http.Request {
	t.Helper()
	request := httptest.NewRequest(method, "http://127.0.0.1:8080"+path, strings.NewReader(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	return request
}

// withSession attaches the browser session cookie.
func withSession(request *http.Request) *http.Request {
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	return request
}

// perform runs one request and returns the recorder.
func perform(t *testing.T, handler *Handler, request *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	return recorder
}

// decodeProblem decodes a transport Problem.
func decodeProblem(t *testing.T, recorder *httptest.ResponseRecorder) generated.Problem {
	t.Helper()
	var problem generated.Problem
	if err := json.Unmarshal(recorder.Body.Bytes(), &problem); err != nil {
		t.Fatalf("decode problem %q: %v", recorder.Body.String(), err)
	}
	return problem
}

// responseEnvelope is one JSON-RPC answer.
type responseEnvelope struct {
	Result json.RawMessage `json:"result"`
	Error  *mcp.RPCError   `json:"error"`
}

// decodeEnvelope decodes a JSON-RPC answer.
func decodeEnvelope(t *testing.T, recorder *httptest.ResponseRecorder) responseEnvelope {
	t.Helper()
	var envelope responseEnvelope
	if err := json.Unmarshal(recorder.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode envelope %q: %v", recorder.Body.String(), err)
	}
	return envelope
}

// TestStatelessRequestReachesCore proves a 2026 request is authenticated, validated and
// dispatched without any protocol session.
func TestStatelessRequestReachesCore(t *testing.T) {
	t.Parallel()

	handler, core := newTestHandler(t, Config{})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
	})))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body.String())
	}
	if len(core.calls) != 1 {
		t.Fatalf("core received %d calls, want 1", len(core.calls))
	}
	call := core.calls[0]
	if call.ProtocolVersion != "2026-07-28" {
		t.Errorf("protocol version = %q", call.ProtocolVersion)
	}
	if call.Method != "tools/list" || call.Name != "" {
		t.Errorf("method/name = %q/%q", call.Method, call.Name)
	}
	if call.Actor.Principal.ID != "user-1" {
		t.Errorf("actor = %+v", call.Actor)
	}
	if call.Actor.Transport != domain.TransportMCP {
		t.Errorf("transport = %q, want mcp", call.Actor.Transport)
	}
	if call.Actor.RequestID == "" {
		t.Error("the actor carries no request correlation id")
	}
	if recorder.Header().Get(headerSessionID) != "" {
		t.Error("the stateless response carries Mcp-Session-Id")
	}
	if recorder.Header().Get(headerMethod) != "tools/list" {
		t.Errorf("response Mcp-Method = %q", recorder.Header().Get(headerMethod))
	}
	// A reverse proxy must not buffer the response. The read-only profile has no stream
	// today, but the header is part of the transport contract #36 will reuse.
	if recorder.Header().Get("X-Accel-Buffering") != "no" {
		t.Errorf("X-Accel-Buffering = %q, want no", recorder.Header().Get("X-Accel-Buffering"))
	}
	if recorder.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", recorder.Header().Get("Cache-Control"))
	}
}

// TestStatelessRejectsProtocolSession proves a leaked 2025 session is refused before the
// core sees the request.
func TestStatelessRejectsProtocolSession(t *testing.T) {
	t.Parallel()

	handler, core := newTestHandler(t, Config{})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	headers := map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
		headerSessionID:       "session-from-the-compatibility-profile",
	}
	recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, headers)))

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", recorder.Code)
	}
	if problem := decodeProblem(t, recorder); string(problem.Code) != codeMethodUnsupported {
		t.Errorf("problem code = %q, want %q", problem.Code, codeMethodUnsupported)
	}
	if len(core.calls) != 0 {
		t.Errorf("the core received %d calls; a refused session must not reach it", len(core.calls))
	}
}

// TestRoutingMetadataIsValidated proves the required Mcp-Method and Mcp-Name headers are
// enforced with the contract rejection codes.
func TestRoutingMetadataIsValidated(t *testing.T) {
	t.Parallel()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fleetops_list_nodes","arguments":{}}}`

	t.Run("missing method", func(t *testing.T) {
		t.Parallel()
		handler, core := newTestHandler(t, Config{})
		recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
			headerProtocolVersion: "2026-07-28",
		})))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", recorder.Code)
		}
		if problem := decodeProblem(t, recorder); string(problem.Code) != codeMethodMissing {
			t.Errorf("problem code = %q, want %q", problem.Code, codeMethodMissing)
		}
		if len(core.calls) != 0 {
			t.Errorf("the core received %d calls", len(core.calls))
		}
	})

	t.Run("missing name", func(t *testing.T) {
		t.Parallel()
		handler, core := newTestHandler(t, Config{})
		recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
			headerProtocolVersion: "2026-07-28",
			headerMethod:          "tools/call",
		})))
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", recorder.Code)
		}
		if problem := decodeProblem(t, recorder); string(problem.Code) != codeNameInvalid {
			t.Errorf("problem code = %q, want %q", problem.Code, codeNameInvalid)
		}
		if len(core.calls) != 0 {
			t.Errorf("the core received %d calls", len(core.calls))
		}
	})

	t.Run("named request reaches the core", func(t *testing.T) {
		t.Parallel()
		handler, core := newTestHandler(t, Config{})
		recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
			headerProtocolVersion: "2026-07-28",
			headerMethod:          "tools/call",
			headerName:            "fleetops_list_nodes",
		})))
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body.String())
		}
		if len(core.calls) != 1 || core.calls[0].Name != "fleetops_list_nodes" {
			t.Errorf("core calls = %+v", core.calls)
		}
	})
}

// TestUnsupportedRevisionIsRejected proves missing and unknown revisions are refused with a
// stable code instead of a guessed default.
func TestUnsupportedRevisionIsRejected(t *testing.T) {
	t.Parallel()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	for _, revision := range []string{"", "2023-01-01", "http+sse"} {
		t.Run("revision "+revision, func(t *testing.T) {
			t.Parallel()
			handler, core := newTestHandler(t, Config{})
			recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
				headerProtocolVersion: revision,
				headerMethod:          "tools/list",
			})))
			if recorder.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", recorder.Code)
			}
			if problem := decodeProblem(t, recorder); string(problem.Code) != codeVersionUnsupported {
				t.Errorf("problem code = %q, want %q", problem.Code, codeVersionUnsupported)
			}
			if len(core.calls) != 0 {
				t.Errorf("the core received %d calls", len(core.calls))
			}
		})
	}
}

// TestUnauthenticatedRequestIsRejected proves there is no anonymous discovery request.
func TestUnauthenticatedRequestIsRejected(t *testing.T) {
	t.Parallel()

	handler, core := newTestHandler(t, Config{})
	body := `{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}`
	recorder := perform(t, handler, jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "server/discover",
	}))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if problem := decodeProblem(t, recorder); string(problem.Code) != codeUnauthenticated {
		t.Errorf("problem code = %q, want %q", problem.Code, codeUnauthenticated)
	}
	if recorder.Header().Get("WWW-Authenticate") == "" {
		t.Error("a 401 carries no WWW-Authenticate challenge")
	}
	if len(core.calls) != 0 {
		t.Errorf("the core received %d calls", len(core.calls))
	}

	bearer := jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "server/discover",
		"Authorization":       "Bearer static-token",
	})
	recorder = perform(t, handler, bearer)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("bearer status = %d, want 401", recorder.Code)
	}
}

// TestOriginAndHostAreValidated proves a foreign browser origin and a rebinding hostname are
// refused before authentication.
func TestOriginAndHostAreValidated(t *testing.T) {
	t.Parallel()

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	baseHeaders := map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
	}

	t.Run("foreign origin", func(t *testing.T) {
		t.Parallel()
		handler, core := newTestHandler(t, Config{})
		headers := map[string]string{headerProtocolVersion: "2026-07-28", headerMethod: "tools/list", "Origin": "http://evil.example"}
		recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, headers)))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", recorder.Code)
		}
		if problem := decodeProblem(t, recorder); string(problem.Code) != codeOriginRejected {
			t.Errorf("problem code = %q, want %q", problem.Code, codeOriginRejected)
		}
		if len(core.calls) != 0 {
			t.Errorf("the core received %d calls", len(core.calls))
		}
	})

	t.Run("cross-site fetch", func(t *testing.T) {
		t.Parallel()
		handler, _ := newTestHandler(t, Config{})
		headers := map[string]string{headerProtocolVersion: "2026-07-28", headerMethod: "tools/list", "Sec-Fetch-Site": "cross-site"}
		recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, headers)))
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", recorder.Code)
		}
	})

	t.Run("rebinding host", func(t *testing.T) {
		t.Parallel()
		handler, _ := newTestHandler(t, Config{})
		request := withSession(jsonRequest(t, http.MethodPost, "/mcp", body, baseHeaders))
		request.Host = "evil.example"
		recorder := perform(t, handler, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", recorder.Code)
		}
		if problem := decodeProblem(t, recorder); string(problem.Code) != codeOriginRejected {
			t.Errorf("problem code = %q, want %q", problem.Code, codeOriginRejected)
		}
	})

	t.Run("same origin", func(t *testing.T) {
		t.Parallel()
		handler, _ := newTestHandler(t, Config{})
		headers := map[string]string{headerProtocolVersion: "2026-07-28", headerMethod: "tools/list", "Origin": "http://127.0.0.1:8080"}
		recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, headers)))
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body.String())
		}
	})

	t.Run("public origin", func(t *testing.T) {
		t.Parallel()
		handler, _ := newTestHandler(t, Config{
			PublicOrigin: "https://fleetops.example.com",
			Sessions:     &stubSessions{origin: "https://fleetops.example.com"},
		})
		request := withSession(httptest.NewRequest(http.MethodPost, "https://fleetops.example.com/mcp", strings.NewReader(body)))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(headerProtocolVersion, "2026-07-28")
		request.Header.Set(headerMethod, "tools/list")
		request.Header.Set("Origin", "https://fleetops.example.com")
		recorder := perform(t, handler, request)
		if recorder.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body.String())
		}
	})
}

// TestOversizedAndNonJSONBodiesAreRejected proves the transport bound and media type are
// enforced with stable problems.
func TestOversizedAndNonJSONBodiesAreRejected(t *testing.T) {
	t.Parallel()

	handler, core := newTestHandler(t, Config{MaxBodyBytes: 64})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"` + strings.Repeat("x", 128) + `"}}`
	headers := map[string]string{headerProtocolVersion: "2026-07-28", headerMethod: "tools/list"}
	recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", body, headers)))
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized status = %d, want 413", recorder.Code)
	}
	if problem := decodeProblem(t, recorder); string(problem.Code) != codePayloadTooLarge {
		t.Errorf("oversized problem code = %q", problem.Code)
	}
	if len(core.calls) != 0 {
		t.Errorf("the core received %d calls", len(core.calls))
	}

	request := withSession(jsonRequest(t, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil))
	request.Header.Set("Content-Type", "text/plain")
	request.Header.Set(headerProtocolVersion, "2026-07-28")
	request.Header.Set(headerMethod, "tools/list")
	recorder = perform(t, handler, request)
	if recorder.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("media type status = %d, want 415", recorder.Code)
	}
	if problem := decodeProblem(t, recorder); string(problem.Code) != codeUnsupportedMedia {
		t.Errorf("media type problem code = %q", problem.Code)
	}
}

// TestLegacyTransportIsRefused proves neither the deprecated /sse path nor a GET stream is
// served, and that the refusal does not require authentication.
func TestLegacyTransportIsRefused(t *testing.T) {
	t.Parallel()

	handler, _ := newTestHandler(t, Config{})

	getStream := perform(t, handler, jsonRequest(t, http.MethodGet, "/mcp", "", nil))
	if getStream.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /mcp status = %d, want 405", getStream.Code)
	}
	if getStream.Header().Get("Allow") == "" {
		t.Error("405 carries no Allow header")
	}
	sse := perform(t, handler, jsonRequest(t, http.MethodGet, "/sse", "", nil))
	if sse.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /sse status = %d, want 405", sse.Code)
	}
	ssePost := perform(t, handler, jsonRequest(t, http.MethodPost, "/sse", `{}`, map[string]string{headerProtocolVersion: "2026-07-28"}))
	if ssePost.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /sse status = %d, want 405", ssePost.Code)
	}
}

// TestCompatibilityInitializeAndSessionFlow proves the 2025-11-25 handshake, session
// requirement, 2026-method refusal and termination.
func TestCompatibilityInitializeAndSessionFlow(t *testing.T) {
	t.Parallel()

	if _, err := mcpcompat.New(mcpcompat.Config{}); err == nil {
		t.Fatal("mcpcompat.New accepted a nil core")
	}
	core := &stubCore{}
	compatibility, err := mcpcompat.New(mcpcompat.Config{Core: core})
	if err != nil {
		t.Fatalf("mcpcompat.New: %v", err)
	}
	handler, _ := newTestHandler(t, Config{Compatibility: compatibility})

	initializeBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"harness","version":"1.0.0"}}}`
	initialize := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", initializeBody, map[string]string{
		headerProtocolVersion: "2025-11-25",
	})))
	if initialize.Code != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200 (body: %s)", initialize.Code, initialize.Body.String())
	}
	session := initialize.Header().Get(headerSessionID)
	if session == "" {
		t.Fatal("initialize opened no compatibility session")
	}
	var result map[string]any
	if err := json.Unmarshal(decodeEnvelope(t, initialize).Result, &result); err != nil {
		t.Fatalf("decode initialize result: %v", err)
	}
	if result["protocolVersion"] != "2025-11-25" {
		t.Errorf("negotiated version = %v", result["protocolVersion"])
	}

	// The 2025 handshake may omit the header: the client names its revision in the body and
	// only later requests must carry MCP-Protocol-Version.
	withoutVersionHeader := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp",
		`{"jsonrpc":"2.0","id":9,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, nil)))
	if withoutVersionHeader.Code != http.StatusOK {
		t.Fatalf("initialize without MCP-Protocol-Version = %d, want 200 (body: %s)",
			withoutVersionHeader.Code, withoutVersionHeader.Body.String())
	}

	toolsBody := `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`
	withSessionID := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", toolsBody, map[string]string{
		headerProtocolVersion: "2025-11-25",
		headerSessionID:       session,
	})))
	if withSessionID.Code != http.StatusOK {
		t.Fatalf("tools/list with a session = %d, want 200", withSessionID.Code)
	}
	if len(core.calls) != 1 {
		t.Fatalf("the core received %d calls, want 1", len(core.calls))
	}
	if core.calls[0].ProtocolVersion != "2026-07-28" {
		t.Errorf("the translated call used revision %q, want 2026-07-28", core.calls[0].ProtocolVersion)
	}

	withoutSession := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", toolsBody, map[string]string{
		headerProtocolVersion: "2025-11-25",
	})))
	if withoutSession.Code != http.StatusBadRequest {
		t.Fatalf("tools/list without a session = %d, want 400", withoutSession.Code)
	}
	if problem := decodeProblem(t, withoutSession); string(problem.Code) != codeMethodUnsupported {
		t.Errorf("problem code = %q", problem.Code)
	}

	discover := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":3,"method":"server/discover","params":{}}`, map[string]string{
		headerProtocolVersion: "2025-11-25",
		headerSessionID:       session,
	})))
	if discover.Code != http.StatusNotFound {
		t.Fatalf("server/discover on 2025 = %d, want 404", discover.Code)
	}
	if envelope := decodeEnvelope(t, discover); envelope.Error == nil || envelope.Error.Code != -32601 {
		t.Errorf("server/discover error = %+v, want -32601", envelope.Error)
	}

	terminate := perform(t, handler, withSession(jsonRequest(t, http.MethodDelete, "/mcp", "", map[string]string{
		headerProtocolVersion: "2025-11-25",
		headerSessionID:       session,
	})))
	if terminate.Code != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", terminate.Code)
	}
	afterTerminate := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", toolsBody, map[string]string{
		headerProtocolVersion: "2025-11-25",
		headerSessionID:       session,
	})))
	if afterTerminate.Code != http.StatusBadRequest {
		t.Fatalf("a terminated session = %d, want 400", afterTerminate.Code)
	}

	statelessDelete := perform(t, handler, withSession(jsonRequest(t, http.MethodDelete, "/mcp", "", map[string]string{
		headerProtocolVersion: "2026-07-28",
	})))
	if statelessDelete.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE on the stateless profile = %d, want 405", statelessDelete.Code)
	}
}

// TestCompatibilitySessionIsBoundToPrincipal proves a compatibility session cannot be
// continued by a different authenticated caller.
func TestCompatibilitySessionIsBoundToPrincipal(t *testing.T) {
	t.Parallel()

	core := &stubCore{}
	compatibility, err := mcpcompat.New(mcpcompat.Config{Core: core})
	if err != nil {
		t.Fatalf("mcpcompat.New: %v", err)
	}
	sessions := &multiSessions{
		origin: "http://127.0.0.1:8080",
		users: map[string]domain.User{
			"session-token":  ownerUser(),
			"second-session": {ID: domain.UserID("user-2"), Username: "operator", Role: domain.RoleOperator, Scopes: []domain.ResourceScope{domain.InstanceScope()}},
		},
	}
	handler, err := New(Config{Core: core, Compatibility: compatibility, Sessions: sessions})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	initialize := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, map[string]string{
		headerProtocolVersion: "2025-11-25",
	})))
	if initialize.Code != http.StatusOK {
		t.Fatalf("initialize status = %d", initialize.Code)
	}
	session := initialize.Header().Get(headerSessionID)

	second := jsonRequest(t, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`, map[string]string{
		headerProtocolVersion: "2025-11-25",
		headerSessionID:       session,
	})
	second.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "second-session"})
	foreign := perform(t, handler, second)
	if foreign.Code != http.StatusBadRequest {
		t.Fatalf("a foreign caller continued the session: status = %d, want 400", foreign.Code)
	}
	if problem := decodeProblem(t, foreign); string(problem.Code) != codeMethodUnsupported {
		t.Errorf("problem code = %q", problem.Code)
	}
}

// TestRateLimitRetryAfterIsPropagated proves a rate-limit decision reaches the client as a
// Retry-After header.
func TestRateLimitRetryAfterIsPropagated(t *testing.T) {
	t.Parallel()

	retryAfter := int64(7)
	handler, _ := newTestHandler(t, Config{Core: &stubCore{reply: &mcp.Reply{
		Status: http.StatusTooManyRequests,
		Body: &mcp.ResponseBody{JSONRPC: "2.0", ID: json.RawMessage("1"), Error: &mcp.RPCError{
			Code:    -32000,
			Message: "rate limit exceeded",
			Data: &generated.Problem{
				Type:              "/problems/rate_limited",
				Title:             "Rate limited",
				Status:            http.StatusTooManyRequests,
				Code:              generated.ErrorCodeRateLimited,
				RequestID:         "request-1",
				RetryAfterSeconds: &retryAfter,
			},
		}},
	}}})
	recorder := perform(t, handler, withSession(jsonRequest(t, http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
	})))
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", recorder.Code)
	}
	if recorder.Header().Get("Retry-After") != "7" {
		t.Errorf("Retry-After = %q, want 7", recorder.Header().Get("Retry-After"))
	}
}

// TestSignedAgentRequestUsesBodyBytes proves a signed Agent request authenticates with the
// same bytes the core receives, and that a bad signature is refused.
func TestSignedAgentRequestUsesBodyBytes(t *testing.T) {
	t.Parallel()

	agents := &stubAgents{actor: agentActor()}
	handler, core := newTestHandler(t, Config{AgentAuth: agents})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	request := jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
		"X-FleetOps-Agent-Id": "agent-1",
	})
	recorder := perform(t, handler, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", recorder.Code, recorder.Body.String())
	}
	if string(agents.body) != body {
		t.Errorf("the authenticator received %q, want the request body", string(agents.body))
	}
	if len(core.calls) != 1 || core.calls[0].Actor.Principal.Kind != contract.PrincipalKindAgent {
		t.Fatalf("core calls = %+v", core.calls)
	}
	if core.calls[0].Actor.OwningUserID == nil {
		t.Error("the Agent actor lost its owning user")
	}

	agents.err = errors.New("signature mismatch")
	recorder = perform(t, handler, jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
		"X-FleetOps-Agent-Id": "agent-1",
	}))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("a bad signature = %d, want 401", recorder.Code)
	}
}

// TestNewValidatesConfiguration proves a miswired endpoint fails at construction rather than
// at the first request.
func TestNewValidatesConfiguration(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{Sessions: &stubSessions{}}); err == nil {
		t.Error("New accepted a nil core")
	}
	if _, err := New(Config{Core: &stubCore{}}); err == nil {
		t.Error("New accepted an endpoint with no authenticator")
	}
	if _, err := New(Config{Core: &stubCore{}, Sessions: &stubSessions{}, EndpointPath: "mcp"}); err == nil {
		t.Error("New accepted an endpoint path without a leading slash")
	}
	if _, err := New(Config{Core: &stubCore{}, Sessions: &stubSessions{}, PublicOrigin: "not-an-origin"}); err == nil {
		t.Error("New accepted an invalid public origin")
	}
}

// stubBearer authenticates one opaque token and records the value it was given.
type stubBearer struct {
	token string
	actor app.Actor
	err   error
}

// AuthenticateBearer implements BearerAuthenticator.
func (s *stubBearer) AuthenticateBearer(_ context.Context, token string) (app.Actor, error) {
	if s.err != nil {
		return app.Actor{}, s.err
	}
	if token != s.token {
		return app.Actor{}, errors.New("invalid token")
	}
	return s.actor, nil
}

// TestBearerAuthenticationResolvesTheAgentPrincipal proves the transport accepts an opaque token
// and hands the resolved Agent actor to the core with MCP attribution.
func TestBearerAuthenticationResolvesTheAgentPrincipal(t *testing.T) {
	t.Parallel()

	bearer := &stubBearer{token: "fms_opaque-value", actor: agentActor()}
	handler, core := newTestHandler(t, Config{BearerAuth: bearer})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	recorder := perform(t, handler, jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
		"Authorization":       "Bearer fms_opaque-value",
	}))
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if len(core.calls) != 1 {
		t.Fatalf("core received %d calls, want 1", len(core.calls))
	}
	call := core.calls[0]
	if call.Actor.Principal.ID != "agent-1" || call.Actor.Transport != domain.TransportMCP {
		t.Fatalf("actor = %+v, want agent principal over MCP", call.Actor)
	}
	if call.Actor.RequestID == "" {
		t.Fatal("the bearer actor carries no request id")
	}
}

// TestBearerAuthenticationFailureIsRejectedWithoutEcho proves a failed bearer value is a 401 and
// never appears in the response.
func TestBearerAuthenticationFailureIsRejectedWithoutEcho(t *testing.T) {
	t.Parallel()

	token := "fms_presented-secret-value"
	bearer := &stubBearer{token: "fms_something-else"}
	handler, core := newTestHandler(t, Config{BearerAuth: bearer})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	recorder := perform(t, handler, jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
		"Authorization":       "Bearer " + token,
	}))
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if strings.Contains(recorder.Body.String(), token) {
		t.Fatal("the response echoed the presented bearer value")
	}
	if len(core.calls) != 0 {
		t.Fatalf("the core received %d calls after an authentication failure", len(core.calls))
	}
}

// TestNonBearerAuthorizationIsRejected proves an unrecognized scheme is refused rather than
// falling through to the session cookie.
func TestNonBearerAuthorizationIsRejected(t *testing.T) {
	t.Parallel()

	handler, _ := newTestHandler(t, Config{})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	request := withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2026-07-28",
		headerMethod:          "tools/list",
		"Authorization":       "Basic dXNlcjpwYXNz",
	}))
	recorder := perform(t, handler, request)
	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", recorder.Code)
	}
	if problem := decodeProblem(t, recorder); string(problem.Code) != codeUnauthenticated {
		t.Fatalf("problem code = %q, want %q", problem.Code, codeUnauthenticated)
	}
}

// denyLimiter always refuses with a fixed retry hint.
type denyLimiter struct {
	retry int
}

// Allow implements mcp.RateLimiter.
func (d denyLimiter) Allow(context.Context, app.Actor, mcp.RateClass) (mcp.LimitDecision, error) {
	return mcp.LimitDecision{Allowed: false, RetryAfterSeconds: d.retry}, nil
}

// TestCompatibilityInitializeIsRateLimited proves an old client cannot bypass the shared quota
// through the 2025-11-25 handshake.
func TestCompatibilityTransportRateLimitIsEnforced(t *testing.T) {
	t.Parallel()

	compatibility, err := mcpcompat.New(mcpcompat.Config{
		Core:        &stubCore{},
		RateLimiter: denyLimiter{retry: 9},
	})
	if err != nil {
		t.Fatalf("build compatibility adapter: %v", err)
	}
	handler, core := newTestHandler(t, Config{Compatibility: compatibility})
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`
	request := withSession(jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
		headerProtocolVersion: "2025-11-25",
	}))
	recorder := perform(t, handler, request)
	if recorder.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429: %s", recorder.Code, recorder.Body.String())
	}
	if problem := decodeProblem(t, recorder); string(problem.Code) != "rate_limited" {
		t.Fatalf("problem code = %q, want rate_limited", problem.Code)
	}
	if recorder.Header().Get("Retry-After") != "9" {
		t.Fatalf("Retry-After = %q, want 9", recorder.Header().Get("Retry-After"))
	}
	if len(core.calls) != 0 {
		t.Fatalf("a rate-limited compatibility request reached the core (%d calls)", len(core.calls))
	}
}

// TestMixedCredentialsAreRejected proves two credential mechanisms are refused before dispatch.
func TestMixedCredentialsAreRejected(t *testing.T) {
	t.Parallel()
	bearer := &stubBearer{token: "fms_mixed", actor: agentActor()}
	handler, core := newTestHandler(t, Config{Sessions: &stubSessions{user: ownerUser(), origin: "http://127.0.0.1:8080"}, BearerAuth: bearer, AgentAuth: &stubAgents{actor: agentActor()}})
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`
	cases := []struct {
		name    string
		headers map[string]string
		cookie  bool
	}{
		{"cookie and bearer", map[string]string{"Authorization": "Bearer fms_mixed"}, true},
		{"cookie and invalid bearer", map[string]string{"Authorization": "Basic invalid"}, true},
		{"cookie and agent signature", map[string]string{"X-FleetOps-Agent-Id": "agent-1"}, true},
		{"bearer and agent signature", map[string]string{"Authorization": "Bearer fms_mixed", "X-FleetOps-Agent-Id": "agent-1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := jsonRequest(t, http.MethodPost, "/mcp", body, map[string]string{
				headerProtocolVersion: "2026-07-28",
				headerMethod:          "tools/list",
			})
			for key, value := range tc.headers {
				request.Header.Set(key, value)
			}
			if tc.cookie {
				request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
			}
			recorder := perform(t, handler, request)
			if recorder.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401 (body: %s)", recorder.Code, recorder.Body.String())
			}
			if problem := decodeProblem(t, recorder); string(problem.Code) != codeUnauthenticated {
				t.Fatalf("problem code = %q, want %q", problem.Code, codeUnauthenticated)
			}
		})
	}
	if len(core.calls) != 0 {
		t.Fatalf("core received %d calls after mixed credential rejection", len(core.calls))
	}
}
