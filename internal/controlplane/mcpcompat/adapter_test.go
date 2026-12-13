package mcpcompat

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

// recorderCore records every translated call.
type recorderCore struct {
	calls []mcp.Call
}

// Handle implements mcp.Handler.
func (r *recorderCore) Handle(_ context.Context, call mcp.Call) mcp.Reply {
	r.calls = append(r.calls, call)
	var request struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(call.Body, &request)
	return mcp.Reply{Status: 200, Body: &mcp.ResponseBody{JSONRPC: "2.0", ID: request.ID, Result: map[string]any{"ok": true}}}
}

// testClock is a manually advanced clock.
type testClock struct {
	now time.Time
}

// Now reports the fake instant.
func (c *testClock) Now() time.Time { return c.now }

// advance moves the clock.
func (c *testClock) advance(delta time.Duration) { c.now = c.now.Add(delta) }

// humanActor is a human caller.
func humanActor(id string) app.Actor {
	return app.Actor{Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: id}}
}

// initializeRequest builds one initialize request.
func initializeRequest(version string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version +
		`","capabilities":{},"clientInfo":{"name":"harness","version":"1.0.0"}}}`)
}

// toolsListRequest builds one tools/list request.
func toolsListRequest() []byte {
	return []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`)
}

// newAdapter builds an adapter with a recorder core.
func newAdapter(t *testing.T, cfg Config) (*Adapter, *recorderCore) {
	t.Helper()
	core := &recorderCore{}
	cfg.Core = core
	adapter, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return adapter, core
}

// openedSession initializes one session and returns its id.
func openedSession(t *testing.T, adapter *Adapter, actor app.Actor) string {
	t.Helper()
	result := adapter.Handle(context.Background(), actor, initializeRequest("2025-11-25"), "", "request-init")
	if result.Status != 200 {
		t.Fatalf("initialize status = %d, want 200 (%+v)", result.Status, result)
	}
	if result.Session == "" {
		t.Fatal("initialize opened no session")
	}
	return result.Session
}

// TestInitializeOpensBoundedSession proves the compatibility session is bounded and that
// expired state is pruned instead of growing forever.
func TestInitializeOpensBoundedSession(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	adapter, _ := newAdapter(t, Config{MaxSessions: 1, Now: clock.Now})
	actor := humanActor("user-1")

	if session := openedSession(t, adapter, actor); session == "" {
		t.Fatal("initialize opened no session")
	}

	second := adapter.Handle(context.Background(), actor, initializeRequest("2025-11-25"), "", "request-2")
	if second.Status != 429 || second.Rejection != codeRateLimited {
		t.Fatalf("a second session = %+v, want 429 %s", second, codeRateLimited)
	}
	if second.RetryAfterSeconds <= 0 {
		t.Error("a rejected session carries no retry hint")
	}

	clock.advance(31 * time.Minute)
	third := adapter.Handle(context.Background(), actor, initializeRequest("2025-11-25"), "", "request-3")
	if third.Status != 200 {
		t.Fatalf("initialize after idle expiry = %d, want 200", third.Status)
	}
	if third.Session == "" {
		t.Error("initialize after idle expiry opened no session")
	}
}

// TestSessionIsRequiredAndBoundToPrincipal proves a session is required after initialize and
// cannot be continued by another authenticated caller.
func TestSessionIsRequiredAndBoundToPrincipal(t *testing.T) {
	t.Parallel()

	adapter, core := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	withoutSession := adapter.Handle(context.Background(), actor, toolsListRequest(), "", "request-1")
	if withoutSession.Status != 400 || withoutSession.Rejection != codeMethodUnsupported {
		t.Fatalf("tools/list without a session = %+v", withoutSession)
	}

	foreign := adapter.Handle(context.Background(), humanActor("user-2"), toolsListRequest(), session, "request-2")
	if foreign.Status != 400 || foreign.Rejection != codeMethodUnsupported {
		t.Fatalf("a foreign caller continued the session: %+v", foreign)
	}

	owner := adapter.Handle(context.Background(), actor, toolsListRequest(), session, "request-3")
	if owner.Status != 200 {
		t.Fatalf("tools/list with the owning session = %+v", owner)
	}
	if len(core.calls) != 1 {
		t.Fatalf("the core received %d calls, want 1", len(core.calls))
	}
	if core.calls[0].ProtocolVersion != string(mcp.Revision20260728) {
		t.Errorf("translated revision = %q, want %q", core.calls[0].ProtocolVersion, mcp.Revision20260728)
	}
}

// TestTranslatedMethodsUseTheStatelessRevision proves a 2025 method is executed by the 2026
// core with routing metadata derived from the body.
func TestTranslatedMethodsUseTheStatelessRevision(t *testing.T) {
	t.Parallel()

	adapter, core := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)
	body := []byte(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fleetops_get_node_status","arguments":{"node_id":"node-1"}}}`)

	result := adapter.Handle(context.Background(), actor, body, session, "request-1")
	if result.Status != 200 {
		t.Fatalf("tools/call = %+v", result)
	}
	if len(core.calls) != 1 {
		t.Fatalf("the core received %d calls, want 1", len(core.calls))
	}
	call := core.calls[0]
	if call.Method != "tools/call" || call.Name != "fleetops_get_node_status" {
		t.Errorf("method/name = %q/%q", call.Method, call.Name)
	}
	if string(call.Body) != string(body) {
		t.Error("the core did not receive the exact request body")
	}
	if call.Actor.Principal.ID != "user-1" {
		t.Errorf("actor = %+v", call.Actor)
	}
}

// TestCompatibilityProfileRefuses2026Methods proves the two revisions are not treated as
// interchangeable.
func TestCompatibilityProfileRefuses2026Methods(t *testing.T) {
	t.Parallel()

	adapter, _ := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	result := adapter.Handle(context.Background(), actor,
		[]byte(`{"jsonrpc":"2.0","id":4,"method":"server/discover","params":{}}`), session, "request-1")
	if result.Status != 404 {
		t.Fatalf("server/discover status = %d, want 404", result.Status)
	}
	if result.Body == nil || result.Body.Error == nil || result.Body.Error.Code != -32601 {
		t.Fatalf("server/discover error = %+v, want -32601", result.Body)
	}
}

// TestInitializeRejectsAnotherRevision proves initialize only opens a 2025-11-25 handshake.
func TestInitializeRejectsAnotherRevision(t *testing.T) {
	t.Parallel()

	adapter, _ := newAdapter(t, Config{})
	actor := humanActor("user-1")

	result := adapter.Handle(context.Background(), actor, initializeRequest("2026-07-28"), "", "request-1")
	if result.Status != 400 || result.Rejection != codeVersionUnsupported {
		t.Fatalf("initialize with another revision = %+v", result)
	}

	withSession := adapter.Handle(context.Background(), actor, initializeRequest("2025-11-25"), "existing", "request-2")
	if withSession.Status != 400 || withSession.Rejection != codeMethodUnsupported {
		t.Fatalf("initialize with a session = %+v", withSession)
	}
}

// TestTerminateRequiresTheOwningPrincipal proves DELETE closes only the caller's session.
func TestTerminateRequiresTheOwningPrincipal(t *testing.T) {
	t.Parallel()

	adapter, _ := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	if result := adapter.Terminate(humanActor("user-2"), session); result.Status != 404 {
		t.Fatalf("a foreign terminate = %+v, want 404", result)
	}
	if result := adapter.Terminate(actor, ""); result.Status != 400 {
		t.Fatalf("terminate without a session = %+v, want 400", result)
	}
	if result := adapter.Terminate(actor, session); result.Status != 204 {
		t.Fatalf("terminate = %+v, want 204", result)
	}
	if result := adapter.Terminate(actor, session); result.Status != 404 {
		t.Fatalf("second terminate = %+v, want 404", result)
	}
}

// TestSessionExpiresByIdleAndLifetime proves both bounds close a session.
func TestSessionExpiresByIdleAndLifetime(t *testing.T) {
	t.Parallel()

	clock := &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	adapter, _ := newAdapter(t, Config{Now: clock.Now, IdleTimeout: 30 * time.Minute, MaxLifetime: 70 * time.Minute})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	clock.advance(31 * time.Minute)
	idle := adapter.Handle(context.Background(), actor, toolsListRequest(), session, "request-1")
	if idle.Status != 400 || idle.Rejection != codeMethodUnsupported {
		t.Fatalf("an idle-expired session = %+v", idle)
	}

	second := openedSession(t, adapter, actor)
	// Touch the session every 20 minutes so idle expiry never fires, then cross the
	// 70-minute absolute lifetime.
	for step := 1; step <= 4; step++ {
		clock.advance(20 * time.Minute)
		result := adapter.Handle(context.Background(), actor, toolsListRequest(), second, "request-touch")
		if step < 4 && result.Status != 200 {
			t.Fatalf("touch %d = %+v, want 200", step, result)
		}
		if step == 4 && (result.Status != 400 || result.Rejection != codeMethodUnsupported) {
			t.Fatalf("a lifetime-expired session = %+v", result)
		}
	}
}

// TestNotificationsInitializedIsAccepted proves the one id-less 2025 message is acknowledged
// without content and still requires a session.
func TestNotificationsInitializedIsAccepted(t *testing.T) {
	t.Parallel()

	adapter, _ := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)
	body := []byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)

	accepted := adapter.Handle(context.Background(), actor, body, session, "request-1")
	if accepted.Status != 202 || accepted.Body != nil {
		t.Fatalf("notifications/initialized = %+v, want 202 without a body", accepted)
	}
	rejected := adapter.Handle(context.Background(), actor, body, "", "request-2")
	if rejected.Status != 400 || rejected.Rejection != codeMethodUnsupported {
		t.Fatalf("notifications/initialized without a session = %+v", rejected)
	}
}

// TestMalformedRequestsAreRejected proves a body that is not a JSON-RPC request is refused
// with the protocol codes rather than reaching the core.
func TestMalformedRequestsAreRejected(t *testing.T) {
	t.Parallel()

	adapter, core := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	parse := adapter.Handle(context.Background(), actor, []byte(`{"jsonrpc":`), session, "request-1")
	if parse.Body == nil || parse.Body.Error == nil || parse.Body.Error.Code != codeParseError {
		t.Fatalf("malformed body = %+v, want -32700", parse.Body)
	}
	noID := adapter.Handle(context.Background(), actor, []byte(`{"jsonrpc":"2.0","method":"tools/list"}`), session, "request-2")
	if noID.Body == nil || noID.Body.Error == nil || noID.Body.Error.Code != codeInvalidRequest {
		t.Fatalf("id-less request = %+v, want -32600", noID.Body)
	}
	if len(core.calls) != 0 {
		t.Errorf("the core received %d malformed calls", len(core.calls))
	}
}

// TestNewValidatesConfiguration proves a missing core is a construction error.
func TestNewValidatesConfiguration(t *testing.T) {
	t.Parallel()

	if _, err := New(Config{}); err == nil {
		t.Fatal("New accepted a nil core")
	}
}

// TestSessionIDsAreUnguessable proves two sessions never share an identifier.
func TestSessionIDsAreUnguessable(t *testing.T) {
	t.Parallel()

	adapter, _ := newAdapter(t, Config{})
	actor := humanActor("user-1")
	first := openedSession(t, adapter, actor)
	second := openedSession(t, adapter, actor)
	if strings.EqualFold(first, second) || len(first) < 32 || len(second) < 32 {
		t.Fatalf("session ids are too short or repeat: %q / %q", first, second)
	}
}

// TestTasksMethodsAreRefusedOnThe2025Profile proves the Tasks extension is 2026-only.
//
// A 2025 client may declare anything at initialize; the adapter still refuses the extension
// methods with -32601 and never reaches the stateless core.
func TestTasksMethodsAreRefusedOnThe2025Profile(t *testing.T) {
	t.Parallel()

	adapter, core := newAdapter(t, Config{})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)

	for _, method := range []string{"tasks/get", "tasks/cancel", "tasks/update"} {
		body := []byte(`{"jsonrpc":"2.0","id":3,"method":"` + method + `","params":{"taskId":"task-1"}}`)
		result := adapter.Handle(context.Background(), actor, body, session, "request-tasks")
		if result.Status != 404 || result.Body == nil || result.Body.Error == nil {
			t.Fatalf("%s: result = %+v, want 404 with a JSON-RPC error", method, result)
		}
		if result.Body.Error.Code != -32601 {
			t.Errorf("%s: error code = %d, want -32601", method, result.Body.Error.Code)
		}
	}
	if len(core.calls) != 0 {
		t.Errorf("the 2025 adapter forwarded a tasks method to the core: %+v", core.calls)
	}
}

// quotaLimiter returns a fixed decision and records calls.
type quotaLimiter struct {
	allowed bool
	retry   int
	calls   int
}

// Allow implements mcp.RateLimiter.
func (q *quotaLimiter) Allow(context.Context, app.Actor, mcp.RateClass) (mcp.LimitDecision, error) {
	q.calls++
	return mcp.LimitDecision{Allowed: q.allowed, RetryAfterSeconds: q.retry}, nil
}

// classLimiter records the class of every request and can deny one class.
type classLimiter struct {
	mu      sync.Mutex
	classes []mcp.RateClass
	deny    mcp.RateClass
	retry   int
}

// Allow implements mcp.RateLimiter.
func (l *classLimiter) Allow(_ context.Context, _ app.Actor, class mcp.RateClass) (mcp.LimitDecision, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.classes = append(l.classes, class)
	if class == l.deny {
		return mcp.LimitDecision{Allowed: false, RetryAfterSeconds: l.retry}, nil
	}
	return mcp.LimitDecision{Allowed: true}, nil
}

// cancelToolCallRequest builds a 2025 tools/call for the fallback cancel tool.
func cancelToolCallRequest(t *testing.T, name string) []byte {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      name,
			"arguments": map[string]any{"task_id": "task-1"},
		},
	})
	if err != nil {
		t.Fatalf("marshal cancel request: %v", err)
	}
	return body
}

// TestCompatibilityCancelToolSpendsWriteQuota proves the 2025 compatibility path cannot
// smuggle the mutating fallback tool into the read budget. The limiter allows reads and denies
// writes, so a plain or base64-sentinel cancel call must be refused with 429 before the core.
func TestCompatibilityCancelToolSpendsWriteQuota(t *testing.T) {
	t.Parallel()

	encoded := "=?base64?" + base64.StdEncoding.EncodeToString([]byte(mcp.ToolCancelTask)) + "?="
	for label, name := range map[string]string{"plain": mcp.ToolCancelTask, "encoded": encoded} {
		t.Run(label, func(t *testing.T) {
			limiter := &classLimiter{deny: mcp.RateClassWrite, retry: 9}
			adapter, core := newAdapter(t, Config{RateLimiter: limiter})
			actor := humanActor("user-1")
			session := openedSession(t, adapter, actor)

			result := adapter.Handle(context.Background(), actor, cancelToolCallRequest(t, name), session, "request-cancel")
			if result.Status != 429 || result.Rejection != codeRateLimited {
				t.Fatalf("cancel = %+v, want 429 %s", result, codeRateLimited)
			}
			if result.RetryAfterSeconds != 9 {
				t.Fatalf("Retry-After = %d, want 9", result.RetryAfterSeconds)
			}
			if len(core.calls) != 0 {
				t.Fatalf("a write-denied cancel reached the core: %+v", core.calls)
			}
			if len(limiter.classes) != 2 || limiter.classes[0] != mcp.RateClassRead || limiter.classes[1] != mcp.RateClassWrite {
				t.Fatalf("classes = %v, want [read write]", limiter.classes)
			}
		})
	}
}

// TestCompatibilityInitializeIsRateLimited proves the 2025-11-25 handshake is not a quota
// bypass: an over-quota old client receives 429 rate_limited before a session is opened.
func TestCompatibilityInitializeIsRateLimited(t *testing.T) {
	t.Parallel()

	limiter := &quotaLimiter{allowed: false, retry: 7}
	adapter, core := newAdapter(t, Config{RateLimiter: limiter})
	result := adapter.Handle(context.Background(), humanActor("user-1"),
		initializeRequest("2025-11-25"), "", "request-init")
	if result.Status != 429 || result.Rejection != codeRateLimited {
		t.Fatalf("initialize = %+v, want 429 %s", result, codeRateLimited)
	}
	if result.RetryAfterSeconds != 7 {
		t.Fatalf("Retry-After = %d, want 7", result.RetryAfterSeconds)
	}
	if result.Session != "" {
		t.Fatal("a rate-limited initialize opened a session")
	}
	if len(core.calls) != 0 {
		t.Fatalf("a rate-limited request reached the core (%d calls)", len(core.calls))
	}
	if limiter.calls != 1 {
		t.Fatalf("limiter calls = %d, want 1", limiter.calls)
	}
}

// TestCompatibilityTranslatedRequestDoesNotDoubleChargeTheQuota proves the adapter spends the
// quota once and tells the core not to spend it again for the translated call.
func TestCompatibilityTranslatedRequestDoesNotDoubleChargeTheQuota(t *testing.T) {
	t.Parallel()

	limiter := &quotaLimiter{allowed: true}
	adapter, core := newAdapter(t, Config{RateLimiter: limiter})
	actor := humanActor("user-1")
	session := openedSession(t, adapter, actor)
	result := adapter.Handle(context.Background(), actor, toolsListRequest(), session, "request-tools")
	if result.Status != 200 {
		t.Fatalf("tools/list = %d, want 200", result.Status)
	}
	if limiter.calls != 2 {
		t.Fatalf("limiter calls = %d, want 2 (initialize + tools/list)", limiter.calls)
	}
	if len(core.calls) != 1 {
		t.Fatalf("core calls = %d, want 1", len(core.calls))
	}
	if !core.calls[0].SkipRateLimit {
		t.Fatal("the translated core call would spend the same quota a second time")
	}
}
