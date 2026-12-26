package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/mcp"
)

const listenRequestBody = `{"jsonrpc":"2.0","id":1,"method":"subscriptions/listen","params":{"notifications":{"resourcesListChanged":true,"resourceSubscriptions":["fleetops://nodes"]}}}`

// listenHeaders builds the 2026-07-28 routing metadata for one listen request.
func listenHeaders() map[string]string {
	return map[string]string{headerProtocolVersion: "2026-07-28", headerMethod: "subscriptions/listen"}
}

// testStreamPlan builds the stream plan a stub core returns.
func testStreamPlan() *mcp.Stream {
	requestID := json.RawMessage("1")
	return &mcp.Stream{
		RequestID: requestID,
		Filters: mcp.NotificationFilter{
			ResourcesListChanged:  true,
			ResourceSubscriptions: []string{"fleetops://nodes"},
		},
		Acknowledged: mcp.Notification{
			JSONRPC: "2.0",
			Method:  mcp.NotificationSubscriptionsAcknowledged,
			Params: map[string]any{
				"_meta": map[string]any{mcp.SubscriptionIDMetaKey: requestID},
				"notifications": map[string]any{
					"resourcesListChanged":  true,
					"resourceSubscriptions": []string{"fleetops://nodes"},
				},
			},
		},
	}
}

// testListenSource is a controllable notification producer.
type testListenSource struct {
	mu            sync.Mutex
	subscriptions int
	subscribed    chan ListenSubscription
	released      chan struct{}
	events        chan ListenEvent
}

// newTestListenSource builds a source with buffered test channels.
func newTestListenSource() *testListenSource {
	return &testListenSource{
		subscribed: make(chan ListenSubscription, 8),
		released:   make(chan struct{}, 8),
		events:     make(chan ListenEvent, 8),
	}
}

// Subscribe starts one producer goroutine and records the subscription.
func (s *testListenSource) Subscribe(ctx context.Context, _ app.Actor, subscription ListenSubscription) (<-chan ListenEvent, error) {
	s.mu.Lock()
	s.subscriptions++
	s.mu.Unlock()
	s.subscribed <- subscription
	out := make(chan ListenEvent, 4)
	go func() {
		defer close(out)
		defer func() { s.released <- struct{}{} }()
		for {
			select {
			case <-ctx.Done():
				return
			case event := <-s.events:
				select {
				case out <- event:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

// subscriptionCount reports how many streams the source served.
func (s *testListenSource) subscriptionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.subscriptions
}

// listenSSEFrame is one SSE event or comment.
type listenSSEFrame struct {
	data    string
	comment string
}

// listenSSE is a streaming test client.
type listenSSE struct {
	response  *http.Response
	frames    chan listenSSEFrame
	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	readErr   error
}

// openListenSSE opens one stream and reads its frames in the background.
func openListenSSE(t *testing.T, client *http.Client, endpoint string, headers map[string]string, cookie bool) *listenSSE {
	t.Helper()
	body := listenRequestBody
	ctx, cancel := context.WithCancel(context.Background())
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		cancel()
		t.Fatalf("build listen request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if cookie {
		request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	}
	response, err := client.Do(request)
	if err != nil {
		cancel()
		t.Fatalf("open listen stream: %v", err)
	}
	if response.StatusCode != http.StatusOK {
		cancel()
		_ = response.Body.Close()
		t.Fatalf("listen status = %d, want 200", response.StatusCode)
	}
	if contentType := response.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "text/event-stream") {
		cancel()
		_ = response.Body.Close()
		t.Fatalf("listen Content-Type = %q, want text/event-stream", contentType)
	}
	if response.Header.Get("X-Accel-Buffering") != "no" {
		cancel()
		_ = response.Body.Close()
		t.Fatalf("X-Accel-Buffering = %q, want no", response.Header.Get("X-Accel-Buffering"))
	}
	stream := &listenSSE{response: response, frames: make(chan listenSSEFrame, 16), ctx: ctx, cancel: cancel}
	go func() {
		defer close(stream.frames)
		reader := bufio.NewReader(response.Body)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				stream.readErr = readErr
				return
			}
			line = strings.TrimRight(line, "\r\n")
			var frame listenSSEFrame
			switch {
			case strings.HasPrefix(line, ":"):
				frame.comment = line
			case strings.HasPrefix(line, "data: "):
				frame.data = strings.TrimPrefix(line, "data: ")
			default:
				continue
			}
			select {
			case stream.frames <- frame:
			case <-ctx.Done():
				return
			}
		}
	}()
	return stream
}

// errorKind classifies stream errors without echoing payloads or identifiers.
func errorKind(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "context canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "context deadline exceeded"
	case errors.Is(err, io.EOF):
		return "EOF"
	case errors.Is(err, io.ErrUnexpectedEOF):
		return "unexpected EOF"
	case errors.Is(err, net.ErrClosed):
		return "connection closed"
	default:
		return "error"
	}
}

// next returns the next frame or fails the test on a timeout.
func (s *listenSSE) next(t *testing.T, timeout time.Duration) listenSSEFrame {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case frame, open := <-s.frames:
		if !open {
			t.Fatalf("the listen stream closed before the expected frame (read=%s, context=%s)", errorKind(s.readErr), errorKind(s.ctx.Err()))
		}
		return frame
	case <-s.ctx.Done():
		t.Fatalf("the listen stream context ended before the expected frame: %s", errorKind(s.ctx.Err()))
	case <-timer.C:
		t.Fatalf("no SSE frame within %s", timeout)
	}
	return listenSSEFrame{}
}

// close ends the client side of the stream.
func (s *listenSSE) close() {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.response.Body.Close()
	})
}

// decodeNotification decodes one data frame into a JSON-RPC notification.
func decodeNotification(t *testing.T, frame listenSSEFrame) mcp.Notification {
	t.Helper()
	var notification mcp.Notification
	if err := json.Unmarshal([]byte(frame.data), &notification); err != nil {
		t.Fatalf("decode notification: %v", err)
	}
	return notification
}

// subscriptionID reads the correlation key from a notification.
func subscriptionID(t *testing.T, notification mcp.Notification) any {
	t.Helper()
	meta, _ := notification.Params["_meta"].(map[string]any)
	if meta == nil {
		t.Fatalf("notification %q has no _meta", notification.Method)
	}
	return meta[mcp.SubscriptionIDMetaKey]
}

// streamHandler builds a handler whose core returns one stream plan.
func streamHandler(t *testing.T, source ListenSource, config ListenConfig, extra Config) *Handler {
	t.Helper()
	config.Source = source
	cfg := Config{
		Core:     &stubCore{reply: &mcp.Reply{Status: http.StatusOK, Stream: testStreamPlan()}},
		Sessions: &stubSessions{},
		Listen:   config,
	}
	if extra.AgentAuth != nil {
		cfg.AgentAuth = extra.AgentAuth
		cfg.Sessions = nil
	}
	cfg.AgentStatus = extra.AgentStatus
	cfg.AgentRefresh = extra.AgentRefresh
	handler, err := New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return handler
}

// waitForRelease waits for the source goroutine to observe cancellation.
func waitForRelease(t *testing.T, source *testListenSource) {
	t.Helper()
	select {
	case <-source.released:
	case <-time.After(time.Second):
		t.Fatal("the subscription was not released after the client disconnected")
	}
}

// TestListenStreamAcknowledgesAndEmitsEvents proves the stream opens with the acknowledged
// notification and delivers a filtered event with the subscription correlation key.
func TestListenStreamAcknowledgesAndEmitsEvents(t *testing.T) {
	t.Parallel()

	source := newTestListenSource()
	handler := streamHandler(t, source, ListenConfig{KeepAlive: time.Second, IdleTimeout: time.Minute, MaxLifetime: 5 * time.Second}, Config{})
	server := httptest.NewServer(handler)
	defer server.Close()

	stream := openListenSSE(t, server.Client(), server.URL+"/mcp", listenHeaders(), true)
	defer stream.close()

	ack := decodeNotification(t, stream.next(t, time.Second))
	if ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("first notification = %q, want the acknowledgement", ack.Method)
	}
	if got := subscriptionID(t, ack); got != float64(1) {
		t.Errorf("acknowledged subscriptionId = %v, want 1", got)
	}

	source.events <- ListenEvent{
		Method: mcp.NotificationResourcesUpdated,
		Params: map[string]any{"uri": "fleetops://nodes"},
	}
	event := decodeNotification(t, stream.next(t, time.Second))
	if event.Method != mcp.NotificationResourcesUpdated {
		t.Fatalf("event method = %q", event.Method)
	}
	if event.Params["uri"] != "fleetops://nodes" {
		t.Errorf("event uri = %v", event.Params["uri"])
	}
	if got := subscriptionID(t, event); got != float64(1) {
		t.Errorf("event subscriptionId = %v, want 1", got)
	}
	if count := source.subscriptionCount(); count != 1 {
		t.Errorf("subscriptions = %d, want 1", count)
	}
	stream.close()
	waitForRelease(t, source)
}

// TestListenStreamKeepaliveAndGracefulClose proves a quiet stream emits keep-alive comments
// and ends with the documented result when its lifetime expires.
func TestListenStreamKeepaliveAndGracefulClose(t *testing.T) {
	t.Parallel()

	handler := streamHandler(t, nil, ListenConfig{
		KeepAlive:   20 * time.Millisecond,
		IdleTimeout: time.Second,
		MaxLifetime: 80 * time.Millisecond,
	}, Config{})
	server := httptest.NewServer(handler)
	defer server.Close()

	stream := openListenSSE(t, server.Client(), server.URL+"/mcp", listenHeaders(), true)
	defer stream.close()

	ack := decodeNotification(t, stream.next(t, time.Second))
	if ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("first notification = %q", ack.Method)
	}
	keepAlive := stream.next(t, 500*time.Millisecond)
	if !strings.HasPrefix(keepAlive.comment, ":") {
		t.Fatalf("expected a keep-alive comment, got %+v", keepAlive)
	}

	closed := false
	for !closed {
		frame := stream.next(t, time.Second)
		if frame.data == "" {
			continue
		}
		var final struct {
			Result map[string]any `json:"result"`
		}
		if err := json.Unmarshal([]byte(frame.data), &final); err != nil {
			t.Fatalf("decode close frame: %v", err)
		}
		meta, _ := final.Result["_meta"].(map[string]any)
		if meta == nil || meta[mcp.SubscriptionIDMetaKey] != float64(1) {
			t.Fatalf("close result _meta = %v", final.Result["_meta"])
		}
		closed = true
	}
}

// TestListenReconnectAfterDisconnect proves a client disconnect releases the stream and a
// new listen request opens a fresh subscription with a new acknowledgement.
func TestListenReconnectAfterDisconnect(t *testing.T) {
	t.Parallel()

	source := newTestListenSource()
	handler := streamHandler(t, source, ListenConfig{KeepAlive: time.Second, IdleTimeout: time.Minute, MaxLifetime: 5 * time.Second}, Config{})
	server := httptest.NewServer(handler)
	defer server.Close()

	first := openListenSSE(t, server.Client(), server.URL+"/mcp", listenHeaders(), true)
	if ack := decodeNotification(t, first.next(t, time.Second)); ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("first ack = %q", ack.Method)
	}
	first.close()
	waitForRelease(t, source)

	second := openListenSSE(t, server.Client(), server.URL+"/mcp", listenHeaders(), true)
	defer second.close()
	if ack := decodeNotification(t, second.next(t, time.Second)); ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("second ack = %q", ack.Method)
	}
	source.events <- ListenEvent{Method: mcp.NotificationResourcesUpdated, Params: map[string]any{"uri": "fleetops://nodes"}}
	if event := decodeNotification(t, second.next(t, time.Second)); event.Method != mcp.NotificationResourcesUpdated {
		t.Fatalf("second subscription event = %q", event.Method)
	}
	if count := source.subscriptionCount(); count != 2 {
		t.Errorf("subscriptions = %d, want 2", count)
	}
}

// TestListenStreamThroughBufferingProxy proves the stream survives a reverse proxy that
// buffers every ordinary response but forwards a response that opts out with
// X-Accel-Buffering: no.
func TestListenStreamThroughBufferingProxy(t *testing.T) {
	t.Parallel()

	source := newTestListenSource()
	handler := streamHandler(t, source, ListenConfig{KeepAlive: time.Second, IdleTimeout: time.Minute, MaxLifetime: 5 * time.Second}, Config{})
	upstream := httptest.NewServer(handler)
	defer upstream.Close()

	var observedHeader atomic.Value
	proxy := httptest.NewServer(bufferingProxy(t, upstream, &observedHeader))
	defer proxy.Close()

	stream := openListenSSE(t, proxy.Client(), proxy.URL+"/mcp", listenHeaders(), true)
	defer stream.close()
	if ack := decodeNotification(t, stream.next(t, time.Second)); ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("ack through the proxy = %q", ack.Method)
	}
	if header, _ := observedHeader.Load().(string); header != "no" {
		t.Fatalf("the proxy observed X-Accel-Buffering = %q, want no", header)
	}

	source.events <- ListenEvent{Method: mcp.NotificationResourcesUpdated, Params: map[string]any{"uri": "fleetops://nodes"}}
	event := decodeNotification(t, stream.next(t, 500*time.Millisecond))
	if event.Method != mcp.NotificationResourcesUpdated {
		t.Fatalf("event through the buffering proxy = %q", event.Method)
	}
	if event.Params["uri"] != "fleetops://nodes" {
		t.Error("unexpected event URI through the buffering proxy")
	}
	stream.close()
	waitForRelease(t, source)
}

// TestBufferingProxyBuffersOrdinaryResponse proves the proxy only streams when the actual
// upstream response opts out with X-Accel-Buffering: no; an ordinary response is buffered
// without flushing.
func TestBufferingProxyBuffersOrdinaryResponse(t *testing.T) {
	t.Parallel()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/truncated" {
			w.Header().Set("Content-Length", "100")
		} else {
			w.Header().Set("X-Accel-Buffering", "yes")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	var observedHeader atomic.Value
	proxy := bufferingProxy(t, upstream, &observedHeader)
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "http://proxy.test/mcp", strings.NewReader(`{}`))
	request.Header.Set("Content-Type", "application/json")
	proxy.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("proxy status = %d, want 200", recorder.Code)
	}
	if recorder.Flushed {
		t.Fatal("the proxy flushed an ordinary response instead of buffering it")
	}
	if body := recorder.Body.String(); body != `{"ok":true}` {
		t.Fatal("the proxy did not deliver the complete response")
	}

	// A missing opt-out must also buffer. Committing the 200 or copying even one
	// chunk before checking EOF would expose the truncated upstream response.
	recorder = httptest.NewRecorder()
	proxy.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/truncated", nil))
	if recorder.Code != http.StatusBadGateway || recorder.Flushed || recorder.Body.String() != "incomplete response\n" {
		t.Fatal("the proxy committed a partial response before the upstream read completed")
	}
}

// TestRevalidateListenActorUsesCurrentPermissions proves the stream's principal is
// re-resolved, not merely checked for liveness, so a narrowed session applies to events.
func TestRevalidateListenActorUsesCurrentPermissions(t *testing.T) {
	t.Parallel()

	sessions := &stubSessions{user: domain.User{ID: "user-1", Username: "user", Role: domain.RoleOwner}}
	handler := &Handler{cfg: Config{Sessions: sessions}}
	request := httptest.NewRequest(http.MethodPost, "http://localhost/mcp", nil)
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	initial := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindUser, ID: "user-1"},
		Role:      domain.RoleOwner,
	}

	refreshed, err := handler.revalidateListenActor(context.Background(), request, initial)
	if err != nil {
		t.Fatalf("revalidate owner: %v", err)
	}
	if refreshed.Role != domain.RoleOwner {
		t.Fatalf("role = %q, want owner", refreshed.Role)
	}

	sessions.user.Role = domain.RoleViewer
	refreshed, err = handler.revalidateListenActor(context.Background(), request, initial)
	if err != nil {
		t.Fatalf("revalidate viewer: %v", err)
	}
	if refreshed.Role != domain.RoleViewer {
		t.Fatalf("role = %q, want the refreshed viewer role", refreshed.Role)
	}
}

// TestListenRevocationEndsStream proves a revoked Agent identity ends its open stream at the
// next keep-alive.
func TestListenRevocationEndsStream(t *testing.T) {
	t.Parallel()

	var active atomic.Bool
	active.Store(true)
	handler := streamHandler(t, nil, ListenConfig{
		KeepAlive:   20 * time.Millisecond,
		IdleTimeout: time.Second,
		MaxLifetime: 2 * time.Second,
	}, Config{
		AgentAuth: &stubAgents{actor: agentActor()},
		AgentStatus: func(context.Context, string) (bool, error) {
			return active.Load(), nil
		},
	})
	server := httptest.NewServer(handler)
	defer server.Close()

	headers := listenHeaders()
	headers["X-FleetOps-Agent-Id"] = "agent-1"
	stream := openListenSSE(t, server.Client(), server.URL+"/mcp", headers, false)
	defer stream.close()
	if ack := decodeNotification(t, stream.next(t, time.Second)); ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("ack = %q", ack.Method)
	}
	active.Store(false)

	for {
		frame := stream.next(t, 2*time.Second)
		if frame.data == "" {
			continue
		}
		var final struct {
			Result map[string]any `json:"result"`
		}
		if err := json.Unmarshal([]byte(frame.data), &final); err != nil {
			t.Fatalf("decode close frame: %v", err)
		}
		if final.Result == nil {
			t.Fatalf("expected a graceful close result, got %q", frame.data)
		}
		return
	}
}

// TestListenLeaseLimitIsRejected proves the per-endpoint stream bound rejects a new stream
// without disturbing the existing one.
func TestListenLeaseLimitIsRejected(t *testing.T) {
	t.Parallel()

	handler := streamHandler(t, nil, ListenConfig{
		KeepAlive:   time.Second,
		IdleTimeout: time.Minute,
		MaxLifetime: 5 * time.Second,
		MaxStreams:  1,
	}, Config{})
	server := httptest.NewServer(handler)
	defer server.Close()

	first := openListenSSE(t, server.Client(), server.URL+"/mcp", listenHeaders(), true)
	defer first.close()
	if ack := decodeNotification(t, first.next(t, time.Second)); ack.Method != mcp.NotificationSubscriptionsAcknowledged {
		t.Fatalf("first ack = %q", ack.Method)
	}

	request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(listenRequestBody))
	if err != nil {
		t.Fatalf("build second request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	for name, value := range listenHeaders() {
		request.Header.Set(name, value)
	}
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("second stream request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("second stream status = %d, want 429", response.StatusCode)
	}
	var problem struct {
		Code string `json:"code"`
	}
	payload, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err := json.Unmarshal(payload, &problem); err != nil {
		t.Fatalf("decode limit problem: %v", err)
	}
	if problem.Code != "lease_limit_exceeded" {
		t.Errorf("limit problem code = %q, want lease_limit_exceeded", problem.Code)
	}
}

// TestHostBoundAddressMismatchIsRejected proves the DNS-rebinding guard compares an IP Host
// with the address the server is actually bound to.
func TestHostBoundAddressMismatchIsRejected(t *testing.T) {
	t.Parallel()

	handler := streamHandler(t, nil, ListenConfig{}, Config{})
	server := httptest.NewServer(handler)
	defer server.Close()

	request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("MCP-Protocol-Version", "2026-07-28")
	request.Header.Set("Mcp-Method", "tools/list")
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
	request.Host = "192.0.2.10"
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
}

// bufferingProxy uses the test server's dedicated transport. Only the cancellation
// context crosses the two connections. The transport owns a separate request body.
func bufferingProxy(t *testing.T, upstream *httptest.Server, observed *atomic.Value) http.Handler {
	t.Helper()
	const maxBytes = 1 << 20
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBytes))
		if err != nil {
			t.Logf("proxy request read: %s", errorKind(err))
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		outgoing, err := http.NewRequestWithContext(r.Context(), r.Method, upstream.URL+r.URL.RequestURI(), bytes.NewReader(body))
		if err != nil {
			t.Error("could not construct the upstream request")
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		for _, name := range []string{"Content-Type", "Cookie", headerProtocolVersion, headerMethod} {
			if value := r.Header.Get(name); value != "" {
				outgoing.Header.Set(name, value)
			}
		}
		response, err := upstream.Client().Transport.RoundTrip(outgoing)
		if err != nil {
			t.Logf("proxy upstream round trip: %s", errorKind(err))
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
			return
		}
		defer func() { _ = response.Body.Close() }()
		buffering := response.Header.Get("X-Accel-Buffering")
		observed.Store(buffering)
		if buffering != "no" {
			data, readErr := io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
			if readErr != nil || len(data) > maxBytes {
				t.Logf("proxy buffered read: %s, oversized=%t", errorKind(readErr), len(data) > maxBytes)
				http.Error(w, "incomplete response", http.StatusBadGateway)
				return
			}
			w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
			w.WriteHeader(response.StatusCode)
			if _, err := w.Write(data); err != nil {
				t.Logf("proxy buffered write: %s", errorKind(err))
			}
			return
		}

		w.Header().Set("Content-Type", response.Header.Get("Content-Type"))
		w.Header().Set("X-Accel-Buffering", buffering)
		w.WriteHeader(response.StatusCode)
		controller := http.NewResponseController(w)
		buffer := make([]byte, 1024)
		for {
			count, readErr := response.Body.Read(buffer)
			if count > 0 {
				if _, err := w.Write(buffer[:count]); err != nil {
					t.Logf("proxy client write: %s", errorKind(err))
					return
				}
				if err := controller.Flush(); err != nil {
					t.Logf("proxy client flush: %s", errorKind(err))
					return
				}
			}
			if readErr != nil {
				t.Logf("proxy upstream read: %s, context=%s", errorKind(readErr), errorKind(r.Context().Err()))
				return
			}
		}
	})
}

// TestConcurrentListenStreamsRespectTheLimit proves the stream ceiling is atomic under a burst:
// exactly MaxStreams requests receive 200 and the rest receive the stable 429 rejection.
func TestConcurrentListenStreamsRespectTheLimit(t *testing.T) {
	t.Parallel()

	const maxStreams = 4
	const attempts = 16
	handler := streamHandler(t, nil, ListenConfig{
		KeepAlive:   time.Hour,
		IdleTimeout: time.Minute,
		MaxLifetime: time.Hour,
		MaxStreams:  maxStreams,
	}, Config{})
	server := httptest.NewServer(handler)
	defer server.Close()

	statuses := make(chan int, attempts)
	release := make(chan struct{})
	var wait sync.WaitGroup
	for i := 0; i < attempts; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(listenRequestBody))
			if err != nil {
				statuses <- 0
				return
			}
			request.Header.Set("Content-Type", "application/json")
			for name, value := range listenHeaders() {
				request.Header.Set(name, value)
			}
			request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: "session-token"})
			response, err := server.Client().Do(request)
			if err != nil {
				statuses <- 0
				return
			}
			statuses <- response.StatusCode
			if response.StatusCode == http.StatusOK {
				<-release
			}
			_ = response.Body.Close()
		}()
	}
	success := 0
	limited := 0
	for i := 0; i < attempts; i++ {
		select {
		case status := <-statuses:
			switch status {
			case http.StatusOK:
				success++
			case http.StatusTooManyRequests:
				limited++
			default:
				t.Fatalf("unexpected stream status %d", status)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for stream attempts")
		}
	}
	close(release)
	wait.Wait()
	if success != maxStreams {
		t.Fatalf("successful streams = %d, want %d", success, maxStreams)
	}
	if limited != attempts-maxStreams {
		t.Fatalf("limited streams = %d, want %d", limited, attempts-maxStreams)
	}
}
