package httpapi_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/app"
	"github.com/sagehou/FleetOps/internal/controlplane/httpapi"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

const logTestNode = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

// fakeLogService is a settable app.LogService for the adapter tests.
type fakeLogService struct {
	mu sync.Mutex

	queryResult domain.LogResult
	queryErr    error
	queryCalls  int
	lastInput   app.LogQueryInput

	stream    app.LogStream
	streamErr error

	source    domain.LogSource
	createErr error

	claimed  *domain.LogRequest
	chunkAck app.LogChunkAck
	chunkErr error
}

func (f *fakeLogService) Query(_ context.Context, _ app.Actor, _ domain.NodeID, input app.LogQueryInput) (domain.LogResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryCalls++
	f.lastInput = input
	return f.queryResult, f.queryErr
}

func (f *fakeLogService) Stream(_ context.Context, _ app.Actor, _ domain.NodeID, _ app.LogQueryInput) (app.LogStream, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.stream, f.streamErr
}

func (f *fakeLogService) ListSources(_ context.Context, _ app.Actor, _ domain.NodeID) ([]domain.LogSource, error) {
	return nil, nil
}

func (f *fakeLogService) CreateSource(_ context.Context, _ app.Actor, _ domain.NodeID, _ app.LogSourceCreateInput) (app.IdempotentResult[domain.LogSource], error) {
	return app.IdempotentResult[domain.LogSource]{Value: f.source}, f.createErr
}

func (f *fakeLogService) DeleteSource(_ context.Context, _ app.Actor, _ domain.NodeID, _ string, _ string) error {
	return nil
}

func (f *fakeLogService) ClaimLogRequest(_ context.Context, _ app.Actor) (*domain.LogRequest, error) {
	return f.claimed, nil
}

func (f *fakeLogService) SubmitLogChunk(_ context.Context, _ app.Actor, _ string, _ app.LogChunkInput) (app.LogChunkAck, error) {
	return f.chunkAck, f.chunkErr
}

// fakeStream delivers one line and stays open until Close, so the handler sees the line
// before it sees the end of the stream.
type fakeStream struct {
	lines     chan domain.LogLine
	done      chan struct{}
	err       error
	truncated bool
	once      sync.Once
}

func newFakeStream(line domain.LogLine) *fakeStream {
	lines := make(chan domain.LogLine, 1)
	lines <- line
	close(lines)
	return &fakeStream{lines: lines, done: make(chan struct{})}
}

func (f *fakeStream) Lines() <-chan domain.LogLine { return f.lines }
func (f *fakeStream) Done() <-chan struct{}        { return f.done }
func (f *fakeStream) Err() error                   { return f.err }
func (f *fakeStream) Truncated() bool              { return f.truncated }
func (f *fakeStream) Reason() string               { return "" }
func (f *fakeStream) Close()                       { f.once.Do(func() { close(f.done) }) }

// recordingDenials counts the adapter-level denial audits.
type recordingDenials struct {
	mu      sync.Mutex
	reasons []string
}

func (r *recordingDenials) RecordDenial(_ context.Context, _ app.Actor, _ []domain.ResourceScope, reason string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reasons = append(r.reasons, reason)
	return nil
}

// newLogServer builds an authenticated server with the fake log surface.
func newLogServer(t *testing.T, authService httpapiConfigService, logs app.LogService, denials app.DenialRecorder) *httpapi.Server {
	t.Helper()
	server, err := httpapi.New(authService, authService, authService, httpapi.Config{
		PublicOrigin:  testOrigin,
		SecureCookies: false,
		Logger:        slog.New(slog.DiscardHandler),
		Logs:          logs,
		Denials:       denials,
	})
	if err != nil {
		t.Fatalf("new log server: %v", err)
	}
	return server
}

// httpapiConfigService is the intersection of the three services httpapi.New requires.
type httpapiConfigService interface {
	app.AuthService
	app.SetupService
	app.OIDCService
}

// TestHTTPLogQueryReturnsTheRedactedResult proves the REST adapter maps the service result
// and enforces the contract's line ceiling before the service is called.
func TestHTTPLogQueryReturnsTheRedactedResult(t *testing.T) {
	t.Parallel()
	base, authService, clock := newTestServer(t)
	owner := setupOwnerHTTP(t, base, authService, clock)
	fake := &fakeLogService{queryResult: domain.LogResult{
		NodeID:    logTestNode,
		Source:    contract.LogSourceKindDocker,
		Target:    "nginx",
		Lines:     []domain.LogLine{{Stream: contract.LogStreamNameStdout, Message: "ready [REDACTED]"}},
		Bytes:     13,
		StartedAt: time.Now().UTC(),
		EndedAt:   time.Now().UTC(),
	}}
	server := newLogServer(t, authService, fake, nil)
	cookies := map[string]string{"fleetops_session": owner.sessionCookie}
	target := "nginx"
	result := doRequest(t, server, http.MethodPost, "/api/v1/nodes/"+logTestNode+"/logs/query",
		generated.LogQueryRequest{Source: generated.LogSourceKindDocker, Target: &target, Lines: 10},
		cookies, testOrigin, owner.csrf)
	if result.status != http.StatusOK {
		t.Fatalf("query = %d: %s", result.status, result.body)
	}
	decoded := decodeResponse[generated.LogQueryResult](t, result)
	if len(decoded.Lines) != 1 || decoded.Lines[0].Message != "ready [REDACTED]" {
		t.Errorf("query result = %+v", decoded)
	}

	tooMany := doRequest(t, server, http.MethodPost, "/api/v1/nodes/"+logTestNode+"/logs/query",
		generated.LogQueryRequest{Source: generated.LogSourceKindDocker, Target: &target, Lines: domain.MaxLogLines + 1},
		cookies, testOrigin, owner.csrf)
	if tooMany.status != http.StatusUnprocessableEntity {
		t.Fatalf("over-limit query = %d, want 422: %s", tooMany.status, tooMany.body)
	}
	if fake.queryCalls != 1 {
		t.Errorf("service query calls = %d, want the rejected request never to reach it", fake.queryCalls)
	}
}

// TestHTTPLogStreamDeliversKeepAliveLineAndEnd proves the WebSocket path emits the documented
// frames and that the adapter's minimal framing is readable by a standard client shape.
func TestHTTPLogStreamDeliversKeepAliveLineAndEnd(t *testing.T) {
	t.Parallel()
	base, authService, clock := newTestServer(t)
	owner := setupOwnerHTTP(t, base, authService, clock)
	fake := &fakeLogService{stream: newFakeStream(domain.LogLine{
		Stream: contract.LogStreamNameStdout, Message: "stream ready",
	})}
	server := newLogServer(t, authService, fake, nil)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	conn, reader := dialWebSocket(t, httpServer, owner.sessionCookie, testOrigin)
	defer func() { _ = conn.Close() }()

	frames := make([]generated.LogStreamFrame, 0, 3)
	for len(frames) < 3 {
		opcode, payload := readWebSocketFrame(t, reader)
		if opcode == 0x8 {
			t.Fatalf("server closed before the end frame: %v", frames)
		}
		var frame generated.LogStreamFrame
		if err := json.Unmarshal(payload, &frame); err != nil {
			t.Fatalf("decode frame %q: %v", payload, err)
		}
		frames = append(frames, frame)
	}
	if frames[0].Type != "keepalive" {
		t.Errorf("first frame = %+v, want keepalive", frames[0])
	}
	if frames[1].Type != "line" || frames[1].Line == nil || frames[1].Line.Message != "stream ready" {
		t.Errorf("line frame = %+v", frames[1])
	}
	if frames[2].Type != "end" {
		t.Errorf("last frame = %+v, want end", frames[2])
	}
}

// TestHTTPLogStreamDenialIsAudited proves a 403 from the service is recorded as authz.denied.
func TestHTTPLogStreamDenialIsAudited(t *testing.T) {
	t.Parallel()
	base, authService, clock := newTestServer(t)
	owner := setupOwnerHTTP(t, base, authService, clock)
	fake := &fakeLogService{streamErr: app.NewAuthError(app.AuthCodePermissionDenied, "not allowed")}
	denials := &recordingDenials{}
	server := newLogServer(t, authService, fake, denials)
	httpServer := httptest.NewServer(server)
	defer httpServer.Close()

	conn, reader := dialWebSocketRaw(t, httpServer, owner.sessionCookie, testOrigin)
	defer func() { _ = conn.Close() }()
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read denial status: %v", err)
	}
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("status = %q, want 403", statusLine)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		denials.mu.Lock()
		recorded := len(denials.reasons) > 0
		denials.mu.Unlock()
		if recorded {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	denials.mu.Lock()
	defer denials.mu.Unlock()
	if len(denials.reasons) != 1 || denials.reasons[0] != "http_403" {
		t.Errorf("denial audit = %v, want one http_403", denials.reasons)
	}
}

// TestHTTPLogStreamRequiresAnUpgrade proves a plain GET does not create a stream request.
func TestHTTPLogStreamRequiresAnUpgrade(t *testing.T) {
	t.Parallel()
	base, authService, clock := newTestServer(t)
	owner := setupOwnerHTTP(t, base, authService, clock)
	fake := &fakeLogService{}
	server := newLogServer(t, authService, fake, nil)
	result := doRequest(t, server, http.MethodGet,
		"/api/v1/nodes/"+logTestNode+"/logs/stream?source=docker&target=nginx", nil,
		map[string]string{"fleetops_session": owner.sessionCookie}, "", "")
	if result.status != http.StatusUnprocessableEntity {
		t.Fatalf("plain GET = %d, want 422: %s", result.status, result.body)
	}
}

// dialWebSocket performs the opening handshake and returns the connection and its reader.
func dialWebSocket(t *testing.T, server *httptest.Server, cookie, origin string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, reader := dialWebSocketRaw(t, server, cookie, origin)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read handshake status: %v", err)
	}
	if !strings.Contains(statusLine, "101") {
		t.Fatalf("handshake status = %q, want 101", statusLine)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read handshake headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	return conn, reader
}

// dialWebSocketRaw sends the handshake without expecting a 101.
func dialWebSocketRaw(t *testing.T, server *httptest.Server, cookie, origin string) (net.Conn, *bufio.Reader) {
	t.Helper()
	address := strings.TrimPrefix(server.URL, "http://")
	conn, err := net.DialTimeout("tcp", address, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		_ = conn.Close()
		t.Fatalf("key entropy: %v", err)
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)
	request := fmt.Sprintf("GET /api/v1/nodes/%s/logs/stream?source=docker&target=nginx HTTP/1.1\r\n"+
		"Host: fleetops.test\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\n"+
		"Sec-WebSocket-Version: 13\r\n"+
		"Origin: %s\r\n"+
		"Cookie: fleetops_session=%s\r\n\r\n", logTestNode, key, origin, cookie)
	if _, err := io.WriteString(conn, request); err != nil {
		_ = conn.Close()
		t.Fatalf("write handshake: %v", err)
	}
	return conn, bufio.NewReader(conn)
}

// readWebSocketFrame reads one server frame.
func readWebSocketFrame(t *testing.T, reader *bufio.Reader) (byte, []byte) {
	t.Helper()
	header := make([]byte, 2)
	if _, err := io.ReadFull(reader, header); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	opcode := header[0] & 0x0F
	length := uint64(header[1] & 0x7F)
	switch length {
	case 126:
		extended := make([]byte, 2)
		if _, err := io.ReadFull(reader, extended); err != nil {
			t.Fatalf("read extended length: %v", err)
		}
		length = uint64(binary.BigEndian.Uint16(extended))
	case 127:
		extended := make([]byte, 8)
		if _, err := io.ReadFull(reader, extended); err != nil {
			t.Fatalf("read extended length: %v", err)
		}
		length = binary.BigEndian.Uint64(extended)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(reader, payload); err != nil {
		t.Fatalf("read frame payload: %v", err)
	}
	return opcode, payload
}
