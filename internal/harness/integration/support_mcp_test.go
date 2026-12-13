package integration

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/bootstrap"
	"github.com/sagehou/FleetOps/internal/harness/topology"
	"github.com/sagehou/FleetOps/internal/identity"
)

// mcpOwnerPassword is the first-run credential this case uses. It is a synthetic test
// value, never a deployment credential.
const mcpOwnerPassword = "MCP" + "HarnessPassphrase" + "2026"

// bootstrapOwnerSession completes setup, native login and mandatory MFA against a real
// Control Plane and returns a browser that holds the session cookie and CSRF token.
func bootstrapOwnerSession(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology, controlPlaneURL string) *acceptanceBrowser {
	t.Helper()

	tokenPath := bootstrap.SetupTokenPath(topo.ControlPlaneDataDir())
	var setupToken string
	if err := topology.WaitFor(ctx, 10*time.Second, func() bool {
		raw, readErr := os.ReadFile(tokenPath)
		setupToken = strings.TrimSpace(string(raw))
		return readErr == nil && setupToken != ""
	}); err != nil {
		c.Fail("read the one-time setup token at %s: %v", tokenPath, err)
	}
	shared.report.Redactor().Register(setupToken)

	browser, err := newAcceptanceBrowser(controlPlaneURL)
	if err != nil {
		c.Fail("create the owner browser: %v", err)
	}
	username := "owner"
	status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/auth/setup/begin", generated.SetupBeginRequest{
		SetupToken:  setupToken,
		Username:    username,
		DisplayName: "MCP Owner",
		Password:    mcpOwnerPassword,
	}, "")
	if err != nil || status != http.StatusOK {
		c.Fail("setup begin: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var begin generated.SetupBeginResult
	if !decodeAcceptance(c, raw, &begin, "setup begin") {
		return browser
	}
	code, err := totpCode(begin.TOTPSecret)
	if err != nil {
		c.Fail("compute the setup TOTP: %v", err)
	}
	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/auth/setup/complete", generated.SetupCompleteRequest{
		SetupID: begin.SetupID, TOTPCode: code,
	}, "")
	if err != nil || status != http.StatusOK {
		c.Fail("setup complete: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var complete generated.SetupCompleteResult
	if !decodeAcceptance(c, raw, &complete, "setup complete") {
		return browser
	}
	if len(complete.RecoveryCodes) == 0 {
		c.Fail("setup complete returned no recovery codes")
	}

	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/auth/login", generated.LoginRequest{
		Username: &username, Password: mcpOwnerPassword,
	}, "")
	if err != nil || status != http.StatusOK {
		c.Fail("native login: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var login generated.LoginResult
	if !decodeAcceptance(c, raw, &login, "native login") {
		return browser
	}
	if !login.MFARequired || login.ChallengeID == "" {
		c.Fail("native login did not require MFA")
	}
	status, raw, err = browser.do(ctx, http.MethodPost, "/api/v1/auth/mfa/verify", generated.MFAVerifyRequest{
		ChallengeID: login.ChallengeID,
		Method:      generated.MFAMethodRecoveryCode,
		Code:        complete.RecoveryCodes[0],
	}, "")
	if err != nil || status != http.StatusOK {
		c.Fail("MFA verification: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var session generated.AuthSession
	if !decodeAcceptance(c, raw, &session, "MFA session") {
		return browser
	}
	browser.csrf = session.CsrfToken
	return browser
}

// createMCPNode creates one pending node through the REST surface.
func createMCPNode(ctx context.Context, c *caseRecorder, browser *acceptanceBrowser, name, idempotencyKey string) generated.Node {
	status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/nodes", generated.NodeCreate{
		DisplayName: name,
		Tags:        []string{"mcp-harness"},
	}, idempotencyKey)
	if err != nil || status != http.StatusCreated {
		c.Fail("create node %s: status=%d err=%v body=%s", name, status, err, problemText(raw))
	}
	var node generated.Node
	if !decodeAcceptance(c, raw, &node, "node create") {
		return generated.Node{}
	}
	if node.ID == "" {
		c.Fail("node create returned no id")
	}
	return node
}

// enrollMCPAgent runs the real Agent enrollment and loads the private key the Agent kept.
func enrollMCPAgent(ctx context.Context, t *testing.T, c *caseRecorder, topo *topology.Topology, browser *acceptanceBrowser, nodeID generated.NodeID, binaries, controlPlaneURL string) (string, identity.KeyPair) {
	t.Helper()

	status, raw, err := browser.do(ctx, http.MethodPost, "/api/v1/agents/enrollments", generated.EnrollmentCreate{
		NodeID: nodeID, ExpiresInSeconds: 900,
	}, "mcp-enrollment-create")
	if err != nil || status != http.StatusCreated {
		c.Fail("create enrollment: status=%d err=%v body=%s", status, err, problemText(raw))
	}
	var enrollment generated.EnrollmentCreated
	if !decodeAcceptance(c, raw, &enrollment, "enrollment create") {
		return "", identity.KeyPair{}
	}
	if enrollment.BootstrapToken == "" {
		c.Fail("enrollment response carried no bootstrap token")
	}
	shared.report.Redactor().Register(enrollment.BootstrapToken)

	tokenPath := filepath.Join(topo.ScratchDir(), "mcp-bootstrap-token")
	if err := writeBootstrapToken(tokenPath, enrollment.BootstrapToken); err != nil {
		c.Fail("write the bootstrap token file: %v", err)
	}
	result, stdout, stderr, err := runAgentEnroll(ctx,
		filepath.Join(binaries, "fleetops-agent"), controlPlaneURL, tokenPath, topo.AgentDataDir())
	if err != nil {
		c.Fail("fleetops-agent enroll failed: %v stdout=%s stderr=%s", err, stdout, stderr)
	}
	agentID := stringValueFromAny(result["agent_id"])
	if agentID == "" {
		c.Fail("enroll result carried no agent_id: %s", stdout)
	}
	key, err := identity.NewFileStore(topo.AgentDataDir()).Load()
	if err != nil {
		c.Fail("load the enrolled Agent identity key: %v", err)
	}
	return agentID, key
}

// mcpProbe sends hand-built MCP requests so a case controls every header and body exactly.
//
// It is a real net/http client: a session probe reuses the browser cookie jar, and a signed
// probe authenticates every request with the enrolled Agent key.
type mcpProbe struct {
	endpoint string
	client   *http.Client
	agentID  string
	sign     func(*http.Request, []byte) error
}

// signedAgentREST sends one Agent-signed REST request and returns its status and body.
//
// It is deliberately separate from the MCP probe: the operation flow needs the Agent task
// endpoints, which use the same signed-envelope authentication but a different wire shape.
func signedAgentREST(ctx context.Context, t *testing.T, controlPlaneURL, agentID string, key identity.KeyPair, path string, payload any) (int, []byte) {
	t.Helper()
	var body []byte
	var err error
	if payload != nil {
		body, err = json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal signed Agent request %s: %v", path, err)
		}
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(controlPlaneURL, "/")+path, bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build signed Agent request %s: %v", path, err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(identity.HeaderAgentID, agentID)
	if err := identity.SignRequest(key, request, body, time.Now()); err != nil {
		t.Fatalf("sign Agent request %s: %v", path, err)
	}
	response, err := (&http.Client{Timeout: 15 * time.Second}).Do(request)
	if err != nil {
		t.Fatalf("send signed Agent request %s: %v", path, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		t.Fatalf("read signed Agent response %s: %v", path, err)
	}
	return response.StatusCode, raw
}

// newSessionMCPProbe builds a probe authenticated by the browser session cookie.
func newSessionMCPProbe(browser *acceptanceBrowser, controlPlaneURL string) *mcpProbe {
	return &mcpProbe{endpoint: strings.TrimRight(controlPlaneURL, "/") + "/mcp", client: browser.client}
}

// newAnonymousMCPProbe builds a probe with no credential at all.
func newAnonymousMCPProbe(controlPlaneURL string) *mcpProbe {
	return &mcpProbe{
		endpoint: strings.TrimRight(controlPlaneURL, "/") + "/mcp",
		client:   &http.Client{Timeout: 15 * time.Second},
	}
}

// newSignedMCPProbe builds a probe authenticated by one enrolled Agent identity.
func newSignedMCPProbe(agentID string, key identity.KeyPair, controlPlaneURL string) *mcpProbe {
	return &mcpProbe{
		endpoint: strings.TrimRight(controlPlaneURL, "/") + "/mcp",
		client: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		agentID: agentID,
		sign: func(request *http.Request, body []byte) error {
			return identity.SignRequest(key, request, body, time.Now())
		},
	}
}

// mcpResponse is one raw MCP exchange.
type mcpResponse struct {
	status  int
	header  http.Header
	payload []byte
}

// do sends one request to the MCP endpoint at the given path.
func (p *mcpProbe) do(ctx context.Context, method, path, body string, headers map[string]string) mcpResponse {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(p.endpoint, "/mcp")+path, reader)
	if err != nil {
		return mcpResponse{status: 0}
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if p.agentID != "" {
		request.Header.Set(identity.HeaderAgentID, p.agentID)
		if p.sign != nil {
			if err := p.sign(request, []byte(body)); err != nil {
				return mcpResponse{status: 0}
			}
		}
	}
	response, err := p.client.Do(request)
	if err != nil {
		return mcpResponse{status: 0}
	}
	defer func() { _ = response.Body.Close() }()
	payload, readErr := io.ReadAll(io.LimitReader(response.Body, 2<<20))
	if readErr != nil {
		return mcpResponse{status: 0}
	}
	return mcpResponse{status: response.StatusCode, header: response.Header.Clone(), payload: payload}
}

// mcpRPCError is the JSON-RPC error object a rejected request carries.
type mcpRPCError struct {
	Code int `json:"code"`
}

// mcpEnvelope is either a JSON-RPC answer or a top-level transport Problem.
type mcpEnvelope struct {
	Result json.RawMessage     `json:"result"`
	Error  *mcpRPCError        `json:"error"`
	Code   generated.ErrorCode `json:"code"`
}

// decodeMCPEnvelope decodes one response and fails the case when it is not JSON.
func decodeMCPEnvelope(c *caseRecorder, response mcpResponse, what string) mcpEnvelope {
	c.t.Helper()
	if response.status == 0 {
		c.Fail("%s: the HTTP request did not complete", what)
	}
	var envelope mcpEnvelope
	if err := json.Unmarshal(response.payload, &envelope); err != nil {
		c.Fail("%s: decode response %q: %v", what, truncateForReport(string(response.payload), 300), err)
	}
	return envelope
}

// mcpResultMap decodes a JSON-RPC result object.
func mcpResultMap(c *caseRecorder, envelope mcpEnvelope, what string) map[string]any {
	c.t.Helper()
	if len(envelope.Result) == 0 {
		c.Fail("%s: response carried no result (transport/problem code: %q)", what, envelope.Code)
	}
	var result map[string]any
	if err := json.Unmarshal(envelope.Result, &result); err != nil {
		c.Fail("%s: decode result: %v", what, err)
	}
	return result
}

// mcpRequestBody encodes one JSON-RPC request.
func mcpRequestBody(t *testing.T, id int, method string, params any) string {
	t.Helper()
	body := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		body["params"] = params
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode %s request: %v", method, err)
	}
	return string(encoded)
}

// mcpHeaders builds the routing metadata a 2026-07-28 request carries.
func mcpHeaders(version, method, name string) map[string]string {
	headers := map[string]string{"MCP-Protocol-Version": version, "Mcp-Method": method}
	if name != "" {
		headers["Mcp-Name"] = name
	}
	return headers
}

// listenFrame is one SSE frame on a product listen stream.
type listenFrame struct {
	data    string
	comment string
}

// productListenStream is a streaming client for the real Control Plane endpoint.
type productListenStream struct {
	response  *http.Response
	frames    chan listenFrame
	cancel    context.CancelFunc
	closeOnce sync.Once
}

// listen opens a subscriptions/listen stream and reads its frames in the background.
func (p *mcpProbe) listen(ctx context.Context, body string, headers map[string]string) (*productListenStream, error) {
	requestCtx, cancel := context.WithCancel(ctx)
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, p.endpoint, strings.NewReader(body))
	if err != nil {
		cancel()
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	if p.agentID != "" {
		request.Header.Set(identity.HeaderAgentID, p.agentID)
		if p.sign != nil {
			if err := p.sign(request, []byte(body)); err != nil {
				cancel()
				return nil, err
			}
		}
	}
	response, err := p.client.Do(request)
	if err != nil {
		cancel()
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		payload, _ := io.ReadAll(io.LimitReader(response.Body, 4096))
		cancel()
		_ = response.Body.Close()
		return nil, fmt.Errorf("listen status %d: %s", response.StatusCode, truncateForReport(string(payload), 200))
	}
	if contentType := response.Header.Get("Content-Type"); !strings.HasPrefix(contentType, "text/event-stream") {
		cancel()
		_ = response.Body.Close()
		return nil, fmt.Errorf("listen Content-Type %q is not text/event-stream", contentType)
	}
	stream := &productListenStream{response: response, frames: make(chan listenFrame, 16), cancel: cancel}
	go func() {
		defer close(stream.frames)
		reader := bufio.NewReader(response.Body)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				continue
			}
			if strings.HasPrefix(line, ":") {
				stream.frames <- listenFrame{comment: line}
				continue
			}
			if strings.HasPrefix(line, "data: ") {
				stream.frames <- listenFrame{data: strings.TrimPrefix(line, "data: ")}
			}
		}
	}()
	return stream, nil
}

// nextFrame returns the next SSE frame or a timeout error.
func (s *productListenStream) nextFrame(ctx context.Context, timeout time.Duration) (listenFrame, error) {
	select {
	case frame, open := <-s.frames:
		if !open {
			return listenFrame{}, io.EOF
		}
		return frame, nil
	case <-ctx.Done():
		return listenFrame{}, ctx.Err()
	case <-time.After(timeout):
		return listenFrame{}, fmt.Errorf("no listen frame within %s", timeout)
	}
}

// nextMessage reads the next JSON-RPC message, reporting keep-alive comments separately.
func (s *productListenStream) nextMessage(ctx context.Context) (listenMessage, bool, error) {
	frame, err := s.nextFrame(ctx, 2*time.Second)
	if err != nil {
		return listenMessage{}, false, err
	}
	if frame.comment != "" {
		return listenMessage{}, true, nil
	}
	var message listenMessage
	if err := json.Unmarshal([]byte(frame.data), &message); err != nil {
		return listenMessage{}, false, fmt.Errorf("decode listen message %q: %w", frame.data, err)
	}
	return message, false, nil
}

// close ends the client side of the stream.
func (s *productListenStream) close() {
	s.closeOnce.Do(func() {
		s.cancel()
		_ = s.response.Body.Close()
	})
}

// listenMessage is one JSON-RPC message on a listen stream.
type listenMessage struct {
	Method string          `json:"method"`
	Params map[string]any  `json:"params"`
	Result map[string]any  `json:"result"`
	ID     json.RawMessage `json:"id"`
}
