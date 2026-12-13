// Package mcpclient is a minimal MCP client the harness uses to prove protocol
// conformance from the outside.
//
// Issue #34 owns the production transport and version adapters. This client is
// the other side of the wire: it implements the 2026-07-28 stateless profile and
// the 2025-11-25 Streamable HTTP compatibility profile, and it refuses the
// deprecated HTTP+SSE transport. Feature issues reuse it against a running
// Control Plane MCP endpoint.
package mcpclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/mock"
)

// Supported revisions.
const (
	Revision2026 = mock.MCPRevision2026
	Revision2025 = mock.MCPRevision2025
)

// ErrUnsupportedTransport reports an attempt to use HTTP+SSE or an unknown
// revision. The 2026 profile does not support it and FleetOps must not either.
var ErrUnsupportedTransport = errors.New("mcpclient: unsupported transport")

// Options configures a client.
type Options struct {
	// Endpoint is the MCP endpoint URL.
	Endpoint string
	// Revision is the protocol revision to speak.
	Revision string
	// AgentID is the FleetOps MCP Agent identity.
	AgentID string
	// Token is an opaque access token or static bearer token. The harness never
	// logs it: it is registered with the redactor by the caller.
	Token string
	// Signer adds Agent request authentication to every request. It receives the exact
	// body bytes the client sends, so the signature cannot cover a different payload.
	Signer func(*http.Request, []byte) error
	// Timeout bounds one request.
	Timeout time.Duration
	// HTTPClient overrides the transport, used to inject faults.
	HTTPClient *http.Client
}

// Client speaks one MCP revision to one endpoint.
type Client struct {
	opts     Options
	http     *http.Client
	requests int64
	session  string
}

// New creates a client. It rejects an unsupported revision immediately so a
// misconfigured feature test fails loudly instead of silently downgrading.
func New(opts Options) (*Client, error) {
	if opts.Endpoint == "" {
		return nil, errors.New("mcpclient: empty endpoint")
	}
	revision := mock.NormalizeRevision(opts.Revision)
	if revision == "" {
		if strings.EqualFold(opts.Revision, mock.MCPLegacyHTTPSSE) {
			return nil, fmt.Errorf("%w: HTTP+SSE is deprecated and must not be used", ErrUnsupportedTransport)
		}

		return nil, fmt.Errorf("mcpclient: unsupported revision %q (want %q or %q)",
			opts.Revision, Revision2026, Revision2025)
	}
	opts.Revision = revision
	if opts.Timeout <= 0 {
		opts.Timeout = 15 * time.Second
	}

	client := &Client{opts: opts, http: opts.HTTPClient}
	if client.http == nil {
		client.http = &http.Client{Timeout: opts.Timeout}
	}

	return client, nil
}

// Revision reports the revision in use.
func (c *Client) Revision() string {
	return c.opts.Revision
}

// SessionID reports the negotiated compatibility session, empty for 2026.
func (c *Client) SessionID() string {
	return c.session
}

// Initialize performs the revision-appropriate handshake and returns the
// server's reported protocol version.
func (c *Client) Initialize(ctx context.Context) (string, error) {
	result, err := c.do(ctx, "initialize", map[string]any{
		"protocolVersion": c.opts.Revision,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "fleetops-harness-mcp-client", "version": "0.0.0"},
	})
	if err != nil {
		return "", err
	}

	var payload struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(result, &payload); err != nil {
		return "", fmt.Errorf("mcpclient: decode initialize result: %w", err)
	}
	if payload.ProtocolVersion != c.opts.Revision {
		return "", fmt.Errorf("mcpclient: server negotiated %q, want %q", payload.ProtocolVersion, c.opts.Revision)
	}

	return payload.ProtocolVersion, nil
}

// Discover exercises the 2026 stateless discovery method. It returns
// ErrUnsupportedTransport on the 2025 profile, where initialize owns discovery.
func (c *Client) Discover(ctx context.Context) error {
	if c.opts.Revision != Revision2026 {
		return fmt.Errorf("%w: server/discover is a 2026-07-28 method", ErrUnsupportedTransport)
	}
	if _, err := c.do(ctx, "server/discover", map[string]any{
		"client_info":         map[string]any{"name": "fleetops-harness-mcp-client", "version": "1.0.0"},
		"client_capabilities": map[string]any{"tools": true, "resources": true},
	}); err != nil {
		return err
	}

	return nil
}

// Resource is one advertised MCP resource.
type Resource struct {
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Description string `json:"description"`
	MimeType    string `json:"mimeType"`
}

// Tool is one advertised MCP tool.
type Tool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Risk        string         `json:"x-fleetops-risk,omitempty"`
	Approval    string         `json:"x-fleetops-approval,omitempty"`
}

// ListTools returns the advertised tools.
func (c *Client) ListTools(ctx context.Context) ([]Tool, error) {
	result, err := c.do(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}

	var payload struct {
		Tools []Tool `json:"tools"`
	}
	if err := json.Unmarshal(result, &payload); err != nil {
		return nil, fmt.Errorf("mcpclient: decode tools/list result: %w", err)
	}

	return payload.Tools, nil
}

// ListResources returns the advertised resources.
func (c *Client) ListResources(ctx context.Context) ([]Resource, error) {
	result, err := c.do(ctx, "resources/list", map[string]any{})
	if err != nil {
		return nil, err
	}

	var payload struct {
		Resources []Resource `json:"resources"`
	}
	if err := json.Unmarshal(result, &payload); err != nil {
		return nil, fmt.Errorf("mcpclient: decode resources/list result: %w", err)
	}

	return payload.Resources, nil
}

// ReadResource reads one resource URI and returns the raw result.
func (c *Client) ReadResource(ctx context.Context, uri string) (json.RawMessage, error) {
	return c.do(ctx, "resources/read", map[string]any{"uri": uri})
}

// CallTool invokes one tool and returns its text content.
func (c *Client) CallTool(ctx context.Context, name string, arguments map[string]any) (string, error) {
	result, err := c.do(ctx, "tools/call", map[string]any{
		"name":      name,
		"arguments": arguments,
	})
	if err != nil {
		return "", err
	}

	var payload struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(result, &payload); err != nil {
		return "", fmt.Errorf("mcpclient: decode tools/call result: %w", err)
	}
	if payload.IsError {
		return "", fmt.Errorf("mcpclient: tool %s reported an error result", name)
	}

	var text strings.Builder
	for _, content := range payload.Content {
		if content.Type == "text" {
			text.WriteString(content.Text)
		}
	}

	return text.String(), nil
}

// ErrRPC is a JSON-RPC error returned by the server.
type ErrRPC struct {
	Code    int            `json:"code"`
	Message string         `json:"message"`
	Data    map[string]any `json:"data,omitempty"`
}

// Error renders the JSON-RPC error without any credential material.
func (e *ErrRPC) Error() string {
	return fmt.Sprintf("mcpclient: rpc error %d: %s", e.Code, e.Message)
}

// Retryable reports whether the server marked the error retryable.
func (e *ErrRPC) Retryable() bool {
	if e.Data == nil {
		return false
	}
	value, ok := e.Data["retryable"]

	return ok && fmt.Sprint(value) == "true"
}

func (c *Client) do(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := atomic.AddInt64(&c.requests, 1)
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return nil, fmt.Errorf("mcpclient: encode request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.opts.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("mcpclient: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(mock.HeaderProtocolRev, c.opts.Revision)
	req.Header.Set(mock.HeaderMcpMethod, method)
	// Mcp-Name is optional per the contract: it is sent only for a method that
	// addresses one named capability. Sending it for server/discover would
	// contradict the contract the server validates against.
	if name := routingName(method, params); name != "" {
		req.Header.Set(mock.HeaderMcpName, name)
	}
	if c.opts.AgentID != "" {
		// The Agent identity is a separate principal from a human user; the
		// header lets the server bind authorization to it.
		req.Header.Set("X-FleetOps-Agent-Id", c.opts.AgentID)
	}
	if c.opts.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.opts.Token)
	}
	if c.opts.Revision == Revision2025 && c.session != "" {
		req.Header.Set(mock.HeaderSessionID, c.session)
	}
	if c.opts.Signer != nil {
		// The signer runs after the headers and body are frozen, so it signs what will be
		// sent rather than what the client intended to send.
		if err := c.opts.Signer(req, body); err != nil {
			return nil, fmt.Errorf("mcpclient: sign %s request: %w", method, err)
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mcpclient: %s: %w", method, err)
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	if session := resp.Header.Get(mock.HeaderSessionID); session != "" {
		c.session = session
	}

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("mcpclient: read %s response: %w", method, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mcpclient: %s returned HTTP %d: %s", method, resp.StatusCode, truncate(c.redact(payload)))
	}

	var envelope struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *ErrRPC         `json:"error"`
	}
	if err := json.Unmarshal(payload, &envelope); err != nil {
		return nil, fmt.Errorf("mcpclient: decode %s response: %w", method, err)
	}
	if envelope.Error != nil {
		return nil, envelope.Error
	}
	if len(envelope.Result) == 0 {
		return json.RawMessage(`{}`), nil
	}

	return envelope.Result, nil
}

// redact keeps the token out of an error message. The client does not own the
// shared redactor, so it removes the one secret it knows.
func (c *Client) redact(body []byte) string {
	text := string(body)
	if c.opts.Token != "" {
		text = strings.ReplaceAll(text, c.opts.Token, "[REDACTED]")
	}

	return text
}

// routingName reports the Mcp-Name value for a method, or an empty string when
// the method addresses no single named capability.
func routingName(method string, params any) string {
	switch method {
	case "server/discover", "tools/list", "prompts/list", "resources/list", "tasks/list":
		return ""
	case "tools/call":
		if call, ok := params.(map[string]any); ok {
			if tool, ok := call["name"].(string); ok {
				return tool
			}
		}

		return ""
	case "resources/read":
		if call, ok := params.(map[string]any); ok {
			if uri, ok := call["uri"].(string); ok {
				return uri
			}
		}

		return ""
	default:
		return method
	}
}

func truncate(text string) string {
	const limit = 400
	if len(text) <= limit {
		return text
	}

	return text[:limit] + "..."
}
