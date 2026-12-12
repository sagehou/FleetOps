package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/harness/mcpclient"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/topology"
)

// The supported revisions, aliased so case files read naturally.
const (
	mcpclient2026 = mcpclient.Revision2026
	mcpclient2025 = mcpclient.Revision2025
)

// mcpClientFor builds a shared MCP client against a topology endpoint and
// registers its token with the report redactor first.
func mcpClientFor(revision string, endpoint string) (*mcpclient.Client, error) {
	token := "harness" + "-" + "mcp" + "-" + "token-0123456789"
	shared.report.Redactor().Register(token)

	return mcpclient.New(mcpclient.Options{
		Endpoint: endpoint,
		Revision: revision,
		AgentID:  "agent-harness-1",
		Token:    token,
		Timeout:  10 * time.Second,
	})
}

// rawClient sends hand-built MCP requests so a conformance vector can control
// every header and body exactly.
type rawClient struct {
	endpoint string
	http     *http.Client
}

func newRawClient(endpoint string) *rawClient {
	return &rawClient{
		endpoint: endpoint,
		http: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// sendResult is what one conformance replay observed.
type sendResult struct {
	Status    int
	RPCError  int
	Rejection string
}

// send replays one vector and reports the HTTP status, the JSON-RPC error code
// and the contract rejection code.
func (c *rawClient) send(ctx context.Context, vector fixtures.MCPVector) sendResult {
	path := vector.Path
	if path == "" {
		path = "/mcp"
	}
	endpoint := strings.TrimSuffix(c.endpoint, "/mcp") + path

	var body io.Reader
	if vector.Body != "" {
		body = strings.NewReader(vector.Body)
	}

	req, err := http.NewRequestWithContext(ctx, vector.Method, endpoint, body)
	if err != nil {
		return sendResult{}
	}
	if vector.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if vector.Revision != "" {
		req.Header.Set(mock.HeaderProtocolRev, vector.Revision)
	}
	if vector.RoutingHeaders {
		req.Header.Set(mock.HeaderMcpMethod, methodFromBody(vector.Body))
		// Mcp-Name is optional per the contract; send it only when the vector
		// says the method addresses one named capability.
		if vector.McpName != "" {
			req.Header.Set(mock.HeaderMcpName, vector.McpName)
		}
	}
	if vector.SessionID != "" {
		req.Header.Set(mock.HeaderSessionID, vector.SessionID)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return sendResult{}
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	payload, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))

	// A JSON-RPC error carries `error.code`; a metadata rejection carries the
	// contract `Problem` shape whose stable field is also `code` but a string.
	var envelope struct {
		Error *struct {
			Code int `json:"code"`
		} `json:"error"`
		Code   json.RawMessage `json:"code"`
		Detail string          `json:"detail"`
	}
	result := sendResult{Status: resp.StatusCode}
	if err := json.Unmarshal(bytes.TrimSpace(payload), &envelope); err == nil {
		if envelope.Error != nil {
			result.RPCError = envelope.Error.Code
		}
		var rejection string
		if err := json.Unmarshal(envelope.Code, &rejection); err == nil {
			result.Rejection = rejection
		}
	}

	return result
}

// methodFromBody extracts the JSON-RPC method so the routing headers match the
// vector body instead of being guessed by the caller.
func methodFromBody(body string) string {
	var envelope struct {
		Method string `json:"method"`
	}
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		return ""
	}

	return envelope.Method
}

// fetchAuthorizationCode drives the mock provider's authorize endpoint.
func fetchAuthorizationCode(ctx context.Context, topo *topology.Topology) (string, error) {
	// No redirect_uri: the provider then answers the code as JSON. A redirect
	// would send the harness to a callback it does not run, which would test the
	// HTTP client rather than the provider.
	endpoint := topo.OIDC.Issuer() + "/authorize?" + url.Values{
		"login_hint": {"user-operator"},
		"state":      {"harness-state"},
	}.Encode()

	doc, err := fetchJSON(ctx, endpoint)
	if err != nil {
		return "", err
	}

	code, _ := doc["code"].(string)
	if code == "" {
		return "", fmt.Errorf("authorize response carried no code: %v", doc)
	}

	return code, nil
}

// exchangeCode redeems an authorization code at the token endpoint.
func exchangeCode(ctx context.Context, topo *topology.Topology, code string) (string, error) {
	form := url.Values{
		"grant_type": {"authorization_code"},
		"code":       {code},
		"client_id":  {"fleetops-harness"},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, topo.OIDC.Issuer()+"/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return "", err
	}

	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		return "", fmt.Errorf("decode token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token endpoint answered %d: %v", resp.StatusCode, doc["error"])
	}

	token, _ := doc["access_token"].(string)
	if token == "" {
		return "", fmt.Errorf("token response carried no access_token")
	}

	return token, nil
}

// fetchJSON GETs a URL and decodes a JSON object.
func fetchJSON(ctx context.Context, endpoint string) (map[string]any, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	payload, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return nil, err
	}

	var doc map[string]any
	if err := json.Unmarshal(payload, &doc); err != nil {
		return nil, fmt.Errorf("decode %s: %w", endpoint, err)
	}
	if resp.StatusCode != http.StatusOK {
		return doc, fmt.Errorf("%s answered %d", endpoint, resp.StatusCode)
	}

	return doc, nil
}
