// Package healthchecks implements the Healthchecks.io adapter and task-health binding (Issue #27).
//
// The package has two halves that are deliberately kept apart:
//
//   - Client talks to the Healthchecks API and check-in endpoints. It reads the API key from a
//     Secret file on every request, refuses redirects, bounds every timeout and response body and
//     never puts the key in a URL, a log line or a stored error.
//   - Service owns bindings and the durable check-in queue. Task transitions only enqueue a local
//     row; a separate pass delivers it. An outage therefore cannot fail, delay or roll back the
//     Task Engine.
package healthchecks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
)

// HTTPDoer is the injectable HTTP transport.
//
// Tests use httptest through this interface. The default client refuses redirects, so the API key
// header can never be forwarded to another host.
type HTTPDoer interface {
	Do(request *http.Request) (*http.Response, error)
}

// ClientConfig configures the Healthchecks API adapter.
type ClientConfig struct {
	// BaseURL is the Healthchecks root, for example https://healthchecks.io. The adapter appends
	// /api/v3/checks; a base URL carrying credentials, a query or a fragment is rejected.
	BaseURL string
	// TokenFile is the file holding the project API key. It is required and is read on every
	// request, so a rotated mount is picked up without a restart.
	TokenFile string
	// Client overrides the HTTP transport. A nil client uses a bounded client that does not
	// follow redirects.
	Client HTTPDoer
	// Timeout bounds one request. Zero uses 10 seconds.
	Timeout time.Duration
	// AllowInsecureHTTP permits a plain-HTTP base URL. It exists for the loopback integration
	// harness; a production configuration must use HTTPS.
	AllowInsecureHTTP bool
	// MaxResponseBytes bounds the response body the adapter drains. Zero uses 256 KiB.
	MaxResponseBytes int64
}

// Client is the Healthchecks HTTP adapter.
type Client struct {
	apiBase          string
	rootBase         string
	tokenFile        string
	client           HTTPDoer
	timeout          time.Duration
	maxResponseBytes int64
	insecureHTTP     bool
}

// Client defaults.
const (
	defaultHealthcheckTimeout       = 10 * time.Second
	defaultHealthcheckResponseBytes = 256 << 10
	maxHealthcheckTokenBytes        = 4096
	healthcheckAPIKeyHeader         = "X-Api-Key"
)

// APIError is one classified API failure. It never carries the API key or a response body.
type APIError struct {
	// Operation is a stable verb such as "create_check".
	Operation string
	// StatusCode is 0 for a transport or credential failure.
	StatusCode int
	// Code is a stable machine value.
	Code string
	// Retryable reports whether another bounded attempt could succeed.
	Retryable bool
	// Err is the redacted cause.
	Err error
}

// Error implements error.
func (e *APIError) Error() string {
	if e == nil {
		return "healthchecks api error"
	}
	if e.Err != nil {
		return fmt.Sprintf("healthchecks %s: %s: %v", e.Operation, e.Code, e.Err)
	}
	return fmt.Sprintf("healthchecks %s: %s", e.Operation, e.Code)
}

// Unwrap exposes the redacted cause.
func (e *APIError) Unwrap() error { return e.Err }

// PingResult is one check-in attempt.
type PingResult struct {
	Outcome    domain.HealthcheckAttemptOutcome
	StatusCode int
	Latency    time.Duration
	ErrorCode  string
	Err        error
}

// checkPayload is the documented Healthchecks check object. Unknown fields are ignored.
type checkPayload struct {
	UUID     string `json:"uuid"`
	Name     string `json:"name"`
	PingURL  string `json:"ping_url"`
	Status   string `json:"status"`
	Timeout  int    `json:"timeout"`
	Grace    int    `json:"grace"`
	LastPing string `json:"last_ping"`
}

// createCheckPayload is the documented create request. Omitted numeric fields keep the server's
// defaults; the adapter never sends a value it did not receive.
type createCheckPayload struct {
	Name    string `json:"name"`
	Timeout int    `json:"timeout,omitempty"`
	Grace   int    `json:"grace,omitempty"`
}

// NewClient validates the endpoint and returns an adapter.
func NewClient(config ClientConfig) (*Client, error) {
	rawBase := strings.TrimSpace(config.BaseURL)
	if rawBase == "" {
		return nil, errors.New("healthchecks base URL is required")
	}
	parsed, err := url.Parse(rawBase)
	if err != nil {
		return nil, fmt.Errorf("parse healthchecks base URL: %w", err)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !config.AllowInsecureHTTP {
			return nil, errors.New("healthchecks base URL must use https unless AllowInsecureHTTP is set")
		}
	default:
		return nil, fmt.Errorf("healthchecks base URL scheme %q is not supported", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("healthchecks base URL requires a host")
	}
	if parsed.User != nil {
		return nil, errors.New("healthchecks base URL must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("healthchecks base URL must not contain a query or fragment")
	}
	tokenFile := strings.TrimSpace(config.TokenFile)
	if tokenFile == "" {
		return nil, errors.New("healthchecks token file is required")
	}

	timeout := config.Timeout
	if timeout <= 0 {
		timeout = defaultHealthcheckTimeout
	}
	responseLimit := config.MaxResponseBytes
	if responseLimit <= 0 {
		responseLimit = defaultHealthcheckResponseBytes
	}
	client := config.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				// Returning the response instead of following it means the API key is only ever
				// sent to the configured host.
				return http.ErrUseLastResponse
			},
		}
	}

	return &Client{
		apiBase:          strings.TrimRight(parsed.String(), "/") + "/api/v3/checks",
		rootBase:         strings.TrimRight(parsed.String(), "/"),
		tokenFile:        tokenFile,
		client:           client,
		timeout:          timeout,
		maxResponseBytes: responseLimit,
		insecureHTTP:     config.AllowInsecureHTTP,
	}, nil
}

// GetCheck reads one existing check. It never mutates the remote check.
func (c *Client) GetCheck(ctx context.Context, checkUUID string) (domain.HealthcheckCheck, error) {
	if strings.TrimSpace(checkUUID) == "" {
		return domain.HealthcheckCheck{}, &APIError{Operation: "get_check", Code: "invalid_check", Retryable: false,
			Err: errors.New("a check uuid is required")}
	}
	body, status, err := c.apiRequest(ctx, http.MethodGet, "/"+url.PathEscape(checkUUID), nil)
	if err != nil {
		return domain.HealthcheckCheck{}, err
	}
	return decodeHealthcheckCheck(body, status, "get_check")
}

// CreateCheck creates one managed check. It never updates an existing check.
func (c *Client) CreateCheck(ctx context.Context, input domain.HealthcheckCheckInput) (domain.HealthcheckCheck, error) {
	name := strings.TrimSpace(input.Name)
	if name == "" {
		return domain.HealthcheckCheck{}, &APIError{Operation: "create_check", Code: "invalid_name", Retryable: false,
			Err: errors.New("a check name is required")}
	}
	payload := createCheckPayload{Name: name}
	if input.PeriodSeconds > 0 {
		payload.Timeout = input.PeriodSeconds
	}
	if input.GraceSeconds > 0 {
		payload.Grace = input.GraceSeconds
	}
	// The collection endpoint is the documented trailing-slash form. A redirect to add the
	// slash would be refused by design, so the adapter asks for the canonical URL directly.
	body, status, err := c.apiRequest(ctx, http.MethodPost, "/", payload)
	if err != nil {
		return domain.HealthcheckCheck{}, err
	}
	return decodeHealthcheckCheck(body, status, "create_check")
}

// PauseCheck pauses one check. FleetOps never deletes a remote check.
func (c *Client) PauseCheck(ctx context.Context, checkUUID string) error {
	if strings.TrimSpace(checkUUID) == "" {
		return &APIError{Operation: "pause_check", Code: "invalid_check", Retryable: false,
			Err: errors.New("a check uuid is required")}
	}
	_, _, err := c.apiRequest(ctx, http.MethodPost, "/"+url.PathEscape(checkUUID)+"/pause", nil)
	return err
}

// DefaultPingURL derives a check-in URL from the configured API root.
//
// It is used only when the remote API omits ping_url. A hosted Healthchecks instance normally
// returns its own hc-ping.com URL, which the caller stores instead.
func (c *Client) DefaultPingURL(checkUUID string) string {
	if c.rootBase == "" {
		return ""
	}
	return c.rootBase + "/ping/" + url.PathEscape(checkUUID)
}

// apiRequest performs one API call with the Secret-file key and classifies the response.
func (c *Client) apiRequest(ctx context.Context, method, path string, payload any) ([]byte, int, error) {
	token, err := readHealthcheckToken(c.tokenFile)
	if err != nil {
		return nil, 0, &APIError{Operation: "request", Code: "credentials_unavailable",
			Retryable: true, Err: fmt.Errorf("read healthchecks api key: %w", err)}
	}

	var body io.Reader
	if payload != nil {
		encoded, encodeErr := json.Marshal(payload)
		if encodeErr != nil {
			return nil, 0, &APIError{Operation: "encode", Code: "encode_failed", Retryable: false,
				Err: fmt.Errorf("encode healthchecks request: %w", encodeErr)}
		}
		body = bytes.NewReader(encoded)
	}
	requestCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, method, c.apiBase+path, body)
	if err != nil {
		return nil, 0, &APIError{Operation: "request", Code: "request_invalid", Retryable: false,
			Err: fmt.Errorf("build healthchecks request: %w", err)}
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "FleetOps-Healthchecks/1")
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	request.Header.Set(healthcheckAPIKeyHeader, token)

	response, err := c.client.Do(request)
	if err != nil {
		// A transport error can contain the request URL but never the header token; redaction is
		// still applied so a custom transport that echoes headers cannot leak it.
		return nil, 0, &APIError{Operation: "request", Code: "network_error", Retryable: true,
			Err: fmt.Errorf("send healthchecks request: %s", redactHealthcheckToken(err.Error(), token))}
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, _ := io.ReadAll(io.LimitReader(response.Body, c.maxResponseBytes))

	status := response.StatusCode
	if status >= 200 && status < 300 {
		return responseBody, status, nil
	}
	return nil, status, classifyHealthcheckStatus(status, "request")
}

// Ping sends one check-in. The API key is deliberately not attached: the ping URL is a capability
// URL and may point at a different host than the API.
func (c *Client) Ping(ctx context.Context, pingURL string, kind domain.HealthcheckPingKind) PingResult {
	started := time.Now()
	if !kind.IsKnown() {
		return PingResult{
			Outcome:   domain.HealthcheckAttemptPermanentFailure,
			ErrorCode: "invalid_ping_kind",
			Latency:   time.Since(started),
			Err:       errors.New("healthchecks ping kind is not declared"),
		}
	}
	target, err := c.pingTarget(pingURL, kind)
	if err != nil {
		return PingResult{
			Outcome:   domain.HealthcheckAttemptPermanentFailure,
			ErrorCode: "invalid_ping_url",
			Latency:   time.Since(started),
			Err:       err,
		}
	}

	requestCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, target, nil)
	if err != nil {
		return PingResult{
			Outcome:   domain.HealthcheckAttemptPermanentFailure,
			ErrorCode: "request_invalid",
			Latency:   time.Since(started),
			Err:       errors.New("build healthchecks ping request"),
		}
	}
	request.Header.Set("User-Agent", "FleetOps-Healthchecks/1")

	response, err := c.client.Do(request)
	if err != nil {
		return PingResult{
			Outcome:   domain.HealthcheckAttemptRetryableFailure,
			ErrorCode: "network_error",
			Latency:   time.Since(started),
			Err:       fmt.Errorf("send healthchecks ping: %w", err),
		}
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, c.maxResponseBytes))

	latency := time.Since(started)
	status := response.StatusCode
	switch {
	case status >= 200 && status < 300:
		return PingResult{Outcome: domain.HealthcheckAttemptDelivered, StatusCode: status, Latency: latency}
	case status == http.StatusConflict:
		// An identical check-in the server already holds is a safe success.
		return PingResult{Outcome: domain.HealthcheckAttemptDelivered, StatusCode: status, Latency: latency}
	case status == http.StatusRequestTimeout, status == http.StatusTooEarly,
		status == http.StatusTooManyRequests, status >= 500:
		return PingResult{
			Outcome:    domain.HealthcheckAttemptRetryableFailure,
			StatusCode: status,
			ErrorCode:  healthcheckStatusErrorCode(status),
			Latency:    latency,
			Err:        fmt.Errorf("healthchecks responded with status %d", status),
		}
	default:
		return PingResult{
			Outcome:    domain.HealthcheckAttemptPermanentFailure,
			StatusCode: status,
			ErrorCode:  healthcheckStatusErrorCode(status),
			Latency:    latency,
			Err:        fmt.Errorf("healthchecks responded with status %d", status),
		}
	}
}

// pingTarget validates the stored ping URL and appends the kind suffix.
func (c *Client) pingTarget(raw string, kind domain.HealthcheckPingKind) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", errors.New("healthchecks ping URL is invalid")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !c.insecureHTTP {
			return "", errors.New("healthchecks ping URL must use https")
		}
	default:
		return "", errors.New("healthchecks ping URL scheme is not supported")
	}
	if parsed.Host == "" {
		return "", errors.New("healthchecks ping URL requires a host")
	}
	if parsed.User != nil {
		return "", errors.New("healthchecks ping URL must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("healthchecks ping URL must not contain a query or fragment")
	}
	parsed.Path = strings.TrimRight(parsed.Path, "/") + kind.Suffix()
	parsed.RawPath = ""
	return parsed.String(), nil
}

// decodeHealthcheckCheck converts one API payload into the domain snapshot.
func decodeHealthcheckCheck(body []byte, status int, operation string) (domain.HealthcheckCheck, error) {
	var payload checkPayload
	if err := json.Unmarshal(body, &payload); err != nil {
		return domain.HealthcheckCheck{}, &APIError{Operation: operation, StatusCode: status,
			Code: "invalid_response", Retryable: true, Err: errors.New("healthchecks response is not valid JSON")}
	}
	uuid := strings.TrimSpace(payload.UUID)
	if uuid == "" {
		return domain.HealthcheckCheck{}, &APIError{Operation: operation, StatusCode: status,
			Code: "invalid_response", Retryable: true, Err: errors.New("healthchecks response has no check uuid")}
	}
	pingURL := strings.TrimSpace(payload.PingURL)
	if pingURL == "" {
		return domain.HealthcheckCheck{}, &APIError{Operation: operation, StatusCode: status,
			Code: "invalid_response", Retryable: true, Err: errors.New("healthchecks response has no ping url")}
	}
	check := domain.HealthcheckCheck{
		UUID:          uuid,
		Name:          strings.TrimSpace(payload.Name),
		PingURL:       pingURL,
		Status:        strings.TrimSpace(payload.Status),
		PeriodSeconds: payload.Timeout,
		GraceSeconds:  payload.Grace,
	}
	if payload.LastPing != "" {
		if parsed, err := time.Parse(time.RFC3339, payload.LastPing); err == nil {
			instant := parsed.UTC()
			check.LastPingAt = &instant
		}
	}
	return check, nil
}

// classifyHealthcheckStatus maps an API status onto a stable failure classification.
func classifyHealthcheckStatus(status int, operation string) *APIError {
	switch {
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return &APIError{Operation: operation, StatusCode: status, Code: "unauthorized", Retryable: false,
			Err: fmt.Errorf("healthchecks responded with status %d", status)}
	case status == http.StatusNotFound:
		return &APIError{Operation: operation, StatusCode: status, Code: "endpoint_missing", Retryable: false,
			Err: fmt.Errorf("healthchecks responded with status %d", status)}
	case status == http.StatusRequestTimeout, status == http.StatusTooEarly,
		status == http.StatusTooManyRequests, status >= 500:
		return &APIError{Operation: operation, StatusCode: status, Code: healthcheckStatusErrorCode(status),
			Retryable: true, Err: fmt.Errorf("healthchecks responded with status %d", status)}
	default:
		return &APIError{Operation: operation, StatusCode: status, Code: healthcheckStatusErrorCode(status),
			Retryable: false, Err: fmt.Errorf("healthchecks responded with status %d", status)}
	}
}

// healthcheckStatusErrorCode maps a status onto a stable diagnostic code.
func healthcheckStatusErrorCode(status int) string {
	switch {
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return "unauthorized"
	case status == http.StatusNotFound:
		return "endpoint_missing"
	case status == http.StatusRequestTimeout:
		return "request_timeout"
	case status == http.StatusConflict:
		return "duplicate"
	case status == http.StatusTooEarly, status == http.StatusTooManyRequests:
		return "rate_limited"
	case status >= 500:
		return "server_error"
	default:
		return "unexpected_status"
	}
}

// readHealthcheckToken reads and validates the API key Secret file.
//
// The file is bounded before it is read, must contain a single printable-ASCII token and is never
// echoed in an error. A mode check is deliberately absent: Kubernetes mounts a Secret as 0644 by
// default, and an operator is documented to use 0600 where the platform allows it.
func readHealthcheckToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat token file: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("token file is a directory")
	}
	if info.Size() > maxHealthcheckTokenBytes {
		return "", fmt.Errorf("token file is larger than %d bytes", maxHealthcheckTokenBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("token file is empty")
	}
	if len(token) > maxHealthcheckTokenBytes {
		return "", fmt.Errorf("token is larger than %d bytes", maxHealthcheckTokenBytes)
	}
	for _, char := range token {
		if char < 0x21 || char > 0x7e {
			return "", errors.New("token contains whitespace or non-ASCII characters")
		}
	}
	return token, nil
}

// redactHealthcheckToken removes a token from text that is about to be stored or logged.
func redactHealthcheckToken(text string, token string) string {
	if token == "" {
		return text
	}
	return strings.ReplaceAll(text, token, "[redacted]")
}
