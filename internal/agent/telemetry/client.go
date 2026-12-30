package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/identity"
)

// Delivery errors. They are stable sentinels so the batching manager can decide between a
// bounded retry, a permanent drop and a payload-size problem without inspecting status codes
// or driver errors.
var (
	// ErrRetryable reports a transient failure: a network error, timeout, 408, 425, 429 or
	// any 5xx. The item stays in the durable outbox.
	ErrRetryable = errors.New("telemetry delivery can be retried")
	// ErrPermanent reports a report the Control Plane will never accept as-is, such as an
	// authentication or validation failure.
	ErrPermanent = errors.New("telemetry report was rejected")
	// ErrPayloadTooLarge reports a body larger than the configured wire limit. The check
	// runs before the request is sent, so an oversized payload never reaches the server.
	ErrPayloadTooLarge = errors.New("telemetry payload exceeds the configured limit")
)

// Agent-facing route paths, frozen by the #3 OpenAPI contract.
const (
	pathHeartbeat = "/api/v1/agent/heartbeat"
	pathMetrics   = "/api/v1/agent/metrics/batches"
	pathEvents    = "/api/v1/agent/events"
	pathInventory = "/api/v1/agent/inventory"
	pathConfig    = "/api/v1/agent/config"
)

// Default wire limits.
const (
	// DefaultMaxRequestBytes bounds one encoded report.
	DefaultMaxRequestBytes = 1 << 20
	// DefaultMaxResponseBytes bounds one acknowledgement.
	DefaultMaxResponseBytes = 1 << 20
	// DefaultRequestTimeout bounds one delivery attempt.
	DefaultRequestTimeout = 30 * time.Second
)

// Signer authenticates one Agent request.
//
// Agent identity and signed authorization are owned by #9 and #30. This interface is the
// seam: the transport never invents an authentication scheme, and a caller that has no
// signer cannot construct a client at all. A signer receives the exact body bytes that will
// be sent, so a signature can cover the payload.
type Signer interface {
	Sign(ctx context.Context, request *http.Request, body []byte) error
}

// HTTPConfig configures the Agent transport.
type HTTPConfig struct {
	// BaseURL is the Control Plane origin, for example https://fleet.example.com.
	BaseURL string
	// Signer is required. There is deliberately no unauthenticated mode.
	Signer Signer
	// Client is optional. The default client follows no redirects, verifies TLS with the
	// system roots and applies TLSMode to the handshake.
	Client *http.Client
	// TLSMode selects strict or fallback post-quantum TLS policy for the default client.
	// Empty uses the documented default. A caller-supplied Client is left untouched.
	TLSMode string
	// AllowInsecureHTTP permits a plain-HTTP base URL. It exists for loopback test servers;
	// a production configuration should leave it false.
	AllowInsecureHTTP bool
	// MaxRequestBytes and MaxResponseBytes bound the wire. Zero uses the defaults.
	MaxRequestBytes  int64
	MaxResponseBytes int64
}

// HTTPClient delivers contract reports to the frozen Agent routes.
type HTTPClient struct {
	baseURL     string
	signer      Signer
	client      *http.Client
	pollClient  *http.Client
	maxRequest  int64
	maxResponse int64
}

// NewHTTPClient validates the transport configuration.
func NewHTTPClient(config HTTPConfig) (*HTTPClient, error) {
	if strings.TrimSpace(config.BaseURL) == "" {
		return nil, errors.New("control plane base URL is required")
	}
	parsed, err := url.Parse(config.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse control plane base URL: %w", err)
	}
	if parsed.Host == "" {
		return nil, errors.New("control plane base URL has no host")
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !config.AllowInsecureHTTP {
			return nil, errors.New("plain HTTP requires AllowInsecureHTTP")
		}
	default:
		return nil, fmt.Errorf("unsupported control plane URL scheme %q", parsed.Scheme)
	}
	if config.Signer == nil {
		return nil, errors.New("agent request signer is required")
	}
	client := config.Client
	pollClient := config.Client
	if client == nil {
		mode, modeErr := identity.ParseTLSMode(config.TLSMode)
		if modeErr != nil {
			return nil, modeErr
		}
		tlsConfig, tlsErr := (identity.TLSPolicy{Mode: mode}).ClientConfig()
		if tlsErr != nil {
			return nil, fmt.Errorf("build TLS policy: %w", tlsErr)
		}
		newClient := func(timeout time.Duration) *http.Client {
			return &http.Client{
				Timeout: timeout,
				Transport: &http.Transport{
					Proxy:                 http.ProxyFromEnvironment,
					TLSClientConfig:       tlsConfig.Clone(),
					TLSHandshakeTimeout:   10 * time.Second,
					ResponseHeaderTimeout: timeout,
				},
				// A redirect must never replay a signed request to another host.
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
		}
		client = newClient(DefaultRequestTimeout)
		pollClient = newClient(DefaultRequestTimeout + 60*time.Second)
	}
	maxRequest := config.MaxRequestBytes
	if maxRequest <= 0 {
		maxRequest = DefaultMaxRequestBytes
	}
	maxResponse := config.MaxResponseBytes
	if maxResponse <= 0 {
		maxResponse = DefaultMaxResponseBytes
	}
	return &HTTPClient{
		baseURL:     strings.TrimRight(config.BaseURL, "/"),
		signer:      config.Signer,
		client:      client,
		pollClient:  pollClient,
		maxRequest:  maxRequest,
		maxResponse: maxResponse,
	}, nil
}

// SubmitHeartbeat reports liveness.
func (c *HTTPClient) SubmitHeartbeat(ctx context.Context, heartbeat generated.HeartbeatRequest) (generated.HeartbeatResponse, error) {
	var response generated.HeartbeatResponse
	err := c.post(ctx, pathHeartbeat, heartbeat, &response)
	return response, err
}

// SubmitMetricBatch reports one metric batch.
func (c *HTTPClient) SubmitMetricBatch(ctx context.Context, batch generated.MetricBatch) (generated.MetricBatchAck, error) {
	var response generated.MetricBatchAck
	err := c.post(ctx, pathMetrics, batch, &response)
	return response, err
}

// SubmitEvents reports one event batch or immediate single event.
func (c *HTTPClient) SubmitEvents(ctx context.Context, report generated.EventReport) (generated.EventReportAck, error) {
	var response generated.EventReportAck
	err := c.post(ctx, pathEvents, report, &response)
	return response, err
}

// SubmitInventory reports one inventory snapshot.
func (c *HTTPClient) SubmitInventory(ctx context.Context, report generated.InventoryReport) (generated.InventoryAck, error) {
	var response generated.InventoryAck
	err := c.post(ctx, pathInventory, report, &response)
	return response, err
}

// BaselineResetHeader is the response header carrying the administrator reset token.
const BaselineResetHeader = "X-FleetOps-Baseline-Reset"

// FetchConfig fetches the effective configuration revision.
//
// The request is conditional: the Agent sends the ETag it durably accepted, and the Control
// Plane answers 304 when that is still current. A 404 is mapped to config.ErrNoConfiguration,
// which the sync loop treats as "no policy yet" rather than as a delivery failure.
func (c *HTTPClient) FetchConfig(ctx context.Context, etag string) (generated.AgentConfigSnapshot, bool, error) {
	snapshot, _, notModified, err := c.FetchConfigWithReset(ctx, etag)
	return snapshot, notModified, err
}

// FetchConfigWithReset fetches the configuration and the latest baseline-reset token.
//
// The token is captured on 200 and 304 responses: an administrator reset does not necessarily
// change the configuration ETag, so a conditional 304 is still the delivery point. A 404 still
// maps to config.ErrNoConfiguration, and the token is empty in every error path.
func (c *HTTPClient) FetchConfigWithReset(ctx context.Context, etag string) (generated.AgentConfigSnapshot, string, bool, error) {
	var snapshot generated.AgentConfigSnapshot
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+pathConfig, nil)
	if err != nil {
		return snapshot, "", false, fmt.Errorf("build configuration request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	// A GET has no body, but the signer still authenticates the request (method, path,
	// headers). Passing the empty body keeps the seam identical to the POST path.
	if err := c.signer.Sign(ctx, request, nil); err != nil {
		return snapshot, "", false, fmt.Errorf("sign configuration request: %w", err)
	}
	httpResponse, err := c.client.Do(request)
	if err != nil {
		return snapshot, "", false, fmt.Errorf("%w: %w", ErrRetryable, err)
	}
	defer func() { _ = httpResponse.Body.Close() }()
	resetToken := strings.TrimSpace(httpResponse.Header.Get(BaselineResetHeader))
	if len(resetToken) > 64 {
		return generated.AgentConfigSnapshot{}, "", false, fmt.Errorf("%w: baseline reset token exceeds 64 characters", ErrPermanent)
	}

	switch httpResponse.StatusCode {
	case http.StatusNotModified:
		return snapshot, resetToken, true, nil
	case http.StatusNotFound:
		return snapshot, "", false, config.ErrNoConfiguration
	}
	if httpResponse.StatusCode < 200 || httpResponse.StatusCode >= 300 {
		return snapshot, "", false, classifyStatus(httpResponse.StatusCode)
	}
	if length := httpResponse.ContentLength; length > c.maxResponse {
		return snapshot, "", false, fmt.Errorf("%w: response is %d bytes, limit is %d", ErrPermanent, length, c.maxResponse)
	}
	decoder := json.NewDecoder(io.LimitReader(httpResponse.Body, c.maxResponse))
	if err := decoder.Decode(&snapshot); err != nil {
		return generated.AgentConfigSnapshot{}, "", false, fmt.Errorf("%w: decode configuration: %w", ErrPermanent, err)
	}
	// The contract carries the validator both in the ETag header and in the body. When both
	// are present they must agree; a mismatch is a server bug and accepting either half would
	// make the conditional request cache ambiguous.
	headerETag := strings.TrimSpace(httpResponse.Header.Get("ETag"))
	if headerETag != "" && snapshot.ETAG != "" && headerETag != snapshot.ETAG {
		return generated.AgentConfigSnapshot{}, "", false, fmt.Errorf("%w: ETag header and body disagree", ErrPermanent)
	}
	if snapshot.ETAG == "" {
		snapshot.ETAG = headerETag
	}
	return snapshot, resetToken, false, nil
}

// RotateCredential submits a proof-of-possession key rotation.
//
// The request is signed by the current transport key and carries the separately signed rotation
// proof in its body. A redirect is refused by the client, and the response is bounded like every
// other Agent acknowledgement.
func (c *HTTPClient) RotateCredential(ctx context.Context, agentID string, body generated.CredentialRotationRequest,
	idempotencyKey string) (generated.CredentialRotationResult, error) {
	var result generated.CredentialRotationResult
	if strings.TrimSpace(agentID) == "" {
		return result, fmt.Errorf("%w: agent id is required", ErrPermanent)
	}
	if strings.TrimSpace(idempotencyKey) == "" {
		return result, fmt.Errorf("%w: idempotency key is required", ErrPermanent)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return result, fmt.Errorf("%w: encode rotation request: %w", ErrPermanent, err)
	}
	if int64(len(raw)) > c.maxRequest {
		return result, fmt.Errorf("%w: %d bytes, limit is %d", ErrPayloadTooLarge, len(raw), c.maxRequest)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.baseURL+"/api/v1/agents/"+url.PathEscape(agentID)+"/rotate-credential", bytes.NewReader(raw))
	if err != nil {
		return result, fmt.Errorf("build rotation request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Idempotency-Key", idempotencyKey)
	if err := c.signer.Sign(ctx, request, raw); err != nil {
		return result, fmt.Errorf("sign rotation request: %w", err)
	}
	response, err := c.client.Do(request)
	if err != nil {
		return result, fmt.Errorf("%w: %w", ErrRetryable, err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return result, classifyStatus(response.StatusCode)
	}
	if length := response.ContentLength; length > c.maxResponse {
		return result, fmt.Errorf("%w: response is %d bytes, limit is %d", ErrPermanent, length, c.maxResponse)
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, c.maxResponse)).Decode(&result); err != nil {
		return result, fmt.Errorf("%w: decode rotation response: %w", ErrPermanent, err)
	}
	if result.Agent.ID == "" || result.SupersededFingerprint == "" || result.OverlapUntil.IsZero() {
		return result, fmt.Errorf("%w: rotation response is incomplete", ErrPermanent)
	}
	return result, nil
}

// Uploader is the transport contract the batching manager depends on.
type Uploader interface {
	SubmitHeartbeat(ctx context.Context, heartbeat generated.HeartbeatRequest) (generated.HeartbeatResponse, error)
	SubmitMetricBatch(ctx context.Context, batch generated.MetricBatch) (generated.MetricBatchAck, error)
	SubmitEvents(ctx context.Context, report generated.EventReport) (generated.EventReportAck, error)
	SubmitInventory(ctx context.Context, report generated.InventoryReport) (generated.InventoryAck, error)
}

var _ Uploader = (*HTTPClient)(nil)

// post encodes one report, signs it and decodes the acknowledgement.
func (c *HTTPClient) post(ctx context.Context, path string, payload, response any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("%w: encode report: %w", ErrPermanent, err)
	}
	if int64(len(body)) > c.maxRequest {
		return fmt.Errorf("%w: %d bytes, limit is %d", ErrPayloadTooLarge, len(body), c.maxRequest)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	if err := c.signer.Sign(ctx, request, body); err != nil {
		return fmt.Errorf("sign request: %w", err)
	}

	httpResponse, err := c.client.Do(request)
	if err != nil {
		// The error text can contain a URL but never request content; it is safe to keep
		// while the response body remains unread and unlogged.
		return fmt.Errorf("%w: %w", ErrRetryable, err)
	}
	defer func() { _ = httpResponse.Body.Close() }()

	if httpResponse.StatusCode < 200 || httpResponse.StatusCode >= 300 {
		// The problem body is read (bounded) so the caller can classify the failure by its stable
		// code instead of by prose or by status alone: 409 covers a stale attempt, an unknown
		// outcome and a not-cancellable task, and each needs a different reaction.
		return withProblemCode(classifyStatus(httpResponse.StatusCode),
			decodeProblemCode(httpResponse.Body, c.maxResponse))
	}
	if length := httpResponse.ContentLength; length > c.maxResponse {
		return fmt.Errorf("%w: response is %d bytes, limit is %d", ErrPermanent, length, c.maxResponse)
	}
	decoder := json.NewDecoder(io.LimitReader(httpResponse.Body, c.maxResponse))
	if err := decoder.Decode(response); err != nil {
		return fmt.Errorf("%w: decode acknowledgement: %w", ErrPermanent, err)
	}
	return nil
}

// withProblemCode attaches the stable problem code to a status error.
func withProblemCode(err error, code string) error {
	if code == "" {
		return err
	}
	var statusErr *statusError
	if errors.As(err, &statusErr) {
		statusErr.code = code
	}
	return err
}

// decodeProblemCode reads the bounded problem body and returns its stable `code`.
//
// An unreadable or non-JSON body yields "" rather than an error: a failure to describe a failure
// must not replace the failure itself, and the status still classifies the error.
func decodeProblemCode(body io.Reader, limit int64) string {
	if body == nil {
		return ""
	}
	if limit <= 0 {
		limit = DefaultMaxResponseBytes
	}
	raw, err := io.ReadAll(io.LimitReader(body, limit))
	if err != nil {
		return ""
	}
	return ProblemCode(raw)
}

// statusError is a non-2xx response with its status code preserved.
//
// The delivery taxonomy is carried by the wrapped sentinel, so a caller that only cares "retry or
// not" keeps using errors.Is. The code is kept as well because two callers need it: a claim must
// treat 409 as "you already hold work" rather than "permanent failure", and the problem body is
// only meaningful once the status is known.
type statusError struct {
	status int
	// code is the stable machine value from the problem body (`code` in RFC 9457), or "" when the
	// body carried none. It is never localized text and is never logged raw.
	code    string
	wrapped error
}

// Error implements error.
func (e *statusError) Error() string { return e.wrapped.Error() }

// problemCode reports the stable problem code, or "" when the response had none.
func (e *statusError) problemCode() string {
	if e == nil {
		return ""
	}
	return e.code
}

// Unwrap exposes the delivery sentinel.
func (e *statusError) Unwrap() error { return e.wrapped }

// classifyStatus maps a non-2xx status onto the delivery error taxonomy.
//
// 413 is separated because it is actionable (the batch is too large) rather than a
// transient outage. Everything else in 4xx is permanent and everything in 5xx is
// retryable.
func classifyStatus(status int) error {
	switch {
	case status == http.StatusRequestEntityTooLarge:
		return &statusError{status: status, wrapped: fmt.Errorf("%w: status %d", ErrPayloadTooLarge, status)}
	case status == http.StatusRequestTimeout, status == http.StatusTooManyRequests:
		return &statusError{status: status, wrapped: fmt.Errorf("%w: status %d", ErrRetryable, status)}
	case status >= 500:
		return &statusError{status: status, wrapped: fmt.Errorf("%w: status %d", ErrRetryable, status)}
	case status >= 400:
		return &statusError{status: status, wrapped: fmt.Errorf("%w: status %d", ErrPermanent, status)}
	default:
		// A redirect or any other unexpected status. Redirects are not followed, because a
		// signed request must only go to the configured origin.
		return &statusError{status: status, wrapped: fmt.Errorf("%w: unexpected status %d", ErrPermanent, status)}
	}
}
