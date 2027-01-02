// Package apiclient is the stable REST client for the FleetOps Control Plane API v1.
//
// One package owns every detail fleetopsctl must get right: the `/api/v1` path version,
// cursor pagination, timeouts, bounded response reads, and the RFC 9457 problem model.
// It is deliberately free of business rules: it never decides authorization, never
// retries a non-idempotent request and never interprets an operation outcome.
//
// The client speaks only what the Issue #3 contract publishes. It does not add
// endpoints, error codes or DTOs of its own, so a contract change is a generated-type
// change rather than a client redesign.
package apiclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

// userAgent identifies the client so server logs can attribute traffic.
const userAgent = "fleetopsctl"

// Version is the only API path version this client speaks.
//
// A server that advertises anything else is rejected with `version_unsupported` instead
// of being guessed at: silently accepting an unknown version would make output shape
// depend on the deployment.
const Version = "v1"

const (
	// DefaultTimeout bounds one request end to end, including the body read.
	DefaultTimeout = 30 * time.Second
	// maxResponseBytes caps how much of a response is read so a broken or hostile
	// server cannot exhaust memory.
	maxResponseBytes = 8 << 20
	// MaxLimit is the largest page the contract allows. The default page size is the
	// server's, so the client sends no limit unless the caller asked for one.
	MaxLimit = 200
)

// ErrNoCredential reports that no usable credential is available locally.
//
// An Authorizer returns it (or wraps it) to abort a request before it is sent, so the CLI can
// report `unauthenticated` and tell the operator to sign in again instead of issuing a call the
// server would reject.
var ErrNoCredential = errors.New("no credential available")

// ErrorKind separates a rejected request from a failure to reach the server at all.
type ErrorKind string

const (
	// KindAPI is a response the server refused or failed.
	KindAPI ErrorKind = "api"
	// KindTransport means no usable response was received.
	KindTransport ErrorKind = "transport"
)

// Error is a failure carrying a stable machine code from the contract error vocabulary.
//
// Nothing here is localized and nothing here contains a credential: the caller renders
// text from Code and Recovery, and a JSON consumer reads the same fields.
type Error struct {
	Kind              ErrorKind
	Code              generated.ErrorCode
	Status            int
	Title             string
	Detail            string
	RequestID         string
	Retryable         bool
	RetryAfterSeconds int64
	Recovery          string
	InvalidParams     []generated.InvalidParam

	cause error
}

// Error implements error. The message is safe to log: it never contains headers,
// credentials or query values.
func (e *Error) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("api error: code=%s status=%d request_id=%s", e.Code, e.Status, e.RequestID)
	}

	return fmt.Sprintf("api error: code=%s", e.Code)
}

// Unwrap exposes the underlying cause so errors.Is and errors.As reach it.
func (e *Error) Unwrap() error { return e.cause }

// IsTransport reports whether no response was received.
func (e *Error) IsTransport() bool { return e.Kind == KindTransport }

// codeForStatus maps an HTTP status to the contract's error vocabulary when a response
// carries no problem document. The mapping is intentionally conservative: an unknown
// status becomes `internal_error` rather than a fabricated code.
func codeForStatus(status int) generated.ErrorCode {
	switch status {
	case http.StatusBadRequest:
		return generated.ErrorCodeValidationFailed
	case http.StatusUnauthorized:
		return generated.ErrorCodeUnauthenticated
	case http.StatusForbidden:
		return generated.ErrorCodePermissionDenied
	case http.StatusNotFound:
		return generated.ErrorCodeNotFound
	case http.StatusConflict:
		return generated.ErrorCodeConflict
	case http.StatusRequestEntityTooLarge:
		return generated.ErrorCodePayloadTooLarge
	case http.StatusUnsupportedMediaType:
		return generated.ErrorCodeUnsupportedMediaType
	case http.StatusUnprocessableEntity:
		return generated.ErrorCodeValidationFailed
	case http.StatusTooManyRequests:
		return generated.ErrorCodeRateLimited
	case http.StatusServiceUnavailable:
		return generated.ErrorCodeDependencyUnavailable
	default:
		return generated.ErrorCodeInternalError
	}
}

// Authorizer adds the caller's credential to an outgoing request.
//
// It is an interface rather than a token field so the client never assumes a credential
// shape. A cookie session, an opaque bearer token or a future signed Agent request are all
// just header mutations, which is what keeps #8 free to change the mechanism without
// touching this package.
type Authorizer interface {
	// Authorize mutates req to present the credential. Returning ErrNoCredential (or an
	// error wrapping it) aborts the request before it is sent.
	Authorize(ctx context.Context, req *http.Request) error
}

// Client talks to one Control Plane endpoint.
type Client struct {
	// endpoint holds the validated scheme, host and base path, and is used for the origin and for
	// BaseURL. It never carries a credential, query or fragment.
	endpoint *url.URL
	// basePath is the escaped base path, so the request path never depends on how url.URL
	// chooses to re-encode Path.
	basePath string
	http     *http.Client
	auth     Authorizer
	language string
}

// Option configures a Client.
type Option func(*Client)

// WithAuthorizer sets the credential provider.
func WithAuthorizer(a Authorizer) Option {
	return func(c *Client) { c.auth = a }
}

// WithTimeout overrides the whole-request timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.http.Timeout = d
		}
	}
}

// WithLanguage sets the Accept-Language value sent with each request.
func WithLanguage(tag string) Option {
	return func(c *Client) { c.language = tag }
}

// New builds a client for the given base URL.
func New(server string, opts ...Option) (*Client, error) {
	endpoint, err := ParseEndpoint(server)
	if err != nil {
		return nil, err
	}

	c := &Client{
		endpoint: endpoint,
		basePath: endpoint.EscapedPath(),
		http:     &http.Client{Timeout: DefaultTimeout},
	}
	for _, opt := range opts {
		opt(c)
	}

	return c, nil
}

// ParseEndpoint validates and normalizes a Control Plane base URL.
//
// It rejects an embedded credential, a query or fragment, and any scheme other than HTTP
// or HTTPS. Plain HTTP is accepted only for a loopback host: a bearer token sent in
// cleartext to another machine is leaked to the network, so a TLS-terminating reverse
// proxy is required for every remote endpoint.
func ParseEndpoint(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("server URL is required")
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("parse server URL: %w", err)
	}

	switch parsed.Scheme {
	case "http", "https":
	default:
		return nil, fmt.Errorf("unsupported server URL scheme %q: use http or https", parsed.Scheme)
	}
	if parsed.User != nil {
		return nil, errors.New("server URL must not contain a credential")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("server URL must not contain a query or fragment")
	}

	host := parsed.Hostname()
	if host == "" {
		return nil, errors.New("server URL must include a host")
	}
	if parsed.Scheme == "http" && !isLoopbackHost(host) {
		return nil, fmt.Errorf("plaintext HTTP is only allowed for loopback hosts, not %q", host)
	}

	// A trailing slash is dropped so the base path and the API path cannot become `//api/v1/...`.
	parsed.Path = strings.TrimSuffix(parsed.Path, "/")
	parsed.RawPath = ""

	return parsed, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)

	return ip != nil && ip.IsLoopback()
}

// BaseURL reports the normalized endpoint without any credential.
func (c *Client) BaseURL() string { return c.endpoint.Scheme + "://" + c.endpoint.Host + c.basePath }

// buildURL joins the endpoint's optional base path with an already-escaped API path.
//
// The path is assembled as a string rather than by assigning url.URL.Path, because Path is the
// *decoded* form and assigning a percent-escaped value to it would escape the percent sign again
// (a literal `%2F` would reach the server as `%252F`). Every path segment is escaped by the
// caller, so a node ID containing `/` or `..` cannot select a different endpoint.
func (c *Client) buildURL(escapedPath string, query url.Values) string {
	// The origin is rebuilt from scheme and host only, so nothing from the configured path can
	// leak into the request path twice.
	origin := c.endpoint.Scheme + "://" + c.endpoint.Host
	target := origin + c.basePath + escapedPath
	if len(query) > 0 {
		target += "?" + query.Encode()
	}

	return target
}

// do performs one request and returns the status and a bounded body copy.
func (c *Client) do(ctx context.Context, method, path string, query url.Values) (int, http.Header, []byte, error) {
	return c.doWithBody(ctx, method, path, query, nil, nil)
}

func (c *Client) doWithBody(ctx context.Context, method, path string, query url.Values,
	payload []byte, headers http.Header) (int, http.Header, []byte, error) {
	var requestBody io.Reader = http.NoBody
	if payload != nil {
		requestBody = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.buildURL(path, query), requestBody)
	if err != nil {
		return 0, nil, nil, &Error{
			Kind:  KindTransport,
			Code:  generated.ErrorCodeInternalError,
			cause: err,
		}
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.language != "" {
		req.Header.Set("Accept-Language", c.language)
	}
	for name, values := range headers {
		for _, value := range values {
			req.Header.Add(name, value)
		}
	}
	if c.auth != nil {
		// Any credential failure aborts before the request is sent: an unauthenticated call
		// would either be rejected or, worse, silently succeed as an anonymous principal.
		if authErr := c.auth.Authorize(ctx, req); authErr != nil {
			return 0, nil, nil, &Error{
				Kind:     KindAPI,
				Code:     generated.ErrorCodeUnauthenticated,
				Recovery: "reauthenticate",
				cause:    authErr,
			}
		}
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, nil, transportError(err)
	}
	defer func() {
		// The body has already been read into memory; closing cannot lose data we use.
		_ = resp.Body.Close()
	}()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if readErr != nil {
		return 0, nil, nil, transportError(readErr)
	}
	if int64(len(body)) > maxResponseBytes {
		return 0, nil, nil, &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodePayloadTooLarge,
			Status: resp.StatusCode,
			Detail: "response body exceeded the client limit",
		}
	}

	return resp.StatusCode, resp.Header, body, nil
}

// transportError normalizes a transport failure so callers see one error type.
//
// A connection that never produced a response is retryable only when the caller can safely
// resend the same request; a mutating reconcile call must reuse its idempotency key so a lost
// reply replays the stored decision instead of appending another one.
func transportError(err error) *Error {
	return &Error{
		Kind:      KindTransport,
		Code:      generated.ErrorCodeDependencyUnavailable,
		Retryable: true,
		Recovery:  "retry_later",
		cause:     err,
	}
}

// isProblemDocument reports whether a response is an RFC 9457 problem rather than a payload.
//
// The content type is authoritative: the contract serves `application/problem+json` for errors
// and `application/json` for payloads. The body shape is only a fallback for a server that
// omits or mislabels the header.
func isProblemDocument(header http.Header, body []byte) bool {
	if strings.Contains(header.Get("Content-Type"), "problem+json") {
		return true
	}

	var peek struct {
		Code json.RawMessage `json:"code"`
		Type string          `json:"type"`
	}

	return json.Unmarshal(body, &peek) == nil && len(peek.Code) > 0 && peek.Type != ""
}

// decodeProblem converts a non-2xx response into an Error.
func decodeProblem(status int, header http.Header, body []byte) *Error {
	var problem generated.Problem
	decoded := len(body) > 0 && json.Unmarshal(body, &problem) == nil && problem.Code != ""

	result := &Error{
		Kind:   KindAPI,
		Code:   codeForStatus(status),
		Status: status,
	}
	if decoded {
		result.Code = problem.Code
		result.Status = int(problem.Status)
		result.Title = problem.Title
		result.RequestID = string(problem.RequestID)
		if problem.Detail != nil {
			result.Detail = *problem.Detail
		}
		if problem.Retryable != nil {
			result.Retryable = *problem.Retryable
		}
		if problem.RetryAfterSeconds != nil {
			result.RetryAfterSeconds = *problem.RetryAfterSeconds
		}
		if problem.Recovery != nil {
			result.Recovery = *problem.Recovery
		}
		result.InvalidParams = problem.InvalidParams
	}
	if result.Status == 0 {
		result.Status = status
	}
	if result.RequestID == "" {
		result.RequestID = header.Get("X-Request-Id")
	}
	if result.RetryAfterSeconds == 0 {
		if seconds, err := strconv.ParseInt(header.Get("Retry-After"), 10, 64); err == nil {
			result.RetryAfterSeconds = seconds
		}
	}
	if result.Recovery == "" {
		result.Recovery = recoveryForStatus(status)
	}

	return result
}

// recoveryForStatus supplies the contract's recovery hint when a response omits it.
func recoveryForStatus(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return "reauthenticate"
	case http.StatusForbidden:
		return "request_permission"
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return "retry_later"
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return "fix_request"
	case http.StatusNotFound:
		return "none"
	default:
		return "none"
	}
}

// getJSON fetches one resource and decodes it into out.
func (c *Client) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	status, header, body, err := c.do(ctx, http.MethodGet, path, query)
	if err != nil {
		return err
	}
	if status < 200 || status > 299 {
		return decodeProblem(status, header, body)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeInternalError,
			Status: status,
			Detail: "response is not valid JSON for the contract",
			cause:  err,
		}
	}

	return nil
}

// checkVersion rejects a payload that advertises another API version.
func checkVersion(advertised string) error {
	if advertised == "" || advertised == Version {
		return nil
	}

	return &Error{
		Kind:     KindAPI,
		Code:     generated.ErrorCodeVersionUnsupported,
		Recovery: "contact_owner",
		Detail:   "server advertises API version " + advertised,
	}
}

// Probe selects the health endpoint to query.
type Probe string

const (
	// ProbeLive is process liveness.
	ProbeLive Probe = "live"
	// ProbeReady is serving readiness.
	ProbeReady Probe = "ready"
)

// Health reads the liveness or readiness report.
//
// A readiness probe answers 503 for an instance that is alive but cannot serve. That is a
// report, not a client error, so the body is still decoded and the caller decides the exit
// code from `state`. A 503 without a decodable report stays an error.
func (c *Client) Health(ctx context.Context, probe Probe) (generated.HealthReport, error) {
	var report generated.HealthReport

	// An unset Probe means readiness, which is the question an operator asks. The zero value is
	// meaningful on purpose so a caller that forgets the argument still gets a sane check.
	var path string
	switch probe {
	case ProbeLive:
		path = "/api/v1/health/live"
	case ProbeReady, "":
		path = "/api/v1/health/ready"
	default:
		return report, &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeValidationFailed,
			Detail: "unknown probe",
			InvalidParams: []generated.InvalidParam{{
				Name: "probe",
				Code: "unsupported_value",
			}},
		}
	}

	status, header, body, err := c.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return report, err
	}

	// A 503 is the one non-2xx status that can still carry a report: the contract uses it for
	// "still running, not ready" and expects the caller to read the state. Anything else on 503,
	// including a problem document, stays an error, so an empty body can never look healthy.
	if status == http.StatusServiceUnavailable && !isProblemDocument(header, body) {
		if decodeErr := json.Unmarshal(body, &report); decodeErr != nil || report.State == "" {
			return generated.HealthReport{}, decodeProblem(status, header, body)
		}
		if versionErr := checkVersion(deref(report.APIVersion)); versionErr != nil {
			return generated.HealthReport{}, versionErr
		}

		return report, nil
	}
	if status < 200 || status > 299 {
		return report, decodeProblem(status, header, body)
	}
	if err := json.Unmarshal(body, &report); err != nil {
		return generated.HealthReport{}, &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeInternalError,
			Status: status,
			Detail: "health report is not valid JSON",
			cause:  err,
		}
	}
	if report.State == "" {
		// A body without a state is not a report; treating it as one would report an unknown
		// state as if the server had answered.
		return generated.HealthReport{}, decodeProblem(status, header, body)
	}
	if err := checkVersion(deref(report.APIVersion)); err != nil {
		return generated.HealthReport{}, err
	}

	return report, nil
}

func deref(value *string) string {
	if value == nil {
		return ""
	}

	return *value
}

// ptr returns the address of value, for an optional contract field that must be set.
func ptr[T any](value T) *T { return &value }

// NodeListQuery is one page request for the node list.
//
// Zero values mean "use the contract default", so the query string stays minimal and the
// server's documented defaults stay authoritative.
type NodeListQuery struct {
	Limit       int
	Cursor      string
	Order       string
	Statuses    []string
	NodeGroupID string
	Search      string
}

// ListNodes reads one page of nodes.
func (c *Client) ListNodes(ctx context.Context, query NodeListQuery) (generated.NodeList, error) {
	var list generated.NodeList

	values, err := query.values()
	if err != nil {
		return list, err
	}
	if err := c.getJSON(ctx, "/api/v1/nodes", values, &list); err != nil {
		return list, err
	}

	return list, nil
}

// values validates the query locally and encodes it.
//
// Only bounds the contract already states are checked here: a malformed status value is
// left to the server so the CLI never re-declares an enum owned by #3.
func (q NodeListQuery) values() (url.Values, error) {
	values := url.Values{}
	if q.Limit != 0 {
		if q.Limit < 1 || q.Limit > MaxLimit {
			return nil, &Error{
				Kind:   KindAPI,
				Code:   generated.ErrorCodeValidationFailed,
				Detail: "limit is out of range",
				InvalidParams: []generated.InvalidParam{{
					Name:     "limit",
					Code:     "out_of_range",
					Expected: ptr("1..200"),
				}},
			}
		}
		values.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Cursor != "" {
		values.Set("cursor", q.Cursor)
	}
	if q.Order != "" {
		if q.Order != "asc" && q.Order != "desc" {
			return nil, &Error{
				Kind:   KindAPI,
				Code:   generated.ErrorCodeValidationFailed,
				Detail: "order must be asc or desc",
				InvalidParams: []generated.InvalidParam{{
					Name:     "order",
					Code:     "unsupported_value",
					Expected: ptr("asc|desc"),
				}},
			}
		}
		values.Set("order", q.Order)
	}
	for _, status := range q.Statuses {
		if status == "" {
			return nil, &Error{
				Kind:   KindAPI,
				Code:   generated.ErrorCodeValidationFailed,
				Detail: "status filter must not be empty",
				InvalidParams: []generated.InvalidParam{{
					Name: "status",
					Code: "missing",
				}},
			}
		}
		values.Add("status", status)
	}
	if q.NodeGroupID != "" {
		values.Set("node_group_id", q.NodeGroupID)
	}
	if q.Search != "" {
		values.Set("q", q.Search)
	}

	return values, nil
}

// GetNode reads one node by its stable UUID.
func (c *Client) GetNode(ctx context.Context, nodeID string) (generated.Node, error) {
	var node generated.Node

	path, err := resourcePath("/api/v1/nodes/", nodeID, "nodeId")
	if err != nil {
		return node, err
	}
	if err := c.getJSON(ctx, path, nil, &node); err != nil {
		return node, err
	}

	return node, nil
}

// EffectiveCollectionPolicy reads the policy actually applied to one node.
//
// Precedence (node > group > global) is resolved server-side; the CLI never merges policy
// itself, so it cannot diverge from what the server enforces.
func (c *Client) EffectiveCollectionPolicy(ctx context.Context, nodeID string) (generated.EffectiveCollectionPolicy, error) {
	var policy generated.EffectiveCollectionPolicy

	// The suffix is appended after the escaped segment: putting it inside the raw value would
	// make the path look like a traversal attempt and be refused as an invalid identifier.
	path, err := resourcePath("/api/v1/nodes/", nodeID, "nodeId")
	if err != nil {
		return policy, err
	}
	path += "/collection-policy"
	if err := c.getJSON(ctx, path, nil, &policy); err != nil {
		return policy, err
	}

	return policy, nil
}

// Session resolves the current browser session and its CSRF token.
func (c *Client) Session(ctx context.Context) (generated.AuthSession, error) {
	var session generated.AuthSession
	if err := c.getJSON(ctx, "/api/v1/auth/session", nil, &session); err != nil {
		return session, err
	}
	return session, nil
}

// ListReconciliations reads the append-only reconciliation history for one task.
func (c *Client) ListReconciliations(ctx context.Context, taskID string) (generated.ReconciliationList, error) {
	var list generated.ReconciliationList
	path, err := resourcePath("/api/v1/tasks/", taskID, "taskId")
	if err != nil {
		return list, err
	}
	path += "/reconciliations"
	if err := c.getJSON(ctx, path, nil, &list); err != nil {
		return list, err
	}
	return list, nil
}

// ReconcileTask submits one manual evidence-backed decision for an Unknown task.
//
// The idempotency key is caller-controlled so a retried command can replay the recorded
// decision; the client never invents or retries a key on its own.
func (c *Client) ReconcileTask(ctx context.Context, taskID string, request generated.ReconciliationRequest,
	idempotencyKey string) (generated.Task, error) {
	var task generated.Task
	path, err := resourcePath("/api/v1/tasks/", taskID, "taskId")
	if err != nil {
		return task, err
	}
	path += "/reconciliations"
	if len(idempotencyKey) < 8 || len(idempotencyKey) > 128 || !validIdempotencyKey(idempotencyKey) {
		return task, &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeValidationFailed,
			Detail: "idempotency key must be 8..128 characters from [A-Za-z0-9_.:-]",
			InvalidParams: []generated.InvalidParam{{
				Name: "Idempotency-Key", Code: "invalid_format", Expected: ptr("^[A-Za-z0-9_.:-]{8,128}$"),
			}},
		}
	}
	key := idempotencyKey
	payload, err := json.Marshal(request)
	if err != nil {
		return task, err
	}
	headers := http.Header{}
	headers.Set("Idempotency-Key", key)
	status, header, body, err := c.doWithBody(ctx, http.MethodPost, path, nil, payload, headers)
	if err != nil {
		return task, err
	}
	if status < 200 || status > 299 {
		return task, decodeProblem(status, header, body)
	}
	if err := json.Unmarshal(body, &task); err != nil {
		return task, &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeInternalError,
			Status: status,
			Detail: "response is not valid JSON for the contract",
			cause:  err,
		}
	}
	return task, nil
}

// Profile reads the caller's profile.
func (c *Client) Profile(ctx context.Context) (generated.Profile, error) {
	var profile generated.Profile
	if err := c.getJSON(ctx, "/api/v1/profile", nil, &profile); err != nil {
		return profile, err
	}

	return profile, nil
}

func validIdempotencyKey(value string) bool {
	for index := 0; index < len(value); index++ {
		ch := value[index]
		switch {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
		case ch == '_' || ch == '.' || ch == ':' || ch == '-':
		default:
			return false
		}
	}
	return value != ""
}

// resourcePath validates and escapes one path segment.
//
// Escaping is not cosmetic: a value containing `/`, `..` or a control character must not be able
// to select a different endpoint. Percent-encoding alone is not enough for `..`, because that
// sequence survives encoding, so it is refused outright.
func resourcePath(prefix, value, field string) (string, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeValidationFailed,
			Detail: field + " is required",
			InvalidParams: []generated.InvalidParam{{
				Name: field,
				Code: "missing",
			}},
		}
	}
	// A path separator, a parent-directory segment or a control character cannot be a valid
	// identifier for any FleetOps resource, so it is refused locally rather than escaped into an
	// unreadable URL that the server would reject anyway.
	if strings.Contains(trimmed, "..") ||
		strings.ContainsAny(trimmed, "/\\") ||
		strings.ContainsFunc(trimmed, unicode.IsControl) {
		return "", &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeValidationFailed,
			Detail: field + " is not a valid identifier",
			InvalidParams: []generated.InvalidParam{{
				Name: field,
				Code: "invalid_format",
			}},
		}
	}

	return prefix + url.PathEscape(trimmed), nil
}

// MetricsReader reads stored metric rollups for one node.
//
// The interface returns the generated contract page and takes no path or method argument, so it
// cannot become a generic HTTP forwarder that bypasses the published contract.
type MetricsReader interface {
	// NodeMetrics returns one page of rollups for one node and the caller's filters.
	NodeMetrics(ctx context.Context, nodeID string, query NodeMetricsQuery) (generated.NodeMetricList, error)
}

// NodeMetricsQuery selects one metrics page. Zero From/To values use the server's default
// window; the public cursor is bound by the server to the caller, node, filters, order and
// first resolved interval.
type NodeMetricsQuery struct {
	From   time.Time
	To     time.Time
	Series string
	// Labels nil means any dimension set; a non-nil map (including an empty map) is an exact
	// dimension filter.
	Labels map[string]string
	Limit  int
	Order  string
	Cursor string
}

func (q NodeMetricsQuery) values() (url.Values, error) {
	values := url.Values{}
	if !q.From.IsZero() {
		values.Set("from", q.From.UTC().Format(time.RFC3339Nano))
	}
	if !q.To.IsZero() {
		values.Set("to", q.To.UTC().Format(time.RFC3339Nano))
	}
	if q.Series != "" {
		values.Set("series", q.Series)
	}
	if q.Labels != nil {
		encoded, err := json.Marshal(q.Labels)
		if err != nil {
			return nil, &Error{
				Kind:   KindAPI,
				Code:   generated.ErrorCodeValidationFailed,
				Detail: "labels are not a JSON string map",
			}
		}
		values.Set("labels", string(encoded))
	}
	if q.Limit != 0 {
		if q.Limit < 1 || q.Limit > MaxLimit {
			return nil, &Error{
				Kind:   KindAPI,
				Code:   generated.ErrorCodeValidationFailed,
				Detail: "limit is out of range",
				InvalidParams: []generated.InvalidParam{{
					Name:     "limit",
					Code:     "out_of_range",
					Expected: ptr("1..200"),
				}},
			}
		}
		values.Set("limit", strconv.Itoa(q.Limit))
	}
	if q.Order != "" {
		if q.Order != "asc" && q.Order != "desc" {
			return nil, &Error{
				Kind:   KindAPI,
				Code:   generated.ErrorCodeValidationFailed,
				Detail: "order must be asc or desc",
				InvalidParams: []generated.InvalidParam{{
					Name:     "order",
					Code:     "invalid_format",
					Expected: ptr("asc|desc"),
				}},
			}
		}
		values.Set("order", q.Order)
	}
	if q.Cursor != "" {
		values.Set("cursor", q.Cursor)
	}
	return values, nil
}

type clientMetricsReader struct {
	client *Client
}

func (r clientMetricsReader) NodeMetrics(ctx context.Context, nodeID string, query NodeMetricsQuery) (generated.NodeMetricList, error) {
	if strings.TrimSpace(nodeID) == "" {
		return generated.NodeMetricList{}, &Error{
			Kind:   KindAPI,
			Code:   generated.ErrorCodeValidationFailed,
			Detail: "node id is required",
		}
	}
	values, err := query.values()
	if err != nil {
		return generated.NodeMetricList{}, err
	}
	var page generated.NodeMetricList
	path, err := resourcePath("/api/v1/nodes/", nodeID, "nodeId")
	if err != nil {
		return generated.NodeMetricList{}, err
	}
	if err := r.client.getJSON(ctx, path+"/metrics", values, &page); err != nil {
		return generated.NodeMetricList{}, err
	}
	if page.Items == nil {
		page.Items = []generated.MetricBatchItem{}
	}
	return page, nil
}

// Metrics returns the metric reader for this client.
func (c *Client) Metrics() MetricsReader { return clientMetricsReader{client: c} }
