// Package docker implements the read-only Docker Engine observation adapter (#17).
//
// # Least privilege is structural
//
// The adapter speaks the Engine HTTP API over a unix socket and only ever issues GET
// requests against a small, fixed set of endpoints. There is no method that posts, no
// method that names a container, and no shell: the client is an http.Client whose
// transport is bound to one socket path, so the only reachable surface is the daemon's
// read-only API. That is why exposing a Docker socket to an Agent is a deployment
// decision (see docs/AGENT-RUNTIME.md) rather than a code accident: even with access,
// this package cannot start, stop, remove, rebuild or update anything.
//
// # Sensitive data is never requested
//
// The list call is bounded by the fields the collector actually needs. Container
// environment variables (`Config.Env`), the Compose `.env` file, Compose secrets and the
// contents of business mounts are not merely dropped after reading: they are never
// requested. Inspect is additionally filtered to a whitelist of fields, so a field added
// to the Engine API cannot silently start flowing into inventory.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Defaults for the Engine client.
const (
	// DefaultSocketPath is the Engine's default unix socket.
	DefaultSocketPath = "/var/run/docker.sock"
	// DefaultAPIVersion is the newest Engine API version this adapter speaks.
	//
	// It is pinned rather than negotiated by "whatever the daemon says": a newer daemon
	// still serves this version, and an older one is reported as unsupported instead of
	// failing at an arbitrary later call.
	DefaultAPIVersion = "1.44"
	// DefaultTimeout bounds one Engine request. A hung daemon must not stall a loop.
	DefaultTimeout = 5 * time.Second
	// DefaultMaxResponseBytes bounds one Engine response body.
	DefaultMaxResponseBytes = 4 << 20
)

// Config configures an Engine client.
type Config struct {
	// SocketPath is the Engine unix socket. Empty uses DefaultSocketPath.
	SocketPath string
	// APIVersion pins the Engine API version. Empty uses DefaultAPIVersion.
	APIVersion string
	// Timeout bounds one request. Zero uses DefaultTimeout.
	Timeout time.Duration
	// MaxResponseBytes bounds one response body. Zero uses DefaultMaxResponseBytes.
	MaxResponseBytes int64
	// Now supplies the collection instant. A nil function uses the system clock.
	Now func() time.Time
	// Transport overrides the unix-socket transport. Tests use it to reach an httptest
	// server, so no test needs a real daemon.
	Transport http.RoundTripper
}

// Client is a read-only Docker Engine API client.
//
// Every method is a GET. The type carries no request builder, so an arbitrary Engine call
// is not expressible.
type Client struct {
	apiVersion       string
	baseURL          string
	maxResponseBytes int64
	now              func() time.Time
	http             *http.Client
	// streamHTTP has no overall timeout: a followed log stream is bounded by its request
	// context, not by the short request deadline used for JSON calls.
	streamHTTP *http.Client
}

// New validates the configuration and returns a client.
func New(config Config) (*Client, error) {
	socketPath := strings.TrimSpace(config.SocketPath)
	if socketPath == "" {
		socketPath = DefaultSocketPath
	}
	apiVersion := strings.TrimSpace(config.APIVersion)
	if apiVersion == "" {
		apiVersion = DefaultAPIVersion
	}
	if !validAPIVersion(apiVersion) {
		return nil, fmt.Errorf("docker: invalid API version %q", apiVersion)
	}
	timeout := config.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	maxBytes := config.MaxResponseBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxResponseBytes
	}
	now := config.Now
	if now == nil {
		now = time.Now
	}

	transport := config.Transport
	if transport == nil {
		transport = &http.Transport{
			// The dialer addresses the socket directly. There is no TCP fallback and no
			// proxy lookup, so a configured HTTP_PROXY cannot redirect Engine traffic.
			Proxy: nil,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", socketPath)
			},
			// Engine connections are short and local; keeping them alive across a socket
			// restart would surface a stale-connection error as a query failure.
			DisableKeepAlives:   true,
			MaxIdleConns:        0,
			IdleConnTimeout:     0,
			TLSHandshakeTimeout: 0,
		}
	}

	return &Client{
		apiVersion: apiVersion,
		// The host part is a placeholder the unix dialer ignores; the API version is part
		// of the path so a pinned client never reaches an endpoint the daemon serves
		// differently.
		baseURL:          "http://docker/v" + apiVersion,
		maxResponseBytes: maxBytes,
		now:              now,
		http: &http.Client{
			Transport: transport,
			Timeout:   timeout,
			// A redirect would move the request off the pinned socket path.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		streamHTTP: &http.Client{
			Transport: transport,
			// No Timeout: the request context carries the log request's deadline.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// APIVersion reports the pinned Engine API version.
func (c *Client) APIVersion() string { return c.apiVersion }

// validAPIVersion accepts the dotted "major.minor" form only.
func validAPIVersion(value string) bool {
	major, minor, found := strings.Cut(value, ".")
	if !found || major == "" || minor == "" {
		return false
	}
	for _, part := range []string{major, minor} {
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

// get issues one read-only request and decodes the JSON response into target.
//
// The response body is bounded and closed here, so a caller cannot leak a connection by
// forgetting to close it and a malicious daemon cannot stream unbounded data.
func (c *Client) get(ctx context.Context, path string, query url.Values, target any) error {
	endpoint := c.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("build docker request: %w", err)
	}
	request.Header.Set("Accept", "application/json")

	response, err := c.http.Do(request)
	if err != nil {
		return classifyTransportError(err)
	}
	defer func() {
		// Drain a little so the connection can be reused, then close. The body is bounded
		// by the LimitReader below, so a huge error document cannot cause a long drain.
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
	}()

	if response.StatusCode != http.StatusOK {
		return classifyStatus(response.StatusCode)
	}

	limited := io.LimitReader(response.Body, c.maxResponseBytes)
	decoder := json.NewDecoder(limited)
	if err := decoder.Decode(target); err != nil {
		if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: the Engine response was truncated", ErrQuery)
		}
		return fmt.Errorf("%w: decode Engine response: %w", ErrQuery, err)
	}
	return nil
}

// getStream issues one read-only streaming GET and returns the body.
//
// The caller owns the body and must close it. The response is not buffered because a
// followed log stream has no natural end; bounding is the caller's job through the request
// context and the line/byte limits it applies while reading.
func (c *Client) getStream(ctx context.Context, path string, query url.Values) (io.ReadCloser, error) {
	endpoint := c.baseURL + path
	if len(query) > 0 {
		endpoint += "?" + query.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build docker log request: %w", err)
	}
	request.Header.Set("Accept", "application/vnd.docker.raw-stream")
	response, err := c.streamHTTP.Do(request)
	if err != nil {
		return nil, classifyTransportError(err)
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, classifyStatus(response.StatusCode)
	}
	return response.Body, nil
}

// classifyStatus maps an Engine HTTP status onto a distinct unavailable state.
//
// The mapping is not cosmetic. A 401/403 is a permission problem the operator can fix, a
// 404 usually means a restricted proxy in front of the daemon does not implement the
// endpoint, and a 400 with a version complaint means the pinned API version is too new.
// Treating all of them as "Docker unavailable" would hide a misconfiguration.
func classifyStatus(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: the Engine refused the request with status %d", ErrPermissionDenied, status)
	case http.StatusNotFound:
		return fmt.Errorf("%w: the endpoint returned status %d", ErrRestricted, status)
	case http.StatusBadRequest:
		return fmt.Errorf("%w: the Engine rejected the request with status %d", ErrUnsupportedAPI, status)
	case http.StatusTooManyRequests:
		return fmt.Errorf("%w: the Engine is rate limiting with status %d", ErrQuery, status)
	default:
		if status >= 500 {
			return fmt.Errorf("%w: the Engine returned status %d", ErrQuery, status)
		}
		return fmt.Errorf("%w: unexpected Engine status %d", ErrQuery, status)
	}
}

// classifyTransportError maps a dial failure onto a distinct unavailable state.
//
// "No such file" is the normal "Docker is not installed" host. "Permission denied" comes
// from the kernel refusing to open the socket, which is exactly the service-account
// problem docs/AGENT-RUNTIME.md tells operators to decide deliberately.
func classifyTransportError(err error) error {
	var pathErr *net.OpError
	if errors.As(err, &pathErr) {
		message := strings.ToLower(pathErr.Error())
		switch {
		case strings.Contains(message, "permission denied"):
			return fmt.Errorf("%w: %w", ErrPermissionDenied, err)
		case strings.Contains(message, "no such file"), strings.Contains(message, "connection refused"):
			return fmt.Errorf("%w: %w", ErrNotInstalled, err)
		}
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return fmt.Errorf("%w: the Engine did not answer before the deadline", ErrQuery)
	}
	return fmt.Errorf("%w: %w", ErrQuery, err)
}
