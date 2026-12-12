package notify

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
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// Gotify is a push-notification server. The adapter is intentionally small: it transports the
// already-rendered message, classifies the response, and does nothing else. Retry scheduling,
// deduplication, expiry and storage belong to the pipeline, so a second notifier can reuse them.
//
// Credentials are read from a Secret file on every send rather than captured at startup. A mounted
// secret can therefore be rotated without restarting the Control Plane, and the token is never
// held in the constructors or configuration that a diagnostic dump might print.

// HTTPDoer is the injectable HTTP transport.
//
// Tests use httptest and the harness mock through this interface; production uses a client that
// refuses redirects so the app token header cannot be forwarded to another host.
type HTTPDoer interface {
	Do(request *http.Request) (*http.Response, error)
}

// GotifyConfig configures the adapter.
type GotifyConfig struct {
	// BaseURL is the Gotify server root, for example https://gotify.example.com. The adapter
	// appends /message; a base URL carrying credentials, a query or a fragment is rejected.
	BaseURL string
	// TokenFile is the file holding the Gotify application token. It is required.
	TokenFile string
	// Client overrides the HTTP transport. A nil client uses a bounded client that does not
	// follow redirects.
	Client HTTPDoer
	// Timeout bounds one request. Zero uses 10 seconds.
	Timeout time.Duration
	// AllowInsecureHTTP permits a plain-HTTP base URL. It exists for the loopback integration
	// harness; a production configuration must use HTTPS.
	AllowInsecureHTTP bool
	// MaxResponseBytes bounds the response body the adapter drains. Zero uses 64 KiB.
	MaxResponseBytes int64
}

// GotifySender is the Gotify HTTP adapter.
type GotifySender struct {
	endpoint         string
	tokenFile        string
	client           HTTPDoer
	timeout          time.Duration
	maxResponseBytes int64
}

var _ Sender = (*GotifySender)(nil)

// Gotify defaults.
const (
	defaultGotifyTimeout       = 10 * time.Second
	defaultGotifyResponseBytes = 64 << 10
	maxGotifyTokenBytes        = 4096
	gotifyKeyHeader            = "X-Gotify-Key"
)

// NewGotifySender validates the endpoint and returns an adapter.
func NewGotifySender(config GotifyConfig) (*GotifySender, error) {
	rawBase := strings.TrimSpace(config.BaseURL)
	if rawBase == "" {
		return nil, errors.New("gotify base URL is required")
	}
	parsed, err := url.Parse(rawBase)
	if err != nil {
		return nil, fmt.Errorf("parse gotify base URL: %w", err)
	}
	switch parsed.Scheme {
	case "https":
	case "http":
		if !config.AllowInsecureHTTP {
			return nil, errors.New("gotify base URL must use https unless AllowInsecureHTTP is set")
		}
	default:
		return nil, fmt.Errorf("gotify base URL scheme %q is not supported", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, errors.New("gotify base URL requires a host")
	}
	if parsed.User != nil {
		return nil, errors.New("gotify base URL must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, errors.New("gotify base URL must not contain a query or fragment")
	}
	tokenFile := strings.TrimSpace(config.TokenFile)
	if tokenFile == "" {
		return nil, errors.New("gotify token file is required")
	}

	timeout := config.Timeout
	if timeout <= 0 {
		timeout = defaultGotifyTimeout
	}
	responseLimit := config.MaxResponseBytes
	if responseLimit <= 0 {
		responseLimit = defaultGotifyResponseBytes
	}
	client := config.Client
	if client == nil {
		client = &http.Client{
			Timeout: timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				// Returning the response instead of following it means the app token is only
				// ever sent to the configured host.
				return http.ErrUseLastResponse
			},
		}
	}

	return &GotifySender{
		endpoint:         strings.TrimRight(parsed.String(), "/") + "/message",
		tokenFile:        tokenFile,
		client:           client,
		timeout:          timeout,
		maxResponseBytes: responseLimit,
	}, nil
}

// gotifyPayload is the documented message body. It carries no event payload or log text.
type gotifyPayload struct {
	Title    string `json:"title"`
	Message  string `json:"message"`
	Priority int    `json:"priority"`
}

// Send pushes one message and classifies the outcome.
//
// Classification is the whole retry contract:
//   - 2xx is delivered;
//   - 409 means the notifier already holds the message, so it is a safe success;
//   - 408/425/429 and 5xx are transient and consume one bounded attempt;
//   - every other response is permanent, because repeating the same request cannot fix it;
//   - a transport error is transient, but an unreadable token file is reported as transient too
//     so a momentarily unmounted secret can recover within the bounded budget.
func (g *GotifySender) Send(ctx context.Context, message OutboundMessage) Delivery {
	started := time.Now()
	token, err := readGotifyToken(g.tokenFile)
	if err != nil {
		return Delivery{
			Outcome:   domain.NotificationAttemptRetryableFailure,
			ErrorCode: "credentials_unavailable",
			Latency:   time.Since(started),
			Err:       fmt.Errorf("read gotify app token: %w", err),
		}
	}

	body, err := json.Marshal(gotifyPayload{
		Title:    message.Title,
		Message:  message.Message,
		Priority: gotifyPriority(message.Severity),
	})
	if err != nil {
		return Delivery{
			Outcome:   domain.NotificationAttemptPermanentFailure,
			ErrorCode: "encode_failed",
			Latency:   time.Since(started),
			Err:       fmt.Errorf("encode gotify message: %w", err),
		}
	}

	requestCtx, cancel := context.WithTimeout(ctx, g.timeout)
	defer cancel()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodPost, g.endpoint, bytes.NewReader(body))
	if err != nil {
		return Delivery{
			Outcome:   domain.NotificationAttemptPermanentFailure,
			ErrorCode: "request_invalid",
			Latency:   time.Since(started),
			Err:       fmt.Errorf("build gotify request: %w", err),
		}
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", "FleetOps-Notification/1")
	request.Header.Set(gotifyKeyHeader, token)

	response, err := g.client.Do(request)
	if err != nil {
		return Delivery{
			Outcome:   domain.NotificationAttemptRetryableFailure,
			ErrorCode: "network_error",
			Latency:   time.Since(started),
			Err:       fmt.Errorf("send gotify message: %s", redactToken(err.Error(), token)),
		}
	}
	defer func() { _ = response.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, g.maxResponseBytes))

	latency := time.Since(started)
	status := response.StatusCode
	switch {
	case status >= 200 && status < 300:
		return Delivery{Outcome: domain.NotificationAttemptDelivered, StatusCode: status, Latency: latency}
	case status == http.StatusConflict:
		return Delivery{Outcome: domain.NotificationAttemptDuplicate, StatusCode: status, Latency: latency}
	case status == http.StatusRequestTimeout, status == http.StatusTooEarly,
		status == http.StatusTooManyRequests, status >= 500:
		return Delivery{
			Outcome:    domain.NotificationAttemptRetryableFailure,
			StatusCode: status,
			ErrorCode:  gotifyStatusErrorCode(status),
			Latency:    latency,
			Err:        fmt.Errorf("gotify responded with status %d", status),
		}
	default:
		return Delivery{
			Outcome:    domain.NotificationAttemptPermanentFailure,
			StatusCode: status,
			ErrorCode:  gotifyStatusErrorCode(status),
			Latency:    latency,
			Err:        fmt.Errorf("gotify responded with status %d", status),
		}
	}
}

// gotifyPriority maps severity onto Gotify's 0–10 priority scale.
func gotifyPriority(severity domain.Severity) int {
	switch severity {
	case contract.SeverityCritical:
		return 9
	case contract.SeverityError:
		return 6
	case contract.SeverityWarning:
		return 4
	case contract.SeverityInfo:
		return 2
	default:
		return 2
	}
}

// gotifyStatusErrorCode maps a status onto a stable diagnostic code.
func gotifyStatusErrorCode(status int) string {
	switch {
	case status == http.StatusUnauthorized, status == http.StatusForbidden:
		return "unauthorized"
	case status == http.StatusNotFound:
		return "endpoint_missing"
	case status == http.StatusRequestTimeout:
		return "request_timeout"
	case status == http.StatusConflict:
		return "duplicate"
	case status == http.StatusRequestEntityTooLarge:
		return "payload_too_large"
	case status == http.StatusTooEarly, status == http.StatusTooManyRequests:
		return "rate_limited"
	case status >= 500:
		return "server_error"
	default:
		return "unexpected_status"
	}
}

// readGotifyToken reads and validates the app token Secret file.
//
// The file is bounded before it is read, must contain a single printable-ASCII token, and is
// never echoed in an error. Portability matters more than a permission check here: Kubernetes
// mounts a Secret as 0644 by default, so rejecting that mode would break the deployment this
// feature is for. Operators are documented to use 0600 where the platform allows it.
func readGotifyToken(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat token file: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("token file is a directory")
	}
	if info.Size() > maxGotifyTokenBytes {
		return "", fmt.Errorf("token file is larger than %d bytes", maxGotifyTokenBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if token == "" {
		return "", errors.New("token file is empty")
	}
	if len(token) > maxGotifyTokenBytes {
		return "", fmt.Errorf("token is larger than %d bytes", maxGotifyTokenBytes)
	}
	for _, char := range token {
		if char < 0x21 || char > 0x7e {
			return "", errors.New("token contains whitespace or non-ASCII characters")
		}
	}
	return token, nil
}

// redactToken removes a token from text that is about to be stored or logged.
func redactToken(text string, token string) string {
	if token == "" {
		return text
	}
	return strings.ReplaceAll(text, token, "[redacted]")
}
