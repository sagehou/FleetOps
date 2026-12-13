// Package credclient is the client side of the MCP Agent credential profile (Issue #37).
//
// It obtains and refreshes short-lived opaque access tokens from the FleetOps OAuth client
// credentials grant and exposes a static-token source for deployments that choose one. It never
// writes a credential to an ordinary configuration file: secrets live behind a SecretStore, whose
// first-choice adapter is an OS keystore supplied by the caller (#39 owns the platform adapters).
package credclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Stable client errors. They never include a client secret or an access token.
var (
	// ErrCredentialUnavailable reports a source that has no value to present.
	ErrCredentialUnavailable = errors.New("the credential is not available")
	// ErrInvalidClient reports that the issuer rejected the client id/secret pair.
	ErrInvalidClient = errors.New("the issuer rejected the client credentials")
	// ErrTokenRequestRejected reports a non-retryable token request failure.
	ErrTokenRequestRejected = errors.New("the token request was rejected")
)

// TokenSource supplies one bearer value per call. Implementations may cache and refresh, but the
// caller must never persist the returned value outside a SecretStore.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is a pre-issued static bearer token.
type StaticToken string

// Token implements TokenSource.
func (s StaticToken) Token(context.Context) (string, error) {
	value := strings.TrimSpace(string(s))
	if value == "" {
		return "", ErrCredentialUnavailable
	}
	return value, nil
}

// ClientCredentialsConfig configures the OAuth client-credentials source.
type ClientCredentialsConfig struct {
	// TokenURL is the FleetOps token endpoint. HTTPS is required unless AllowInsecureHTTP is
	// set for a loopback test or a deliberately local deployment.
	TokenURL string
	// Issuer is the FleetOps issuer the client credential is bound to. The token endpoint
	// refuses a credential presented under another issuer.
	Issuer   string
	ClientID string
	// ClientSecret is the initial secret. When RotateURL is configured the source replaces it
	// automatically at RotationInterval and persists the new value through SecretStore.
	ClientSecret string
	// RotateURL is the FleetOps client-authenticated rotation endpoint. Empty disables
	// automatic rotation.
	RotateURL string
	// RotationInterval is how often the source rotates its own secret. Defaults to 30 days
	// when RotateURL is set.
	RotationInterval time.Duration
	// SecretStore persists the rotated secret. A nil store keeps it in memory only; a client
	// that restarts with an old secret would then have to be recovered by an operator.
	SecretStore SecretStore
	// SecretName is the SecretStore entry name.
	SecretName string
	// HTTPClient defaults to a client with a 10-second timeout.
	HTTPClient *http.Client
	// Clock defaults to time.Now().UTC.
	Clock func() time.Time
	// RefreshSkew defaults to five minutes (or half the token lifetime when shorter).
	RefreshSkew time.Duration
	// MaxAttempts bounds retries for 429, 5xx and transport failures. Defaults to 3.
	MaxAttempts int
	// BaseDelay is the first exponential backoff. Defaults to 200ms.
	BaseDelay time.Duration
	// Sleep is the backoff seam used by tests. It must honour context cancellation.
	Sleep func(context.Context, time.Duration) error
	// AllowInsecureHTTP permits an http:// token URL. It exists for loopback tests and a
	// local-only deployment; production must use HTTPS.
	AllowInsecureHTTP bool
}

// ClientCredentials obtains and caches an opaque access token.
type ClientCredentials struct {
	mu             sync.Mutex
	cfg            ClientCredentialsConfig
	secret         string
	secretIssuedAt time.Time
	token          string
	expiry         time.Time
	refreshAt      time.Time
}

// NewClientCredentials validates the configuration and returns an empty cache.
func NewClientCredentials(config ClientCredentialsConfig) (*ClientCredentials, error) {
	if strings.TrimSpace(config.TokenURL) == "" {
		return nil, errors.New("credclient: TokenURL is required")
	}
	parsed, err := url.Parse(config.TokenURL)
	if err != nil || parsed.Host == "" {
		return nil, errors.New("credclient: TokenURL is not a valid URL")
	}
	if parsed.Scheme != "https" && !config.AllowInsecureHTTP {
		return nil, errors.New("credclient: TokenURL must use HTTPS")
	}
	if strings.TrimSpace(config.Issuer) == "" {
		return nil, errors.New("credclient: an issuer is required")
	}
	if strings.TrimSpace(config.ClientID) == "" || config.ClientSecret == "" {
		return nil, errors.New("credclient: client id and secret are required")
	}
	if config.RotateURL != "" {
		parsedRotate, rotateErr := url.Parse(config.RotateURL)
		if rotateErr != nil || parsedRotate.Host == "" {
			return nil, errors.New("credclient: RotateURL is not a valid URL")
		}
		if parsedRotate.Scheme != "https" && !config.AllowInsecureHTTP {
			return nil, errors.New("credclient: RotateURL must use HTTPS")
		}
		if config.RotationInterval == 0 {
			config.RotationInterval = 30 * 24 * time.Hour
		}
		if config.RotationInterval < time.Hour || config.RotationInterval > 365*24*time.Hour {
			return nil, errors.New("credclient: RotationInterval must be between one hour and one year")
		}
		if config.SecretStore != nil && strings.TrimSpace(config.SecretName) == "" {
			return nil, errors.New("credclient: a SecretName is required when a SecretStore is configured")
		}
	}
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if config.Clock == nil {
		config.Clock = func() time.Time { return time.Now().UTC() }
	}
	if config.RefreshSkew == 0 {
		config.RefreshSkew = 5 * time.Minute
	}
	if config.RefreshSkew < 0 {
		return nil, errors.New("credclient: RefreshSkew must not be negative")
	}
	if config.MaxAttempts == 0 {
		config.MaxAttempts = 3
	}
	if config.MaxAttempts < 1 || config.MaxAttempts > 10 {
		return nil, errors.New("credclient: MaxAttempts must be between 1 and 10")
	}
	if config.BaseDelay == 0 {
		config.BaseDelay = 200 * time.Millisecond
	}
	if config.BaseDelay < 0 {
		return nil, errors.New("credclient: BaseDelay must not be negative")
	}
	if config.Sleep == nil {
		config.Sleep = sleepContext
	}
	if config.SecretStore != nil && strings.TrimSpace(config.SecretName) != "" {
		stored, loadErr := config.SecretStore.Load(context.Background(), config.SecretName)
		switch {
		case loadErr == nil && stored != "":
			config.ClientSecret = stored
		case loadErr != nil && !errors.Is(loadErr, ErrSecretNotFound):
			return nil, fmt.Errorf("load stored client secret: %w", loadErr)
		}
	}
	return &ClientCredentials{
		cfg:            config,
		secret:         config.ClientSecret,
		secretIssuedAt: config.Clock(),
	}, nil
}

// Token returns a cached access token, refreshing it before its natural expiry.
func (c *ClientCredentials) Token(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.cfg.Clock()
	if err := c.rotateIfDue(ctx, now); err != nil {
		return "", err
	}
	if c.token != "" && now.Before(c.refreshAt) {
		return c.token, nil
	}
	token, expiry, err := c.fetch(ctx)
	if err != nil {
		return "", err
	}
	lifetime := expiry.Sub(now)
	skew := c.cfg.RefreshSkew
	if skew >= lifetime {
		skew = lifetime / 3
	}
	c.token, c.expiry, c.refreshAt = token, expiry, expiry.Add(-skew)
	return token, nil
}

// rotateIfDue replaces the client secret through the self-service endpoint when the configured
// interval has elapsed. The new value is persisted before the source uses it on the next token
// request. The old secret remains usable only inside the server's overlap window.
func (c *ClientCredentials) rotateIfDue(ctx context.Context, now time.Time) error {
	if c.cfg.RotateURL == "" || c.cfg.RotationInterval <= 0 || now.Sub(c.secretIssuedAt) < c.cfg.RotationInterval {
		return nil
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", c.cfg.Issuer)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.secret)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.RotateURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("build rotation request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := c.cfg.HTTPClient.Do(request)
	if err != nil {
		return &OAuthError{Retryable: true, cause: err}
	}
	defer func() { _ = response.Body.Close() }()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 32*1024))
	if readErr != nil {
		return &OAuthError{Status: response.StatusCode, Retryable: true, cause: readErr}
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return classify(response.StatusCode, body)
	}
	var payload struct {
		Secret string `json:"secret"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return &OAuthError{Status: response.StatusCode, Retryable: false, cause: err}
	}
	if payload.Secret == "" || payload.Secret == c.secret || len(payload.Secret) > 512 {
		return &OAuthError{Status: response.StatusCode, Retryable: false, cause: ErrTokenRequestRejected}
	}
	if c.cfg.SecretStore != nil {
		if storeErr := c.cfg.SecretStore.Save(ctx, c.cfg.SecretName, payload.Secret); storeErr != nil {
			return fmt.Errorf("persist rotated credential: %w", storeErr)
		}
	}
	c.secret = payload.Secret
	c.secretIssuedAt = now
	// The cached access token was issued under the old client secret. A rotation that leaves it
	// in place would keep serving a token the caller believes is current; force the next Token
	// call to exchange the new secret immediately.
	c.token = ""
	c.expiry = time.Time{}
	c.refreshAt = time.Time{}
	return nil
}

// fetch performs the bounded retry loop.
func (c *ClientCredentials) fetch(ctx context.Context) (string, time.Time, error) {
	var lastErr error
	for attempt := 0; attempt < c.cfg.MaxAttempts; attempt++ {
		token, expiry, retryAfter, err := c.exchange(ctx)
		if err == nil {
			return token, expiry, nil
		}
		lastErr = err
		var oauthErr *OAuthError
		if !errors.As(err, &oauthErr) || !oauthErr.Retryable {
			return "", time.Time{}, err
		}
		if attempt == c.cfg.MaxAttempts-1 {
			break
		}
		delay := c.cfg.BaseDelay << attempt
		if retryAfter > 0 {
			delay = retryAfter
		}
		if delay > 30*time.Second {
			delay = 30 * time.Second
		}
		if sleepErr := c.cfg.Sleep(ctx, delay); sleepErr != nil {
			return "", time.Time{}, sleepErr
		}
	}
	return "", time.Time{}, lastErr
}

// exchange performs one token request.
func (c *ClientCredentials) exchange(ctx context.Context) (string, time.Time, time.Duration, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("issuer", c.cfg.Issuer)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.secret)
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.TokenURL,
		strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, 0, fmt.Errorf("build token request: %w", err)
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Cache-Control", "no-store")
	response, err := c.cfg.HTTPClient.Do(request)
	if err != nil {
		return "", time.Time{}, 0, &OAuthError{Retryable: true, cause: err}
	}
	defer func() { _ = response.Body.Close() }()
	body, readErr := io.ReadAll(io.LimitReader(response.Body, 32*1024))
	if readErr != nil {
		return "", time.Time{}, 0, &OAuthError{Status: response.StatusCode, Retryable: true, cause: readErr}
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return "", time.Time{}, retryAfter(response), classify(response.StatusCode, body)
	}
	var payload struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", time.Time{}, 0, &OAuthError{Status: response.StatusCode, Retryable: false, cause: err}
	}
	if payload.AccessToken == "" || len(payload.AccessToken) > 512 || strings.ContainsAny(payload.AccessToken, " \t\r\n") {
		return "", time.Time{}, 0, &OAuthError{Status: response.StatusCode, Retryable: false, cause: ErrTokenRequestRejected}
	}
	if !strings.EqualFold(payload.TokenType, "Bearer") {
		return "", time.Time{}, 0, &OAuthError{Status: response.StatusCode, Retryable: false, cause: ErrTokenRequestRejected}
	}
	if payload.ExpiresIn < 60 || payload.ExpiresIn > 86400 {
		return "", time.Time{}, 0, &OAuthError{Status: response.StatusCode, Retryable: false, cause: ErrTokenRequestRejected}
	}
	now := c.cfg.Clock()
	return payload.AccessToken, now.Add(time.Duration(payload.ExpiresIn) * time.Second), 0, nil
}

// OAuthError is a diagnosable token failure. It carries a status, a stable server code and a
// retry hint, and never the client secret or a response body.
type OAuthError struct {
	Status    int
	Code      string
	Retryable bool
	cause     error
}

// Error implements error.
func (e *OAuthError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("token request failed: status=%d code=%s", e.Status, e.Code)
	}
	if e.Status != 0 {
		return fmt.Sprintf("token request failed: status=%d", e.Status)
	}
	return "token request failed"
}

// Unwrap exposes a transport cause for errors.Is/As without exposing a credential.
func (e *OAuthError) Unwrap() error { return e.cause }

// classify turns a non-2xx response into a non-secret error. A FleetOps Problem `code` or an
// RFC 6749 `error` value is retained; the description and body are deliberately dropped.
func classify(status int, body []byte) error {
	var payload struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &payload)
	code := strings.TrimSpace(payload.Code)
	if code == "" {
		code = strings.TrimSpace(payload.Error)
	}
	retryable := status == http.StatusTooManyRequests || status >= 500
	switch status {
	case http.StatusUnauthorized:
		return &OAuthError{Status: status, Code: code, Retryable: false, cause: ErrInvalidClient}
	case http.StatusBadRequest:
		return &OAuthError{Status: status, Code: code, Retryable: false, cause: ErrTokenRequestRejected}
	default:
		return &OAuthError{Status: status, Code: code, Retryable: retryable, cause: ErrTokenRequestRejected}
	}
}

// retryAfter reads the bounded Retry-After header.
func retryAfter(response *http.Response) time.Duration {
	raw := strings.TrimSpace(response.Header.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if seconds, err := strconv.Atoi(raw); err == nil && seconds > 0 && seconds <= 3600 {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(raw); err == nil {
		delay := time.Until(at)
		if delay > 0 && delay <= time.Hour {
			return delay
		}
	}
	return 0
}

// sleepContext waits for delay or context cancellation.
func sleepContext(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
