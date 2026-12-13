package credclient_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/credclient"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Date(2026, 12, 13, 10, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(duration time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(duration)
}

func TestClientCredentialsObtainsAndRefreshesAutomatically(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		index := requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fmo_token-` + strconv.Itoa(int(index)) + `","token_type":"Bearer","expires_in":1800}`))
	}))
	defer server.Close()
	clock := newFakeClock()
	source, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:          server.URL,
		Issuer:            "fleetops",
		ClientID:          "fmcid_client",
		ClientSecret:      "fmcs_secret",
		AllowInsecureHTTP: true,
		Clock:             clock.Now,
	})
	if err != nil {
		t.Fatalf("build source: %v", err)
	}
	first, err := source.Token(context.Background())
	if err != nil {
		t.Fatalf("first token: %v", err)
	}
	second, err := source.Token(context.Background())
	if err != nil {
		t.Fatalf("cached token: %v", err)
	}
	if first != second || requests.Load() != 1 {
		t.Fatalf("cache reuse: first=%q second=%q requests=%d", first, second, requests.Load())
	}
	clock.Advance(25 * time.Minute)
	third, err := source.Token(context.Background())
	if err != nil {
		t.Fatalf("refreshed token: %v", err)
	}
	if third == first || requests.Load() != 2 {
		t.Fatalf("refresh: first=%q third=%q requests=%d", first, third, requests.Load())
	}
}

func TestClientCredentialsRetriesRetryableFailureAndHonoursRetryAfter(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if requests.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fmo_after-retry","token_type":"Bearer","expires_in":1800}`))
	}))
	defer server.Close()
	var delays []time.Duration
	source, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:          server.URL,
		Issuer:            "fleetops",
		ClientID:          "fmcid_client",
		ClientSecret:      "fmcs_secret",
		AllowInsecureHTTP: true,
		Clock:             newFakeClock().Now,
		Sleep: func(_ context.Context, delay time.Duration) error {
			delays = append(delays, delay)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("build source: %v", err)
	}
	token, err := source.Token(context.Background())
	if err != nil {
		t.Fatalf("token after retry: %v", err)
	}
	if token != "fmo_after-retry" || requests.Load() != 2 {
		t.Fatalf("token=%q requests=%d", token, requests.Load())
	}
	if len(delays) != 1 || delays[0] != time.Second {
		t.Fatalf("sleep delays = %v, want [1s]", delays)
	}
}

func TestClientCredentialsDoesNotRetryInvalidClient(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"invalid_client","detail":"the client credentials are not valid"}`))
	}))
	defer server.Close()
	source, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:          server.URL,
		Issuer:            "fleetops",
		ClientID:          "fmcid_client",
		ClientSecret:      "fmcs_never-print-this",
		AllowInsecureHTTP: true,
		Clock:             newFakeClock().Now,
	})
	if err != nil {
		t.Fatalf("build source: %v", err)
	}
	_, err = source.Token(context.Background())
	if !errors.Is(err, credclient.ErrInvalidClient) {
		t.Fatalf("error = %v, want ErrInvalidClient", err)
	}
	if strings.Contains(err.Error(), "fmcs_never-print-this") {
		t.Fatal("the error contains the client secret")
	}
	if requests.Load() != 1 {
		t.Fatalf("invalid_client was retried %d times", requests.Load())
	}
}

func TestClientCredentialsKeepsTheSecretOutOfTheURL(t *testing.T) {
	secret := "fmcs_url-safe-secret"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, secret) || strings.Contains(r.URL.Path, secret) {
			t.Errorf("the client secret appeared in the URL: %s", r.URL.String())
		}
		if err := r.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if r.PostForm.Get("client_secret") != secret {
			t.Errorf("the client secret was not sent in the form body")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"fmo_url-safe","token_type":"Bearer","expires_in":1800}`))
	}))
	defer server.Close()
	source, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:          server.URL,
		Issuer:            "fleetops",
		ClientID:          "fmcid_client",
		ClientSecret:      secret,
		AllowInsecureHTTP: true,
		Clock:             newFakeClock().Now,
	})
	if err != nil {
		t.Fatalf("build source: %v", err)
	}
	if _, err := source.Token(context.Background()); err != nil {
		t.Fatalf("token: %v", err)
	}
}

func TestClientCredentialsRequiresHTTPSByDefault(t *testing.T) {
	_, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:     "http://issuer.example.test/token",
		Issuer:       "fleetops",
		ClientID:     "fmcid_client",
		ClientSecret: "fmcs_secret",
	})
	if err == nil {
		t.Fatal("a plain-HTTP token URL was accepted without an explicit override")
	}
}

func TestStaticToken(t *testing.T) {
	source := credclient.StaticToken("fms_static-value")
	token, err := source.Token(context.Background())
	if err != nil || token != "fms_static-value" {
		t.Fatalf("Token() = %q, %v", token, err)
	}
	if _, err := (credclient.StaticToken("")).Token(context.Background()); err == nil {
		t.Fatal("an empty static token was accepted")
	}
}

func TestTokenEndpointErrorBodyIsNotEchoed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"fmcs_secret-in-the-body"}`))
	}))
	defer server.Close()
	source, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:          server.URL,
		Issuer:            "fleetops",
		ClientID:          "fmcid_client",
		ClientSecret:      "fmcs_secret",
		AllowInsecureHTTP: true,
		Clock:             newFakeClock().Now,
	})
	if err != nil {
		t.Fatalf("build source: %v", err)
	}
	_, err = source.Token(context.Background())
	if err == nil {
		t.Fatal("a rejected token request returned no error")
	}
	if strings.Contains(err.Error(), "fmcs_secret-in-the-body") {
		t.Fatal("the token endpoint response body was echoed into the error")
	}
}

func TestClientCredentialsRotatesSecretAutomatically(t *testing.T) {
	var rotations atomic.Int32
	var tokenRequests atomic.Int32
	var tokenSecret atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rotate":
			rotations.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse rotation form: %v", err)
			}
			if r.PostForm.Get("issuer") != "fleetops" || r.PostForm.Get("client_secret") != "fmcs_initial" {
				t.Errorf("rotation request = %v", r.PostForm)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"credential":{"id":"11111111-1111-4111-8111-111111111111"},"secret":"fmcs_rotated","previous_secret_expires_at":"2026-12-13T12:00:00Z"}`))
		case "/token":
			requestNumber := tokenRequests.Add(1)
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse token form: %v", err)
			}
			tokenSecret.Store(r.PostForm.Get("client_secret"))
			token := "fmo_before-rotation"
			if requestNumber > 1 {
				token = "fmo_after-rotation"
			}
			w.Header().Set("Content-Type", "application/json")
			// Two hours keeps the first token inside its cache window when rotation happens.
			_, _ = w.Write([]byte(`{"access_token":"` + token + `","token_type":"Bearer","expires_in":7200}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	clock := newFakeClock()
	store := credclient.NewMemoryStore()
	source, err := credclient.NewClientCredentials(credclient.ClientCredentialsConfig{
		TokenURL:          server.URL + "/token",
		RotateURL:         server.URL + "/rotate",
		Issuer:            "fleetops",
		ClientID:          "fmcid_client",
		ClientSecret:      "fmcs_initial",
		RotationInterval:  time.Hour,
		SecretStore:       store,
		SecretName:        "agent-secret",
		AllowInsecureHTTP: true,
		Clock:             clock.Now,
	})
	if err != nil {
		t.Fatalf("build source: %v", err)
	}
	first, err := source.Token(context.Background())
	if err != nil {
		t.Fatalf("initial token: %v", err)
	}
	if first != "fmo_before-rotation" || tokenRequests.Load() != 1 {
		t.Fatalf("initial token = %q requests=%d", first, tokenRequests.Load())
	}
	if rotations.Load() != 0 {
		t.Fatalf("rotated before the interval: %d", rotations.Load())
	}
	// 61 minutes is past the rotation interval but well inside the two-hour token lifetime, so
	// the cache must be discarded explicitly rather than expiring on its own.
	clock.Advance(61 * time.Minute)
	second, err := source.Token(context.Background())
	if err != nil {
		t.Fatalf("token after rotation: %v", err)
	}
	if rotations.Load() != 1 {
		t.Fatalf("rotations = %d, want 1", rotations.Load())
	}
	if tokenSecret.Load() != "fmcs_rotated" {
		t.Fatalf("token request used %v, want the rotated secret", tokenSecret.Load())
	}
	if second == first || second != "fmo_after-rotation" {
		t.Fatalf("cached token was reused after rotation: first=%q second=%q", first, second)
	}
	if tokenRequests.Load() != 2 {
		t.Fatalf("token requests = %d, want 2 (initial + after rotation)", tokenRequests.Load())
	}
	stored, err := store.Load(context.Background(), "agent-secret")
	if err != nil || stored != "fmcs_rotated" {
		t.Fatalf("persisted secret = %q, %v", stored, err)
	}
}
