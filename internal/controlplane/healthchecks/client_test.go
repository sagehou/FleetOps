package healthchecks_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sagehou/FleetOps/internal/controlplane/healthchecks"
	"github.com/sagehou/FleetOps/internal/domain"
)

// tokenFixture writes a Secret file and returns the token and its path.
func tokenFixture(t *testing.T) (string, string) {
	t.Helper()
	token := "hc-test-api-key-7f9c2d1b4a"
	path := filepath.Join(t.TempDir(), "healthchecks-token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return token, path
}

// TestHealthchecksAdapterClassifiesTransientAndPermanentFailures proves the retry contract at the
// HTTP boundary: a 5xx/429 is retryable, a 4xx is not, and a 2xx check-in is delivered.
func TestHealthchecksAdapterClassifiesTransientAndPermanentFailures(t *testing.T) {
	t.Parallel()
	_, tokenFile := tokenFixture(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/checks/":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/api/v3/checks/bad-check":
			w.WriteHeader(http.StatusBadRequest)
		case "/ping/transient":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/ping/permanent":
			w.WriteHeader(http.StatusBadRequest)
		case "/ping/success":
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	client, err := healthchecks.NewClient(healthchecks.ClientConfig{
		BaseURL: server.URL, TokenFile: tokenFile, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	ctx := context.Background()

	_, err = client.CreateCheck(ctx, domain.HealthcheckCheckInput{Name: "check"})
	var apiErr *healthchecks.APIError
	if !errors.As(err, &apiErr) || !apiErr.Retryable || apiErr.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("create 503 = %#v, want retryable API error", err)
	}
	_, err = client.GetCheck(ctx, "bad-check")
	if !errors.As(err, &apiErr) || apiErr.Retryable || apiErr.StatusCode != http.StatusBadRequest {
		t.Fatalf("get 400 = %#v, want permanent API error", err)
	}

	for _, test := range []struct {
		path    string
		outcome domain.HealthcheckAttemptOutcome
		status  int
	}{
		{"/ping/transient", domain.HealthcheckAttemptRetryableFailure, http.StatusServiceUnavailable},
		{"/ping/permanent", domain.HealthcheckAttemptPermanentFailure, http.StatusBadRequest},
		{"/ping/success", domain.HealthcheckAttemptDelivered, http.StatusOK},
	} {
		result := client.Ping(ctx, server.URL+test.path, domain.HealthcheckPingSuccess)
		if result.Outcome != test.outcome || result.StatusCode != test.status {
			t.Errorf("ping %s = %s/%d, want %s/%d",
				test.path, result.Outcome, result.StatusCode, test.outcome, test.status)
		}
	}
}

// TestHealthchecksAdapterNeverLeaksTheAPIKey proves the HTTP boundaries around the credential: the
// key is sent only to the configured API host, a redirect is not followed, and a ping request
// carries neither the key header nor the key in its URL.
func TestHealthchecksAdapterNeverLeaksTheAPIKey(t *testing.T) {
	t.Parallel()
	token, tokenFile := tokenFixture(t)

	var redirected atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)

	var (
		apiKeyHeader string
		pingHeader   http.Header
		pingQuery    string
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/checks/":
			apiKeyHeader = r.Header.Get("X-Api-Key")
			w.Header().Set("Location", target.URL+"/stolen")
			w.WriteHeader(http.StatusFound)
		case "/ping/check-1":
			pingHeader = r.Header.Clone()
			pingQuery = r.URL.RawQuery
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	client, err := healthchecks.NewClient(healthchecks.ClientConfig{
		BaseURL: server.URL, TokenFile: tokenFile, AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	ctx := context.Background()

	_, err = client.CreateCheck(ctx, domain.HealthcheckCheckInput{Name: "check"})
	if err == nil {
		t.Fatal("a redirect must not be followed as a successful create")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("API error leaked the token: %v", err)
	}
	if apiKeyHeader != token {
		t.Fatalf("API request sent key %q, want the Secret-file token", apiKeyHeader)
	}
	if got := redirected.Load(); got != 0 {
		t.Fatalf("redirect target received %d requests, want 0", got)
	}

	result := client.Ping(ctx, server.URL+"/ping/check-1", domain.HealthcheckPingSuccess)
	if result.Outcome != domain.HealthcheckAttemptDelivered {
		t.Fatalf("ping outcome = %s, want delivered", result.Outcome)
	}
	if header := pingHeader.Get("X-Api-Key"); header != "" {
		t.Fatalf("ping request carried the API key header: %q", header)
	}
	if strings.Contains(pingQuery, token) || pingQuery != "" {
		t.Fatalf("ping request query = %q, want empty", pingQuery)
	}
}
