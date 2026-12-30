package telemetry

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagehou/FleetOps/internal/api/generated"
)

type claimTimeoutSigner struct {
	mu    sync.Mutex
	calls int
}

func (s *claimTimeoutSigner) Sign(_ context.Context, request *http.Request, body []byte) error {
	if len(body) == 0 {
		return errors.New("empty body")
	}
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	request.Header.Set("X-Claim-Timeout-Signed", "true")
	return nil
}

func (s *claimTimeoutSigner) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// claimTimeoutTransport records which client route is used without any network or sleep.
type claimTimeoutTransport struct {
	mu       sync.Mutex
	calls    int
	unsigned int
}

func (r *claimTimeoutTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	r.mu.Lock()
	r.calls++
	if request.Header.Get("X-Claim-Timeout-Signed") != "true" {
		r.unsigned++
	}
	r.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"tasks":[],"server_time":"2026-01-02T12:00:00Z"}`)),
		Request:    request,
	}, nil
}

func (r *claimTimeoutTransport) counts() (calls, unsigned int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls, r.unsigned
}

type stalledClaimTransport struct{}

func (stalledClaimTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	<-r.Context().Done()
	return nil, r.Context().Err()
}

func TestClaimTransportTimeoutIsolation(t *testing.T) {
	t.Parallel()

	newClient := func(t *testing.T, config HTTPConfig) *HTTPClient {
		t.Helper()
		config.BaseURL = "https://fleet.example.com"
		if config.Signer == nil {
			config.Signer = &claimTimeoutSigner{}
		}
		client, err := NewHTTPClient(config)
		if err != nil {
			t.Fatalf("NewHTTPClient: %v", err)
		}
		return client
	}

	checkClientPolicy := func(t *testing.T, client *http.Client, wantTimeout time.Duration, other *http.Transport) {
		t.Helper()
		if client.Timeout != wantTimeout {
			t.Fatalf("timeout = %s, want %s", client.Timeout, wantTimeout)
		}
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("transport = %T, want *http.Transport", client.Transport)
		}
		if transport.ResponseHeaderTimeout != wantTimeout {
			t.Fatalf("response header timeout = %s, want %s", transport.ResponseHeaderTimeout, wantTimeout)
		}
		if other != nil && transport == other {
			t.Fatalf("poll transport is not independent from the default transport")
		}
		tlsConfig := transport.TLSClientConfig
		if tlsConfig == nil || tlsConfig.InsecureSkipVerify || tlsConfig.VerifyConnection == nil {
			t.Fatal("TLS verification policy was not preserved")
		}
		if tlsConfig.MinVersion != tls.VersionTLS13 ||
			len(tlsConfig.CurvePreferences) != 1 || tlsConfig.CurvePreferences[0] != tls.X25519MLKEM768 {
			t.Fatalf("TLS policy = min %x curves %v, want strict hybrid", tlsConfig.MinVersion, tlsConfig.CurvePreferences)
		}
		if client.CheckRedirect == nil {
			t.Fatalf("CheckRedirect is nil")
		}
		if err := client.CheckRedirect(&http.Request{}, nil); !errors.Is(err, http.ErrUseLastResponse) {
			t.Fatalf("CheckRedirect = %v, want http.ErrUseLastResponse", err)
		}
	}

	t.Run("default and poll clients keep separate policies", func(t *testing.T) {
		client := newClient(t, HTTPConfig{TLSMode: "strict"})
		if client.client == nil || client.pollClient == nil {
			t.Fatalf("default and poll clients must both be configured")
		}
		if client.client == client.pollClient {
			t.Fatalf("poll client must be independent from the default client")
		}
		defaultTransport, ok := client.client.Transport.(*http.Transport)
		if !ok {
			t.Fatalf("default transport = %T, want *http.Transport", client.client.Transport)
		}
		checkClientPolicy(t, client.client, 30*time.Second, nil)
		checkClientPolicy(t, client.pollClient, 90*time.Second, defaultTransport)
	})

	t.Run("only positive wait claims use poll client", func(t *testing.T) {
		signer := &claimTimeoutSigner{}
		client := newClient(t, HTTPConfig{Signer: signer, TLSMode: "strict"})
		defaultRoute := &claimTimeoutTransport{}
		pollRoute := &claimTimeoutTransport{}
		client.client.Transport = defaultRoute
		client.pollClient.Transport = pollRoute
		ctx := context.Background()

		if _, err := client.ClaimTask(ctx, TaskClaimRequest{AgentID: "agent-1", WaitSeconds: 0}); err != nil {
			t.Fatalf("claim wait 0: %v", err)
		}
		if got, _ := defaultRoute.counts(); got != 1 {
			t.Fatalf("wait 0 default calls = %d, want 1", got)
		}
		if got, _ := pollRoute.counts(); got != 0 {
			t.Fatalf("wait 0 poll calls = %d, want 0", got)
		}

		for _, wait := range []int64{60, 25} {
			if _, err := client.ClaimTask(ctx, TaskClaimRequest{AgentID: "agent-1", WaitSeconds: wait}); err != nil {
				t.Fatalf("claim wait %d: %v", wait, err)
			}
		}
		if got, _ := defaultRoute.counts(); got != 1 {
			t.Fatalf("positive waits default calls = %d, want 1", got)
		}
		if got, _ := pollRoute.counts(); got != 2 {
			t.Fatalf("positive waits poll calls = %d, want 2", got)
		}

		if _, err := client.ReportTaskProgress(ctx, "task-1", generated.TaskProgressReport{}); err != nil {
			t.Fatalf("report progress: %v", err)
		}
		if _, err := client.ReportTaskResult(ctx, "task-1", generated.TaskResultReport{}); err != nil {
			t.Fatalf("report result: %v", err)
		}
		if _, err := client.SubmitHeartbeat(ctx, generated.HeartbeatRequest{}); err != nil {
			t.Fatalf("submit heartbeat: %v", err)
		}
		if got, _ := defaultRoute.counts(); got != 4 {
			t.Fatalf("default calls after reports = %d, want 4", got)
		}
		if got, _ := pollRoute.counts(); got != 2 {
			t.Fatalf("poll calls after reports = %d, want 2", got)
		}
		if _, unsigned := defaultRoute.counts(); unsigned != 0 {
			t.Fatalf("unsigned default requests = %d", unsigned)
		}
		if _, unsigned := pollRoute.counts(); unsigned != 0 {
			t.Fatalf("unsigned poll requests = %d", unsigned)
		}
		if signer.count() != 6 {
			t.Fatalf("signed requests = %d, want 6", signer.count())
		}
		if client.client.Transport != defaultRoute || client.pollClient.Transport != pollRoute {
			t.Fatalf("client transports were replaced instead of reused")
		}
	})

	t.Run("request deadline follows wait and caller", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			client := newClient(t, HTTPConfig{Client: &http.Client{Transport: stalledClaimTransport{}}})
			for _, tc := range []struct {
				wait   int64
				parent time.Duration
				want   time.Duration
			}{
				{25, 2 * time.Minute, 55 * time.Second},
				{60, 2 * time.Minute, 90 * time.Second},
				{60, time.Second, time.Second},
			} {
				ctx, cancel := context.WithTimeout(context.Background(), tc.parent)
				start := time.Now()
				_, err := client.ClaimTask(ctx, TaskClaimRequest{AgentID: "agent-1", WaitSeconds: tc.wait})
				cancel()
				if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != tc.want {
					t.Fatalf("wait %d: elapsed %s error %v", tc.wait, time.Since(start), err)
				}
			}
		})
	})

	t.Run("injected client is not rewritten", func(t *testing.T) {
		route := &claimTimeoutTransport{}
		injected := &http.Client{Timeout: 17 * time.Second, Transport: route}
		client := newClient(t, HTTPConfig{Client: injected, TLSMode: "strict"})

		if client.client != injected {
			t.Fatalf("injected client was replaced")
		}
		if injected.Timeout != 17*time.Second || injected.Transport != route || injected.CheckRedirect != nil {
			t.Fatalf("injected client was modified: timeout=%s transport=%T redirect set=%t",
				injected.Timeout, injected.Transport, injected.CheckRedirect != nil)
		}

		ctx := context.Background()
		if _, err := client.ClaimTask(ctx, TaskClaimRequest{AgentID: "agent-1", WaitSeconds: 0}); err != nil {
			t.Fatalf("claim wait 0: %v", err)
		}
		if _, err := client.ClaimTask(ctx, TaskClaimRequest{AgentID: "agent-1", WaitSeconds: 60}); err != nil {
			t.Fatalf("claim wait 60: %v", err)
		}
		if got, unsigned := route.counts(); got != 2 || unsigned != 0 {
			t.Fatalf("injected transport calls = %d unsigned = %d, want 2/0", got, unsigned)
		}
		if injected.Timeout != 17*time.Second || injected.Transport != route || injected.CheckRedirect != nil {
			t.Fatalf("injected client changed after claims")
		}
	})
}
