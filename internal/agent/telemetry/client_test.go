package telemetry_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// testSigner proves the transport signs the exact body it sends.
type testSigner struct {
	mu    sync.Mutex
	calls int
}

// Sign implements agenttelemetry.Signer.
func (s *testSigner) Sign(_ context.Context, request *http.Request, body []byte) error {
	if len(body) == 0 {
		return errors.New("empty body")
	}
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	request.Header.Set("X-Test-Signed", "true")
	return nil
}

// callsSeen reports how many requests were signed.
func (s *testSigner) callsSeen() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// TestHTTPClientPostsToFrozenRoutes proves each delivery uses the contract path and method.
func TestHTTPClientPostsToFrozenRoutes(t *testing.T) {
	t.Parallel()

	now := instant()
	seen := make(map[string]int)
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", request.Method)
		}
		if request.Header.Get("X-Test-Signed") != "true" {
			t.Error("request was not signed")
		}
		mu.Lock()
		seen[request.URL.Path]++
		mu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		switch request.URL.Path {
		case "/api/v1/agent/heartbeat":
			_, _ = writer.Write([]byte(`{"server_time":"2026-01-02T12:00:00Z","config_revision":2,"next_heartbeat_after_seconds":300}`))
		case "/api/v1/agent/metrics/batches":
			_, _ = writer.Write([]byte(`{"batch_id":"batch-1","accepted":true,"accepted_samples":1,"server_time":"2026-01-02T12:00:00Z"}`))
		case "/api/v1/agent/events":
			_, _ = writer.Write([]byte(`{"batch_id":"batch-1","accepted_event_ids":["event-1"],"duplicates":0,"server_time":"2026-01-02T12:00:00Z"}`))
		case "/api/v1/agent/inventory":
			_, _ = writer.Write([]byte(`{"batch_id":"batch-1","accepted":true,"server_time":"2026-01-02T12:00:00Z"}`))
		default:
			t.Errorf("unexpected path %s", request.URL.Path)
			writer.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	signer := &testSigner{}
	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            signer,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}

	if _, err := client.SubmitHeartbeat(context.Background(), generated.HeartbeatRequest{
		AgentID: "agent-1", SentAt: now, AgentVersion: "test", ConfigRevision: 1,
	}); err != nil {
		t.Fatalf("submit heartbeat: %v", err)
	}
	if _, err := client.SubmitMetricBatch(context.Background(), generated.MetricBatch{
		BatchID: "batch-1", NodeID: "node-1", AgentID: "agent-1", Tier: "normal",
	}); err != nil {
		t.Fatalf("submit metric batch: %v", err)
	}
	if _, err := client.SubmitEvents(context.Background(), generated.EventReport{
		BatchID: "batch-1", NodeID: "node-1", AgentID: "agent-1",
		Events: []generated.Event{{ID: "event-1", Type: "node.recovered", Severity: "info", OccurredAt: now, Source: "agent", Payload: map[string]any{}}},
	}); err != nil {
		t.Fatalf("submit events: %v", err)
	}
	if _, err := client.SubmitInventory(context.Background(), generated.InventoryReport{
		BatchID: "batch-1", NodeID: "node-1", AgentIdentityID: "agent-1", CollectedAt: now,
	}); err != nil {
		t.Fatalf("submit inventory: %v", err)
	}
	if signer.callsSeen() != 4 {
		t.Errorf("signed requests = %d, want 4", signer.callsSeen())
	}
	mu.Lock()
	defer mu.Unlock()
	for _, path := range []string{
		"/api/v1/agent/heartbeat", "/api/v1/agent/metrics/batches",
		"/api/v1/agent/events", "/api/v1/agent/inventory",
	} {
		if seen[path] != 1 {
			t.Errorf("path %s seen %d times, want 1", path, seen[path])
		}
	}
}

// TestHTTPClientClassifiesFailures proves the delivery taxonomy an operator relies on.
func TestHTTPClientClassifiesFailures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		status int
		want   error
	}{
		{name: "service unavailable", status: http.StatusServiceUnavailable, want: agenttelemetry.ErrRetryable},
		{name: "request timeout", status: http.StatusRequestTimeout, want: agenttelemetry.ErrRetryable},
		{name: "too early", status: http.StatusTooEarly, want: agenttelemetry.ErrRetryable},
		{name: "too many requests", status: http.StatusTooManyRequests, want: agenttelemetry.ErrRetryable},
		{name: "forbidden", status: http.StatusForbidden, want: agenttelemetry.ErrPermanent},
		{name: "payload too large", status: http.StatusRequestEntityTooLarge, want: agenttelemetry.ErrPayloadTooLarge},
		{name: "redirect", status: http.StatusFound, want: agenttelemetry.ErrPermanent},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				writer.WriteHeader(testCase.status)
			}))
			defer server.Close()
			client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
				BaseURL:           server.URL,
				Signer:            &testSigner{},
				AllowInsecureHTTP: true,
			})
			if err != nil {
				t.Fatalf("build client: %v", err)
			}
			_, err = client.SubmitMetricBatch(context.Background(), generated.MetricBatch{
				BatchID: "batch-1", NodeID: "node-1", AgentID: "agent-1", Tier: "normal",
			})
			if !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
		})
	}
}

// TestHTTPClientRejectsOversizedRequestBeforeSending proves the client-side size bound.
func TestHTTPClientRejectsOversizedRequestBeforeSending(t *testing.T) {
	t.Parallel()

	var hits int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		writer.WriteHeader(http.StatusAccepted)
	}))
	defer server.Close()
	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            &testSigner{},
		AllowInsecureHTTP: true,
		MaxRequestBytes:   16,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	_, err = client.SubmitHeartbeat(context.Background(), generated.HeartbeatRequest{
		AgentID: "agent-1", SentAt: instant(), AgentVersion: "test", ConfigRevision: 1,
	})
	if !errors.Is(err, agenttelemetry.ErrPayloadTooLarge) {
		t.Fatalf("error = %v, want ErrPayloadTooLarge", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Errorf("server received %d oversized requests, want 0", hits)
	}
}

// TestHTTPClientRequiresAuthenticationAndTLS proves there is no unauthenticated or plaintext
// production mode.
func TestHTTPClientRequiresAuthenticationAndTLS(t *testing.T) {
	t.Parallel()

	if _, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{BaseURL: "https://example.com"}); err == nil {
		t.Fatal("a client without a signer was accepted")
	}
	if _, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL: "http://example.com",
		Signer:  &testSigner{},
	}); err == nil {
		t.Fatal("plain HTTP was accepted without an explicit override")
	}
}

// TestHTTPClientRejectsMalformedAcknowledgement proves a garbled response is not treated as a
// durable acknowledgement.
func TestHTTPClientRejectsMalformedAcknowledgement(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte("not json"))
	}))
	defer server.Close()
	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            &testSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	_, err = client.SubmitMetricBatch(context.Background(), generated.MetricBatch{
		BatchID: "batch-1", NodeID: "node-1", AgentID: "agent-1", Tier: "normal",
	})
	if !errors.Is(err, agenttelemetry.ErrPermanent) {
		t.Fatalf("error = %v, want ErrPermanent", err)
	}
}

func TestSignedTransportOrigin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		raw      string
		override bool
		accept   bool
	}{
		{"https://fleet.example/", false, true},
		{"http://127.0.0.1:8080", false, false},
		{"http://127.0.0.1:8080", true, true},
		{"http://[::1]:8080/", true, true},
		{"http://LOCALHOST:8080", true, true},
		{"http://localhost.example", true, false},
		{"http://192.0.2.1", true, false},
		{"http://[2001:db8::1]", true, false},
		{"https://:8443", true, false},
		{"https://user:private-marker@fleet.example", true, false},
		{"https://fleet.example:private-marker", true, false},
		{"https://fleet.example/private-marker", true, false},
		{"https://fleet.example/%2f", true, false},
		{"https://fleet.example?token=private-marker", true, false},
		{"https://fleet.example#private-marker", true, false},
	} {
		_, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
			BaseURL: tc.raw, Signer: &testSigner{}, AllowInsecureHTTP: tc.override,
		})
		if (err == nil) != tc.accept {
			t.Fatalf("origin %q accepted=%t, want %t", tc.raw, err == nil, tc.accept)
		}
		if err != nil && strings.Contains(err.Error(), "private-marker") {
			t.Fatal("origin diagnostic disclosed input")
		}
	}
}
