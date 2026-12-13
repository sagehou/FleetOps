package notify_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/app"
	controlnotify "github.com/sagehou/FleetOps/internal/controlplane/notify"
	controltelemetry "github.com/sagehou/FleetOps/internal/controlplane/telemetry"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/report"
	"github.com/sagehou/FleetOps/internal/idgen"
	"github.com/sagehou/FleetOps/internal/persistence"
)

// testGotifyToken returns a random, non-hard-coded token. A literal token in the source would be
// indistinguishable from a real credential to a secret scanner, and the scanner is right to flag
// it.
func testGotifyToken(t *testing.T) string {
	t.Helper()
	id, err := idgen.UUID()
	if err != nil {
		t.Fatalf("generate token: %v", err)
	}
	return "app-" + id
}

// writeTokenFile writes a Secret-style token file outside the repository.
func writeTokenFile(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "gotify-token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	return path
}

// failingDoer is a transport that always fails, used to prove network errors are retryable.
type failingDoer struct {
	err error
}

// Do implements notify.HTTPDoer.
func (d failingDoer) Do(_ *http.Request) (*http.Response, error) {
	return nil, d.err
}

// TestGotifyAdapterClassifiesTransientAndPermanentFailures proves the adapter's entire retry
// contract from response status alone, and that the request uses the documented header and body.
func TestGotifyAdapterClassifiesTransientAndPermanentFailures(t *testing.T) {
	t.Parallel()

	token := testGotifyToken(t)
	tokenFile := writeTokenFile(t, token)

	cases := []struct {
		status  int
		outcome domain.NotificationAttemptOutcome
		code    string
	}{
		{status: http.StatusOK, outcome: domain.NotificationAttemptDelivered},
		{status: http.StatusNoContent, outcome: domain.NotificationAttemptDelivered},
		{status: http.StatusConflict, outcome: domain.NotificationAttemptDuplicate},
		{status: http.StatusRequestTimeout, outcome: domain.NotificationAttemptRetryableFailure, code: "request_timeout"},
		{status: http.StatusTooEarly, outcome: domain.NotificationAttemptRetryableFailure, code: "rate_limited"},
		{status: http.StatusTooManyRequests, outcome: domain.NotificationAttemptRetryableFailure, code: "rate_limited"},
		{status: http.StatusInternalServerError, outcome: domain.NotificationAttemptRetryableFailure, code: "server_error"},
		{status: http.StatusServiceUnavailable, outcome: domain.NotificationAttemptRetryableFailure, code: "server_error"},
		{status: http.StatusUnauthorized, outcome: domain.NotificationAttemptPermanentFailure, code: "unauthorized"},
		{status: http.StatusForbidden, outcome: domain.NotificationAttemptPermanentFailure, code: "unauthorized"},
		{status: http.StatusNotFound, outcome: domain.NotificationAttemptPermanentFailure, code: "endpoint_missing"},
		{status: http.StatusBadRequest, outcome: domain.NotificationAttemptPermanentFailure, code: "unexpected_status"},
		{status: http.StatusFound, outcome: domain.NotificationAttemptPermanentFailure, code: "unexpected_status"},
	}

	for _, testCase := range cases {
		t.Run(fmt.Sprintf("status_%d", testCase.status), func(t *testing.T) {
			var captured struct {
				mu   sync.Mutex
				path string
				key  string
				body map[string]any
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
				var decoded map[string]any
				_ = json.Unmarshal(body, &decoded)
				captured.mu.Lock()
				captured.path = r.URL.Path
				captured.key = r.Header.Get("X-Gotify-Key")
				captured.body = decoded
				captured.mu.Unlock()
				w.WriteHeader(testCase.status)
			}))
			defer server.Close()

			sender, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
				BaseURL:           server.URL,
				TokenFile:         tokenFile,
				AllowInsecureHTTP: true,
			})
			if err != nil {
				t.Fatalf("build sender: %v", err)
			}
			delivery := sender.Send(context.Background(), controlnotify.OutboundMessage{
				Title:    "FleetOps alert: Node unreachable",
				Message:  "Severity: Error",
				Severity: contract.SeverityError,
			})
			if delivery.Outcome != testCase.outcome {
				t.Errorf("status %d outcome = %q, want %q", testCase.status, delivery.Outcome, testCase.outcome)
			}
			if testCase.code != "" && delivery.ErrorCode != testCase.code {
				t.Errorf("status %d error code = %q, want %q", testCase.status, delivery.ErrorCode, testCase.code)
			}
			if delivery.StatusCode != testCase.status {
				t.Errorf("status %d reported %d", testCase.status, delivery.StatusCode)
			}
			captured.mu.Lock()
			gotPath, gotKey, gotBody := captured.path, captured.key, captured.body
			captured.mu.Unlock()
			if gotPath != "/message" {
				t.Errorf("request path = %q, want /message", gotPath)
			}
			if gotKey != token {
				t.Error("request did not carry the app token in X-Gotify-Key")
			}
			if gotBody["title"] != "FleetOps alert: Node unreachable" {
				t.Errorf("request title = %v", gotBody["title"])
			}
			if gotBody["message"] != "Severity: Error" {
				t.Errorf("request message = %v", gotBody["message"])
			}
			if priority, ok := gotBody["priority"].(float64); !ok || priority != 6 {
				t.Errorf("request priority = %v, want 6 for an error severity", gotBody["priority"])
			}
		})
	}
}

// TestGotifyAdapterNeverLeaksTheAppToken proves the token cannot reach a stored error, even when
// the transport itself echoes it or the notifier rejects the request.
func TestGotifyAdapterNeverLeaksTheAppToken(t *testing.T) {
	t.Parallel()

	token := testGotifyToken(t)
	tokenFile := writeTokenFile(t, token)

	sender, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
		BaseURL:   "https://gotify.invalid",
		TokenFile: tokenFile,
		Client:    failingDoer{err: fmt.Errorf("dial failed for token %s", token)},
	})
	if err != nil {
		t.Fatalf("build sender: %v", err)
	}
	delivery := sender.Send(context.Background(), controlnotify.OutboundMessage{
		Title:    "title",
		Message:  "message",
		Severity: contract.SeverityWarning,
	})
	if delivery.Outcome != domain.NotificationAttemptRetryableFailure ||
		delivery.ErrorCode != "network_error" {
		t.Fatalf("network failure = %+v, want retryable/network_error", delivery)
	}
	if delivery.Err == nil {
		t.Fatal("network failure has no error to record")
	}
	if strings.Contains(delivery.Err.Error(), token) {
		t.Error("the transport error contains the app token")
	}
	if !strings.Contains(delivery.Err.Error(), "[redacted]") {
		t.Errorf("transport error = %q, want the token replaced", delivery.Err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	rejecting, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
		BaseURL:           server.URL,
		TokenFile:         tokenFile,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build rejecting sender: %v", err)
	}
	rejected := rejecting.Send(context.Background(), controlnotify.OutboundMessage{
		Title: "title", Message: "message", Severity: contract.SeverityInfo,
	})
	if rejected.Err == nil || strings.Contains(rejected.Err.Error(), token) {
		t.Errorf("rejection error = %v, want a token-free description", rejected.Err)
	}

	missing, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
		BaseURL:   "https://gotify.invalid",
		TokenFile: filepath.Join(t.TempDir(), "absent"),
	})
	if err != nil {
		t.Fatalf("build sender with a missing token: %v", err)
	}
	unavailable := missing.Send(context.Background(), controlnotify.OutboundMessage{
		Title: "title", Message: "message", Severity: contract.SeverityInfo,
	})
	if unavailable.Outcome != domain.NotificationAttemptRetryableFailure ||
		unavailable.ErrorCode != "credentials_unavailable" {
		t.Errorf("missing token delivery = %+v, want retryable/credentials_unavailable", unavailable)
	}
}

// TestGotifySenderRejectsUnsafeConfiguration proves an insecure or credential-bearing endpoint is
// refused at construction instead of leaking a token on the first delivery.
func TestGotifySenderRejectsUnsafeConfiguration(t *testing.T) {
	t.Parallel()

	tokenFile := writeTokenFile(t, testGotifyToken(t))
	cases := []struct {
		name   string
		config controlnotify.GotifyConfig
	}{
		{
			name:   "plain http without the explicit override",
			config: controlnotify.GotifyConfig{BaseURL: "http://gotify.example", TokenFile: tokenFile},
		},
		{
			name:   "credentials in the URL",
			config: controlnotify.GotifyConfig{BaseURL: "https://" + "user" + ":" + "not-a-credential" + "@gotify.example", TokenFile: tokenFile},
		},
		{
			name:   "token in the query",
			config: controlnotify.GotifyConfig{BaseURL: "https://gotify.example?token=leaked", TokenFile: tokenFile},
		},
		{
			name:   "missing token file",
			config: controlnotify.GotifyConfig{BaseURL: "https://gotify.example"},
		},
		{
			name:   "unsupported scheme",
			config: controlnotify.GotifyConfig{BaseURL: "ftp://gotify.example", TokenFile: tokenFile},
		},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if _, err := controlnotify.NewGotifySender(testCase.config); err == nil {
				t.Errorf("%s was accepted, want a configuration error", testCase.name)
			}
		})
	}
}

// TestGotifyMockTreatsDuplicateDeliveryAsSafe proves the shared harness mock and the adapter agree
// that a replayed message is a success: the mock records one message and the adapter reports the
// duplicate instead of scheduling a retry.
func TestGotifyMockTreatsDuplicateDeliveryAsSafe(t *testing.T) {
	t.Parallel()

	token := testGotifyToken(t)
	recorder, err := report.NewRecorder(t.TempDir(), "notify-mock")
	if err != nil {
		t.Fatalf("build recorder: %v", err)
	}
	recorder.Redactor().Register(token)
	gotify, err := mock.StartGotify(mock.GotifyOptions{AppToken: token}, recorder)
	if err != nil {
		t.Fatalf("start mock gotify: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := gotify.Close(); closeErr != nil {
			t.Errorf("close mock gotify: %v", closeErr)
		}
	})

	sender, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
		BaseURL:           gotify.URL(),
		TokenFile:         writeTokenFile(t, token),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build sender: %v", err)
	}
	message := controlnotify.OutboundMessage{
		Title:    "FleetOps alert: Node unreachable",
		Message:  "Severity: Error\nNode: " + testNodeID,
		Severity: contract.SeverityError,
	}
	first := sender.Send(context.Background(), message)
	if first.Outcome != domain.NotificationAttemptDelivered {
		t.Fatalf("first delivery = %+v, want delivered", first)
	}
	second := sender.Send(context.Background(), message)
	if second.Outcome != domain.NotificationAttemptDuplicate {
		t.Fatalf("replayed delivery = %+v, want duplicate", second)
	}
	if got := len(gotify.Messages()); got != 1 {
		t.Errorf("mock stored %d messages, want 1", got)
	}
	if got := gotify.Failures(); got != 0 {
		t.Errorf("mock recorded %d failures, want 0", got)
	}
	if got := gotify.Server.RequestsTo("/message"); got != 2 {
		t.Errorf("mock received %d requests, want 2 attempts", got)
	}
}

// TestGotifyOutageDoesNotBlockTelemetryIngestion proves the pipeline is downstream of ingestion:
// an Agent report is acknowledged and persisted while the notifier is failing, and the queued
// notification is delivered after the outage ends.
func TestGotifyOutageDoesNotBlockTelemetryIngestion(t *testing.T) {
	t.Parallel()

	token := testGotifyToken(t)
	recorder, err := report.NewRecorder(t.TempDir(), "notify-outage")
	if err != nil {
		t.Fatalf("build recorder: %v", err)
	}
	recorder.Redactor().Register(token)
	gotify, err := mock.StartGotify(mock.GotifyOptions{AppToken: token}, recorder)
	if err != nil {
		t.Fatalf("start mock gotify: %v", err)
	}
	t.Cleanup(func() {
		if closeErr := gotify.Close(); closeErr != nil {
			t.Errorf("close mock gotify: %v", closeErr)
		}
	})
	gotify.FailNext(2)

	store := openTestStore(t)
	seedTestAgent(t, store)
	now := time.Now().UTC()
	telemetryService, err := controltelemetry.New(controltelemetry.Config{
		Repository: store.Telemetry(),
		Clock:      fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("build telemetry service: %v", err)
	}
	sender, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
		BaseURL:           gotify.URL(),
		TokenFile:         writeTokenFile(t, token),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build sender: %v", err)
	}
	notificationService := newTestService(t, store, nil, func(config *controlnotify.Config) {
		config.Sender = sender
		config.Retry = domain.NotificationRetryPolicy{MaxAttempts: 3}
	})

	actor := app.Actor{
		Principal: domain.Principal{Kind: contract.PrincipalKindAgent, ID: testAgentID},
		Capabilities: []domain.AgentCapabilityKind{
			contract.AgentCapabilityKindEvents,
		},
		GrantsResolved: true,
		Scopes:         []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: testNodeID}},
	}
	submit := func(eventID, batchID string, eventType contract.EventType, severity contract.Severity) {
		t.Helper()
		_, err := telemetryService.SubmitEvents(context.Background(), actor, domain.EventReport{
			BatchID: batchID,
			NodeID:  testNodeID,
			AgentID: testAgentID,
			Events: []domain.Event{{
				ID:         eventID,
				Type:       eventType,
				Severity:   severity,
				OccurredAt: now.Add(-time.Minute),
				NodeID:     nodePointer(testNodeID),
				Source:     "test.agent",
				Payload:    map[string]any{"reason": "fixture"},
			}},
		})
		if err != nil {
			t.Fatalf("submit event %s: %v", eventID, err)
		}
	}

	submit("event-ingest-1", "batch-ingest-1", contract.EventTypeNodeUnreachable, contract.SeverityError)
	firstPass := mustProcess(t, notificationService, now.Add(time.Minute))
	if firstPass.Retried != 1 {
		t.Fatalf("first pass with a failing notifier = %+v, want a scheduled retry", firstPass)
	}

	// The notifier is still failing, and ingestion must still succeed.
	submit("event-ingest-2", "batch-ingest-2", contract.EventTypeTaskFailed, contract.SeverityError)

	secondPass := mustProcess(t, notificationService, now.Add(2*time.Minute))
	if secondPass.Retried != 1 || secondPass.Queued != 1 {
		t.Fatalf("second pass = %+v, want one retry and one new queued alert", secondPass)
	}
	thirdPass := mustProcess(t, notificationService, now.Add(3*time.Minute))
	if thirdPass.Delivered == 0 {
		t.Fatalf("third pass after the outage = %+v, want deliveries", thirdPass)
	}

	events, err := store.Telemetry().ListEvents(context.Background(), persistence.EventFilter{}, persistence.Page{Limit: 10})
	if err != nil {
		t.Fatalf("list events: %v", err)
	}
	if len(events.Items) != 2 {
		t.Errorf("stored events = %d, want 2 (ingestion kept both reports)", len(events.Items))
	}
	if got := len(gotify.Messages()); got != 2 {
		t.Errorf("gotify accepted %d messages, want 2", got)
	}
	delivered := listNotifications(t, store, domain.NotificationFilter{
		States: []domain.NotificationState{domain.NotificationDelivered},
	})
	if len(delivered) != 2 {
		t.Errorf("delivered notifications = %d, want 2", len(delivered))
	}
}

// fixedClock is a controllable domain.Clock for the telemetry service.
type fixedClock struct {
	now time.Time
}

// Now implements domain.Clock.
func (c fixedClock) Now() domain.Timestamp {
	return c.now.UTC()
}

// nodePointer returns a stable pointer to a node id.
func nodePointer(nodeID domain.NodeID) *domain.NodeID {
	return &nodeID
}

// TestGotifyStatusErrorCodesAreStable keeps the diagnostic codes from drifting; they are what an
// operator filters on after an outage.
func TestGotifyStatusErrorCodesAreStable(t *testing.T) {
	t.Parallel()

	// A failing transport that errors on a nil request would be a bug; this exercises the
	// exported behavior indirectly through a notifier that returns an unusual status.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(418)
	}))
	defer server.Close()
	sender, err := controlnotify.NewGotifySender(controlnotify.GotifyConfig{
		BaseURL:           server.URL,
		TokenFile:         writeTokenFile(t, testGotifyToken(t)),
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build sender: %v", err)
	}
	delivery := sender.Send(context.Background(), controlnotify.OutboundMessage{
		Title: "title", Message: "message", Severity: contract.SeverityInfo,
	})
	if delivery.ErrorCode != "unexpected_status" {
		t.Errorf("error code = %q, want unexpected_status", delivery.ErrorCode)
	}
}
