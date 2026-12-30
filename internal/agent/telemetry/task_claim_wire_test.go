package telemetry_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

func newClaimWireClient(t *testing.T, url string, signer *testSigner) *agenttelemetry.HTTPClient {
	t.Helper()
	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           url,
		Signer:            signer,
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	return client
}

// verifyClaimWireRequest checks the frozen route, the signer marker and call count.
func verifyClaimWireRequest(t *testing.T, request *http.Request, signer *testSigner) {
	if request.Method != http.MethodPost || request.URL.Path != "/api/v1/agent/tasks/claim" {
		t.Errorf("claim request = %s %s, want POST /api/v1/agent/tasks/claim", request.Method, request.URL.Path)
	}
	if request.Header.Get("X-Test-Signed") != "true" {
		t.Error("claim request was not signed")
	}
	if signer.callsSeen() != 1 {
		t.Error("expected one signed claim")
	}
}

// TestClaimTaskWireSupportedCapabilities pins the client wire encoding required by the
// contract and #197 compatibility note: supported_capabilities is always present, and an
// empty list is sent as [] rather than omitted or null. It only checks the client request;
// server-side capability intersection is not decided here.
func TestClaimTaskWireSupportedCapabilities(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		capabilities []generated.AgentCapabilityKind
		wantWire     string
	}{
		{
			name:         "nil capabilities encode as empty array",
			capabilities: nil,
			wantWire:     "[]",
		},
		{
			name:         "empty capabilities encode as empty array",
			capabilities: []generated.AgentCapabilityKind{},
			wantWire:     "[]",
		},
		{
			name: "non-empty capabilities are sent exactly",
			capabilities: []generated.AgentCapabilityKind{
				generated.AgentCapabilityKindInventory,
				generated.AgentCapabilityKindDockerLifecycle,
				generated.AgentCapabilityKindSystemdLifecycle,
			},
			wantWire: `["inventory","docker_lifecycle","systemd_lifecycle"]`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			signer := &testSigner{}
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Errorf("read claim body: %v", err)
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				verifyClaimWireRequest(t, request, signer)
				var wire struct {
					AgentID               string          `json:"agent_id"`
					WaitSeconds           int64           `json:"wait_seconds"`
					SupportedCapabilities json.RawMessage `json:"supported_capabilities"`
				}
				if err := json.Unmarshal(body, &wire); err != nil {
					t.Errorf("decode claim body: %v", err)
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				if wire.AgentID != "agent-1" || wire.WaitSeconds != 0 {
					t.Errorf("claim identity or wait = %q/%d, want agent-1/0", wire.AgentID, wire.WaitSeconds)
				}
				if string(wire.SupportedCapabilities) != tc.wantWire {
					t.Errorf("supported_capabilities = %q, want %q", string(wire.SupportedCapabilities), tc.wantWire)
				}
				writer.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(writer, `{"tasks":[],"server_time":"2026-01-02T12:00:00Z"}`)
			}))
			defer server.Close()
			client := newClaimWireClient(t, server.URL, signer)
			response, err := client.ClaimTask(context.Background(), agenttelemetry.TaskClaimRequest{
				AgentID:      "agent-1",
				WaitSeconds:  0,
				Capabilities: tc.capabilities,
			})
			if err != nil {
				t.Fatalf("claim: %v", err)
			}
			if len(response.Tasks) != 0 {
				t.Fatalf("empty queue claim returned %d tasks", len(response.Tasks))
			}
		})
	}
}

// TestClaimTaskForbiddenReturnsNoTasks proves a 403 is a refusal, not a task delivery. The
// loopback response deliberately carries a task-shaped body to show the client never decodes
// a refusal into tasks.
func TestClaimTaskForbiddenReturnsNoTasks(t *testing.T) {
	t.Parallel()
	signer := &testSigner{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		verifyClaimWireRequest(t, request, signer)
		writer.Header().Set("Content-Type", "application/problem+json")
		writer.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(writer, `{"type":"about:blank","title":"forbidden","status":403,"code":"permission_denied","detail":"refused","tasks":[{"id":"task-1"}],"server_time":"2026-01-02T12:00:00Z"}`)
	}))
	defer server.Close()
	client := newClaimWireClient(t, server.URL, signer)
	response, err := client.ClaimTask(context.Background(), agenttelemetry.TaskClaimRequest{
		AgentID:     "agent-1",
		WaitSeconds: 0,
	})
	if err == nil {
		t.Fatal("a 403 claim must return an error")
	}
	if !errors.Is(err, agenttelemetry.ErrPermanent) {
		t.Fatalf("403 claim error = %v, want ErrPermanent", err)
	}
	if len(response.Tasks) != 0 {
		t.Fatalf("403 claim returned %d tasks", len(response.Tasks))
	}
}
