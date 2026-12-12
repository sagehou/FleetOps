package mcpclient

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/mock"
	"github.com/sagehou/FleetOps/internal/harness/redact"
	"github.com/sagehou/FleetOps/internal/harness/report"
)

func newTestMCP(t *testing.T) *mock.MCP {
	t.Helper()

	recorder, err := report.New(report.Options{Dir: t.TempDir(), Redactor: redact.New()})
	if err != nil {
		t.Fatalf("create recorder: %v", err)
	}

	server, err := mock.StartMCP(recorder)
	if err != nil {
		t.Fatalf("start mock MCP: %v", err)
	}
	t.Cleanup(func() {
		_ = server.Close()
	})

	return server
}

func TestNewRejectsUnsupportedRevisions(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"http+sse":   "deprecated transport",
		"1999-01-01": "unknown revision",
		"":           "empty revision",
	}
	for revision, description := range cases {
		t.Run(description, func(t *testing.T) {
			t.Parallel()

			if _, err := New(Options{Endpoint: "http://127.0.0.1:1/mcp", Revision: revision}); err == nil {
				t.Fatalf("New accepted revision %q", revision)
			}
		})
	}
}

func TestNewRejectsEmptyEndpoint(t *testing.T) {
	t.Parallel()

	if _, err := New(Options{Revision: Revision2026}); err == nil {
		t.Fatal("New accepted an empty endpoint")
	}
}

func TestStatelessFlowOver2026(t *testing.T) {
	t.Parallel()

	server := newTestMCP(t)
	client, err := New(Options{
		Endpoint: server.URL(),
		Revision: Revision2026,
		AgentID:  "agent-1",
		Token:    "token-" + "0123456789",
		Timeout:  10 * time.Second,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	version, err := client.Initialize(ctx)
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if version != Revision2026 {
		t.Errorf("version = %q, want %q", version, Revision2026)
	}
	if client.SessionID() != "" {
		t.Errorf("the 2026 profile must not negotiate a session, got %q", client.SessionID())
	}

	if err := client.Discover(ctx); err != nil {
		t.Fatalf("Discover: %v", err)
	}

	tools, err := client.ListTools(ctx)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	if len(tools) == 0 {
		t.Fatal("no tools advertised")
	}

	text, err := client.CallTool(ctx, "fleetops.tasks.execute", map[string]any{"planId": "plan-1"})
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !strings.Contains(text, "untrusted") {
		t.Errorf("tool output should be marked untrusted: %q", text)
	}
}

func TestCompatibilityFlowOver2025(t *testing.T) {
	t.Parallel()

	server := newTestMCP(t)
	client, err := New(Options{Endpoint: server.URL(), Revision: Revision2025, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := client.Initialize(ctx); err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if client.SessionID() == "" {
		t.Error("the 2025 profile must negotiate a session")
	}

	// server/discover belongs to 2026 only; the client must refuse it locally
	// rather than sending a method the profile does not define.
	if err := client.Discover(ctx); err == nil {
		t.Error("Discover must be refused on the 2025 profile")
	}

	if _, err := client.ListTools(ctx); err != nil {
		t.Fatalf("ListTools: %v", err)
	}
}

func TestRPCErrorIsReported(t *testing.T) {
	t.Parallel()

	server := newTestMCP(t)
	client, err := New(Options{Endpoint: server.URL(), Revision: Revision2026, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if _, err := client.CallTool(ctx, "fleetops.unknown.tool", map[string]any{}); err == nil {
		t.Fatal("expected a JSON-RPC error for an unknown tool")
	}
}

func TestTokenIsNotEchoedInErrors(t *testing.T) {
	t.Parallel()

	server := newTestMCP(t)
	token := "secret-" + "token-" + "0123456789"
	client, err := New(Options{Endpoint: server.URL(), Revision: Revision2026, Token: token, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// The 2026 profile is stateless, so a bare tools/list succeeds. The point of
	// this case is the error path, so the second client targets a dead endpoint
	// and the assertion is that its error never echoes the bearer token.
	badClient, err := New(Options{Endpoint: "http://127.0.0.1:1/mcp", Revision: Revision2026, Token: token, Timeout: time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := client.ListTools(ctx); err != nil {
		t.Fatalf("stateless tools/list should succeed: %v", err)
	}
	if _, err := badClient.ListTools(ctx); err == nil {
		t.Fatal("expected the unreachable request to fail")
	} else if strings.Contains(err.Error(), token) {
		t.Errorf("transport error echoed the token: %v", err)
	}
}
