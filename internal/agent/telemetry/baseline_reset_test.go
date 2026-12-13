package telemetry_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
)

// emptyOKSigner authenticates a GET with no body; the production signer supports the same
// shape, but the shared test signer deliberately rejects an empty body for POST coverage.
type emptyOKSigner struct{}

func (emptyOKSigner) Sign(context.Context, *http.Request, []byte) error { return nil }

// TestFetchConfigCapturesBaselineResetOnConditionalResponse proves a 304 still carries the
// administrator reset token, which is the delivery point that does not require an ETag change.
func TestFetchConfigCapturesBaselineResetOnConditionalResponse(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		writer.Header().Set(agenttelemetry.BaselineResetHeader, "reset-token-1")
		writer.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            emptyOKSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}
	_, token, notModified, err := client.FetchConfigWithReset(context.Background(), `"etag"`)
	if err != nil {
		t.Fatalf("fetch config: %v", err)
	}
	if !notModified {
		t.Fatal("304 was not reported as not modified")
	}
	if token != "reset-token-1" {
		t.Fatalf("reset token = %q, want reset-token-1", token)
	}
}
