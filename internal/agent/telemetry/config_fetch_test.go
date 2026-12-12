package telemetry_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/agent/config"
	agenttelemetry "github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

// fetchSigner authenticates the conditional GET. It rejects a non-nil body, which proves the
// configuration request is signed without inventing a payload.
type fetchSigner struct {
	mu    sync.Mutex
	calls int
}

// Sign implements agenttelemetry.Signer.
func (s *fetchSigner) Sign(_ context.Context, request *http.Request, body []byte) error {
	if request.Method == http.MethodGet && body != nil {
		return errors.New("GET must not carry a payload")
	}
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	request.Header.Set("X-Test-Signed", "true")
	return nil
}

// TestHTTPClientFetchesConfigConditionally covers 200, 304, 404 and the failure taxonomy.
func TestHTTPClientFetchesConfigConditionally(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	call := 0
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", request.Method)
		}
		if request.URL.Path != "/api/v1/agent/config" {
			t.Errorf("path = %s, want the frozen config route", request.URL.Path)
		}
		if request.Header.Get("X-Test-Signed") != "true" {
			t.Error("configuration request was not signed")
		}
		mu.Lock()
		call++
		current := call
		mu.Unlock()
		switch current {
		case 1:
			if got := request.Header.Get("If-None-Match"); got != "" {
				t.Errorf("first If-None-Match = %q, want empty", got)
			}
			writer.Header().Set("ETag", `"rev-1"`)
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(generated.AgentConfigSnapshot{
				Revision:                 1,
				ETAG:                     `"rev-1"`,
				HeartbeatIntervalSeconds: 300,
				CollectionPolicy: generated.EffectiveCollectionPolicy{
					ResolvedFrom: generated.CollectionPolicyScopeGlobal,
					Revision:     1,
					RevisionID:   "00000000-0000-0000-0000-000000000001",
					Categories:   []generated.MetricCategory{generated.MetricCategoryBasic},
					Sampling:     generated.SamplingPolicy{NormalSeconds: 60, AnomalySeconds: 15, SevereAnomalySeconds: 5},
					Upload:       generated.UploadPolicy{NormalSeconds: 900, AnomalySeconds: 300, SevereAnomalyInitialSeconds: 60},
				},
			})
		case 2:
			if got := request.Header.Get("If-None-Match"); got != `"rev-1"` {
				t.Errorf("conditional If-None-Match = %q, want the accepted ETag", got)
			}
			writer.WriteHeader(http.StatusNotModified)
		case 3:
			writer.WriteHeader(http.StatusNotFound)
		case 4:
			writer.Header().Set("ETag", `"rev-2"`)
			writer.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(writer).Encode(generated.AgentConfigSnapshot{
				Revision:                 2,
				ETAG:                     `"different"`,
				HeartbeatIntervalSeconds: 300,
			})
		default:
			writer.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer server.Close()

	client, err := agenttelemetry.NewHTTPClient(agenttelemetry.HTTPConfig{
		BaseURL:           server.URL,
		Signer:            &fetchSigner{},
		AllowInsecureHTTP: true,
	})
	if err != nil {
		t.Fatalf("build client: %v", err)
	}

	snapshot, notModified, err := client.FetchConfig(context.Background(), "")
	if err != nil {
		t.Fatalf("fetch config: %v", err)
	}
	if notModified || snapshot.Revision != 1 || snapshot.ETAG != `"rev-1"` {
		t.Errorf("snapshot = %+v notModified=%v, want revision 1", snapshot, notModified)
	}

	if _, notModified, err := client.FetchConfig(context.Background(), `"rev-1"`); err != nil || !notModified {
		t.Errorf("304 fetch = notModified=%v err=%v, want true/nil", notModified, err)
	}
	if _, _, err := client.FetchConfig(context.Background(), `"missing"`); !errors.Is(err, config.ErrNoConfiguration) {
		t.Errorf("404 error = %v, want ErrNoConfiguration", err)
	}
	if _, _, err := client.FetchConfig(context.Background(), `"missing"`); !errors.Is(err, agenttelemetry.ErrPermanent) {
		t.Errorf("ETag mismatch error = %v, want ErrPermanent", err)
	}
	if _, _, err := client.FetchConfig(context.Background(), `"missing"`); !errors.Is(err, agenttelemetry.ErrRetryable) {
		t.Errorf("500 error = %v, want ErrRetryable", err)
	}
}
