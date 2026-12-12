package identity

import (
	"bytes"
	"net/http"
	"testing"
	"time"
)

// TestRequestSignatureBindsMethodPathBodyAndFreshness proves the Agent transport
// authenticates the exact request it will execute.
func TestRequestSignatureBindsMethodPathBodyAndFreshness(t *testing.T) {
	pair, err := (MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	body := []byte(`{"agent_id":"agent-1"}`)
	now := time.Now().UTC()
	request, err := http.NewRequest(http.MethodPost,
		"http://127.0.0.1:8080/api/v1/agent/heartbeat?attempt=1", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	request.Header.Set(HeaderAgentID, "agent-1")
	if err := SignRequest(pair, request, body, now); err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifyRequest(pair.PublicKey, request, body, now); err != nil {
		t.Fatalf("verify: %v", err)
	}

	if err := VerifyRequest(pair.PublicKey, request, []byte(`{"agent_id":"agent-2"}`), now); err == nil {
		t.Fatal("a different body verified against the same signature")
	}
	request.Method = http.MethodGet
	if err := VerifyRequest(pair.PublicKey, request, body, now); err == nil {
		t.Fatal("a different method verified against the same signature")
	}
	request.Method = http.MethodPost
	request.URL.RawQuery = "attempt=2"
	if err := VerifyRequest(pair.PublicKey, request, body, now); err == nil {
		t.Fatal("a different query verified against the same signature")
	}
}

// TestRequestSignatureRejectsStaleAndIncompleteHeaders covers the failure paths a
// captured request and a malformed client both produce.
func TestRequestSignatureRejectsStaleAndIncompleteHeaders(t *testing.T) {
	pair, err := (MLDSA65Provider{}).Generate()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	body := []byte(`{}`)
	now := time.Now().UTC()
	stale, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/agent/config", nil)
	if err != nil {
		t.Fatalf("build stale request: %v", err)
	}
	if err := SignRequest(pair, stale, body, now.Add(-MaxRequestSkew-time.Minute)); err != nil {
		t.Fatalf("sign stale: %v", err)
	}
	if err := VerifyRequest(pair.PublicKey, stale, body, now); err == nil {
		t.Fatal("a request outside the freshness window verified")
	}

	missing, err := http.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/agent/config", nil)
	if err != nil {
		t.Fatalf("build missing-header request: %v", err)
	}
	if err := VerifyRequest(pair.PublicKey, missing, nil, now); err == nil {
		t.Fatal("a request without signature headers verified")
	}
}
