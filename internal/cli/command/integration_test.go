package command_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/sagehou/FleetOps/internal/cli/output"
)

// TestReadOnlyQueriesAgainstTemporaryControlPlane covers the acceptance criterion "Actions can
// connect to a temporary Control Plane and complete read-only queries".
//
// The temporary Control Plane here is a real HTTP server on a loopback port that serves the
// contract's documented responses. The CLI is driven through its public entry point only, so a
// regression in flag handling, authentication, decoding, rendering or exit codes is caught even
// though every layer under the command tree is a real component, not a stub.
//
// When #8 publishes authentication, this same test is the place to point at the real server
// binary with a test identity: the assertions below are about observable CLI behaviour, not
// about how the server produces it.
func TestReadOnlyQueriesAgainstTemporaryControlPlane(t *testing.T) {
	t.Parallel()

	recorder := &requestRecorder{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/health/live", func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, `{"state":"ok","checked_at":"2026-12-12T08:00:00Z","version":"v-test","api_version":"v1"}`)
	})
	mux.HandleFunc("/api/v1/health/ready", func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, `{"state":"degraded","checked_at":"2026-12-12T08:00:00Z","version":"v-test","api_version":"v1","database":{"state":"ok"}}`)
	})
	mux.HandleFunc("/api/v1/nodes", func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, nodeListJSON)
	})
	mux.HandleFunc("/api/v1/nodes/11111111-1111-1111-1111-111111111111", func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, nodeJSON)
	})
	mux.HandleFunc("/api/v1/nodes/11111111-1111-1111-1111-111111111111/collection-policy", func(w http.ResponseWriter, r *http.Request) {
		recorder.record(r)
		writeJSON(w, `{
			"resolved_from":"node","revision":1,"revision_id":"33333333-3333-3333-3333-333333333333",
			"categories":["basic"],
			"sampling":{"normal_seconds":60,"anomaly_seconds":15,"severe_anomaly_seconds":5},
			"upload":{"normal_seconds":900,"anomaly_seconds":300,"severe_anomaly_initial_seconds":60}
		}`)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// An unpublished path is a contract violation, not something to fake.
		http.NotFound(w, r)
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	// Listening on a real port proves the client builds a correct URL for a live socket,
	// including the port, not only an httptest URL string.
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	if host == "" || port == "" {
		t.Fatalf("unexpected listener address %q", server.Listener.Addr().String())
	}

	readOnlyQueries := []struct {
		name      string
		args      []string
		wantCode  int
		wantField string
	}{
		{"health live", []string{"health", "live", "--output", "json"}, output.ExitOK, `"state":"ok"`},
		{"health ready degraded", []string{"health", "ready", "--output", "json"}, output.ExitOK, `"state":"degraded"`},
		{"nodes list", []string{"nodes", "list", "--status", "active", "--output", "json"}, output.ExitOK, `"display_name":"web-1"`},
		{"node get", []string{"node", "get", "11111111-1111-1111-1111-111111111111", "--output", "json"}, output.ExitOK, `"hostname":"web-1.internal"`},
		{"collection policy", []string{"collection-policy", "get", "11111111-1111-1111-1111-111111111111", "--output", "json"}, output.ExitOK, `"resolved_from":"node"`},
	}

	// The subtests share one server and one recorder, so they run sequentially: a parallel
	// subtest would interleave its recorded requests with another subtest's assertions.
	for _, query := range readOnlyQueries {
		t.Run(query.name, func(t *testing.T) {
			h := newHarnessWithServer(t, server).withCredential()
			mark := recorder.mark()
			code := h.run(append([]string{"--server", server.URL}, query.args...)...)
			if code != query.wantCode {
				t.Fatalf("exit code = %d, want %d (stderr %s)", code, query.wantCode, h.stderr.String())
			}
			recorder.check(t, mark)
			if !contains(h.stdout.String(), query.wantField) {
				t.Errorf("output is missing %q: %s", query.wantField, h.stdout.String())
			}
			// A read-only query must not echo the credential.
			if contains(h.stdout.String(), syntheticToken) || contains(h.stderr.String(), syntheticToken) {
				t.Error("the credential leaked into command output")
			}

			var decoded map[string]any
			if err := json.Unmarshal(h.stdout.Bytes(), &decoded); err != nil {
				t.Fatalf("output is not a JSON document: %v (%s)", err, h.stdout.String())
			}
		})
	}
}

// requestRecorder records what the temporary Control Plane observed.
//
// Handlers run on the server goroutine, so they record instead of asserting: calling t.Errorf from
// there races with the test goroutine. The assertions run after the command returns, which also
// makes them deterministic.
type requestRecorder struct {
	mu        sync.Mutex
	auth      []string
	csrf      []string
	userAgent []string
}

// record captures one request.
func (r *requestRecorder) record(req *http.Request) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.auth = append(r.auth, req.Header.Get("Cookie"))
	r.csrf = append(r.csrf, req.Header.Get("X-CSRF-Token"))
	r.userAgent = append(r.userAgent, req.Header.Get("User-Agent"))
}

// mark returns the current request count, so one subtest can assert only about its own requests.
func (r *requestRecorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()

	return len(r.auth)
}

// check asserts every request recorded since mark was authenticated and identified correctly.
func (r *requestRecorder) check(t *testing.T, mark int) {
	t.Helper()

	r.mu.Lock()
	auth := append([]string(nil), r.auth[mark:]...)
	csrf := append([]string(nil), r.csrf[mark:]...)
	agents := append([]string(nil), r.userAgent[mark:]...)
	r.mu.Unlock()

	if len(auth) == 0 {
		t.Error("no request reached the temporary Control Plane")
	}
	for index, value := range auth {
		if value != "fleetops_session="+syntheticToken {
			t.Errorf("request %d Cookie = %q, want the stored browser session cookie", index, value)
		}
		if csrf[index] != syntheticCSRF {
			t.Errorf("request %d X-CSRF-Token = %q, want the session CSRF token", index, csrf[index])
		}
		if agents[index] != "fleetopsctl" {
			t.Errorf("request %d User-Agent = %q, want fleetopsctl", index, agents[index])
		}
	}
}

// writeJSON serves one successful JSON document.
func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func contains(haystack, needle string) bool { return strings.Contains(haystack, needle) }
