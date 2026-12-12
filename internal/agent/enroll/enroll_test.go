package enroll_test

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	agentenroll "github.com/sagehou/FleetOps/internal/agent/enroll"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/api/generated"
)

const testToken = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

type enrollmentServer struct {
	server       *httptest.Server
	posts        atomic.Int64
	seenToken    atomic.Value
	seenPath     atomic.Value
	seenQuery    atomic.Value
	lastAuth     atomic.Value
	clockSkew    time.Duration
	rejectStatus int
}

func newEnrollmentServer(t *testing.T) *enrollmentServer {
	t.Helper()
	fake := &enrollmentServer{}
	fake.seenToken.Store("")
	fake.seenPath.Store("")
	fake.seenQuery.Store("")
	fake.lastAuth.Store("")
	fake.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/health/live":
			if fake.clockSkew != 0 {
				w.Header().Set("Date", time.Now().Add(fake.clockSkew).UTC().Format(http.TimeFormat))
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"state":"ok","checked_at":"2026-12-12T12:00:00Z","version":"test"}`))
		case "/api/v1/agent/enroll":
			fake.posts.Add(1)
			fake.seenPath.Store(r.URL.Path)
			fake.seenQuery.Store(r.URL.RawQuery)
			fake.lastAuth.Store(r.Header.Get("Authorization"))
			var request generated.EnrollmentRequest
			if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
				http.Error(w, "bad body", http.StatusBadRequest)
				return
			}
			fake.seenToken.Store(request.BootstrapToken)
			if fake.rejectStatus != 0 {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(fake.rejectStatus)
				_, _ = w.Write([]byte(`{"type":"/problems/conflict","title":"Conflict","status":409,"code":"conflict","request_id":"req-1"}`))
				return
			}
			now := time.Now().UTC()
			result := generated.EnrollmentResult{
				Agent: generated.AgentIdentity{
					ID:                   "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
					NodeID:               "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
					Status:               generated.AgentIdentityStatusActive,
					KeyAlgorithm:         generated.AgentKeyAlgorithmMLDsaX65,
					PublicKeyFingerprint: "sha256:test",
					AgentVersion:         "test",
					CreatedAt:            now,
					UpdatedAt:            now,
				},
				Node: generated.Node{
					ID:              "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
					DisplayName:     "node",
					Status:          generated.NodeStatusActive,
					AgentRegistered: true,
					Tags:            []string{},
					CreatedAt:       now,
					UpdatedAt:       now,
				},
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(result)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.server.Close)
	return fake
}

func caFile(t *testing.T, server *httptest.Server) string {
	t.Helper()
	certificate := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, certificate, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	return path
}

func options(t *testing.T, server *httptest.Server, token string) agentenroll.Options {
	t.Helper()
	return agentenroll.Options{
		ServerURL:  server.URL,
		Token:      token,
		DataDir:    filepath.Join(t.TempDir(), "agent"),
		CACertFile: caFile(t, server),
		Timeout:    10 * time.Second,
	}
}

func TestEnrollUsesHeaderAndBodyButNeverTheURL(t *testing.T) {
	t.Parallel()
	fake := newEnrollmentServer(t)
	opts := options(t, fake.server, testToken)
	result, err := agentenroll.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	if result.AgentID != "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" {
		t.Fatalf("agent id = %q", result.AgentID)
	}
	if fake.posts.Load() != 1 {
		t.Fatalf("posts = %d, want 1", fake.posts.Load())
	}
	if got := fake.seenToken.Load().(string); got != testToken {
		t.Fatalf("body token = %q, want the supplied token", got)
	}
	if got := fake.lastAuth.Load().(string); got != "Bearer "+testToken {
		t.Fatalf("Authorization header = %q", got)
	}
	if got := fake.seenPath.Load().(string); got != "/api/v1/agent/enroll" {
		t.Fatalf("path = %q", got)
	}
	if got := fake.seenQuery.Load().(string); got != "" {
		t.Fatalf("query = %q, want empty: the token must never enter the URL", got)
	}
	info, err := os.Stat(filepath.Join(opts.DataDir, "agent-identity.key"))
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %o, want 600", info.Mode().Perm())
	}
	db, err := state.Open(context.Background(), opts.DataDir)
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	defer func() { _ = db.Close() }()
	identity, err := state.NewIdentityStore(db).Load(context.Background())
	if err != nil {
		t.Fatalf("load identity: %v", err)
	}
	if identity.AgentIdentityID != result.AgentID || identity.NodeID != result.NodeID {
		t.Fatalf("stored identity = %#v", identity)
	}
}

func TestRepeatedEnrollKeepsIdentityAndDoesNotConsumeAnotherToken(t *testing.T) {
	t.Parallel()
	fake := newEnrollmentServer(t)
	opts := options(t, fake.server, testToken)
	first, err := agentenroll.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("first enroll: %v", err)
	}
	second, err := agentenroll.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("second enroll: %v", err)
	}
	if !second.AlreadyEnrolled {
		t.Fatal("second enroll did not report AlreadyEnrolled")
	}
	if first.AgentID != second.AgentID || fake.posts.Load() != 1 {
		t.Fatalf("identity changed or a second token was sent: posts=%d", fake.posts.Load())
	}
}

func TestTLSVerificationCannotBeDisabled(t *testing.T) {
	t.Parallel()
	fake := newEnrollmentServer(t)
	opts := options(t, fake.server, testToken)
	opts.CACertFile = ""
	if _, err := agentenroll.Run(context.Background(), opts); err == nil {
		t.Fatal("enrollment succeeded without trusting the test CA")
	}
	if fake.posts.Load() != 0 {
		t.Fatal("a request was sent before TLS verification failed")
	}
}

func TestClockSkewFailsBeforeUsingTheToken(t *testing.T) {
	t.Parallel()
	fake := newEnrollmentServer(t)
	fake.clockSkew = 30 * time.Minute
	opts := options(t, fake.server, testToken)
	if _, err := agentenroll.Run(context.Background(), opts); err == nil {
		t.Fatal("enrollment succeeded with a large clock skew")
	}
	if fake.posts.Load() != 0 {
		t.Fatal("the enrollment endpoint was called despite the clock failure")
	}
}

func TestServerRejectionIsReportedWithoutEchoingTheToken(t *testing.T) {
	t.Parallel()
	fake := newEnrollmentServer(t)
	fake.rejectStatus = http.StatusConflict
	opts := options(t, fake.server, testToken)
	_, err := agentenroll.Run(context.Background(), opts)
	if err == nil {
		t.Fatal("a rejected enrollment returned nil")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatal("the error message contains the bootstrap token")
	}
}

func TestReadTokenFileRequires0600(t *testing.T) {
	t.Parallel()
	directory := t.TempDir()
	path := filepath.Join(directory, "token")
	if err := os.WriteFile(path, []byte(testToken+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	token, err := agentenroll.ReadTokenFile(path)
	if err != nil || token != testToken {
		t.Fatalf("read token = %q, err = %v", token, err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	if _, err := agentenroll.ReadTokenFile(path); err == nil {
		t.Fatal("a group-readable token file was accepted")
	}
}
