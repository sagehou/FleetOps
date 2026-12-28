package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
)

// A loopback peer checks the actual signed wire messages. It does not grant any
// host permission or replace the Control Plane's authorization tests.
type taskPeer struct {
	t         *testing.T
	publicKey []byte
	agentID   string
	now       time.Time
	task      generated.Task

	mu       sync.Mutex
	nonces   map[string]bool
	claims   int
	progress int
	results  int
}

func (p *taskPeer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil || r.Method != http.MethodPost || r.Header.Get(identity.HeaderAgentID) != p.agentID ||
		identity.VerifyRequest(p.publicKey, r, body, p.now) != nil {
		p.t.Error("expected a signed POST for the enrolled Agent")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	nonce := r.Header.Get(identity.HeaderNonce)
	if nonce == "" || p.nonces[nonce] {
		p.t.Error("missing or reused request nonce")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	p.nonces[nonce] = true
	w.Header().Set("Content-Type", "application/json")
	path := "/api/v1/agent/tasks/" + string(p.task.ID)
	switch r.URL.Path {
	case "/api/v1/agent/tasks/claim":
		p.claims++
		var claim generated.AgentTaskClaimRequest
		if err := json.Unmarshal(body, &claim); err != nil || string(claim.AgentID) != p.agentID || claim.WaitSeconds != 1 {
			p.t.Error("invalid claim identity or wait")
		}
		response := generated.AgentTaskClaimResponse{Tasks: []generated.Task{}, ServerTime: p.now}
		switch p.claims {
		case 1:
			// Empty queue.
		case 2:
			w.WriteHeader(http.StatusForbidden)
			return
		default:
			response.Tasks = append(response.Tasks, p.task)
		}
		_ = json.NewEncoder(w).Encode(response)
	case path + "/progress":
		p.progress++
		var report generated.TaskProgressReport
		if err := json.Unmarshal(body, &report); err != nil || string(report.AgentID) != p.agentID ||
			report.TaskID != p.task.ID || report.Attempt == nil || *report.Attempt != 1 || report.ProgressPercent != 50 {
			p.t.Error("invalid progress binding")
		}
		_ = json.NewEncoder(w).Encode(p.task)
	case path + "/result":
		p.results++
		var report generated.TaskResultReport
		if err := json.Unmarshal(body, &report); err != nil || string(report.AgentID) != p.agentID ||
			report.TaskID != p.task.ID || report.Attempt != 1 {
			p.t.Error("invalid result binding")
		}
		if p.results == 1 {
			if report.Result.Outcome != string(domain.TaskOutcomeSucceeded) {
				p.t.Error("first result did not report synthetic success")
			}
			// The attempt started but no terminal acknowledgement was persisted.
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if report.Result.Outcome != string(domain.TaskOutcomeUnknown) {
			p.t.Error("an unacknowledged attempt must be reconciled after restart")
		}
		_ = json.NewEncoder(w).Encode(p.task)
	default:
		p.t.Error("unexpected request outside the task routes")
		w.WriteHeader(http.StatusNotFound)
	}
}

func newTaskPeer(t *testing.T) (*taskPeer, Options) {
	t.Helper()
	dir := t.TempDir()
	key, _, err := identity.NewFileStore(dir).LoadOrCreate()
	if err != nil {
		t.Fatal(err)
	}
	task := claimedTask()
	peer := &taskPeer{
		t:         t,
		publicKey: key.PublicKey,
		task:      task,
		nonces:    make(map[string]bool),
		agentID:   string(*task.ClaimedByAgentID),
		now:       time.Now().UTC(),
	}
	server := httptest.NewServer(peer)
	t.Cleanup(server.Close)
	ctx := context.Background()
	db, err := state.Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := state.NewIdentityStore(db).Save(ctx, state.AgentIdentity{
		AgentIdentityID: peer.agentID,
		NodeID:          "b4444444-4444-4444-8444-444444444444",
		KeyAlgorithm:    generated.AgentKeyAlgorithmMLDsaX65,
		ServerURL:       server.URL,
		EnrolledAt:      peer.now.Format(time.RFC3339),
		UpdatedAt:       peer.now.Format(time.RFC3339),
	}); err != nil {
		t.Fatal(err)
	}
	return peer, Options{
		DataDir:             dir,
		Logger:              slog.New(slog.DiscardHandler),
		AllowInsecureHTTP:   true,
		TaskPollWaitSeconds: 1,
		Now:                 func() time.Time { return peer.now },
	}
}

// Only the test injects the stored client into the task slot. Production activation
// remains pending the write-authorization decision in #149.
func openSignedTaskRuntime(t *testing.T, options Options) *Runtime {
	t.Helper()
	ctx := context.Background()
	db, err := state.Open(ctx, options.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	resolved, err := withStoredTransport(ctx, options, db)
	if closeErr := db.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if resolved.TaskClient == nil {
		client, ok := resolved.Uploader.(telemetry.TaskClient)
		if !ok {
			t.Fatal("stored HTTP transport does not implement task delivery")
		}
		resolved.TaskClient = client
	}
	runtime, err := New(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := runtime.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	return runtime
}

func TestStoredTaskClientSignsClaims(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	peer, options := newTaskPeer(t)
	executor := &fakeExecutor{outcome: string(domain.TaskOutcomeSucceeded)}
	options.TaskExecutor = executor
	first := openSignedTaskRuntime(t, options)
	if !first.taskLoop.Enabled() {
		t.Fatal("configured task loop did not start")
	}
	if err := first.taskLoop.RunOnce(ctx); err != nil {
		t.Fatalf("empty claim: %v", err)
	}
	if err := first.taskLoop.RunOnce(ctx); !errors.Is(err, telemetry.ErrPermanent) {
		t.Fatalf("denied claim: %v", err)
	}
	if executor.ran != 0 {
		t.Fatal("empty or denied claim reached the executor")
	}
	if err := first.taskLoop.RunOnce(ctx); !errors.Is(err, telemetry.ErrRetryable) {
		t.Fatalf("unacknowledged result: %v", err)
	}
	if err := first.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	second := openSignedTaskRuntime(t, options)
	if err := second.taskLoop.RunOnce(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if executor.ran != 1 || peer.claims != 4 || peer.progress != 1 || peer.results != 2 || len(peer.nonces) != 7 {
		t.Fatalf("executions %d, claims %d, progress %d, results %d, unique requests %d",
			executor.ran, peer.claims, peer.progress, peer.results, len(peer.nonces))
	}
}

func TestStoredTaskTransportPreservesExplicitClient(t *testing.T) {
	t.Parallel()
	peer, options := newTaskPeer(t)
	ctx := context.Background()
	disabled := openSignedTaskRuntime(t, options)
	if disabled.taskLoop.Enabled() {
		t.Fatal("missing executor must disable polling")
	}
	if err := disabled.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	explicit := &fakeTaskClient{}
	options.TaskClient = explicit
	options.TaskExecutor = &fakeExecutor{}
	runtime := openSignedTaskRuntime(t, options)
	if err := runtime.taskLoop.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if explicit.claims != 1 || peer.claims != 0 {
		t.Fatalf("explicit claims %d, stored claims %d", explicit.claims, peer.claims)
	}
}
