package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/config"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/agent/telemetry"
	"github.com/sagehou/FleetOps/internal/api/generated"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
)

// A loopback peer checks the actual signed wire messages. It does not grant any
// host permission or replace the Control Plane's authorization tests.
type taskPeer struct {
	emptyQueue    bool
	helperTask    bool
	denyProgress  bool
	expectFailure bool
	confirmStatus int
	mutateConfirm func(*generated.TaskStepConfirmation)

	t         *testing.T
	publicKey []byte
	agentID   string
	now       time.Time
	task      generated.Task

	advertised             []generated.AgentCapabilityKind
	secondProgressResponse func(http.ResponseWriter)
	expectSuccess          bool

	mu                 sync.Mutex
	nonces             map[string]bool
	claims             int
	progress           int
	results            int
	confirms           int
	lastConfirmationID string
	resultList         []generated.TaskResultReport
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
	if strings.HasPrefix(r.URL.Path, path+"/steps/") && strings.HasSuffix(r.URL.Path, "/confirm") {
		p.confirms++
		if len(p.task.Steps) != 1 {
			p.t.Error("confirmation for a task without one step")
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		var request generated.TaskStepConfirmationRequest
		if err := json.Unmarshal(body, &request); err != nil || string(request.TaskID) != string(p.task.ID) ||
			string(request.AgentID) != p.agentID || request.Attempt != 1 ||
			request.Operation != p.task.Type || request.StepID != p.task.Steps[0].StepID ||
			p.task.PlanFingerprint == nil || p.task.PlanBindingDigest == nil ||
			request.PlanFingerprint != *p.task.PlanFingerprint ||
			request.PlanBindingDigest != *p.task.PlanBindingDigest || len(request.ResourceIds) != 1 ||
			len(p.task.Targets) < 2 || p.task.Targets[1].ScopeID == nil ||
			string(request.ResourceIds[0]) != *p.task.Targets[1].ScopeID {
			p.t.Error("invalid confirmation request binding")
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		resources := make([]string, 0, len(request.ResourceIds))
		for _, id := range request.ResourceIds {
			resources = append(resources, string(id))
		}
		digest, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
			TaskID: string(request.TaskID), Attempt: request.Attempt, StepID: request.StepID,
			SubOperation: request.SubOperation, AgentID: string(request.AgentID),
			Operation: request.Operation, ParametersHash: request.ParametersHash,
			PlanFingerprint: request.PlanFingerprint, PlanBindingDigest: request.PlanBindingDigest,
			ResourceIDs: resources,
		})
		if err != nil {
			p.t.Error("hash confirmation binding")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if p.confirmStatus != 0 {
			w.WriteHeader(p.confirmStatus)
			return
		}
		confirmation := generated.TaskStepConfirmation{
			ConfirmationID: "confirmation-peer-" + string(rune('0'+p.confirms)),
			BindingDigest:  digest,
			ExpiresAt:      p.now.Add(30 * time.Second),
			AuditID:        generated.AuditEventID("audit-confirm-" + string(rune('0'+p.confirms))),
		}
		if p.mutateConfirm != nil {
			p.mutateConfirm(&confirmation)
		}
		p.lastConfirmationID = confirmation.ConfirmationID
		_ = json.NewEncoder(w).Encode(confirmation)
		return
	}
	switch r.URL.Path {
	case "/api/v1/agent/tasks/claim":
		p.claims++
		var claim generated.AgentTaskClaimRequest
		if err := json.Unmarshal(body, &claim); err != nil || string(claim.AgentID) != p.agentID || claim.WaitSeconds != 1 {
			p.t.Error("invalid claim identity or wait")
		}
		p.advertised = slices.Clone(claim.SupportedCapabilities)
		response := generated.AgentTaskClaimResponse{Tasks: []generated.Task{}, ServerTime: p.now}
		if p.emptyQueue {
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		if p.helperTask || p.secondProgressResponse != nil || p.expectSuccess {
			response.Tasks = append(response.Tasks, p.task)
			_ = json.NewEncoder(w).Encode(response)
			return
		}
		switch p.claims {
		case 1:
			// Empty queue.
		case 2, 4:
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
			report.TaskID != p.task.ID || report.Attempt == nil || *report.Attempt != 1 {
			p.t.Error("invalid progress binding")
		}
		if p.helperTask {
			if report.ProgressPercent != 0 || report.CurrentStepID == nil || *report.CurrentStepID != "target-1" {
				p.t.Error("expected the first helper checkpoint")
			}
		} else if report.ProgressPercent != 50 {
			p.t.Error("invalid synthetic progress")
		}
		if p.denyProgress {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if p.secondProgressResponse != nil && p.progress == 2 {
			p.secondProgressResponse(w)
			return
		}
		running := p.task
		running.Status = generated.TaskStatusRunning
		running.UpdatedAt = p.now
		_ = json.NewEncoder(w).Encode(running)
	case path + "/result":
		p.results++
		var report generated.TaskResultReport
		if err := json.Unmarshal(body, &report); err != nil || string(report.AgentID) != p.agentID ||
			report.TaskID != p.task.ID || report.Attempt != 1 {
			p.t.Error("invalid result binding")
		}
		p.resultList = append(p.resultList, report)
		if p.expectFailure {
			if report.Result.Outcome != string(domain.TaskOutcomeFailed) || len(report.StepOutcomes) != 1 ||
				report.StepOutcomes[0].Status != generated.StepStatusFailed {
				p.t.Error("expected a failed step after helper refusal")
			}
			_ = json.NewEncoder(w).Encode(p.task)
			return
		}
		if p.expectSuccess {
			if report.Result.Outcome != string(domain.TaskOutcomeSucceeded) {
				p.t.Error("expected successful completion within the lease")
			}
			_ = json.NewEncoder(w).Encode(p.task)
			return
		}
		if p.results == 1 && p.secondProgressResponse == nil {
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

const taskPeerNodeID = "b4444444-4444-4444-8444-444444444444"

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
		NodeID:          taskPeerNodeID,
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
		TaskPolling:         true,
		TaskPollWaitSeconds: 1,
		Now:                 func() time.Time { return peer.now },
	}
}

// The runtime itself must wire the stored signed client into task polling (#169).
// This helper never injects one, so a regression fails every stored-transport test.
func storedTaskOptions(t *testing.T, options Options) Options {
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
		t.Fatal("withStoredTransport did not wire the signed transport into task polling")
	}
	return resolved
}

func openSignedTaskRuntime(t *testing.T, options Options) *Runtime {
	t.Helper()
	ctx := context.Background()
	runtime, err := New(ctx, storedTaskOptions(t, options))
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
	if err := second.taskLoop.RunOnce(ctx); !errors.Is(err, telemetry.ErrPermanent) {
		t.Fatalf("denied poll after restart: %v", err)
	}
	peer.mu.Lock()
	progress, results := peer.progress, peer.results
	peer.mu.Unlock()
	if executor.ran != 1 || progress != 1 || results != 1 {
		t.Fatal("denied poll repeated execution or sent a report")
	}
	if err := second.taskLoop.RunOnce(ctx); err != nil {
		t.Fatalf("restart: %v", err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if executor.ran != 1 || peer.claims != 5 || peer.progress != 1 || peer.results != 2 || len(peer.nonces) != 8 {
		t.Fatalf("executions %d, claims %d, progress %d, results %d, unique requests %d",
			executor.ran, peer.claims, peer.progress, peer.results, len(peer.nonces))
	}
}

func TestStoredTaskTransportPreservesExplicitClient(t *testing.T) {
	t.Parallel()
	peer, options := newTaskPeer(t)
	ctx := context.Background()
	disabled := openSignedTaskRuntime(t, options)
	if disabled.taskLoop == nil || disabled.taskLoop.Enabled() {
		t.Fatal("stored task client without an executor must keep polling disabled")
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

func TestStoredTaskStartupGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("unenrolled", func(t *testing.T) {
		client := &fakeTaskClient{}
		executor := &fakeExecutor{}
		runtime, err := New(ctx, Options{
			DataDir:      t.TempDir(),
			Logger:       slog.New(slog.DiscardHandler),
			TaskClient:   client,
			TaskExecutor: executor,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = runtime.Shutdown(ctx) }()
		if err := runtime.taskLoop.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		if runtime.taskLoop.Enabled() || client.claims != 0 || executor.ran != 0 {
			t.Fatal("unenrolled Agent polled or executed work")
		}
	})
	t.Run("missing identity key", func(t *testing.T) {
		peer, options := newTaskPeer(t)
		key := identity.NewFileStore(options.DataDir)
		if err := os.Rename(key.Path(), key.Path()+".offline"); err != nil {
			t.Fatal(err)
		}
		runtime, err := New(ctx, options)
		if runtime != nil {
			_ = runtime.Shutdown(ctx)
			t.Fatal("enrolled Agent started without its key")
		}
		if !errors.Is(err, identity.ErrKeyMissing) {
			t.Fatalf("expected missing identity key, got %v", err)
		}
		if _, err := key.Load(); !errors.Is(err, identity.ErrKeyMissing) {
			t.Fatal("startup silently replaced the enrolled key")
		}
		peer.requireNoRequests(t)
	})
	t.Run("required helper unavailable", func(t *testing.T) {
		peer, options := newTaskPeer(t)
		options = storedTaskOptions(t, options)
		options.PrivilegedHelper = &PrivilegedHelperOptions{
			SocketPath: filepath.Join(t.TempDir(), "absent.sock"),
			Mode:       PrivilegedHelperModeRequired,
			Timeout:    time.Second,
		}
		runtime, err := New(ctx, options)
		if runtime != nil {
			_ = runtime.Shutdown(ctx)
			t.Fatal("Agent started without the required helper")
		}
		if err == nil || !strings.Contains(err.Error(), "required but unavailable") {
			t.Fatalf("expected required helper handshake failure, got %v", err)
		}
		peer.requireNoRequests(t)
	})
}

func (p *taskPeer) requireNoRequests(t *testing.T) {
	t.Helper()
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.nonces) != 0 {
		t.Fatalf("unexpected signed requests: %d", len(p.nonces))
	}
}

// Verify the local advertisement on the wire. The server must independently
// intersect it with current grants before any production polling is enabled.
func TestStoredTaskCapabilityAdvertisement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	inventory := generated.AgentCapabilityKindInventory
	docker := generated.AgentCapabilityKindDockerLifecycle
	systemd := generated.AgentCapabilityKindSystemdLifecycle
	active := config.Revision{EnabledCapabilities: []generated.AgentCapabilityKind{
		inventory, docker, systemd, generated.AgentCapabilityKindPackageUpgrade,
	}}
	for _, tc := range []struct {
		name   string
		docker bool
		unit   bool
		dropin bool
		want   []generated.AgentCapabilityKind
	}{
		{"observers only", false, false, false, nil},
		{"docker only", true, false, false, []generated.AgentCapabilityKind{inventory, docker}},
		{"incomplete systemd", true, true, false, []generated.AgentCapabilityKind{inventory, docker}},
		{"systemd only", false, true, true, []generated.AgentCapabilityKind{inventory, systemd}},
		{"both", true, true, true, []generated.AgentCapabilityKind{inventory, docker, systemd}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peer, options := newTaskPeer(t)
			options = storedTaskOptions(t, options)
			containers := &adapters.FakeDocker{}
			units := &adapters.FakeSystemd{}
			options.Host = adapters.Host{Docker: containers, Systemd: units}
			options.SystemdScope = adapters.UnitScope{Patterns: []string{"nginx.*"}, Limit: 16}
			if tc.docker {
				options.DockerLifecycle = containers
			}
			if tc.unit {
				options.SystemdLifecycle = units
			}
			if tc.dropin {
				options.SystemdDropin = units
			}
			db, err := state.Open(ctx, options.DataDir)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = db.Close() }()
			loop, _, err := buildTaskLoop(ctx, options, db, func() config.Revision { return active }, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := loop.RunOnce(ctx); err != nil {
				t.Fatal(err)
			}
			if len(containers.LifecycleCalls)+len(units.LifecycleCalls)+len(units.DropinCalls) != 0 {
				t.Fatal("empty queue reached a host adapter")
			}
			if tc.want == nil {
				if loop.Enabled() {
					t.Fatal("read-only adapters enabled polling")
				}
				peer.requireNoRequests(t)
				return
			}
			peer.mu.Lock()
			defer peer.mu.Unlock()
			if peer.claims != 1 || !slices.Equal(peer.advertised, tc.want) {
				t.Fatalf("claims=%d capabilities=%v, want one claim with %v", peer.claims, peer.advertised, tc.want)
			}
		})
	}
}

// Runtime construction precedes initial sync. Each subsequent claim must
// advertise the accepted policy filtered by the same local adapters.
func TestSignedClaimRefreshesCapabilities(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	peer, options := newTaskPeer(t)
	peer.mu.Lock()
	peer.emptyQueue = true
	peer.mu.Unlock()
	docker := &adapters.FakeDocker{}
	options.Host = adapters.Host{Docker: docker}
	options.DockerLifecycle = docker
	runtime := openSignedTaskRuntime(t, options)

	lifecycle := generated.AgentCapabilityKindDockerLifecycle
	unsupported := generated.AgentCapabilityKindSystemdLifecycle
	for i, tc := range []struct {
		revision int64
		enabled  []generated.AgentCapabilityKind
		want     []generated.AgentCapabilityKind
		stale    bool
	}{
		{1, []generated.AgentCapabilityKind{lifecycle, unsupported}, []generated.AgentCapabilityKind{lifecycle}, false},
		{2, []generated.AgentCapabilityKind{unsupported}, nil, false},
		{1, []generated.AgentCapabilityKind{lifecycle}, nil, true},
		{3, []generated.AgentCapabilityKind{lifecycle}, []generated.AgentCapabilityKind{lifecycle}, false},
	} {
		policy := config.DefaultRevision(peer.now)
		policy.Revision = tc.revision
		policy.EnabledCapabilities = tc.enabled
		err := runtime.ApplyRevision(ctx, policy, peer.now)
		if tc.stale {
			if !errors.Is(err, config.ErrStaleRevision) {
				t.Fatalf("expected stale revision refusal, got %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if err := runtime.taskLoop.RunOnce(ctx); err != nil {
			t.Fatal(err)
		}
		peer.mu.Lock()
		claims, advertised := peer.claims, peer.advertised
		peer.mu.Unlock()
		if claims != i+1 || advertised == nil || !slices.Equal(advertised, tc.want) {
			t.Fatalf("claims=%d advertised=%v, want claim %d with %v", claims, advertised, i+1, tc.want)
		}
	}
	if len(docker.LifecycleCalls) != 0 {
		t.Fatal("empty queue reached the host")
	}
}

type checkpointExecutor struct {
	runs    int
	changes int
}

func (e *checkpointExecutor) Execute(ctx context.Context, _ generated.Task, progress ProgressReporter) (generated.TaskResult, []generated.TaskStep) {
	e.runs++
	for _, step := range []string{"first", "second"} {
		progress(50, step, nil)
		if ctx.Err() != nil {
			return generated.TaskResult{Outcome: string(domain.TaskOutcomeCancelled)}, nil
		}
		e.changes++
	}
	return generated.TaskResult{Outcome: string(domain.TaskOutcomeSucceeded)}, nil
}

func TestSignedProgressStopsOnUnknown(t *testing.T) {
	t.Parallel()
	checkSignedProgressStop(t, http.StatusConflict, `{"status":409,"code":"task_unknown_outcome"}`)
}

func TestSignedProgressStopsOnInvalidReply(t *testing.T) {
	t.Parallel()
	t.Run("unrecognized conflict", func(t *testing.T) {
		checkSignedProgressStop(t, http.StatusConflict, `{"status":409,"code":"other_conflict"}`)
	})
	t.Run("payload too large", func(t *testing.T) {
		checkSignedProgressStop(t, http.StatusRequestEntityTooLarge, "")
	})
	t.Run("malformed success", func(t *testing.T) {
		checkSignedProgressStop(t, http.StatusOK, `{"status":`)
	})
}

func checkSignedProgressStop(t *testing.T, status int, body string) {
	t.Helper()
	ctx := context.Background()
	peer, options := newTaskPeer(t)
	peer.mu.Lock()
	peer.secondProgressResponse = func(w http.ResponseWriter) {
		if status >= 400 {
			w.Header().Set("Content-Type", "application/problem+json")
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	peer.mu.Unlock()
	executor := &checkpointExecutor{}
	options.TaskExecutor = executor
	first := openSignedTaskRuntime(t, options)
	if err := first.taskLoop.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := first.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	progress, results := peer.progress, peer.results
	peer.mu.Unlock()
	if executor.runs != 1 || executor.changes != 1 || progress != 2 || results != 0 {
		t.Fatalf("before restart: runs=%d changes=%d progress=%d results=%d", executor.runs, executor.changes, progress, results)
	}

	second := openSignedTaskRuntime(t, options)
	if err := second.taskLoop.RunOnce(ctx); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if executor.runs != 1 || executor.changes != 1 || peer.claims != 2 || peer.progress != 2 ||
		peer.results != 1 || len(peer.nonces) != 5 {
		t.Fatalf("after restart: runs=%d changes=%d claims=%d progress=%d results=%d nonces=%d",
			executor.runs, executor.changes, peer.claims, peer.progress, peer.results, len(peer.nonces))
	}
}

func TestSignedCheckpointConfirmation(t *testing.T) {
	t.Parallel()
	peer, options := newTaskPeer(t)
	peer.mu.Lock()
	peer.expectSuccess = true
	peer.mu.Unlock()
	executor := &checkpointExecutor{}
	options.TaskExecutor = executor
	runtime := openSignedTaskRuntime(t, options)
	if err := runtime.taskLoop.RunOnce(t.Context()); err != nil {
		t.Fatal(err)
	}
	peer.mu.Lock()
	defer peer.mu.Unlock()
	if peer.claims != 1 || peer.progress != 2 || executor.runs != 1 ||
		executor.changes != 2 || peer.results != 1 || len(peer.nonces) != 4 {
		t.Fatalf("claims=%d progress=%d runs=%d changes=%d results=%d nonces=%d",
			peer.claims, peer.progress, executor.runs, executor.changes, peer.results, len(peer.nonces))
	}
}

func TestSignedProgressRetryBudget(t *testing.T) {
	t.Parallel()
	for _, status := range []int{0, http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		for _, expired := range []bool{false, true} {
			name := http.StatusText(status)
			if status == 0 {
				name = "connection closed"
			}
			if expired {
				name += "/at expiry"
			} else {
				name += "/within lease"
			}
			t.Run(name, func(t *testing.T) {
				peer, options := newTaskPeer(t)
				var replied atomic.Bool
				peer.mu.Lock()
				expiry := peer.now.Add(time.Minute)
				peer.task.LeaseExpiresAt = &expiry
				peer.secondProgressResponse = func(w http.ResponseWriter) {
					replied.Store(true)
					if status == 0 {
						panic(http.ErrAbortHandler)
					}
					w.WriteHeader(status)
				}
				peer.mu.Unlock()

				executor := &checkpointExecutor{}
				options.TaskExecutor = executor
				runtime := openSignedTaskRuntime(t, options)
				// Only advance the execution clock. The signature verifier and
				// the stored HTTP transport share their original clock.
				runtime.taskLoop.options.Now = func() time.Time {
					if !replied.Load() {
						return peer.now
					}
					if expired {
						return expiry
					}
					return expiry.Add(-time.Nanosecond)
				}
				if err := runtime.taskLoop.RunOnce(context.Background()); err != nil {
					t.Fatal(err)
				}
				if err := runtime.Shutdown(t.Context()); err != nil {
					t.Fatal(err)
				}
				peer.mu.Lock()
				progress, results := peer.progress, peer.results
				peer.mu.Unlock()
				if !replied.Load() || progress != 2 || executor.runs != 1 || executor.changes != 1 || results != 0 {
					t.Fatalf("before restart: progress=%d runs=%d changes=%d results=%d",
						progress, executor.runs, executor.changes, results)
				}
				// The peer checks that the only submitted result is Unknown.
				reopened := openSignedTaskRuntime(t, options)
				if err := reopened.taskLoop.RunOnce(t.Context()); err != nil {
					t.Fatal(err)
				}
				peer.mu.Lock()
				defer peer.mu.Unlock()
				if peer.claims != 2 || peer.progress != 2 || executor.runs != 1 ||
					executor.changes != 1 || peer.results != 1 || len(peer.nonces) != 5 {
					t.Fatalf("after restart: claims=%d progress=%d runs=%d changes=%d results=%d nonces=%d",
						peer.claims, peer.progress, executor.runs, executor.changes, peer.results, len(peer.nonces))
				}
			})
		}
	}
}
