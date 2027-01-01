package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/agent/state"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// helperHost is the helper's typed host surface for the wiring tests.
type helperHost struct {
	mu    sync.Mutex
	calls []string
}

// Observe implements helper.Host.
func (h *helperHost) Observe(_ context.Context, kind protocol.TargetKind, id string) (string, error) {
	if kind == protocol.TargetKindSystemdUnit {
		return id, nil
	}
	return id, nil
}

// Execute implements helper.Host.
func (h *helperHost) Execute(_ context.Context, operation protocol.Operation, id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, operation.Name+":"+id)
	return nil
}

// Kinds implements helper.Host.
func (h *helperHost) Kinds() []protocol.TargetKind {
	return []protocol.TargetKind{protocol.TargetKindContainer, protocol.TargetKindSystemdUnit}
}

// Calls returns the recorded executions.
func (h *helperHost) Calls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.calls...)
}

// startWiringHelper starts a helper that trusts the Agent key in dataDir.
func startWiringHelper(t *testing.T, dataDir string) (*helperHost, string) {
	t.Helper()
	return startBoundHelper(t, dataDir, "agent-1", "node-1", &helper.MemoryAudit{})
}

func startBoundHelper(t *testing.T, dataDir, agentID, nodeID string, audit helper.AuditSink) (*helperHost, string) {
	t.Helper()
	key, _, err := identity.NewFileStore(dataDir).LoadOrCreate()
	if err != nil {
		t.Fatalf("create the agent key: %v", err)
	}
	directory, err := os.MkdirTemp("", "fh")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	socket := filepath.Join(directory, "helper.sock")
	host := &helperHost{}
	server, err := helper.New(helper.Config{
		SocketPath:        socket,
		AllowedUIDs:       []uint32{uint32(os.Getuid())},
		AgentID:           agentID,
		NodeID:            nodeID,
		Keys:              []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits:      []string{"nginx.*"},
		AllowedContainers: []string{"app-*"},
		Host:              host,
		Audit:             audit,
		RequestTimeout:    2 * time.Second,
		OperationTimeout:  time.Second,
	})
	if err != nil {
		t.Fatalf("build the helper: %v", err)
	}
	if err := server.Listen(); err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		_ = server.Close()
		<-done
		_ = os.RemoveAll(directory)
	})
	return host, socket
}

// wiringOptions builds the options one wiring decision needs.
func wiringOptions(t *testing.T, socket, mode string) Options {
	t.Helper()
	dataDir := t.TempDir()
	return Options{
		DataDir: dataDir,
		Logger:  slog.New(slog.DiscardHandler),
		PrivilegedHelper: &PrivilegedHelperOptions{
			SocketPath: socket,
			Mode:       mode,
			Timeout:    2 * time.Second,
		},
		DockerLifecycle:  &adapters.FakeDocker{},
		SystemdLifecycle: &adapters.FakeSystemd{},
	}
}

// TestAgentRequiresThePrivilegedHelperWhenConfiguredRequired proves a required helper is a
// start-up error, not a silent fallback.
func TestAgentRequiresThePrivilegedHelperWhenConfiguredRequired(t *testing.T) {
	options := wiringOptions(t, filepath.Join(t.TempDir(), "missing.sock"), PrivilegedHelperModeRequired)
	// A required helper forbids the Agent's own lifecycle adapters, whether or not the helper is
	// reachable: the contradiction is in the configuration, not in the availability.
	_, _, _, _, err := resolveLifecycleAdapters(context.Background(), options,
		state.AgentIdentity{AgentIdentityID: "agent-1", NodeID: "node-1"})
	if err == nil {
		t.Fatal("a missing required helper was accepted")
	}
}

// TestAgentRefusesRequiredModeWithLocalAdapters proves the rule lives in the constructor.
//
// cmd/fleetops-agent used to be the only place that refused "required + local adapters". An
// embedding caller through agent.Options could therefore configure a required helper and still
// execute with its own adapters — a silent downgrade. The constructor now refuses it, and this
// test calls the same entry point an embedding caller would.
func TestAgentRefusesRequiredModeWithLocalAdapters(t *testing.T) {
	dataDir := t.TempDir()
	_, socket := startWiringHelper(t, dataDir)
	options := Options{
		DataDir:          dataDir,
		Logger:           slog.New(slog.DiscardHandler),
		Host:             adapters.Host{Docker: &adapters.FakeDocker{}, Systemd: &adapters.FakeSystemd{}},
		DockerLifecycle:  &adapters.FakeDocker{},
		SystemdLifecycle: &adapters.FakeSystemd{},
		PrivilegedHelper: &PrivilegedHelperOptions{
			SocketPath: socket,
			Mode:       PrivilegedHelperModeRequired,
			Timeout:    2 * time.Second,
		},
	}
	_, _, _, status, err := resolveLifecycleAdapters(context.Background(), options,
		state.AgentIdentity{AgentIdentityID: "agent-1", NodeID: "node-1"})
	if err == nil {
		t.Fatal("required mode with local lifecycle adapters was accepted")
	}
	if status.Configured != true || status.Mode != PrivilegedHelperModeRequired {
		t.Fatalf("status = %+v", status)
	}
}

// TestAgentKeepsItsOwnAdaptersWhenTheHelperIsUnavailableAndPreferred proves the configured
// fallback keeps the Agent's own (unprivileged) adapters.
func TestAgentKeepsItsOwnAdaptersWhenTheHelperIsUnavailableAndPreferred(t *testing.T) {
	options := wiringOptions(t, filepath.Join(t.TempDir(), "missing.sock"), PrivilegedHelperModePreferred)
	docker, unit, dropin, status, err := resolveLifecycleAdapters(context.Background(), options,
		state.AgentIdentity{AgentIdentityID: "agent-1", NodeID: "node-1"})
	if err != nil {
		t.Fatalf("preferred mode failed: %v", err)
	}
	if docker != options.DockerLifecycle || unit != options.SystemdLifecycle || dropin != options.SystemdDropin {
		t.Fatal("preferred mode did not keep the agent's own adapters")
	}
	if !status.Configured || !status.Fallback || status.Connected || status.Error == "" {
		t.Fatalf("status = %+v", status)
	}
}

// TestAgentUsesTheHelperAdaptersWhenItAnswers proves the helper replaces the mutation path and
// receives the approved binding.
func TestAgentUsesTheHelperAdaptersWhenItAnswers(t *testing.T) {
	dataDir := t.TempDir()
	host, socket := startWiringHelper(t, dataDir)
	options := Options{
		DataDir: dataDir,
		Logger:  slog.New(slog.DiscardHandler),
		// The Agent still observes; only the mutation path is delegated.
		Host: adapters.Host{Docker: &adapters.FakeDocker{}, Systemd: &adapters.FakeSystemd{}},
		PrivilegedHelper: &PrivilegedHelperOptions{
			SocketPath: socket,
			Mode:       PrivilegedHelperModeRequired,
			Timeout:    2 * time.Second,
		},
	}
	docker, unit, dropin, status, err := resolveLifecycleAdapters(context.Background(), options,
		state.AgentIdentity{AgentIdentityID: "agent-1", NodeID: "node-1"})
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if docker == nil || unit == nil {
		t.Fatalf("adapters = %v/%v", docker, unit)
	}
	_ = dropin
	if !status.Connected || status.Fallback || status.HelperVersion == "" || len(status.Operations) == 0 {
		t.Fatalf("status = %+v", status)
	}
	resourceID := resourceid.Unit("node-1", "nginx.service")
	parametersHash, err := protocol.ParametersHash(resourceID)
	if err != nil {
		t.Fatalf("hash the approved parameters: %v", err)
	}
	plan := protocol.Plan{
		TaskType: domain.OperationSystemdRestart,
		Risk:     "medium",
		Targets: []protocol.PlanScope{
			{Type: "node", ID: "node-1"},
			{Type: "resource", ID: resourceID},
		},
		Steps: []protocol.PlanStep{{
			StepID:         "target-1",
			Operation:      domain.OperationSystemdRestart,
			FailurePolicy:  "stop_dependents",
			ParametersHash: parametersHash,
		}},
		ImpactDigest: domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}),
	}
	bindingDigest, err := plan.BindingDigest()
	if err != nil {
		t.Fatalf("bind the plan: %v", err)
	}
	plan.PlanBindingDigest = bindingDigest
	confirmation := &adapters.WriteConfirmation{
		ConfirmationID: "confirmation-1", Attempt: 1, SubOperation: 0,
		ResourceIDs: []string{resourceID}, ExpiresAt: time.Now().UTC().Add(time.Minute),
		AuditID: "audit-confirm-1",
	}
	confirmationBinding, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID: "task-1", Attempt: 1, StepID: "target-1", SubOperation: 0, AgentID: "agent-1",
		Operation: domain.OperationSystemdRestart, ParametersHash: parametersHash,
		PlanFingerprint: bindingDigest, PlanBindingDigest: bindingDigest,
		ResourceIDs: []string{resourceID},
	})
	if err != nil {
		t.Fatalf("hash confirmation binding: %v", err)
	}
	confirmation.BindingDigest = confirmationBinding
	ctx := adapters.WithOperationBinding(context.Background(), adapters.OperationBinding{
		TaskID:          "task-1",
		StepID:          "target-1",
		PlanFingerprint: bindingDigest,
		ResourceID:      resourceID,
		Plan: adapters.PlanBinding{
			TaskType:      plan.TaskType,
			Risk:          plan.Risk,
			ImpactDigest:  plan.ImpactDigest,
			BindingDigest: bindingDigest,
			Targets:       []adapters.PlanScope{{Type: "node", ID: "node-1"}, {Type: "resource", ID: resourceID}},
			Steps: []adapters.PlanStepBinding{{
				StepID:         "target-1",
				Operation:      domain.OperationSystemdRestart,
				FailurePolicy:  "stop_dependents",
				ParametersHash: parametersHash,
			}},
		},
		Confirmation: confirmation,
	})
	if err := unit.RestartUnit(ctx, adapters.UnitRef{Name: "nginx.service"}); err != nil {
		t.Fatalf("restart through the helper: %v", err)
	}
	calls := host.Calls()
	if len(calls) != 1 || calls[0] != domain.OperationSystemdRestart+":nginx.service" {
		t.Fatalf("helper calls = %v", calls)
	}
}

// TestAgentNewRefusesRequiredModeWithLocalAdapters proves the Options path cannot bypass the rule.
//
// cmd/fleetops-agent used to be the only place that refused this combination, so an embedding
// caller through agent.Options could configure a required helper and still execute with its own
// adapters. The constructor now refuses it before any state is opened.
func TestAgentNewRefusesRequiredModeWithLocalAdapters(t *testing.T) {
	_, err := New(context.Background(), Options{
		DataDir:          t.TempDir(),
		Logger:           slog.New(slog.DiscardHandler),
		DockerLifecycle:  &adapters.FakeDocker{},
		SystemdLifecycle: &adapters.FakeSystemd{},
		PrivilegedHelper: &PrivilegedHelperOptions{
			SocketPath: filepath.Join(t.TempDir(), "helper.sock"),
			Mode:       PrivilegedHelperModeRequired,
		},
	})
	if err == nil {
		t.Fatal("the constructor accepted required mode with local lifecycle adapters")
	}
}

// TestAgentExposesTheHelperStatus proves the start-up decision is readable, not only logged.
func TestAgentExposesTheHelperStatus(t *testing.T) {
	runtime, err := New(context.Background(), Options{
		DataDir: t.TempDir(),
		Logger:  slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("build the runtime: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })
	status := runtime.PrivilegedHelperStatus()
	if status.Configured || status.Connected || status.Fallback || status.Mode != "" {
		t.Fatalf("an agent without a helper reports %+v", status)
	}
	if status.State != HelperStateNotConfigured || status.Error == "" {
		t.Fatalf("an agent without a helper must say so, got %+v", status)
	}
}

// TestAgentReportsAConfiguredHelperBeforeItIsReady proves "not connected" is never ambiguous.
//
// A helper can be configured while the Agent has no task transport or is not enrolled yet. The
// status must then say that a helper exists and why the handshake has not run, instead of looking
// identical to an Agent that was never configured with one.
func TestAgentReportsAConfiguredHelperBeforeItIsReady(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "helper.sock")
	runtime, err := New(context.Background(), Options{
		DataDir: t.TempDir(),
		Logger:  slog.New(slog.DiscardHandler),
		PrivilegedHelper: &PrivilegedHelperOptions{
			SocketPath: socket,
			Mode:       PrivilegedHelperModeRequired,
		},
	})
	if err != nil {
		t.Fatalf("build the runtime: %v", err)
	}
	t.Cleanup(func() { _ = runtime.Shutdown(context.Background()) })
	status := runtime.PrivilegedHelperStatus()
	if !status.Configured || status.Connected || status.State != HelperStateNotReady {
		t.Fatalf("status = %+v", status)
	}
	if status.Socket != socket || status.Mode != PrivilegedHelperModeRequired || status.Error == "" {
		t.Fatalf("status = %+v", status)
	}
}

// TestAgentHelperWiringRejectsAnUnknownMode keeps a typo from silently disabling the helper.
func TestAgentHelperWiringRejectsAnUnknownMode(t *testing.T) {
	options := &PrivilegedHelperOptions{SocketPath: "/tmp/x.sock", Mode: "sometimes"}
	if err := options.Validate(); err == nil {
		t.Fatal("an unknown mode was accepted")
	}
	if err := (&PrivilegedHelperOptions{Mode: PrivilegedHelperModeRequired}).Validate(); err == nil {
		t.Fatal("an empty socket path was accepted")
	}
}
