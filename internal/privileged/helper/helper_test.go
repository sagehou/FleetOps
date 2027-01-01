package helper_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
	helperclient "github.com/sagehou/FleetOps/internal/privileged/client"
	"github.com/sagehou/FleetOps/internal/privileged/helper"
	privilegednode "github.com/sagehou/FleetOps/internal/privileged/node"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// fakeHost is a settable helper.Host.
type fakeHost struct {
	mu         sync.Mutex
	names      map[string]string
	calls      []string
	executeErr error
	observeErr error
	// block, when non-nil, makes Execute wait for it. It is how a test holds one operation in
	// flight to observe the concurrency bound and the timeout.
	block chan struct{}
	// started receives one value when an execution begins.
	started chan struct{}
	kinds   []protocol.TargetKind
}

// newFakeHost builds a host that knows one container and serves both kinds.
func newFakeHost() *fakeHost {
	return &fakeHost{
		started: make(chan struct{}, 8),
		names: map[string]string{
			"app-1": "app-web",
			"fleet": "fleetops-controlplane",
		},
		kinds: []protocol.TargetKind{protocol.TargetKindContainer, protocol.TargetKindSystemdUnit},
	}
}

// Observe implements helper.Host.
func (h *fakeHost) Observe(_ context.Context, kind protocol.TargetKind, id string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.observeErr != nil {
		return "", h.observeErr
	}
	if kind == protocol.TargetKindSystemdUnit {
		return id, nil
	}
	name, ok := h.names[id]
	if !ok {
		return "", fmt.Errorf("%w: container %s", protocol.ErrTargetNotFound, id)
	}
	return name, nil
}

// Execute implements helper.Host.
func (h *fakeHost) Execute(ctx context.Context, operation protocol.Operation, id string) error {
	h.mu.Lock()
	block := h.block
	started := h.started
	h.mu.Unlock()
	if started != nil {
		select {
		case started <- struct{}{}:
		default:
		}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	h.mu.Lock()
	h.calls = append(h.calls, operation.Name+":"+id)
	err := h.executeErr
	h.mu.Unlock()
	return err
}

// ApplyDropin implements helper.DropinHost.
func (h *fakeHost) ApplyDropin(_ context.Context, unit string, spec protocol.Dropin) (protocol.DropinResult, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, domain.OperationSystemdDropinApply+":"+unit+":"+spec.Name)
	if h.executeErr != nil {
		return protocol.DropinResult{Name: spec.Name, BeforeSHA256: spec.Before, AfterSHA256: spec.Revision}, h.executeErr
	}
	return protocol.DropinResult{
		Name:           spec.Name,
		Path:           unit + ".d/" + spec.Name,
		BeforeSHA256:   spec.Before,
		AfterSHA256:    spec.Revision,
		Backup:         spec.Before != "" && spec.Before != "absent",
		DaemonReloaded: true,
	}, nil
}

// Kinds implements helper.Host.
func (h *fakeHost) Kinds() []protocol.TargetKind { return h.kinds }

// Calls returns the recorded executions.
func (h *fakeHost) Calls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.calls...)
}

// fixture is one running helper plus a client that trusts it.
type fixture struct {
	server  *helper.Server
	client  *helperclient.Client
	key     identity.KeyPair
	audit   *helper.MemoryAudit
	host    *fakeHost
	socket  string
	cleanup func()
}

// newFixture starts a helper on a private socket.
func newFixture(t *testing.T, mutate func(*helper.Config)) *fixture {
	t.Helper()
	directory, err := os.MkdirTemp("", "fh")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	socket := filepath.Join(directory, "helper.sock")
	key, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	host := newFakeHost()
	audit := &helper.MemoryAudit{}
	config := helper.Config{
		SocketPath:        socket,
		AllowedUIDs:       []uint32{uint32(os.Getuid())},
		AgentID:           "agent-1",
		NodeID:            "node-1",
		Keys:              []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits:      []string{"nginx.*"},
		AllowedContainers: []string{"app-*", "fleet-*"},
		Host:              host,
		Audit:             audit,
		RequestTimeout:    2 * time.Second,
		OperationTimeout:  time.Second,
		MaxConcurrent:     4,
		Version:           "test",
	}
	if mutate != nil {
		mutate(&config)
	}
	server, err := helper.New(config)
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
	client, err := helperclient.New(helperclient.Config{
		SocketPath: socket,
		AgentID:    "agent-1",
		NodeID:     "node-1",
		Keys:       func() (identity.KeyPair, error) { return key, nil },
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("build the client: %v", err)
	}
	cleanup := func() {
		cancel()
		_ = server.Close()
		<-done
		_ = os.RemoveAll(directory)
	}
	t.Cleanup(cleanup)
	return &fixture{server: server, client: client, key: key, audit: audit, host: host, socket: socket, cleanup: cleanup}
}

// planBinding converts a protocol plan projection into the adapter-side binding.
func planBinding(plan protocol.Plan) adapters.PlanBinding {
	binding := adapters.PlanBinding{
		TaskType:           plan.TaskType,
		Risk:               plan.Risk,
		Targets:            make([]adapters.PlanScope, 0, len(plan.Targets)),
		Steps:              make([]adapters.PlanStepBinding, 0, len(plan.Steps)),
		ImpactDigest:       plan.ImpactDigest,
		ImpactGraphVersion: plan.ImpactGraphVersion,
		ImpactCapturedAt:   plan.ImpactCapturedAt,
		BindingDigest:      plan.PlanBindingDigest,
	}
	for _, target := range plan.Targets {
		binding.Targets = append(binding.Targets, adapters.PlanScope{Type: target.Type, ID: target.ID})
	}
	for _, step := range plan.Steps {
		binding.Steps = append(binding.Steps, adapters.PlanStepBinding{
			StepID:         step.StepID,
			Operation:      step.Operation,
			DependsOn:      append([]string(nil), step.DependsOn...),
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
		})
	}
	return binding
}

// approval builds the approved binding one catalogued operation needs.
func approval(t *testing.T, operation string, kind protocol.TargetKind, id string) adapters.OperationBinding {
	t.Helper()
	resourceID := resourceid.Unit("node-1", id)
	if kind == protocol.TargetKindContainer {
		resourceID = resourceid.Container("node-1", id)
	}
	plan, fingerprint := planProjection(t, operation, resourceID, "")
	binding := adapters.OperationBinding{
		TaskID:          "task-1",
		StepID:          "target-1",
		PlanFingerprint: fingerprint,
		ResourceID:      resourceID,
		Plan:            planBinding(plan),
	}
	binding.Confirmation = testWriteConfirmation(t, binding, operation, 1)
	return binding
}

// testWriteConfirmation builds a valid permit for one helper test binding.
func testWriteConfirmation(t *testing.T, binding adapters.OperationBinding, operation string, attempt int64) *adapters.WriteConfirmation {
	t.Helper()
	parametersHash, err := protocol.ParametersHash(binding.ResourceID)
	if err != nil {
		t.Fatalf("hash confirmation parameters: %v", err)
	}
	confirmation := &adapters.WriteConfirmation{
		ConfirmationID: "confirmation-" + uniqueNonce(),
		Attempt:        attempt,
		SubOperation:   0,
		ResourceIDs:    []string{binding.ResourceID},
		ExpiresAt:      time.Now().UTC().Add(2 * time.Minute),
		AuditID:        "audit-1",
	}
	digest, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID: binding.TaskID, Attempt: confirmation.Attempt, StepID: binding.StepID,
		SubOperation: confirmation.SubOperation, AgentID: "agent-1", Operation: operation,
		ParametersHash: parametersHash, PlanFingerprint: binding.PlanFingerprint,
		PlanBindingDigest: binding.Plan.BindingDigest, ResourceIDs: confirmation.ResourceIDs,
	})
	if err != nil {
		t.Fatalf("hash confirmation binding: %v", err)
	}
	confirmation.BindingDigest = digest
	return confirmation
}

// unitContext attaches the approved binding for one unit operation on the fixture unit.
func unitContext(t *testing.T, operation string) context.Context {
	t.Helper()
	return adapters.WithOperationBinding(context.Background(),
		approval(t, operation, protocol.TargetKindSystemdUnit, "nginx.service"))
}

// containerContext attaches the approved binding for one container operation.
func containerContext(t *testing.T, operation, containerID string) context.Context {
	t.Helper()
	return adapters.WithOperationBinding(context.Background(),
		approval(t, operation, protocol.TargetKindContainer, containerID))
}

// planProjection builds the approved plan projection for one unit operation.
//
// It mirrors what the task carries: the plan type, its risk, the node and resource scopes, and
// the step identity with its approved parameter hash. The helper derives the rest.
func planProjection(t *testing.T, operation, resourceID, stepHash string) (protocol.Plan, string) {
	t.Helper()
	if stepHash == "" {
		hash, err := protocol.ParametersHash(resourceID)
		if err != nil {
			t.Fatalf("hash parameters: %v", err)
		}
		stepHash = hash
	}
	risk := "medium"
	if operation == domain.OperationSystemdDropinApply {
		risk = "high"
	}
	plan := protocol.Plan{
		TaskType: operation,
		Risk:     risk,
		Targets: []protocol.PlanScope{
			{Type: "node", ID: "node-1"},
			{Type: "resource", ID: resourceID},
		},
		Steps: []protocol.PlanStep{{
			StepID:         "target-1",
			Operation:      operation,
			FailurePolicy:  "stop_dependents",
			ParametersHash: stepHash,
		}},
		ImpactDigest:       emptyImpactDigest(),
		ImpactGraphVersion: "sha256:" + strings.Repeat("e", 64),
		ImpactCapturedAt:   time.Now().UTC().Format(time.RFC3339Nano),
	}
	binding, err := plan.BindingDigest()
	if err != nil {
		t.Fatalf("bind the plan projection: %v", err)
	}
	plan.PlanBindingDigest = binding
	return plan, binding
}

// emptyImpactDigest is the frozen snapshot digest of a plan created without a graph analyzer.
func emptyImpactDigest() string {
	return domain.ImpactSnapshotDigest(domain.ImpactSnapshot{})
}

// request builds and signs one raw protocol request.
func (f *fixture) request(t *testing.T, mutate func(*protocol.Request)) protocol.Request {
	t.Helper()
	unit := "nginx.service"
	now := time.Now().UTC()
	resourceID := resourceid.Unit("node-1", unit)
	parametersHash, err := protocol.ParametersHash(resourceID)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}
	plan, fingerprint := planProjection(t, domain.OperationSystemdRestart, resourceID, parametersHash)
	request := protocol.Request{
		Version:               protocol.Version,
		RequestID:             "request-1",
		AgentID:               "agent-1",
		NodeID:                "node-1",
		TaskID:                "task-1",
		StepID:                "target-1",
		Attempt:               1,
		SubOperation:          0,
		ConfirmationID:        "confirmation-" + uniqueNonce(),
		ConfirmationExpiresAt: now.Add(2 * time.Minute).Format(time.RFC3339Nano),
		Operation:             domain.OperationSystemdRestart,
		Target:                protocol.Target{Kind: protocol.TargetKindSystemdUnit, ID: unit, ResourceID: resourceID},
		Plan:                  plan,
		ParametersHash:        parametersHash,
		PlanFingerprint:       fingerprint,
		IssuedAt:              now.Format(time.RFC3339Nano),
		NotBefore:             now.Format(time.RFC3339Nano),
		ExpiresAt:             now.Add(time.Minute).Format(time.RFC3339Nano),
		Nonce:                 uniqueNonce(),
		KeyFingerprint:        f.key.Fingerprint,
	}
	if mutate != nil {
		mutate(&request)
	}
	if len(request.ResourceIDs) == 0 {
		request.ResourceIDs = []string{request.Target.ResourceID}
	}
	if request.ConfirmationBindingDigest == "" {
		bindingDigest, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
			TaskID: request.TaskID, Attempt: request.Attempt, StepID: request.StepID,
			SubOperation: request.SubOperation, AgentID: request.AgentID, Operation: request.Operation,
			ParametersHash: request.ParametersHash, PlanFingerprint: request.PlanFingerprint,
			PlanBindingDigest: request.Plan.PlanBindingDigest, ResourceIDs: request.ResourceIDs,
		})
		if err != nil {
			t.Fatalf("hash confirmation binding: %v", err)
		}
		request.ConfirmationBindingDigest = bindingDigest
	}
	f.sign(t, &request)
	return request
}

// sign signs one request with the fixture key.
func (f *fixture) sign(t *testing.T, request *protocol.Request) {
	t.Helper()
	canonical, err := request.Canonical()
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	signature, err := f.key.SignPurpose(canonical, protocol.SigningContext)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	request.Signature = base64.RawURLEncoding.EncodeToString(signature)
}

// send writes one request and reads the answer.
func (f *fixture) send(t *testing.T, request protocol.Request) protocol.Response {
	t.Helper()
	conn, err := net.DialTimeout("unix", f.socket, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	document, err := jsonMarshal(request)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := protocol.WriteFrame(conn, document, protocol.MaxRequestBytes); err != nil {
		t.Fatalf("write: %v", err)
	}
	frame, err := protocol.ReadFrame(conn, protocol.MaxResponseBytes)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var response protocol.Response
	if err := jsonUnmarshal(frame, &response); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return response
}

// TestHelperHandshakeDescribesTheCatalogue.
func TestHelperHandshakeDescribesTheCatalogue(t *testing.T) {
	f := newFixture(t, nil)
	response, err := f.client.Describe(context.Background())
	if err != nil {
		t.Fatalf("describe: %v", err)
	}
	if response.Status != protocol.StatusOK {
		t.Fatalf("status = %q, reason = %q", response.Status, response.ReasonCode)
	}
	if response.ProtocolVersion != protocol.Version {
		t.Fatalf("protocol version = %d", response.ProtocolVersion)
	}
	if len(response.Capabilities) != len(protocol.Operations()) {
		t.Fatalf("capabilities = %v, want all %d operations", response.Capabilities, len(protocol.Operations()))
	}
}

// TestHelperExecutesEachCataloguedVerbThroughTheTypedAdapter proves the three verbs reach the
// fixed adapter with the exact target, and that nothing else does.
func TestHelperExecutesEachCataloguedVerbThroughTheTypedAdapter(t *testing.T) {
	f := newFixture(t, nil)
	unitCalls := []struct {
		operation string
		call      func(context.Context, adapters.UnitRef) error
	}{
		{domain.OperationSystemdStart, f.client.StartUnit},
		{domain.OperationSystemdStop, f.client.StopUnit},
		{domain.OperationSystemdRestart, f.client.RestartUnit},
	}
	for _, entry := range unitCalls {
		if err := entry.call(unitContext(t, entry.operation), adapters.UnitRef{Name: "nginx.service"}); err != nil {
			t.Fatalf("unit call %s: %v", entry.operation, err)
		}
	}
	containerCalls := []struct {
		operation string
		call      func(context.Context, adapters.ContainerRef) error
	}{
		{domain.OperationDockerStart, f.client.StartContainer},
		{domain.OperationDockerStop, f.client.StopContainer},
		{domain.OperationDockerRestart, f.client.RestartContainer},
	}
	for _, entry := range containerCalls {
		if err := entry.call(containerContext(t, entry.operation, "app-1"), adapters.ContainerRef{ID: "app-1"}); err != nil {
			t.Fatalf("container call %s: %v", entry.operation, err)
		}
	}
	want := []string{
		domain.OperationSystemdStart + ":nginx.service",
		domain.OperationSystemdStop + ":nginx.service",
		domain.OperationSystemdRestart + ":nginx.service",
		domain.OperationDockerStart + ":app-1",
		domain.OperationDockerStop + ":app-1",
		domain.OperationDockerRestart + ":app-1",
	}
	if got := f.host.Calls(); !equalStrings(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
}

// TestHelperRejectsAnOperationOutsideTheCatalogue refuses a name the helper does not serve.
func TestHelperRejectsAnOperationOutsideTheCatalogue(t *testing.T) {
	f := newFixture(t, nil)
	for _, operation := range []string{"systemd.unit.reload", "docker.container.remove", "package.upgrade", "exec"} {
		request := f.request(t, func(r *protocol.Request) { r.Operation = operation })
		response := f.send(t, request)
		if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonOperationNotAllowed {
			t.Fatalf("%s: status = %q reason = %q", operation, response.Status, response.ReasonCode)
		}
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
}

// TestHelperRejectsAnUnknownFieldBeforeItReachesTheCatalogue proves a smuggled command is a
// decode failure, not something the catalogue has to know about.
func TestHelperRejectsAnUnknownFieldBeforeItReachesTheCatalogue(t *testing.T) {
	f := newFixture(t, nil)
	document, err := jsonMarshal(f.request(t, nil))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var payload map[string]any
	if err := jsonUnmarshal(document, &payload); err != nil {
		t.Fatalf("decode: %v", err)
	}
	payload["command"] = "systemctl restart nginx.service"
	raw, err := jsonMarshal(payload)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	conn, err := net.DialTimeout("unix", f.socket, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	if err := protocol.WriteFrame(conn, raw, protocol.MaxRequestBytes); err != nil {
		t.Fatalf("write: %v", err)
	}
	frame, err := protocol.ReadFrame(conn, protocol.MaxResponseBytes)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var response protocol.Response
	if err := jsonUnmarshal(frame, &response); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonMalformed {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
}

// TestHelperVerifiesThePlanBinding proves the approved binding is a proof, not a format.
//
// The helper rebuilds the canonical plan from the signed projection and recomputes the binding
// digest with the same domain algorithm the Control Plane used, substituting the published impact
// digest for the snapshot body it never receives. A mismatch is a refusal with a stable reason,
// recorded in the journal.
func TestHelperVerifiesThePlanBinding(t *testing.T) {
	f := newFixture(t, nil)
	other := "sha256:" + strings.Repeat("b", 64)
	request := f.request(t, func(r *protocol.Request) { r.Plan.PlanBindingDigest = other })
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonPlanFingerprintMismatch {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
	records := f.audit.Records()
	last := records[len(records)-1]
	if last.ReasonCode != protocol.ReasonPlanFingerprintMismatch || last.TargetName != "" {
		t.Fatalf("audit record = %+v", last)
	}
}

// TestHelperRejectsAPlanProjectionThatDoesNotDescribeTheRequest covers the shape disagreements.
func TestHelperRejectsAPlanProjectionThatDoesNotDescribeTheRequest(t *testing.T) {
	f := newFixture(t, nil)
	cases := map[string]func(*protocol.Request){
		"step hash disagrees": func(r *protocol.Request) {
			r.Plan.Steps[0].ParametersHash = "sha256:" + strings.Repeat("c", 64)
		},
		"target is not in the plan": func(r *protocol.Request) {
			r.Plan.Targets = r.Plan.Targets[:1]
		},
		"step is not in the plan": func(r *protocol.Request) {
			r.Plan.Steps[0].StepID = "target-9"
		},
		"task type disagrees": func(r *protocol.Request) {
			r.Plan.TaskType = domain.OperationSystemdStart
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			request := f.request(t, mutate)
			response := f.send(t, request)
			if response.Status != protocol.StatusDenied {
				t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
			}
			if response.ReasonCode != protocol.ReasonPlanContentMismatch &&
				response.ReasonCode != protocol.ReasonSignatureInvalid {
				// The mutation happens before signing, so a shape refusal is the expected
				// outcome; a signature refusal would mean the document changed after signing.
				t.Fatalf("reason = %q", response.ReasonCode)
			}
		})
	}
}

// TestHelperReloadsThePinnedKeysWithoutRestart proves revocation is effective immediately.
func TestHelperReloadsThePinnedKeysWithoutRestart(t *testing.T) {
	var mu sync.Mutex
	var trusted []helper.TrustedKey
	f := newFixture(t, func(config *helper.Config) {
		config.KeySource = func() ([]helper.TrustedKey, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]helper.TrustedKey(nil), trusted...), nil
		}
	})
	ctx := unitContext(t, domain.OperationSystemdRestart)
	mu.Lock()
	trusted = []helper.TrustedKey{{Fingerprint: f.key.Fingerprint, PublicKey: f.key.PublicKey}}
	mu.Unlock()
	if err := f.client.RestartUnit(ctx, adapters.UnitRef{Name: "nginx.service"}); err != nil {
		t.Fatalf("the pinned call failed: %v", err)
	}
	// Revoke the key. No restart, no new fixture: the next request must be refused.
	mu.Lock()
	trusted = nil
	mu.Unlock()
	revoked := f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart),
		adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(revoked, adapters.ErrDenied) && !errors.Is(revoked, adapters.ErrPermissionDenied) &&
		!errors.Is(revoked, adapters.ErrCapabilityUnavailable) {
		t.Fatalf("a revoked key was accepted: %v", revoked)
	}
	// Rotating to a key the Agent does not hold is also refused: the source is the only trust.
	replacement, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("generate a replacement key: %v", err)
	}
	mu.Lock()
	trusted = []helper.TrustedKey{{Fingerprint: replacement.Fingerprint, PublicKey: replacement.PublicKey}}
	mu.Unlock()
	rotated := f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart),
		adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(rotated, adapters.ErrPermissionDenied) {
		t.Fatalf("a rotated key accepted the old identity: %v", rotated)
	}
	// Restoring the key restores service without a restart.
	mu.Lock()
	trusted = []helper.TrustedKey{{Fingerprint: f.key.Fingerprint, PublicKey: f.key.PublicKey}}
	mu.Unlock()
	if err := f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart),
		adapters.UnitRef{Name: "nginx.service"}); err != nil {
		t.Fatalf("the restored key was refused: %v", err)
	}
	if len(f.host.Calls()) != 2 {
		t.Fatalf("host calls = %v, want the two accepted requests", f.host.Calls())
	}
}

// TestHelperRejectsAnUpgradeOperationOutsideTheCatalogue pins the upgrade boundary.
//
// The #21 lifecycle catalogue has no upgrade verb, and the contract's only upgrade operation
// (`package.upgrade`) is planned with an impact snapshot a task cannot reconstruct, so the
// helper cannot re-fingerprint it. The refusal is a tested property rather than an omission.
func TestHelperRejectsAnUpgradeOperationOutsideTheCatalogue(t *testing.T) {
	f := newFixture(t, nil)
	for _, operation := range []string{
		"package.upgrade",
		"docker.container.upgrade",
		"systemd.unit.upgrade",
		"compose.service.upgrade",
	} {
		request := f.request(t, func(r *protocol.Request) { r.Operation = operation })
		response := f.send(t, request)
		if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonOperationNotAllowed {
			t.Fatalf("%s: status = %q reason = %q", operation, response.Status, response.ReasonCode)
		}
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
	for _, record := range f.audit.Records() {
		if record.Outcome == protocol.StatusOK && record.Operation == "" {
			t.Fatalf("an accepted record has no operation: %+v", record)
		}
	}
}

// TestHelperRejectsAnUnauthorizedCallerAndAuditsIt proves the peer-credential gate.
func TestHelperRejectsAnUnauthorizedCallerAndAuditsIt(t *testing.T) {
	f := newFixture(t, func(config *helper.Config) {
		config.AllowedUIDs = []uint32{uint32(os.Getuid() + 1)}
	})
	err := f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, adapters.ErrPermissionDenied) {
		t.Fatalf("error = %v, want permission denied", err)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
	records := f.audit.Records()
	if len(records) == 0 {
		t.Fatal("no audit record was written for the refusal")
	}
	last := records[len(records)-1]
	if last.ReasonCode != protocol.ReasonUnauthorizedCaller {
		t.Fatalf("audit reason = %q", last.ReasonCode)
	}
	if last.PeerUID != uint32(os.Getuid()) {
		t.Fatalf("audit peer uid = %d, want %d", last.PeerUID, os.Getuid())
	}
}

// TestHelperRejectsABadSignature covers a tampered document and an unpinned key.
func TestHelperRejectsABadSignature(t *testing.T) {
	f := newFixture(t, nil)
	tampered := f.request(t, nil)
	// A field that does not participate in the parameter digest, so the refusal under test is
	// the signature check and not the digest check.
	tampered.TaskID = "task-2"
	response := f.send(t, tampered)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonSignatureInvalid {
		t.Fatalf("tampered: status = %q reason = %q", response.Status, response.ReasonCode)
	}

	unpinned := f.request(t, nil)
	unpinned.KeyFingerprint = "sha256:" + strings.Repeat("9", 64)
	response = f.send(t, unpinned)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonSignatureInvalid {
		t.Fatalf("unpinned: status = %q reason = %q", response.Status, response.ReasonCode)
	}
}

// TestHelperRejectsAnExpiredAuthorization.
func TestHelperRejectsAnExpiredAuthorization(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, func(r *protocol.Request) {
		issued := time.Now().UTC().Add(-10 * time.Minute)
		r.IssuedAt = issued.Format(time.RFC3339Nano)
		r.NotBefore = issued.Format(time.RFC3339Nano)
		r.ExpiresAt = issued.Add(time.Minute).Format(time.RFC3339Nano)
	})
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonAuthorizationExpired {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
}

// TestHelperRejectsAReplayedNonce.
func TestHelperRejectsAReplayedNonce(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, nil)
	if response := f.send(t, request); response.Status != protocol.StatusOK {
		t.Fatalf("first: status = %q reason = %q", response.Status, response.ReasonCode)
	}
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonNonceReplayed {
		t.Fatalf("replay: status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(f.host.Calls()) != 1 {
		t.Fatalf("the host was called %d times", len(f.host.Calls()))
	}
}

// TestHelperRejectsAConcurrentNonceReplay proves the reservation is atomic.
func TestHelperRejectsAConcurrentNonceReplay(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, nil)
	document, err := jsonMarshal(request)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	const callers = 8
	statuses := make(chan string, callers)
	var waitGroup sync.WaitGroup
	for index := 0; index < callers; index++ {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			conn, dialErr := net.DialTimeout("unix", f.socket, 2*time.Second)
			if dialErr != nil {
				statuses <- "dial-error"
				return
			}
			defer func() { _ = conn.Close() }()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if writeErr := protocol.WriteFrame(conn, document, protocol.MaxRequestBytes); writeErr != nil {
				statuses <- "write-error"
				return
			}
			frame, readErr := protocol.ReadFrame(conn, protocol.MaxResponseBytes)
			if readErr != nil {
				statuses <- "read-error"
				return
			}
			var response protocol.Response
			if decodeErr := jsonUnmarshal(frame, &response); decodeErr != nil {
				statuses <- "decode-error"
				return
			}
			statuses <- response.Status + "/" + response.ReasonCode
		}()
	}
	waitGroup.Wait()
	close(statuses)
	accepted := 0
	replayed := 0
	for status := range statuses {
		switch status {
		case protocol.StatusOK + "/":
			accepted++
		case protocol.StatusDenied + "/" + protocol.ReasonNonceReplayed:
			replayed++
		default:
			t.Errorf("unexpected answer %q", status)
		}
	}
	if accepted != 1 || replayed != callers-1 {
		t.Fatalf("accepted = %d, replayed = %d", accepted, replayed)
	}
	if len(f.host.Calls()) != 1 {
		t.Fatalf("the host was called %d times", len(f.host.Calls()))
	}
}

// TestHelperRejectsATargetOutsideTheAllowlist.
func TestHelperRejectsATargetOutsideTheAllowlist(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, func(r *protocol.Request) {
		r.Target.ID = "postgres.service"
		r.Target.ResourceID = resourceid.Unit("node-1", "postgres.service")
		hash, err := protocol.ParametersHash(r.Target.ResourceID)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		r.ParametersHash = hash
		r.Plan, r.PlanFingerprint = planProjection(t, r.Operation, r.Target.ResourceID, hash)
	})
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonTargetNotAllowed {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
}

// TestHelperRejectsAProtectedTarget proves the built-in floor cannot be widened away.
func TestHelperRejectsAProtectedTarget(t *testing.T) {
	f := newFixture(t, func(config *helper.Config) {
		config.AllowedUnits = []string{"fleetops-*", "systemd-*"}
		config.AllowedContainers = []string{"fleetops-*"}
	})
	request := f.request(t, func(r *protocol.Request) {
		r.Target.ID = "fleetops-agent.service"
		r.Target.ResourceID = resourceid.Unit("node-1", "fleetops-agent.service")
		hash, err := protocol.ParametersHash(r.Target.ResourceID)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		r.ParametersHash = hash
		r.Plan, r.PlanFingerprint = planProjection(t, r.Operation, r.Target.ResourceID, hash)
	})
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonTargetProtected {
		t.Fatalf("unit: status = %q reason = %q", response.Status, response.ReasonCode)
	}

	err := f.client.RestartContainer(containerContext(t, domain.OperationDockerRestart, "fleet"),
		adapters.ContainerRef{ID: "fleet"})
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("container error = %v, want denied", err)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
}

// TestHelperDerivesTheResourceIdentityItself refuses an approved identity the target does not
// derive, even when the caller signed the request correctly.
func TestHelperDerivesTheResourceIdentityItself(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, func(r *protocol.Request) {
		r.Target.ResourceID = resourceid.Unit("node-1", "nginx-other.service")
		hash, err := protocol.ParametersHash(r.Target.ResourceID)
		if err != nil {
			t.Fatalf("hash: %v", err)
		}
		r.ParametersHash = hash
		r.Plan, r.PlanFingerprint = planProjection(t, r.Operation, r.Target.ResourceID, hash)
	})
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonBindingMismatch {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called: %v", f.host.Calls())
	}
}

// TestHelperRejectsAParameterDigestThatCoversOtherParameters.
func TestHelperRejectsAParameterDigestThatCoversOtherParameters(t *testing.T) {
	f := newFixture(t, nil)
	bogus := "sha256:" + strings.Repeat("7", 64)
	request := f.request(t, func(r *protocol.Request) {
		r.ParametersHash = bogus
		r.Plan, r.PlanFingerprint = planProjection(t, r.Operation, r.Target.ResourceID, bogus)
	})
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonParameterMismatch {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
}

// TestHelperRejectsAMissingPlanFingerprint.
func TestHelperRejectsAMissingPlanFingerprint(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, func(r *protocol.Request) { r.PlanFingerprint = "" })
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonPlanFingerprintInvalid {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
}

// TestHelperRejectsAnUnsupportedProtocolVersion proves an upgrade fails closed.
func TestHelperRejectsAnUnsupportedProtocolVersion(t *testing.T) {
	f := newFixture(t, nil)
	request := f.request(t, func(r *protocol.Request) { r.Version = protocol.Version + 1 })
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonProtocolVersion {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
}

// TestHelperReportsATimeoutAsUncertain proves a timeout is an unknown outcome, not a clean
// failure the executor could safely retry.
func TestHelperReportsATimeoutAsUncertain(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	f := newFixture(t, func(config *helper.Config) {
		config.OperationTimeout = 50 * time.Millisecond
	})
	f.host.block = block
	started := time.Now()
	err := f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, adapters.ErrOperationUncertain) {
		t.Fatalf("error = %v, want uncertain", err)
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the timeout took %s", elapsed)
	}
}

// TestHelperBoundsAHostFailureDetail proves host output never becomes an unbounded record.
func TestHelperBoundsAHostFailureDetail(t *testing.T) {
	f := newFixture(t, nil)
	f.host.executeErr = errors.New(strings.Repeat("x", 10*protocol.MaxDetailBytes))
	request := f.request(t, nil)
	response := f.send(t, request)
	if response.Status != protocol.StatusFailed || response.ReasonCode != protocol.ReasonExecutionFailed {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(response.Detail) > protocol.MaxDetailBytes {
		t.Fatalf("response detail is %d bytes", len(response.Detail))
	}
	records := f.audit.Records()
	if len(records) == 0 {
		t.Fatal("no audit record")
	}
	if detail := records[len(records)-1].Detail; len(detail) > protocol.MaxDetailBytes {
		t.Fatalf("audit detail is %d bytes", len(detail))
	}
}

// TestHelperAuditsEveryAttempt records the accepted decision before the host call.
func TestHelperAuditsEveryAttempt(t *testing.T) {
	f := newFixture(t, nil)
	if err := f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart), adapters.UnitRef{Name: "nginx.service"}); err != nil {
		t.Fatalf("restart: %v", err)
	}
	denied := f.request(t, func(r *protocol.Request) { r.Operation = "systemd.unit.reload" })
	if response := f.send(t, denied); response.Status != protocol.StatusDenied {
		t.Fatalf("denied: status = %q", response.Status)
	}
	records := f.audit.Records()
	if len(records) < 3 {
		t.Fatalf("records = %d, want an accepted, a result and a refusal", len(records))
	}
	if records[0].Phase != "accepted" || records[0].Outcome != protocol.StatusOK {
		t.Fatalf("first record = %+v", records[0])
	}
	if records[0].TaskID != "task-1" || !strings.HasPrefix(records[0].PlanFingerprint, "sha256:") ||
		records[0].TargetName != "nginx.service" || records[0].ResourceID == "" {
		t.Fatalf("the accepted record lacks the approval binding: %+v", records[0])
	}
	if records[0].PeerUID != uint32(os.Getuid()) || records[0].AgentID != "agent-1" {
		t.Fatalf("the accepted record lacks the caller: %+v", records[0])
	}
	last := records[len(records)-1]
	if last.Outcome != protocol.StatusDenied || last.ReasonCode != protocol.ReasonOperationNotAllowed {
		t.Fatalf("last record = %+v", last)
	}
}

// TestHelperRefusesToExecuteWhenTheAuditCannotBeWritten proves the record comes first.
func TestHelperRefusesToExecuteWhenTheAuditCannotBeWritten(t *testing.T) {
	f := newFixture(t, nil)
	f.audit.SetError(errors.New("disk full"))
	request := f.request(t, nil)
	response := f.send(t, request)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonAuditUnavailable {
		t.Fatalf("status = %q reason = %q", response.Status, response.ReasonCode)
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("the host was called without an audit record: %v", f.host.Calls())
	}
}

// TestHelperBoundsConcurrentOperations proves the bound refuses rather than queueing forever.
func TestHelperBoundsConcurrentOperations(t *testing.T) {
	block := make(chan struct{})
	f := newFixture(t, func(config *helper.Config) {
		config.MaxConcurrent = 1
		config.OperationTimeout = 5 * time.Second
	})
	f.host.block = block
	var release sync.Once
	defer release.Do(func() { close(block) })
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- f.client.RestartUnit(unitContext(t, domain.OperationSystemdRestart), adapters.UnitRef{Name: "nginx.service"})
	}()
	select {
	case <-f.host.started:
	case <-time.After(2 * time.Second):
		t.Fatal("the first operation never reached the host")
	}
	request := f.request(t, func(r *protocol.Request) { r.RequestID = "request-2" })
	response := f.send(t, request)
	release.Do(func() { close(block) })
	if err := <-firstDone; err != nil {
		t.Fatalf("first operation: %v", err)
	}
	if response.Status != protocol.StatusFailed || response.ReasonCode != protocol.ReasonBusy {
		t.Fatalf("second operation: status = %q reason = %q", response.Status, response.ReasonCode)
	}
}

// TestHelperCreatesAPrivateSocketAndReplacesAStaleOne proves the IPC boundary and restart path.
func TestHelperCreatesAPrivateSocketAndReplacesAStaleOne(t *testing.T) {
	f := newFixture(t, nil)
	info, err := os.Stat(f.socket)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != helper.DefaultSocketMode {
		t.Fatalf("socket mode = %#o, want %#o", info.Mode().Perm(), helper.DefaultSocketMode)
	}
	if info.Mode()&os.ModeSocket == 0 {
		t.Fatal("the socket path is not a socket")
	}

	// A second helper on the same path must refuse, and must not steal the live socket.
	second, err := helper.New(helper.Config{
		SocketPath:   f.socket,
		AllowedUIDs:  []uint32{uint32(os.Getuid())},
		AgentID:      "agent-1",
		NodeID:       "node-1",
		Keys:         []helper.TrustedKey{{Fingerprint: f.key.Fingerprint, PublicKey: f.key.PublicKey}},
		AllowedUnits: []string{"nginx.*"},
		Host:         f.host,
		Audit:        f.audit,
	})
	if err != nil {
		t.Fatalf("build the second helper: %v", err)
	}
	if err := second.Listen(); err == nil {
		t.Fatal("a second helper bound a live socket")
	}

	// Stop the first helper: its socket is removed and a restart binds again.
	f.cleanup()
	restarted := newFixtureAt(t, f.socket, f.key, f.host, f.audit)
	if _, err := restarted.client.Describe(context.Background()); err != nil {
		t.Fatalf("the restarted helper is not usable: %v", err)
	}
}

// newFixtureAt starts a helper at an explicit socket path.
func newFixtureAt(t *testing.T, socket string, key identity.KeyPair, host *fakeHost, audit *helper.MemoryAudit) *fixture {
	t.Helper()
	server, err := helper.New(helper.Config{
		SocketPath:        socket,
		AllowedUIDs:       []uint32{uint32(os.Getuid())},
		AgentID:           "agent-1",
		NodeID:            "node-1",
		Keys:              []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits:      []string{"nginx.*"},
		AllowedContainers: []string{"app-*"},
		Host:              host,
		Audit:             audit,
		RequestTimeout:    2 * time.Second,
		OperationTimeout:  time.Second,
	})
	if err != nil {
		t.Fatalf("build the restarted helper: %v", err)
	}
	if err := server.Listen(); err != nil {
		t.Fatalf("listen after restart: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx)
	}()
	client, err := helperclient.New(helperclient.Config{
		SocketPath: socket,
		AgentID:    "agent-1",
		NodeID:     "node-1",
		Keys:       func() (identity.KeyPair, error) { return key, nil },
		Timeout:    3 * time.Second,
	})
	if err != nil {
		t.Fatalf("build the client: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = server.Close()
		<-done
	})
	return &fixture{server: server, client: client, key: key, audit: audit, host: host, socket: socket}
}

// TestHelperRefusesAnUnsafeConfiguration.
func TestHelperRefusesAnUnsafeConfiguration(t *testing.T) {
	key, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	base := helper.Config{
		SocketPath:   "/tmp/helper.sock",
		AllowedUIDs:  []uint32{1000},
		AgentID:      "agent-1",
		NodeID:       "node-1",
		Keys:         []helper.TrustedKey{{Fingerprint: key.Fingerprint, PublicKey: key.PublicKey}},
		AllowedUnits: []string{"nginx.*"},
		Host:         newFakeHost(),
		Audit:        &helper.MemoryAudit{},
	}
	cases := map[string]func(*helper.Config){
		"no caller uid":     func(c *helper.Config) { c.AllowedUIDs = nil },
		"no pinned key":     func(c *helper.Config) { c.Keys = nil },
		"no host":           func(c *helper.Config) { c.Host = nil },
		"no audit":          func(c *helper.Config) { c.Audit = nil },
		"world socket":      func(c *helper.Config) { c.SocketMode = 0o666 },
		"catch-all pattern": func(c *helper.Config) { c.AllowedUnits = []string{"*"} },
		"pattern with dash": func(c *helper.Config) { c.AllowedUnits = []string{"-nginx.*"} },
		"mismatched pin": func(c *helper.Config) {
			c.Keys = []helper.TrustedKey{{Fingerprint: "sha256:00", PublicKey: key.PublicKey}}
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			config := base
			mutate(&config)
			if _, err := helper.New(config); err == nil {
				t.Fatal("the unsafe configuration was accepted")
			}
		})
	}
}

// dropinBinding builds the approved binding and envelope for one drop-in apply.
func dropinBinding(t *testing.T) (adapters.OperationBinding, adapters.DropinSpec) {
	t.Helper()
	const name = "10-fleetops.conf"
	const content = "[Service]\nRestart=always\n"
	resourceID := resourceid.Unit("node-1", "nginx.service")
	sum := sha256.Sum256([]byte(content))
	revision := "sha256:" + hex.EncodeToString(sum[:])
	envelope := &protocol.Dropin{Name: name, Content: content, Revision: revision, Before: "absent"}
	hash, err := protocol.ParametersHashFor(domain.OperationSystemdDropinApply, resourceID, envelope)
	if err != nil {
		t.Fatalf("hash drop-in parameters: %v", err)
	}
	plan, fingerprint := planProjection(t, domain.OperationSystemdDropinApply, resourceID, hash)
	binding := adapters.OperationBinding{
		TaskID: "task-1", StepID: "target-1", PlanFingerprint: fingerprint,
		ResourceID: resourceID, Plan: planBinding(plan),
		Dropin: &adapters.DropinSpec{Name: name, Content: []byte(content), Revision: revision, Before: "absent"},
	}
	confirmation := &adapters.WriteConfirmation{
		ConfirmationID: "confirmation-" + uniqueNonce(), Attempt: 1, SubOperation: 0,
		ResourceIDs: []string{resourceID}, ExpiresAt: time.Now().UTC().Add(2 * time.Minute),
		AuditID: "audit-1",
	}
	digest, digestErr := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID: binding.TaskID, Attempt: 1, StepID: binding.StepID, SubOperation: 0,
		AgentID: "agent-1", Operation: domain.OperationSystemdDropinApply, ParametersHash: hash,
		PlanFingerprint: fingerprint, PlanBindingDigest: binding.Plan.BindingDigest,
		ResourceIDs: confirmation.ResourceIDs,
	})
	if digestErr != nil {
		t.Fatalf("hash drop-in confirmation: %v", digestErr)
	}
	confirmation.BindingDigest = digest
	binding.Confirmation = confirmation
	return binding, *binding.Dropin
}

// TestHelperAppliesAnApprovedDropinThroughTheFixedSurface proves the drop-in content reaches the
// typed host adapter, the response carries both hashes, and the journal records them without the
// content.
func TestHelperAppliesAnApprovedDropinThroughTheFixedSurface(t *testing.T) {
	f := newFixture(t, nil)
	binding, spec := dropinBinding(t)
	result, err := f.client.ApplyDropin(adapters.WithOperationBinding(context.Background(), binding),
		adapters.UnitRef{Name: "nginx.service"}, spec)
	if err != nil {
		t.Fatalf("apply drop-in: %v", err)
	}
	if result.AfterSHA256 != spec.Revision || !result.DaemonReloaded {
		t.Fatalf("result = %+v", result)
	}
	calls := f.host.Calls()
	if len(calls) != 1 || calls[0] != domain.OperationSystemdDropinApply+":nginx.service:10-fleetops.conf" {
		t.Fatalf("host calls = %v", calls)
	}
	records := f.audit.Records()
	if len(records) < 2 {
		t.Fatalf("audit records = %d, want accepted and result", len(records))
	}
	last := records[len(records)-1]
	if last.DropinName != "10-fleetops.conf" || last.AfterSHA256 != spec.Revision || last.BeforeSHA256 != "absent" {
		t.Fatalf("audit record = %+v", last)
	}
}

// TestHelperClientRefusesAPathShapedDropinName proves the client repeats the name rule before a
// request is built, so a path never reaches the privileged process.
func TestHelperClientRefusesAPathShapedDropinName(t *testing.T) {
	f := newFixture(t, nil)
	binding, spec := dropinBinding(t)
	spec.Name = "../evil.conf"
	_, err := f.client.ApplyDropin(adapters.WithOperationBinding(context.Background(), binding),
		adapters.UnitRef{Name: "nginx.service"}, spec)
	if err == nil {
		t.Fatal("a path-shaped name was accepted")
	}
	if len(f.host.Calls()) != 0 {
		t.Fatalf("a refused name reached the host: %v", f.host.Calls())
	}
}

// TestHelperDropinRollbackAndUncertainKeepTheAgentVocabulary proves the full helper path
// preserves the two drop-in outcomes the Agent executor distinguishes. The Host is the real
// privileged node adapter over fake systemd operations, so the test exercises node.classify and
// the helper reason-code mapping, not a fake that returns the final sentinel directly.
func TestHelperDropinRollbackAndUncertainKeepTheAgentVocabulary(t *testing.T) {
	fake := &adapters.FakeSystemd{Units: []adapters.UnitState{{
		Name: "nginx.service", Kind: "service", ActiveState: "active",
	}}}
	host, err := privilegednode.New(privilegednode.Config{Units: fake, Dropins: fake})
	if err != nil {
		t.Fatalf("build the privileged node host: %v", err)
	}
	f := newFixture(t, func(config *helper.Config) { config.Host = host })
	binding, spec := dropinBinding(t)
	ctx := adapters.WithOperationBinding(context.Background(), binding)
	unit := adapters.UnitRef{Name: "nginx.service"}

	fake.DropinErr = adapters.ErrDropinRolledBack
	result, err := f.client.ApplyDropin(ctx, unit, spec)
	if !errors.Is(err, adapters.ErrDropinRolledBack) {
		t.Fatalf("rolled-back apply err = %v, want ErrDropinRolledBack", err)
	}
	if result.Name != spec.Name {
		t.Fatalf("rolled-back result = %+v, want the requested drop-in name", result)
	}
	records := f.audit.Records()
	last := records[len(records)-1]
	if last.Outcome != protocol.StatusFailed || last.ReasonCode != protocol.ReasonDropinRolledBack {
		t.Fatalf("rolled-back audit = %+v, want failed/%s", last, protocol.ReasonDropinRolledBack)
	}

	fake.DropinErr = adapters.ErrDropinUncertain
	secondBinding, _ := dropinBinding(t)
	secondCtx := adapters.WithOperationBinding(context.Background(), secondBinding)
	if _, err := f.client.ApplyDropin(secondCtx, unit, spec); !errors.Is(err, adapters.ErrOperationUncertain) {
		t.Fatalf("uncertain apply err = %v, want ErrOperationUncertain", err)
	}
	records = f.audit.Records()
	last = records[len(records)-1]
	if last.Outcome != protocol.StatusUncertain {
		t.Fatalf("uncertain audit = %+v, want uncertain", last)
	}
}

// TestHelperConsumesEachWriteConfirmationOnce proves a confirmation cannot be reused for a second
// invocation, even with a fresh nonce and signature, and that the refusal reaches the journal.
func TestHelperConsumesEachWriteConfirmationOnce(t *testing.T) {
	f := newFixture(t, nil)
	original := f.request(t, nil)
	if response := f.send(t, original); response.Status != protocol.StatusOK || response.ReasonCode != "" {
		t.Fatalf("first execution: status=%s reason=%s", response.Status, response.ReasonCode)
	}
	replay := original
	replay.RequestID = "request-replay"
	replay.Nonce = uniqueNonce()
	f.sign(t, &replay)
	response := f.send(t, replay)
	if response.Status != protocol.StatusDenied || response.ReasonCode != protocol.ReasonConfirmationReplayed {
		t.Fatalf("confirmation replay: status=%s reason=%s", response.Status, response.ReasonCode)
	}
	if calls := f.host.Calls(); len(calls) != 1 {
		t.Fatalf("host calls = %v, want exactly one", calls)
	}
	records := f.audit.Records()
	if len(records) < 3 {
		t.Fatalf("audit records = %d, want accepted, result and replay denial", len(records))
	}
	last := records[len(records)-1]
	if last.ConfirmationID != original.ConfirmationID ||
		last.ConfirmationBindingDigest != original.ConfirmationBindingDigest ||
		last.ConfirmationExpiresAt != original.ConfirmationExpiresAt ||
		last.Attempt != original.Attempt || last.SubOperation != original.SubOperation ||
		last.ReasonCode != protocol.ReasonConfirmationReplayed {
		t.Fatalf("replay audit record = %+v", last)
	}
	for _, record := range records[:2] {
		if record.ConfirmationID != original.ConfirmationID ||
			record.ConfirmationBindingDigest != original.ConfirmationBindingDigest ||
			record.Attempt != original.Attempt || record.SubOperation != original.SubOperation {
			t.Fatalf("accepted/result audit lost confirmation correlation: %+v", record)
		}
	}
}

func TestHelperRefusesMalformedExpiredAndMismatchedConfirmation(t *testing.T) {
	f := newFixture(t, nil)
	cases := []struct {
		name   string
		mutate func(*protocol.Request)
		reason string
	}{
		{name: "missing confirmation id", mutate: func(r *protocol.Request) { r.ConfirmationID = "" },
			reason: protocol.ReasonConfirmationInvalid},
		{name: "malformed confirmation binding", mutate: func(r *protocol.Request) {
			r.ConfirmationBindingDigest = "not-a-digest"
		}, reason: protocol.ReasonConfirmationInvalid},
		{name: "expired confirmation", mutate: func(r *protocol.Request) {
			now := time.Now().UTC()
			r.IssuedAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
			r.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
			r.ExpiresAt = now.Add(-10 * time.Second).Format(time.RFC3339Nano)
			r.ConfirmationExpiresAt = now.Add(-5 * time.Second).Format(time.RFC3339Nano)
		}, reason: protocol.ReasonConfirmationExpired},
		{name: "confirmation outlived by request", mutate: func(r *protocol.Request) {
			now := time.Now().UTC()
			r.IssuedAt = now.Format(time.RFC3339Nano)
			r.NotBefore = now.Format(time.RFC3339Nano)
			r.ExpiresAt = now.Add(90 * time.Second).Format(time.RFC3339Nano)
			r.ConfirmationExpiresAt = now.Add(60 * time.Second).Format(time.RFC3339Nano)
		}, reason: protocol.ReasonConfirmationInvalid},
		{name: "confirmation binding mismatch", mutate: func(r *protocol.Request) {
			r.ConfirmationBindingDigest = "sha256:" + strings.Repeat("0", 64)
		}, reason: protocol.ReasonConfirmationMismatch},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := f.request(t, testCase.mutate)
			response := f.send(t, request)
			if response.Status != protocol.StatusDenied || response.ReasonCode != testCase.reason {
				t.Fatalf("status=%s reason=%s, want denied/%s", response.Status, response.ReasonCode, testCase.reason)
			}
		})
	}
	if calls := f.host.Calls(); len(calls) != 0 {
		t.Fatalf("malformed confirmation reached the host: %v", calls)
	}
}
