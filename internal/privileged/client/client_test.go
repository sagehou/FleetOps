package client_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/agent/adapters"
	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/identity"
	helperclient "github.com/sagehou/FleetOps/internal/privileged/client"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
	"github.com/sagehou/FleetOps/internal/resourceid"
)

// newKey generates a test identity key.
func newKey(t *testing.T) identity.KeyPair {
	t.Helper()
	key, err := identity.MLDSA65Provider{}.Generate()
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	return key
}

// newClient builds a client for one socket.
func newClient(t *testing.T, socket string, key identity.KeyPair) *helperclient.Client {
	t.Helper()
	client, err := helperclient.New(helperclient.Config{
		SocketPath: socket,
		AgentID:    "agent-1",
		NodeID:     "node-1",
		Keys:       func() (identity.KeyPair, error) { return key, nil },
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("build the client: %v", err)
	}
	return client
}

// socketDir creates a directory short enough for a Unix socket path.
//
// A Unix socket path is limited to about 108 bytes, and testing.TempDir() under a long CI
// workspace can exceed it, so the tests use a short private directory and remove it.
func socketDir(t *testing.T) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "fh")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	return directory
}

// cannedServer starts a fake helper that answers with the response the handler returns and
// reports the decoded requests it saw.
func cannedServer(t *testing.T, handler func(protocol.Request) (protocol.Response, bool)) (string, <-chan protocol.Request) {
	t.Helper()
	socket := filepath.Join(socketDir(t), "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	requests := make(chan protocol.Request, 8)
	go func() {
		defer func() { _ = listener.Close() }()
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				frame, readErr := protocol.ReadFrame(conn, protocol.MaxRequestBytes)
				if readErr != nil {
					return
				}
				var request protocol.Request
				if decodeErr := json.Unmarshal(frame, &request); decodeErr != nil {
					return
				}
				requests <- request
				response, answer := handler(request)
				if !answer {
					// Simulate a helper that took the request and never answered.
					return
				}
				document, marshalErr := json.Marshal(response)
				if marshalErr != nil {
					return
				}
				_ = protocol.WriteFrame(conn, document, protocol.MaxResponseBytes)
			}(conn)
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return socket, requests
}

// planBinding converts a protocol plan into the adapter-side projection.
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
			FailurePolicy:  step.FailurePolicy,
			ParametersHash: step.ParametersHash,
		})
	}
	return binding
}

// approvalFor builds the approved binding for one unit or container operation.
func approvalFor(operation, kind, id string) adapters.OperationBinding {
	resourceID := resourceid.Unit("node-1", id)
	if kind == "container" {
		resourceID = resourceid.Container("node-1", id)
	}
	hash, err := protocol.ParametersHash(resourceID)
	if err != nil {
		panic(err)
	}
	plan := protocol.Plan{
		TaskType: operation,
		Risk:     "medium",
		Targets: []protocol.PlanScope{
			{Type: "node", ID: "node-1"},
			{Type: "resource", ID: resourceID},
		},
		Steps: []protocol.PlanStep{{
			StepID:         "target-1",
			Operation:      operation,
			FailurePolicy:  "stop_dependents",
			ParametersHash: hash,
		}},
		ImpactDigest:       domain.ImpactSnapshotDigest(domain.ImpactSnapshot{}),
		ImpactGraphVersion: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
		ImpactCapturedAt:   "2026-01-01T00:00:00Z",
	}
	binding, err := plan.BindingDigest()
	if err != nil {
		panic(err)
	}
	plan.PlanBindingDigest = binding
	approved := adapters.OperationBinding{
		TaskID:          "task-1",
		StepID:          "target-1",
		PlanFingerprint: binding,
		ResourceID:      resourceID,
		Plan:            planBinding(plan),
	}
	return addTestConfirmation(approved, operation)
}

var confirmationSequence atomic.Uint64

// addTestConfirmation attaches a valid single-use permit to one approved binding.
func addTestConfirmation(binding adapters.OperationBinding, operation string) adapters.OperationBinding {
	parametersHash, err := protocol.ParametersHash(binding.ResourceID)
	if err != nil {
		panic(err)
	}
	confirmation := &adapters.WriteConfirmation{
		ConfirmationID: "confirmation-" + strconv.FormatUint(confirmationSequence.Add(1), 10),
		Attempt:        1,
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
		panic(err)
	}
	confirmation.BindingDigest = digest
	binding.Confirmation = confirmation
	return binding
}

// bindingFor returns the approved binding for the test unit.
func bindingFor() context.Context {
	return adapters.WithOperationBinding(context.Background(),
		approvalFor("systemd.unit.restart", "unit", "nginx.service"))
}

// TestHelperClientRefusesACallWithoutAnApprovedBinding proves a privileged call cannot be
// anonymous, and that the refusal happens before anything is written to the socket.
func TestHelperClientRefusesACallWithoutAnApprovedBinding(t *testing.T) {
	key := newKey(t)
	client := newClient(t, filepath.Join(socketDir(t), "missing.sock"), key)
	err := client.RestartUnit(context.Background(), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("error = %v, want denied", err)
	}
	if errors.Is(err, helperclient.ErrHelperUnavailable) {
		t.Fatal("the client dialled before checking the binding")
	}
}

// TestHelperClientRefusesAMismatchedApprovedIdentity refuses a ref that its approved identity
// does not describe, so an executor bug never reaches the helper.
func TestHelperClientRefusesAMismatchedApprovedIdentity(t *testing.T) {
	key := newKey(t)
	client := newClient(t, filepath.Join(socketDir(t), "missing.sock"), key)
	err := client.RestartUnit(bindingFor(), adapters.UnitRef{Name: "nginx-other.service"})
	if !errors.Is(err, adapters.ErrDenied) {
		t.Fatalf("error = %v, want denied", err)
	}
}

// TestHelperClientReportsAnUnreachableHelper keeps "not installed" a capability problem.
func TestHelperClientReportsAnUnreachableHelper(t *testing.T) {
	key := newKey(t)
	client := newClient(t, filepath.Join(socketDir(t), "missing.sock"), key)
	err := client.RestartUnit(bindingFor(), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, helperclient.ErrHelperUnavailable) {
		t.Fatalf("error = %v, want the helper-unavailable sentinel", err)
	}
	if !errors.Is(err, adapters.ErrCapabilityUnavailable) {
		t.Fatalf("error = %v, want the capability sentinel", err)
	}
}

// TestHelperClientReportsADroppedAnswerAsUncertain proves a lost answer is never a failure the
// executor could retry.
func TestHelperClientReportsADroppedAnswerAsUncertain(t *testing.T) {
	key := newKey(t)
	socket, requests := cannedServer(t, func(protocol.Request) (protocol.Response, bool) {
		return protocol.Response{}, false
	})
	client := newClient(t, socket, key)
	err := client.RestartUnit(bindingFor(), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, adapters.ErrOperationUncertain) {
		t.Fatalf("error = %v, want uncertain", err)
	}
	select {
	case <-requests:
	case <-time.After(2 * time.Second):
		t.Fatal("the helper never received the request")
	}
}

// TestHelperClientMapsRefusalsOntoAdapterSentinels pins the translation table.
func TestHelperClientMapsRefusalsOntoAdapterSentinels(t *testing.T) {
	cases := []struct {
		name     string
		response protocol.Response
		want     error
	}{
		{"unauthorized caller", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonUnauthorizedCaller}, adapters.ErrPermissionDenied},
		{"bad signature", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonSignatureInvalid}, adapters.ErrPermissionDenied},
		{"operation not allowed", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonOperationNotAllowed}, adapters.ErrDenied},
		{"target protected", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonTargetProtected}, adapters.ErrDenied},
		{"binding mismatch", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonBindingMismatch}, adapters.ErrDenied},
		{"nonce replayed", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonNonceReplayed}, adapters.ErrDenied},
		{"target not found", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonTargetNotFound}, adapters.ErrTargetNotFound},
		{"capability unavailable", protocol.Response{Status: protocol.StatusDenied, ReasonCode: protocol.ReasonCapabilityUnavailable}, adapters.ErrCapabilityUnavailable},
		{"busy", protocol.Response{Status: protocol.StatusFailed, ReasonCode: protocol.ReasonBusy}, adapters.ErrOperationRejected},
		{"execution failed", protocol.Response{Status: protocol.StatusFailed, ReasonCode: protocol.ReasonExecutionFailed}, adapters.ErrOperationRejected},
		{"permission denied", protocol.Response{Status: protocol.StatusFailed, ReasonCode: protocol.ReasonPermissionDenied}, adapters.ErrPermissionDenied},
		{"timeout", protocol.Response{Status: protocol.StatusFailed, ReasonCode: protocol.ReasonTimeout}, adapters.ErrOperationUncertain},
		{"uncertain", protocol.Response{Status: protocol.StatusUncertain, ReasonCode: protocol.ReasonExecutionFailed}, adapters.ErrOperationUncertain},
		{"undeclared status", protocol.Response{Status: "surprise"}, adapters.ErrOperationUncertain},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			key := newKey(t)
			response := testCase.response
			socket, _ := cannedServer(t, func(request protocol.Request) (protocol.Response, bool) {
				response.RequestID = request.RequestID
				return response, true
			})
			client := newClient(t, socket, key)
			err := client.RestartUnit(bindingFor(), adapters.UnitRef{Name: "nginx.service"})
			if !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
		})
	}
}

// TestHelperClientSignsTheBoundRequest proves every privileged call carries the whole binding
// and a signature the pinned key verifies.
func TestHelperClientSignsTheBoundRequest(t *testing.T) {
	key := newKey(t)
	socket, requests := cannedServer(t, func(request protocol.Request) (protocol.Response, bool) {
		return protocol.Response{
			Version:   protocol.Version,
			RequestID: request.RequestID,
			Status:    protocol.StatusOK,
		}, true
	})
	client := newClient(t, socket, key)
	binding := approvalFor("docker.container.restart", "container", "app-1")
	binding.TaskID = "task-9"
	binding.StepID = "target-3"
	binding = addTestConfirmation(binding, "docker.container.restart")
	ctx := adapters.WithOperationBinding(context.Background(), binding)
	if err := client.RestartContainer(ctx, adapters.ContainerRef{ID: "app-1"}); err != nil {
		t.Fatalf("restart: %v", err)
	}
	var captured protocol.Request
	select {
	case captured = <-requests:
	case <-time.After(2 * time.Second):
		t.Fatal("no request was sent")
	}
	if captured.Operation != "docker.container.restart" {
		t.Fatalf("operation = %q", captured.Operation)
	}
	if captured.TaskID != "task-9" || captured.StepID != "target-3" {
		t.Fatalf("binding = %q/%q", captured.TaskID, captured.StepID)
	}
	if captured.PlanFingerprint != binding.PlanFingerprint {
		t.Fatalf("plan fingerprint = %q, want %q", captured.PlanFingerprint, binding.PlanFingerprint)
	}
	if captured.Plan.TaskType != "docker.container.restart" || len(captured.Plan.Steps) == 0 {
		t.Fatalf("the request carries no plan projection: %+v", captured.Plan)
	}
	if recomputed, err := captured.Plan.BindingDigest(); err != nil || recomputed != captured.Plan.PlanBindingDigest {
		t.Fatalf("the plan projection does not fingerprint: %v (%s)", err, recomputed)
	}
	if captured.Target.ID != "app-1" || captured.Target.ResourceID != resourceid.Container("node-1", "app-1") {
		t.Fatalf("target = %+v", captured.Target)
	}
	expectedHash, err := protocol.ParametersHash(captured.Target.ResourceID)
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	if captured.ParametersHash != expectedHash {
		t.Fatalf("parameter digest = %q, want %q", captured.ParametersHash, expectedHash)
	}
	if len(captured.Nonce) < protocol.MinNonceLength {
		t.Fatalf("nonce = %q", captured.Nonce)
	}
	if captured.KeyFingerprint != key.Fingerprint {
		t.Fatalf("key fingerprint = %q", captured.KeyFingerprint)
	}
	if captured.Attempt != binding.Confirmation.Attempt || captured.SubOperation != binding.Confirmation.SubOperation ||
		len(captured.ResourceIDs) != 1 || captured.ResourceIDs[0] != binding.Confirmation.ResourceIDs[0] ||
		captured.ConfirmationID != binding.Confirmation.ConfirmationID ||
		captured.ConfirmationBindingDigest != binding.Confirmation.BindingDigest ||
		captured.ConfirmationExpiresAt == "" {
		t.Fatalf("confirmation binding not carried in the signed request: %+v", captured)
	}
	if err := captured.VerifyConfirmationBinding(); err != nil {
		t.Fatalf("request confirmation binding does not verify: %v", err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(captured.Signature)
	if err != nil {
		t.Fatalf("signature is not base64url: %v", err)
	}
	canonical, err := captured.Canonical()
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if err := identity.VerifyPurpose(key.PublicKey, canonical, signature, protocol.SigningContext); err != nil {
		t.Fatalf("the request signature does not verify: %v", err)
	}
}

// TestHelperClientDescribeCarriesNoPlanBinding proves the handshake is signed but unbound.
func TestHelperClientDescribeCarriesNoPlanBinding(t *testing.T) {
	key := newKey(t)
	socket, requests := cannedServer(t, func(request protocol.Request) (protocol.Response, bool) {
		return protocol.Response{
			Version:         protocol.Version,
			RequestID:       request.RequestID,
			Status:          protocol.StatusOK,
			ProtocolVersion: protocol.Version,
			Capabilities:    []protocol.Capability{{Operation: "docker.container.restart", TargetKind: protocol.TargetKindContainer}},
		}, true
	})
	client := newClient(t, socket, key)
	if _, err := client.Describe(context.Background()); err != nil {
		t.Fatalf("describe: %v", err)
	}
	captured := <-requests
	if captured.Operation != protocol.DescribeOperation {
		t.Fatalf("operation = %q", captured.Operation)
	}
	if captured.TaskID != "" || captured.PlanFingerprint != "" || captured.Target.ID != "" ||
		captured.Attempt != 0 || captured.SubOperation != 0 || len(captured.ResourceIDs) != 0 ||
		captured.ConfirmationID != "" || captured.ConfirmationBindingDigest != "" || captured.ConfirmationExpiresAt != "" {
		t.Fatalf("the handshake carries a plan or confirmation binding: %+v", captured)
	}
	signature, err := base64.RawURLEncoding.DecodeString(captured.Signature)
	if err != nil {
		t.Fatalf("signature: %v", err)
	}
	canonical, err := captured.Canonical()
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if err := identity.VerifyPurpose(key.PublicKey, canonical, signature, protocol.SigningContext); err != nil {
		t.Fatalf("the handshake signature does not verify: %v", err)
	}
}

// TestHelperClientRejectsAnAnswerForAnotherRequest refuses a mismatched correlation id.
func TestHelperClientRejectsAnAnswerForAnotherRequest(t *testing.T) {
	key := newKey(t)
	socket, _ := cannedServer(t, func(protocol.Request) (protocol.Response, bool) {
		return protocol.Response{Version: protocol.Version, RequestID: "another-request", Status: protocol.StatusOK}, true
	})
	client := newClient(t, socket, key)
	err := client.RestartUnit(bindingFor(), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, adapters.ErrOperationUncertain) {
		t.Fatalf("error = %v, want uncertain", err)
	}
}

// TestHelperClientRefusesAMalformedAnswer keeps a broken helper from looking successful.
func TestHelperClientRefusesAMalformedAnswer(t *testing.T) {
	key := newKey(t)
	socket := filepath.Join(socketDir(t), "helper.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = protocol.ReadFrame(conn, protocol.MaxRequestBytes)
		_ = protocol.WriteFrame(conn, []byte("not-json"), protocol.MaxResponseBytes)
	}()
	client := newClient(t, socket, key)
	err = client.RestartUnit(bindingFor(), adapters.UnitRef{Name: "nginx.service"})
	if !errors.Is(err, adapters.ErrOperationUncertain) {
		t.Fatalf("error = %v, want uncertain", err)
	}
}

// TestHelperClientRequiresAValidWriteConfirmation proves a missing, expired or mismatched permit
// is refused before anything is written to the helper socket.
func TestHelperClientRequiresAValidWriteConfirmation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		mutate func(*adapters.OperationBinding)
	}{
		{name: "missing confirmation", mutate: func(binding *adapters.OperationBinding) {
			binding.Confirmation = nil
		}},
		{name: "expired confirmation", mutate: func(binding *adapters.OperationBinding) {
			binding.Confirmation.ExpiresAt = time.Now().UTC().Add(-time.Second)
		}},
		{name: "binding mismatch", mutate: func(binding *adapters.OperationBinding) {
			binding.Confirmation.BindingDigest = "sha256:" + strings.Repeat("0", 64)
		}},
		{name: "resource set mismatch", mutate: func(binding *adapters.OperationBinding) {
			binding.Confirmation.ResourceIDs = []string{"22222222-2222-5222-8222-222222222222"}
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			key := newKey(t)
			client := newClient(t, filepath.Join(socketDir(t), "missing.sock"), key)
			binding := approvalFor("systemd.unit.restart", "unit", "nginx.service")
			testCase.mutate(&binding)
			ctx := adapters.WithOperationBinding(context.Background(), binding)
			err := client.RestartUnit(ctx, adapters.UnitRef{Name: "nginx.service"})
			if !errors.Is(err, adapters.ErrDenied) {
				t.Fatalf("error = %v, want denied", err)
			}
			if errors.Is(err, helperclient.ErrHelperUnavailable) {
				t.Fatal("the client dialled before validating the write confirmation")
			}
		})
	}
}
