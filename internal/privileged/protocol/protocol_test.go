package protocol_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
	"github.com/sagehou/FleetOps/internal/privileged/protocol"
)

// testResourceID is a stable Resource identity shaped exactly like the collector's.
const testResourceID = "11111111-1111-5111-8111-111111111111"

// testImpactDigest is the content digest of the empty impact snapshot a lifecycle plan is frozen
// with when no analyzer is wired.
var testImpactDigest = domain.ImpactSnapshotDigest(domain.ImpactSnapshot{})

// validRequest builds one well-formed catalogue request.
func validRequest(t *testing.T) protocol.Request {
	t.Helper()
	parametersHash, err := protocol.ParametersHash(testResourceID)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}
	plan, fingerprint := testPlan(t, domain.OperationSystemdRestart, parametersHash)
	now := time.Now().UTC()
	confirmationExpires := now.Add(2 * time.Minute).Format(time.RFC3339Nano)
	bindingDigest, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID: "task-1", Attempt: 1, StepID: "target-1", SubOperation: 0, AgentID: "agent-1",
		Operation: domain.OperationSystemdRestart, ParametersHash: parametersHash,
		PlanFingerprint: fingerprint, PlanBindingDigest: plan.PlanBindingDigest,
		ResourceIDs: []string{testResourceID},
	})
	if err != nil {
		t.Fatalf("hash confirmation binding: %v", err)
	}
	return protocol.Request{
		Version:                   protocol.Version,
		RequestID:                 "request-1",
		AgentID:                   "agent-1",
		NodeID:                    "node-1",
		TaskID:                    "task-1",
		StepID:                    "target-1",
		Attempt:                   1,
		SubOperation:              0,
		ResourceIDs:               []string{testResourceID},
		ConfirmationID:            "confirmation-1",
		ConfirmationBindingDigest: bindingDigest,
		ConfirmationExpiresAt:     confirmationExpires,
		Operation:                 domain.OperationSystemdRestart,
		Target:                    protocol.Target{Kind: protocol.TargetKindSystemdUnit, ID: "nginx.service", ResourceID: testResourceID},
		Plan:                      plan,
		ParametersHash:            parametersHash,
		PlanFingerprint:           fingerprint,
		IssuedAt:                  now.Format(time.RFC3339Nano),
		NotBefore:                 now.Format(time.RFC3339Nano),
		ExpiresAt:                 now.Add(time.Minute).Format(time.RFC3339Nano),
		Nonce:                     strings.Repeat("b", 32),
		KeyFingerprint:            "sha256:" + strings.Repeat("c", 64),
		Signature:                 "c2ln",
	}
}

// testPlan builds the plan projection one catalogue request carries.
func testPlan(t *testing.T, operation, parametersHash string) (protocol.Plan, string) {
	t.Helper()
	risk := "medium"
	if operation == domain.OperationSystemdDropinApply {
		risk = "high"
	}
	plan := protocol.Plan{
		TaskType: operation,
		Risk:     risk,
		Targets: []protocol.PlanScope{
			{Type: "node", ID: "node-1"},
			{Type: "resource", ID: testResourceID},
		},
		Steps: []protocol.PlanStep{{
			StepID:         "target-1",
			Operation:      operation,
			FailurePolicy:  "stop_dependents",
			ParametersHash: parametersHash,
		}},
		ImpactDigest:       testImpactDigest,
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

// TestHelperCatalogueIsTheSingleObjectSliceOfThePlanCatalogue pins the helper's closure.
//
// The helper may accept only operations the Control Plane can plan and the Agent can map onto
// a concrete object. A name outside the #21 catalogue, a Compose service verb (which fans out
// into container calls in the Agent) and any package operation must be absent.
func TestHelperCatalogueIsTheSingleObjectSliceOfThePlanCatalogue(t *testing.T) {
	want := map[string]protocol.TargetKind{
		domain.OperationDockerStart:         protocol.TargetKindContainer,
		domain.OperationDockerStop:          protocol.TargetKindContainer,
		domain.OperationDockerRestart:       protocol.TargetKindContainer,
		domain.OperationSystemdStart:        protocol.TargetKindSystemdUnit,
		domain.OperationSystemdStop:         protocol.TargetKindSystemdUnit,
		domain.OperationSystemdRestart:      protocol.TargetKindSystemdUnit,
		domain.OperationSystemdEnable:       protocol.TargetKindSystemdUnit,
		domain.OperationSystemdDisable:      protocol.TargetKindSystemdUnit,
		domain.OperationSystemdMask:         protocol.TargetKindSystemdUnit,
		domain.OperationSystemdUnmask:       protocol.TargetKindSystemdUnit,
		domain.OperationSystemdDaemonReload: protocol.TargetKindSystemdUnit,
		domain.OperationSystemdDropinApply:  protocol.TargetKindSystemdUnit,
	}
	got := map[string]protocol.TargetKind{}
	for _, operation := range protocol.Operations() {
		if _, duplicate := got[operation.Name]; duplicate {
			t.Fatalf("operation %q is declared twice", operation.Name)
		}
		if _, known := domain.ControlledOperationFor(operation.Name); !known {
			t.Errorf("operation %q is not in the #21 catalogue", operation.Name)
		}
		got[operation.Name] = operation.Kind
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("catalogue = %v, want %v", got, want)
	}
	for _, name := range []string{
		domain.OperationComposeRestart,
		"systemd.unit.reload",
		"docker.container.remove",
		"package.upgrade",
		protocol.DescribeOperation,
	} {
		if _, ok := protocol.OperationFor(name); ok && name != protocol.DescribeOperation {
			t.Errorf("operation %q must not be executable through the helper", name)
		}
	}
}

// TestHelperRequestHasNoCommandSurface proves the wire type cannot express a command.
//
// This is the structural half of "no arbitrary shell, argv, path or environment": the field
// set is fixed, so a caller has nowhere to put one, and the strict decoder refuses the rest.
func TestHelperRequestHasNoCommandSurface(t *testing.T) {
	forbidden := []string{"command", "argv", "args", "path", "env", "environment", "shell", "script", "user", "uid"}
	typ := reflect.TypeOf(protocol.Request{})
	for index := 0; index < typ.NumField(); index++ {
		field := typ.Field(index)
		if field.Tag.Get("json") == "-" {
			continue
		}
		name := strings.ToLower(field.Name)
		for _, banned := range forbidden {
			if name == banned || strings.Contains(name, banned) {
				t.Errorf("protocol.Request field %q exposes a command-shaped surface", field.Name)
			}
		}
	}
	target := reflect.TypeOf(protocol.Target{})
	if target.NumField() != 3 {
		t.Errorf("protocol.Target has %d fields; the typed target is deliberately three", target.NumField())
	}
}

// TestHelperRequestValidationRejectsAnUnauthorizedDocument walks the bindings one by one.
func TestHelperRequestValidationRejectsAnUnauthorizedDocument(t *testing.T) {
	now := time.Now().UTC()
	base := validRequest(t)
	otherResource := "22222222-2222-5222-8222-222222222222"
	otherHash, err := protocol.ParametersHash(otherResource)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*protocol.Request)
		want   error
		reason string
	}{
		{"unknown operation", func(r *protocol.Request) {
			r.Operation = "docker.container.remove"
		}, protocol.ErrOperationNotAllowed, protocol.ReasonOperationNotAllowed},
		{"wrong version", func(r *protocol.Request) { r.Version = protocol.Version + 1 },
			protocol.ErrUnsupportedVersion, protocol.ReasonProtocolVersion},
		{"legacy version 4 is refused", func(r *protocol.Request) { r.Version = 4 },
			protocol.ErrUnsupportedVersion, protocol.ReasonProtocolVersion},
		{"empty task id", func(r *protocol.Request) { r.TaskID = "" }, nil, protocol.ReasonMalformed},
		{"short nonce", func(r *protocol.Request) { r.Nonce = "short" }, nil, protocol.ReasonMalformed},
		{"malformed plan fingerprint", func(r *protocol.Request) { r.PlanFingerprint = "plan-1" },
			protocol.ErrPlanFingerprintInvalid, protocol.ReasonPlanFingerprintInvalid},
		{"parameter digest over a different target", func(r *protocol.Request) {
			r.ParametersHash = otherHash
			// Keep the plan-consistent shape so the refusal under test is the digest rule, not
			// the plan projection check that runs first.
			plan, fingerprint := testPlan(t, r.Operation, otherHash)
			r.Plan, r.PlanFingerprint = plan, fingerprint
		}, protocol.ErrParameterMismatch, protocol.ReasonParameterMismatch},
		{"unit name with a shell metacharacter", func(r *protocol.Request) {
			r.Target.ID = "nginx.service;reboot"
		}, protocol.ErrTargetInvalid, protocol.ReasonTargetInvalid},
		{"unit name with a traversal", func(r *protocol.Request) {
			r.Target.ID = "../../etc/shadow.service"
		}, protocol.ErrTargetInvalid, protocol.ReasonTargetInvalid},
		{"container id with a path", func(r *protocol.Request) {
			r.Operation = domain.OperationDockerRestart
			r.Target = protocol.Target{Kind: protocol.TargetKindContainer, ID: "../../etc", ResourceID: testResourceID}
		}, protocol.ErrTargetInvalid, protocol.ReasonTargetInvalid},
		{"resource id is not a stable identity", func(r *protocol.Request) {
			r.Target.ResourceID = "nginx"
		}, protocol.ErrTargetInvalid, protocol.ReasonTargetInvalid},
		{"expired window", func(r *protocol.Request) {
			issued := now.Add(-10 * time.Minute)
			r.IssuedAt = issued.Format(time.RFC3339Nano)
			r.NotBefore = issued.Format(time.RFC3339Nano)
			r.ExpiresAt = issued.Add(time.Minute).Format(time.RFC3339Nano)
		}, protocol.ErrAuthorizationExpired, protocol.ReasonAuthorizationExpired},
		{"window longer than the ceiling", func(r *protocol.Request) {
			r.ExpiresAt = now.Add(protocol.MaxValidity + time.Minute).Format(time.RFC3339Nano)
		}, nil, protocol.ReasonMalformed},
		{"missing confirmation id", func(r *protocol.Request) { r.ConfirmationID = "" },
			protocol.ErrConfirmationInvalid, protocol.ReasonConfirmationInvalid},
		{"missing resource ids", func(r *protocol.Request) { r.ResourceIDs = nil },
			protocol.ErrConfirmationInvalid, protocol.ReasonConfirmationInvalid},
		{"zero attempt", func(r *protocol.Request) { r.Attempt = 0 },
			protocol.ErrConfirmationInvalid, protocol.ReasonConfirmationInvalid},
		{"expired confirmation", func(r *protocol.Request) {
			r.IssuedAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
			r.NotBefore = now.Add(-time.Minute).Format(time.RFC3339Nano)
			r.ExpiresAt = now.Add(-10 * time.Second).Format(time.RFC3339Nano)
			r.ConfirmationExpiresAt = now.Add(-5 * time.Second).Format(time.RFC3339Nano)
		}, protocol.ErrConfirmationExpired, protocol.ReasonConfirmationExpired},
		{"request outlives confirmation", func(r *protocol.Request) {
			r.ConfirmationExpiresAt = now.Add(30 * time.Second).Format(time.RFC3339Nano)
		}, protocol.ErrConfirmationInvalid, protocol.ReasonConfirmationInvalid},
		{"confirmation resource set does not match target", func(r *protocol.Request) {
			r.ResourceIDs = []string{"22222222-2222-5222-8222-222222222222"}
		}, protocol.ErrConfirmationMismatch, protocol.ReasonConfirmationMismatch},
		{"missing signature", func(r *protocol.Request) { r.Signature = "" }, nil, protocol.ReasonMalformed},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := base
			testCase.mutate(&request)
			err := request.Validate(now)
			if err == nil {
				t.Fatalf("the request was accepted")
			}
			if testCase.want != nil && !errors.Is(err, testCase.want) {
				t.Fatalf("error = %v, want %v", err, testCase.want)
			}
			reason := protocol.ReasonFor(err)
			if reason == protocol.ReasonInternalError {
				// The server reports an unmapped validation failure as a malformed request.
				reason = protocol.ReasonMalformed
			}
			if reason != testCase.reason {
				t.Fatalf("reason = %q, want %q (error %v)", reason, testCase.reason, err)
			}
		})
	}
}

// TestHelperRequestCanonicalBytesCoverEveryField proves the signature is not decorative.
func TestHelperRequestCanonicalBytesCoverEveryField(t *testing.T) {
	base := validRequest(t)
	baseCanonical, err := base.Canonical()
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	mutations := []func(*protocol.Request){
		func(r *protocol.Request) { r.RequestID = "request-2" },
		func(r *protocol.Request) { r.AgentID = "agent-2" },
		func(r *protocol.Request) { r.NodeID = "node-2" },
		func(r *protocol.Request) { r.TaskID = "task-2" },
		func(r *protocol.Request) { r.StepID = "target-2" },
		func(r *protocol.Request) { r.Attempt = 2 },
		func(r *protocol.Request) { r.SubOperation = 1 },
		func(r *protocol.Request) { r.ResourceIDs = []string{"22222222-2222-5222-8222-222222222222"} },
		func(r *protocol.Request) { r.ConfirmationID = "confirmation-2" },
		func(r *protocol.Request) { r.ConfirmationBindingDigest = "sha256:" + strings.Repeat("9", 64) },
		func(r *protocol.Request) { r.ConfirmationExpiresAt = "2026-01-01T00:02:00Z" },
		func(r *protocol.Request) { r.Operation = domain.OperationSystemdStart },
		func(r *protocol.Request) { r.Target.Kind = protocol.TargetKindContainer },
		func(r *protocol.Request) { r.Target.ID = "other.service" },
		func(r *protocol.Request) { r.Target.ResourceID = "22222222-2222-5222-8222-222222222222" },
		func(r *protocol.Request) { r.ParametersHash = "sha256:" + strings.Repeat("d", 64) },
		func(r *protocol.Request) { r.PlanFingerprint = "sha256:" + strings.Repeat("e", 64) },
		func(r *protocol.Request) { r.IssuedAt = "2026-01-01T00:00:00Z" },
		func(r *protocol.Request) { r.NotBefore = "2026-01-01T00:00:00Z" },
		func(r *protocol.Request) { r.ExpiresAt = "2026-01-01T00:01:00Z" },
		func(r *protocol.Request) { r.Nonce = strings.Repeat("f", 32) },
		func(r *protocol.Request) { r.KeyFingerprint = "sha256:" + strings.Repeat("0", 64) },
	}
	for index, mutate := range mutations {
		request := base
		mutate(&request)
		canonical, err := request.Canonical()
		if err != nil {
			t.Fatalf("mutation %d: canonical: %v", index, err)
		}
		if bytes.Equal(canonical, baseCanonical) {
			t.Errorf("mutation %d does not change the signed bytes", index)
		}
	}
	// The signature is carried beside the document, never inside it.
	signed := base
	signed.Signature = "b3RoZXI"
	canonical, err := signed.Canonical()
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if !bytes.Equal(canonical, baseCanonical) {
		t.Fatal("the signature leaked into the signed bytes")
	}
}

// TestHelperPlanFingerprintMatchesThePlanService pins the recomputation to the plan service.
//
// The helper rebuilds the canonical plan with the same domain functions the Control Plane used:
// the declared parameter names, the classifier's reversibility, the risk assessment over the
// explicit empty impact snapshot, and the plan type, targets and steps. If this test ever fails,
// the helper would refuse a legitimate operation (or accept a tampered one), so the derivation is
// pinned against the real domain.PlanFingerprint rather than against itself.
func TestHelperPlanFingerprintMatchesThePlanService(t *testing.T) {
	hash, err := protocol.ParametersHash(testResourceID)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}
	targets := []domain.ResourceScope{
		{Type: contract.ScopeTypeNode, ID: "node-1"},
		{Type: contract.ScopeTypeResource, ID: testResourceID},
	}
	impact := domain.ImpactSnapshot{
		DirectlyChanged:      []domain.ImpactedResource{},
		IndirectlyAffected:   []domain.ImpactedResource{},
		BlockedRelationships: []domain.ResourceRelationship{},
	}
	assessment, err := domain.AssessRisk([]string{domain.OperationSystemdRestart}, targets, impact)
	if err != nil {
		t.Fatalf("assess risk: %v", err)
	}
	plan := &domain.Plan{
		TaskType:         domain.OperationSystemdRestart,
		Risk:             assessment.Risk,
		RequiresApproval: assessment.RequiresApproval,
		DryRunOnly:       false,
		Targets:          targets,
		Steps: []domain.PlanStep{{
			StepID:         "target-1",
			Operation:      domain.OperationSystemdRestart,
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: hash,
			ParameterNames: []string{domain.OperationParameterResourceID},
			Reversible:     true,
		}},
		Impact: impact,
	}
	want, err := domain.PlanBindingDigest(plan)
	if err != nil {
		t.Fatalf("bind the reference plan: %v", err)
	}
	got, err := (protocol.Plan{
		TaskType: domain.OperationSystemdRestart,
		Risk:     string(assessment.Risk),
		Targets: []protocol.PlanScope{
			{Type: string(contract.ScopeTypeNode), ID: "node-1"},
			{Type: string(contract.ScopeTypeResource), ID: testResourceID},
		},
		Steps: []protocol.PlanStep{{
			StepID:         "target-1",
			Operation:      domain.OperationSystemdRestart,
			FailurePolicy:  string(contract.TaskStepFailurePolicyStopDependents),
			ParametersHash: hash,
		}},
		ImpactDigest: domain.ImpactSnapshotDigest(impact),
	}).BindingDigest()
	if err != nil {
		t.Fatalf("recompute: %v", err)
	}
	if got != want {
		t.Fatalf("recomputed %s, the plan service binds %s", got, want)
	}
	// The approved fingerprint and the published binding cover the same plan through different
	// pre-images: the snapshot body for the approval, its digest for the executor.
	fingerprint, err := domain.PlanFingerprint(plan)
	if err != nil {
		t.Fatalf("fingerprint the reference plan: %v", err)
	}
	if fingerprint == want {
		t.Fatal("the binding digest equals the plan fingerprint; the snapshot body is not covered")
	}
	if assessment.RequiresApproval != true || assessment.Risk != contract.RiskLevelMedium {
		t.Fatalf("the reference assessment is %+v; the test fixture assumes the medium floor",
			assessment)
	}
}

// TestHelperPlanProjectionRefusesMissingFields is the fail-closed rule for plan content.
//
// A plan document with a hole must be refused, never completed from a default: a default would
// let the recomputed fingerprint cover content the Control Plane never fingerprinted, which is the
// lenient branch the identity of this proof depends on not having.
func TestHelperPlanProjectionRefusesMissingFields(t *testing.T) {
	hash, err := protocol.ParametersHash(testResourceID)
	if err != nil {
		t.Fatalf("hash parameters: %v", err)
	}
	cases := map[string]func(*protocol.Plan){
		"no risk":                func(p *protocol.Plan) { p.Risk = "" },
		"no impact digest":       func(p *protocol.Plan) { p.ImpactDigest = "" },
		"empty target scope":     func(p *protocol.Plan) { p.Targets[1].ID = "" },
		"empty step id":          func(p *protocol.Plan) { p.Steps[0].StepID = "" },
		"empty parameter hash":   func(p *protocol.Plan) { p.Steps[0].ParametersHash = "" },
		"empty failure policy":   func(p *protocol.Plan) { p.Steps[0].FailurePolicy = "" },
		"no targets":             func(p *protocol.Plan) { p.Targets = nil },
		"no steps":               func(p *protocol.Plan) { p.Steps = nil },
		"no task type":           func(p *protocol.Plan) { p.TaskType = "" },
		"undeclared task type":   func(p *protocol.Plan) { p.TaskType = "systemd.unit.reload" },
		"operation not declared": func(p *protocol.Plan) { p.Steps[0].Operation = "systemd.unit.reload" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			plan, _ := testPlan(t, domain.OperationSystemdRestart, hash)
			mutate(&plan)
			if _, err := plan.BindingDigest(); err == nil {
				t.Fatal("a plan with a missing field was bound")
			}
		})
	}

	// The claim must also disagree with the risk the content classifies as. A missing risk is
	// refused above; a wrong one is refused here rather than silently overwritten.
	plan, _ := testPlan(t, domain.OperationSystemdRestart, hash)
	plan.Risk = string(contract.RiskLevelLow)
	if _, err := plan.BindingDigest(); err == nil {
		t.Fatal("a plan claiming a risk below what its content justifies was accepted")
	}

	// The binding digest the task published is required by the request shape, so a plan document
	// without it never reaches the recomputation.
	request := validRequest(t)
	request.Plan.PlanBindingDigest = ""
	if err := request.Validate(time.Now().UTC()); err == nil {
		t.Fatal("a request without a plan binding digest was accepted")
	}
}

// TestHelperFramingBoundsTheRequestAndResponse.
func TestHelperFramingBoundsTheRequestAndResponse(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 128)
	var buffer bytes.Buffer
	if err := protocol.WriteFrame(&buffer, payload, protocol.MaxRequestBytes); err != nil {
		t.Fatalf("write frame: %v", err)
	}
	decoded, err := protocol.ReadFrame(&buffer, protocol.MaxRequestBytes)
	if err != nil {
		t.Fatalf("read frame: %v", err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatal("the frame round trip changed the payload")
	}
	if _, err := protocol.ReadFrame(&buffer, protocol.MaxRequestBytes); err == nil {
		t.Fatal("a second frame read from an empty buffer must fail")
	}

	// A declared length above the bound is refused before any allocation.
	oversized := []byte{0, 0, 0xff, 0xff}
	if _, err := protocol.ReadFrame(bytes.NewReader(oversized), 1024); !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("oversized frame error = %v", err)
	}
	if err := protocol.WriteFrame(io.Discard, bytes.Repeat([]byte("y"), 2048), 1024); !errors.Is(err, protocol.ErrFrameTooLarge) {
		t.Fatalf("oversized write error = %v", err)
	}
}

// TestHelperDecodeRejectsUnknownFields proves an undeclared field is an error, not ignored.
//
// It is the property that keeps "the request type cannot express a command" true even if a
// caller crafts the JSON by hand.
func TestHelperDecodeRejectsUnknownFields(t *testing.T) {
	document, err := json.Marshal(validRequest(t))
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var withCommand map[string]any
	if err := json.Unmarshal(document, &withCommand); err != nil {
		t.Fatalf("decode: %v", err)
	}
	withCommand["command"] = "systemctl restart nginx.service"
	raw, err := json.Marshal(withCommand)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	var request protocol.Request
	if err := protocol.DecodeStrict(raw, &request); err == nil {
		t.Fatal("a request carrying a command field must not decode")
	}
	if err := protocol.DecodeStrict(document, &request); err != nil {
		t.Fatalf("a well-formed request must decode: %v", err)
	}
}

// dropinRequest builds one valid drop-in envelope request.
func dropinRequest(t *testing.T) protocol.Request {
	t.Helper()
	content := "[Service]\nRestart=always\n"
	sum := sha256.Sum256([]byte(content))
	envelope := &protocol.Dropin{
		Name:     "10-fleetops.conf",
		Content:  content,
		Revision: "sha256:" + hex.EncodeToString(sum[:]),
		Before:   "unknown",
	}
	hash, err := protocol.ParametersHashFor(domain.OperationSystemdDropinApply, testResourceID, envelope)
	if err != nil {
		t.Fatalf("hash drop-in parameters: %v", err)
	}
	plan, fingerprint := testPlan(t, domain.OperationSystemdDropinApply, hash)
	now := time.Now().UTC()
	bindingDigest, err := domain.TaskStepConfirmationBindingDigest(domain.TaskStepConfirmationBinding{
		TaskID: "task-1", Attempt: 1, StepID: "target-1", SubOperation: 0, AgentID: "agent-1",
		Operation: domain.OperationSystemdDropinApply, ParametersHash: hash,
		PlanFingerprint: fingerprint, PlanBindingDigest: plan.PlanBindingDigest,
		ResourceIDs: []string{testResourceID},
	})
	if err != nil {
		t.Fatalf("hash drop-in confirmation binding: %v", err)
	}
	return protocol.Request{
		Version: protocol.Version, RequestID: "request-dropin", AgentID: "agent-1",
		NodeID: "node-1", TaskID: "task-1", StepID: "target-1",
		Attempt: 1, SubOperation: 0, ResourceIDs: []string{testResourceID},
		ConfirmationID: "confirmation-dropin", ConfirmationBindingDigest: bindingDigest,
		ConfirmationExpiresAt: now.Add(2 * time.Minute).Format(time.RFC3339Nano),
		Operation:             domain.OperationSystemdDropinApply,
		Target:                protocol.Target{Kind: protocol.TargetKindSystemdUnit, ID: "nginx.service", ResourceID: testResourceID},
		Dropin:                envelope, Plan: plan, ParametersHash: hash, PlanFingerprint: fingerprint,
		IssuedAt: now.Format(time.RFC3339Nano), NotBefore: now.Format(time.RFC3339Nano),
		ExpiresAt: now.Add(time.Minute).Format(time.RFC3339Nano), Nonce: strings.Repeat("b", 32),
		KeyFingerprint: "sha256:" + strings.Repeat("c", 64), Signature: "c2ln",
	}
}

// TestDropinEnvelopeIsClosedAndPathFree proves the helper cannot receive a path and refuses a
// name, digest or operation shape outside the declared drop-in envelope.
func TestDropinEnvelopeIsClosedAndPathFree(t *testing.T) {
	now := time.Now().UTC()
	valid := dropinRequest(t)
	if err := valid.Validate(now); err != nil {
		t.Fatalf("the valid drop-in request was refused: %v", err)
	}
	typ := reflect.TypeOf(protocol.Dropin{})
	for index := 0; index < typ.NumField(); index++ {
		if strings.Contains(strings.ToLower(typ.Field(index).Name), "path") {
			t.Fatalf("the drop-in envelope exposes a path field: %s", typ.Field(index).Name)
		}
	}
	cases := []struct {
		name   string
		mutate func(*protocol.Request)
	}{
		{"missing envelope", func(r *protocol.Request) { r.Dropin = nil }},
		{"traversal name", func(r *protocol.Request) { r.Dropin.Name = "../evil.conf" }},
		{"subdirectory name", func(r *protocol.Request) { r.Dropin.Name = "sub/evil.conf" }},
		{"absolute name", func(r *protocol.Request) { r.Dropin.Name = "/etc/evil.conf" }},
		{"non-conf name", func(r *protocol.Request) { r.Dropin.Name = "evil.txt" }},
		{"content digest mismatch", func(r *protocol.Request) { r.Dropin.Revision = "sha256:" + strings.Repeat("a", 64) }},
		{"envelope on a lifecycle verb", func(r *protocol.Request) {
			r.Operation = domain.OperationSystemdRestart
			r.Plan.TaskType = domain.OperationSystemdRestart
			r.Plan.Steps[0].Operation = domain.OperationSystemdRestart
			r.ParametersHash, _ = protocol.ParametersHash(testResourceID)
			r.Plan.Steps[0].ParametersHash = r.ParametersHash
		}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			request := valid
			envelope := *valid.Dropin
			request.Dropin = &envelope
			testCase.mutate(&request)
			if err := request.Validate(now); err == nil {
				t.Fatal("the request was accepted")
			}
		})
	}
}

// TestHelperRequestConfirmationBindingRecomputation proves the helper recomputes the canonical
// permit binding and refuses a digest bound to different content.
func TestHelperRequestConfirmationBindingRecomputation(t *testing.T) {
	request := validRequest(t)
	if err := request.VerifyConfirmationBinding(); err != nil {
		t.Fatalf("valid confirmation binding: %v", err)
	}
	request.TaskID = "task-2"
	if err := request.VerifyConfirmationBinding(); !errors.Is(err, protocol.ErrConfirmationMismatch) {
		t.Fatalf("changed task error = %v, want ErrConfirmationMismatch", err)
	}
}
