package domain_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestControlledOperationCatalogueIsClosed proves the catalogue is the only way to obtain a
// lifecycle operation, and that a shorter but well-formed name is not silently adopted.
func TestControlledOperationCatalogueIsClosed(t *testing.T) {
	t.Parallel()

	for _, operation := range domain.ControlledOperations() {
		resolved, ok := domain.ControlledOperationFor(operation.Name)
		if !ok || resolved.Name != operation.Name {
			t.Errorf("%s did not resolve to itself", operation.Name)
		}
		if !domain.IsControlledOperation(operation.Name) {
			t.Errorf("%s is not reported as controlled", operation.Name)
		}
	}
	if _, ok := domain.ControlledOperationFor("docker.exec"); ok {
		t.Error("docker.exec must not be in the catalogue")
	}
	if _, ok := domain.ControlledOperationFor("systemd.restart"); ok {
		t.Error("the short systemd.restart name must not be a controlled operation")
	}
}

// TestControlledOperationTargetKinds pins each operation to one resource kind.
func TestControlledOperationTargetKinds(t *testing.T) {
	t.Parallel()

	cases := []struct {
		operation string
		kind      domain.ResourceKind
		valid     bool
	}{
		{domain.OperationDockerRestart, contract.ResourceKindContainer, true},
		{domain.OperationComposeRestart, contract.ResourceKindComposeService, true},
		{domain.OperationSystemdRestart, contract.ResourceKindSystemdUnit, true},
		{domain.OperationDockerRestart, contract.ResourceKindSystemdUnit, false},
		{"docker.exec", contract.ResourceKindContainer, false},
	}
	for _, testCase := range cases {
		err := domain.ValidateControlledOperationTarget(testCase.operation, testCase.kind)
		if testCase.valid && err != nil {
			t.Errorf("%s on %s: unexpected refusal %v", testCase.operation, testCase.kind, err)
		}
		if !testCase.valid && err == nil {
			t.Errorf("%s on %s: expected a refusal", testCase.operation, testCase.kind)
		}
	}
}

// TestProtectedTargetDenylistIsAFloor covers the names a lifecycle operation must never touch.
func TestProtectedTargetDenylistIsAFloor(t *testing.T) {
	t.Parallel()

	protectedUnits := []string{"ssh.service", "docker.service", "fleetops-agent.service", "systemd-journald.service"}
	for _, unit := range protectedUnits {
		if !domain.IsProtectedSystemdUnit(unit) {
			t.Errorf("%s must be protected", unit)
		}
	}
	if domain.IsProtectedSystemdUnit("nginx.service") {
		t.Error("nginx.service is not system-critical and must be allowed")
	}
	if !domain.IsProtectedContainerName("fleetops-controlplane") || !domain.IsProtectedContainerName("kube-apiserver") {
		t.Error("FleetOps and orchestration containers must be protected")
	}
	if domain.IsProtectedContainerName("web") {
		t.Error("an ordinary application container must be allowed")
	}
}

// TestControlledPlanShape pins the one-operation, one-node, one-resource-per-step chain that the
// Agent executor relies on to map approved targets to steps without a second parameter channel.
func TestControlledPlanShape(t *testing.T) {
	t.Parallel()

	node := domain.ResourceScope{Type: contract.ScopeTypeNode, ID: "node-1"}
	resource := domain.ResourceScope{Type: contract.ScopeTypeResource, ID: "resource-1"}
	step := domain.PlanStep{
		StepID:         "target-1",
		Operation:      domain.OperationDockerRestart,
		FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
		ParametersHash: "sha256:params",
		ParameterNames: []string{domain.OperationParameterResourceID},
	}
	if err := domain.ValidateControlledPlanShape(domain.OperationDockerRestart,
		[]domain.ResourceScope{node, resource}, []domain.PlanStep{step}); err != nil {
		t.Fatalf("valid shape refused: %v", err)
	}
	cases := []struct {
		name     string
		taskType string
		targets  []domain.ResourceScope
		steps    []domain.PlanStep
	}{
		{"no node target", domain.OperationDockerRestart, []domain.ResourceScope{resource}, []domain.PlanStep{step}},
		{"no resource target", domain.OperationDockerRestart, []domain.ResourceScope{node}, []domain.PlanStep{step}},
		{"missing resource binding", domain.OperationDockerRestart, []domain.ResourceScope{node, resource},
			[]domain.PlanStep{{StepID: "target-1", Operation: domain.OperationDockerRestart, FailurePolicy: contract.TaskStepFailurePolicyStopDependents, ParametersHash: "sha256:params"}}},
		{"mismatched operation", domain.OperationDockerRestart, []domain.ResourceScope{node, resource},
			[]domain.PlanStep{{StepID: "target-1", Operation: domain.OperationSystemdRestart, FailurePolicy: contract.TaskStepFailurePolicyStopDependents, ParametersHash: "sha256:params", ParameterNames: []string{domain.OperationParameterResourceID}}}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := domain.ValidateControlledPlanShape(testCase.taskType, testCase.targets, testCase.steps); err == nil {
				t.Fatal("the shape must be refused")
			}
		})
	}
}

// TestValidateOperationParameters covers the catalogue's value schema: names, type, bounds and
// unknown fields. The plan service calls this before hashing, so a bad value cannot be approved.
func TestValidateOperationParameters(t *testing.T) {
	t.Parallel()

	valid := map[string]any{domain.OperationParameterResourceID: "22222222-2222-4222-8222-222222222222"}
	if err := domain.ValidateOperationParameters(domain.OperationDockerRestart, valid); err != nil {
		t.Fatalf("valid parameters refused: %v", err)
	}
	cases := []struct {
		name       string
		parameters map[string]any
	}{
		{"missing required", map[string]any{}},
		{"wrong type", map[string]any{domain.OperationParameterResourceID: 42}},
		{"empty value", map[string]any{domain.OperationParameterResourceID: ""}},
		{"oversized value", map[string]any{domain.OperationParameterResourceID: string(make([]byte, 129))}},
		{"undeclared parameter", map[string]any{domain.OperationParameterResourceID: "resource-1", "command": "rm -rf /"}},
		{"unsafe character", map[string]any{domain.OperationParameterResourceID: "resource 1"}},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			if err := domain.ValidateOperationParameters(domain.OperationDockerRestart, testCase.parameters); err == nil {
				t.Fatal("the parameters must be refused")
			}
		})
	}
}
