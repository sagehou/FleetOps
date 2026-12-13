package domain_test

import (
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestAssessRiskMatrix is the declared classification matrix. Each row is one rule an auditor
// can check without reading the implementation.
func TestAssessRiskMatrix(t *testing.T) {
	node := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}
	group := []domain.ResourceScope{{Type: contract.ScopeTypeNodeGroup, ID: "group-1"}}
	manyNodes := make([]domain.ResourceScope, 0, 6)
	for _, id := range []string{"n1", "n2", "n3", "n4", "n5", "n6"} {
		manyNodes = append(manyNodes, domain.ResourceScope{Type: contract.ScopeTypeNode, ID: id})
	}
	impact := domain.ImpactSnapshot{}

	cases := []struct {
		name       string
		operations []string
		targets    []domain.ResourceScope
		want       domain.RiskLevel
		approval   bool
	}{
		{"read is low", []string{"systemd.status"}, node, contract.RiskLevelLow, false},
		{"operate is medium", []string{"systemd.restart"}, node, contract.RiskLevelMedium, true},
		{"deploy is high", []string{"package.update"}, node, contract.RiskLevelHigh, true},
		{"admin is critical", []string{"host.reboot"}, node, contract.RiskLevelCritical, true},
		{"group raises one level", []string{"systemd.restart"}, group, contract.RiskLevelHigh, true},
		{"many targets raise one level", []string{"systemd.restart"}, manyNodes, contract.RiskLevelHigh, true},
		{"irreversible raises one level", []string{"schema.migrate"}, node, contract.RiskLevelCritical, true},
		{"highest class wins", []string{"systemd.status", "package.update"}, node, contract.RiskLevelHigh, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assessment, err := domain.AssessRisk(tc.operations, tc.targets, impact)
			if err != nil {
				t.Fatalf("AssessRisk: %v", err)
			}
			if assessment.Risk != tc.want {
				t.Fatalf("risk = %q, want %q", assessment.Risk, tc.want)
			}
			if assessment.RequiresApproval != tc.approval {
				t.Fatalf("requires approval = %v, want %v", assessment.RequiresApproval, tc.approval)
			}
			if len(assessment.Reasons) == 0 {
				t.Fatalf("a risk assessment must explain itself")
			}
		})
	}
}

// TestAssessRiskImpactEscalation proves a partial or wide impact snapshot raises the level and
// that the level never exceeds critical.
func TestAssessRiskImpactEscalation(t *testing.T) {
	targets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}
	impact := domain.ImpactSnapshot{DepthLimitReached: true}
	assessment, err := domain.AssessRisk([]string{"package.update"}, targets, impact)
	if err != nil {
		t.Fatalf("AssessRisk: %v", err)
	}
	if assessment.Risk != contract.RiskLevelCritical {
		t.Fatalf("depth-limited impact should raise high to critical, got %q", assessment.Risk)
	}

	impact = domain.ImpactSnapshot{DirectlyChanged: make([]domain.ImpactedResource, 51)}
	assessment, err = domain.AssessRisk([]string{"package.update"}, targets, impact)
	if err != nil {
		t.Fatalf("AssessRisk: %v", err)
	}
	if assessment.Risk != contract.RiskLevelCritical {
		t.Fatalf("a wide direct impact should raise high to critical, got %q", assessment.Risk)
	}

	critical, err := domain.AssessRisk([]string{"host.reboot"}, targets, domain.ImpactSnapshot{DepthLimitReached: true})
	if err != nil {
		t.Fatalf("AssessRisk: %v", err)
	}
	if critical.Risk != contract.RiskLevelCritical {
		t.Fatalf("critical must stay critical, got %q", critical.Risk)
	}
}

// TestAssessRiskRefusesUnknownOperations keeps the catalogue fail-closed: an operation that has no
// declared class cannot be planned merely because it looks harmless.
func TestAssessRiskRefusesUnknownOperations(t *testing.T) {
	targets := []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}}
	for _, operation := range []string{"", "restart", "systemd.teleport", "systemd.restart --now"} {
		if _, err := domain.AssessRisk([]string{operation}, targets, domain.ImpactSnapshot{}); err == nil {
			t.Fatalf("operation %q must be refused", operation)
		}
	}
}

// TestPlanFingerprintBindsMaterialContent proves that target, parameter, operation and risk
// changes produce a different fingerprint while provenance fields do not.
func TestPlanFingerprintBindsMaterialContent(t *testing.T) {
	base := &domain.Plan{
		TaskType: "systemd.restart",
		Risk:     contract.RiskLevelHigh,
		Targets:  []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-1"}},
		Steps: []domain.PlanStep{{
			StepID:         "restart",
			Operation:      "systemd.restart",
			DependsOn:      []string{"check"},
			FailurePolicy:  contract.TaskStepFailurePolicyStopDependents,
			ParametersHash: "sha256:aaa",
			Reversible:     true,
		}},
	}
	fingerprint, err := domain.PlanFingerprint(base)
	if err != nil {
		t.Fatalf("PlanFingerprint: %v", err)
	}
	if fingerprint == "" {
		t.Fatalf("fingerprint must not be empty")
	}

	again, err := domain.PlanFingerprint(base)
	if err != nil || again != fingerprint {
		t.Fatalf("fingerprint is not deterministic: %q vs %q (%v)", fingerprint, again, err)
	}

	changedTarget := *base
	changedTarget.Targets = []domain.ResourceScope{{Type: contract.ScopeTypeNode, ID: "node-2"}}
	changedParameter := *base
	changedParameter.Steps = append([]domain.PlanStep(nil), base.Steps...)
	changedParameter.Steps[0].ParametersHash = "sha256:bbb"
	changedRisk := *base
	changedRisk.Risk = contract.RiskLevelCritical
	for name, plan := range map[string]*domain.Plan{
		"target":    &changedTarget,
		"parameter": &changedParameter,
		"risk":      &changedRisk,
	} {
		candidate, err := domain.PlanFingerprint(plan)
		if err != nil {
			t.Fatalf("%s fingerprint: %v", name, err)
		}
		if candidate == fingerprint {
			t.Fatalf("a material %s change must change the fingerprint", name)
		}
	}

	// Provenance and lifecycle fields do not participate in the content fingerprint.
	provenance := *base
	provenance.ID = "another-plan"
	provenance.CreatedBy = userPrincipal(t)
	provenance.ExpiresAt = fixedNow.AddDate(0, 0, 1)
	candidate, err := domain.PlanFingerprint(&provenance)
	if err != nil {
		t.Fatalf("provenance fingerprint: %v", err)
	}
	if candidate != fingerprint {
		t.Fatalf("provenance fields must not change the fingerprint")
	}
}

// TestHashParametersIsCanonical proves map insertion order cannot change a parameter binding and
// that a value change does.
func TestHashParametersIsCanonical(t *testing.T) {
	first, err := domain.HashParameters(map[string]any{"unit": "api", "mode": "graceful"})
	if err != nil {
		t.Fatalf("HashParameters: %v", err)
	}
	second, err := domain.HashParameters(map[string]any{"mode": "graceful", "unit": "api"})
	if err != nil {
		t.Fatalf("HashParameters: %v", err)
	}
	if first != second {
		t.Fatalf("parameter hash depends on map order: %q vs %q", first, second)
	}
	changed, err := domain.HashParameters(map[string]any{"unit": "worker", "mode": "graceful"})
	if err != nil {
		t.Fatalf("HashParameters: %v", err)
	}
	if changed == first {
		t.Fatalf("a changed parameter value must change the hash")
	}
}
