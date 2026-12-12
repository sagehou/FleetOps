package domain_test

import (
	"errors"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain"
	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// TestHydrateRejectsUndeclaredStates proves every hydrator fails closed on an unknown value.
//
// The persistence layer reads rows back through these functions, so a corrupted or hand-edited row
// has to surface as an error rather than as a legal-looking entity. A hydrator that coerced a bad
// value to the initial state would silently reset a lifecycle, which is far worse than a read error.
func TestHydrateRejectsUndeclaredStates(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		call func() error
	}{
		{
			name: "node group",
			call: func() error {
				_, err := domain.HydrateNodeGroup("id", domain.NodeGroupStatus("not_a_state"), "name")
				return err
			},
		},
		{
			name: "agent identity status",
			call: func() error {
				_, err := domain.HydrateAgentIdentity("id", domain.AgentIdentityStatus("bogus"), "node",
					"fingerprint", contract.AgentKeyAlgorithmMLDsaX65)
				return err
			},
		},
		{
			name: "agent key algorithm",
			call: func() error {
				_, err := domain.HydrateAgentIdentity("id", contract.AgentIdentityStatusActive, "node",
					"fingerprint", domain.AgentKeyAlgorithm("rsa-2048"))
				return err
			},
		},
		{
			name: "enrollment",
			call: func() error {
				_, err := domain.HydrateEnrollment("id", domain.EnrollmentStatus("pending"), "node")
				return err
			},
		},
		{
			name: "plan status",
			call: func() error {
				_, err := domain.HydratePlan("id", domain.PlanStatus("done"), "task.type", contract.RiskLevelLow, "fp")
				return err
			},
		},
		{
			name: "plan risk",
			call: func() error {
				_, err := domain.HydratePlan("id", contract.PlanStatusProposed, "task.type", domain.RiskLevel("catastrophic"), "fp")
				return err
			},
		},
		{
			name: "approval",
			call: func() error {
				_, err := domain.HydrateApproval("id", domain.ApprovalStatus("maybe"), "plan", "fp")
				return err
			},
		},
		{
			name: "export status",
			call: func() error {
				_, err := domain.HydrateExport("id", domain.ExportStatus("archived"), contract.ExportFormatAES256Zip)
				return err
			},
		},
		{
			name: "export format",
			call: func() error {
				_, err := domain.HydrateExport("id", contract.ExportStatusRequested, domain.ExportFormat("plain_zip"))
				return err
			},
		},
		{
			name: "task step",
			call: func() error {
				_, err := domain.HydrateTaskStep("step", domain.TaskStepStatus("aborted"), "operation")
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := test.call(); err == nil {
				t.Fatalf("%s accepted an undeclared value", test.name)
			}
		})
	}
}

// TestHydrateRejectsMissingRequiredValues proves a required column cannot be empty.
func TestHydrateRejectsMissingRequiredValues(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		call func() error
	}{
		{
			name: "node group without id",
			call: func() error {
				_, err := domain.HydrateNodeGroup("", contract.NodeGroupStatusActive, "name")
				return err
			},
		},
		{
			name: "agent identity without fingerprint",
			call: func() error {
				_, err := domain.HydrateAgentIdentity("id", contract.AgentIdentityStatusActive, "node", "",
					contract.AgentKeyAlgorithmMLDsaX65)
				return err
			},
		},
		{
			name: "plan without fingerprint",
			call: func() error {
				_, err := domain.HydratePlan("id", contract.PlanStatusProposed, "task.type", contract.RiskLevelLow, "")
				return err
			},
		},
		{
			name: "approval without plan fingerprint",
			call: func() error {
				_, err := domain.HydrateApproval("id", contract.ApprovalStatusPending, "plan", "")
				return err
			},
		},
		{
			name: "task step without operation",
			call: func() error {
				_, err := domain.HydrateTaskStep("step", contract.StepStatusPending, "")
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if err := test.call(); err == nil {
				t.Fatalf("%s accepted an empty required value", test.name)
			}
		})
	}
}

// TestHydratePreservesDeclaredState proves a valid value round-trips unchanged.
//
// The point of a hydrator is to restore the stored state, not to normalise it: a plan read back as
// `executed` must still be `executed`.
func TestHydratePreservesDeclaredState(t *testing.T) {
	t.Parallel()

	group, err := domain.HydrateNodeGroup("group", contract.NodeGroupStatusArchived, "legacy")
	if err != nil {
		t.Fatalf("hydrate archived group: %v", err)
	}
	if group.Status() != contract.NodeGroupStatusArchived {
		t.Errorf("status = %q, want archived", group.Status())
	}

	plan, err := domain.HydratePlan("plan", contract.PlanStatusExecuted, "package.upgrade",
		contract.RiskLevelCritical, "fingerprint")
	if err != nil {
		t.Fatalf("hydrate executed plan: %v", err)
	}
	if plan.Status() != contract.PlanStatusExecuted {
		t.Errorf("status = %q, want executed", plan.Status())
	}

	export, err := domain.HydrateExport("export", contract.ExportStatusReady, contract.ExportFormatStrictRedactedZip)
	if err != nil {
		t.Fatalf("hydrate ready export: %v", err)
	}
	if export.Status() != contract.ExportStatusReady {
		t.Errorf("status = %q, want ready", export.Status())
	}

	// A hydrated terminal plan still refuses a transition, which is the property that makes late
	// Agent reports safe.
	if err := plan.ApplyTrigger("approved", domain.Timestamp{}); !errors.Is(err, domain.ErrStateTransition) {
		t.Errorf("hydrated terminal plan accepted a transition: %v", err)
	}
}
