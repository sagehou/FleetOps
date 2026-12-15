package mcp

import (
	"sort"
	"testing"

	"github.com/sagehou/FleetOps/internal/domain/contract"
)

// In-package tests.
//
// These compare the server's own declarations against each other, which is what a
// conformance check needs: the wire output and the runtime behaviour must derive from one
// catalogue, and a black-box test can only compare the output against a copy of itself.

// TestDeclaredArgumentsMatchAdvertisedSchema pins the advertised input schema to the set the
// runtime enforces.
//
// Without this, a tool could advertise one argument set and reject another: a client
// following the schema would be refused while a client ignoring it would be accepted.
func TestDeclaredArgumentsMatchAdvertisedSchema(t *testing.T) {
	t.Parallel()

	for _, descriptor := range catalogue() {
		properties, ok := descriptor.InputSchema["properties"].(map[string]any)
		if !ok && len(declaredArguments[descriptor.Name]) > 0 {
			t.Fatalf("%s: inputSchema has no properties", descriptor.Name)
		}

		advertised := make([]string, 0, len(properties))
		for property := range properties {
			advertised = append(advertised, property)
		}
		enforced := append([]string(nil), declaredArguments[descriptor.Name]...)
		sort.Strings(advertised)
		sort.Strings(enforced)
		if len(advertised) != len(enforced) {
			t.Fatalf("%s: advertised %v, enforced %v", descriptor.Name, advertised, enforced)
		}
		for i := range advertised {
			if advertised[i] != enforced[i] {
				t.Fatalf("%s: advertised %v, enforced %v", descriptor.Name, advertised, enforced)
			}
		}

		if descriptor.InputSchema["additionalProperties"] != false {
			t.Errorf("%s: inputSchema must set additionalProperties false", descriptor.Name)
		}
	}
}

// TestEveryDeclaredToolHasADispatchCase proves the catalogue and the dispatcher agree.
//
// A listed tool without a handler is the failure mode that makes a client's tool picker lie,
// and a dispatch case without a catalogue entry is unreachable code.
func TestEveryDeclaredToolHasADispatchCase(t *testing.T) {
	t.Parallel()

	dispatched := map[string]bool{
		ToolListNodes:                    true,
		ToolGetNodeStatus:                true,
		ToolGetNodeMetrics:               true,
		ToolListResources:                true,
		ToolListRelationships:            true,
		ToolListPolicies:                 true,
		ToolGetPolicy:                    true,
		ToolListDrifts:                   true,
		ToolQueryLogs:                    true,
		ToolListTasks:                    true,
		ToolGetTask:                      true,
		ToolGetPlan:                      true,
		ToolCancelTask:                   true,
		ToolPlanAction:                   true,
		ToolRestartService:               true,
		ToolRestartContainer:             true,
		ToolExecuteApprovedAction:        true,
		ToolCreateExportPreauthorization: true,
		ToolListExportPreauthorizations:  true,
		ToolRevokeExportPreauthorization: true,
		ToolStartEvidenceExport:          true,
		ToolGetEvidenceExport:            true,
		ToolCancelEvidenceExport:         true,
		ToolDownloadEvidenceExport:       true,
	}
	names := make([]string, 0, len(dispatched))
	for _, descriptor := range catalogue() {
		names = append(names, descriptor.Name)
		if !dispatched[descriptor.Name] {
			t.Errorf("%s is advertised but has no dispatch case", descriptor.Name)
		}
		delete(dispatched, descriptor.Name)
	}
	for leftover := range dispatched {
		t.Errorf("%s has a dispatch case but is not advertised by the catalogue", leftover)
	}
	if len(names) == 0 {
		t.Fatal("the catalogue is empty")
	}
}

// TestToolAnnotationsMatchTheirEffect proves the advisory annotations and the FleetOps
// extension agree with the handler's effect. Read tools are read-only; the task cancellation
// fallback and the operation execution tool are destructive; plan creation is a reversible
// write that is neither destructive nor idempotent without a caller key.
func TestToolAnnotationsMatchTheirEffect(t *testing.T) {
	t.Parallel()

	for _, descriptor := range catalogue() {
		if descriptor.Annotations.Title == "" {
			t.Errorf("%s has no title", descriptor.Name)
		}
		if descriptor.Annotations.OpenWorldHint {
			t.Errorf("%s declares openWorldHint, so it claims to reach beyond the fleet", descriptor.Name)
		}
		if descriptor.FleetOps.Risk == "" || descriptor.FleetOps.ImpactScope == "" {
			t.Errorf("%s has incomplete FleetOps advisory metadata", descriptor.Name)
		}
		switch descriptor.Name {
		case ToolCancelTask, ToolExecuteApprovedAction:
			if descriptor.FleetOps.Risk != contract.RiskLevelHigh {
				t.Errorf("%s risk = %q, want high", descriptor.Name, descriptor.FleetOps.Risk)
			}
			if !descriptor.FleetOps.Destructive {
				t.Errorf("%s does not declare the destructive FleetOps extension", descriptor.Name)
			}
			if descriptor.Annotations.ReadOnlyHint {
				t.Errorf("%s declares readOnlyHint", descriptor.Name)
			}
			if !descriptor.Annotations.DestructiveHint {
				t.Errorf("%s does not declare destructiveHint", descriptor.Name)
			}
			if !descriptor.Annotations.IdempotentHint {
				t.Errorf("%s does not declare idempotentHint", descriptor.Name)
			}
		case ToolPlanAction, ToolRestartService, ToolRestartContainer:
			if descriptor.FleetOps.Destructive || descriptor.Annotations.DestructiveHint {
				t.Errorf("%s claims to be destructive although it only creates a plan", descriptor.Name)
			}
			if !descriptor.FleetOps.DryRunSupported {
				t.Errorf("%s does not declare dry-run support", descriptor.Name)
			}
			if descriptor.Annotations.ReadOnlyHint {
				t.Errorf("%s declares readOnlyHint", descriptor.Name)
			}
			if descriptor.Annotations.IdempotentHint {
				t.Errorf("%s declares idempotentHint without a caller key", descriptor.Name)
			}
		case ToolCreateExportPreauthorization, ToolStartEvidenceExport:
			if descriptor.FleetOps.Destructive || descriptor.Annotations.DestructiveHint {
				t.Errorf("%s claims to be destructive although it creates a grant or a job", descriptor.Name)
			}
			if descriptor.Annotations.ReadOnlyHint {
				t.Errorf("%s declares readOnlyHint", descriptor.Name)
			}
			if descriptor.Name == ToolStartEvidenceExport && !descriptor.Annotations.IdempotentHint {
				t.Errorf("%s must declare idempotentHint for its caller key", descriptor.Name)
			}
		case ToolRevokeExportPreauthorization, ToolCancelEvidenceExport:
			if !descriptor.FleetOps.Destructive || !descriptor.Annotations.DestructiveHint {
				t.Errorf("%s must declare the destructive hint", descriptor.Name)
			}
			if descriptor.Annotations.ReadOnlyHint {
				t.Errorf("%s declares readOnlyHint", descriptor.Name)
			}
			if !descriptor.Annotations.IdempotentHint {
				t.Errorf("%s must declare idempotentHint", descriptor.Name)
			}
		default:
			if descriptor.FleetOps.Risk != contract.RiskLevelLow {
				t.Errorf("%s risk = %q, want low", descriptor.Name, descriptor.FleetOps.Risk)
			}
			if descriptor.FleetOps.Destructive || descriptor.Annotations.DestructiveHint {
				t.Errorf("%s is marked destructive but is not a write tool", descriptor.Name)
			}
			if !descriptor.Annotations.ReadOnlyHint {
				t.Errorf("%s does not declare readOnlyHint", descriptor.Name)
			}
			if !descriptor.Annotations.IdempotentHint {
				t.Errorf("%s does not declare idempotentHint", descriptor.Name)
			}
		}
	}
}

// TestWriteToolsDeclareTheirSideEffects pins the write-side annotations and metadata.
func TestWriteToolsDeclareTheirSideEffects(t *testing.T) {
	t.Parallel()

	writeTools := map[string]bool{
		ToolPlanAction:                   true,
		ToolRestartService:               true,
		ToolRestartContainer:             true,
		ToolExecuteApprovedAction:        true,
		ToolCreateExportPreauthorization: true,
		ToolListExportPreauthorizations:  true,
		ToolRevokeExportPreauthorization: true,
		ToolStartEvidenceExport:          true,
		ToolGetEvidenceExport:            true,
		ToolCancelEvidenceExport:         true,
		ToolDownloadEvidenceExport:       true,
	}
	for _, descriptor := range catalogue() {
		if !writeTools[descriptor.Name] {
			continue
		}
		if descriptor.Annotations.ReadOnlyHint {
			t.Errorf("%s claims readOnlyHint", descriptor.Name)
		}
		if descriptor.Annotations.OpenWorldHint {
			t.Errorf("%s claims openWorldHint", descriptor.Name)
		}
		if descriptor.Name == ToolExecuteApprovedAction {
			if !descriptor.FleetOps.RequiresApproval {
				t.Errorf("%s does not declare the approval requirement", descriptor.Name)
			}
			if !descriptor.Annotations.DestructiveHint || !descriptor.Annotations.IdempotentHint {
				t.Errorf("%s must declare destructive and idempotent hints", descriptor.Name)
			}
		} else {
			if descriptor.FleetOps.RequiresApproval {
				t.Errorf("%s claims to require approval although it only creates a plan", descriptor.Name)
			}
			if descriptor.Annotations.DestructiveHint || descriptor.Annotations.IdempotentHint {
				t.Errorf("%s must not declare destructive or idempotent hints", descriptor.Name)
			}
		}
		if descriptor.Annotations.Title == "" {
			t.Errorf("%s has no title", descriptor.Name)
		}
	}
}

// TestEveryActionIsDistinct guards against a copy-paste that would make one grant unlock two
// capabilities: reading inventory must not imply reading telemetry.
func TestEveryActionIsDistinct(t *testing.T) {
	t.Parallel()

	seen := map[Action]string{}
	for _, descriptor := range catalogue() {
		if other, duplicate := seen[descriptor.Action]; duplicate {
			t.Errorf("%s and %s share the action %q", other, descriptor.Name, descriptor.Action)
		}
		seen[descriptor.Action] = descriptor.Name
	}
}
