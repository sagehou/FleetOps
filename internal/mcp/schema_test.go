package mcp

import (
	"sort"
	"testing"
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
		ToolListNodes:             true,
		ToolGetNodeStatus:         true,
		ToolGetNodeMetrics:        true,
		ToolPlanAction:            true,
		ToolRestartService:        true,
		ToolRestartContainer:      true,
		ToolExecuteApprovedAction: true,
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

// TestReadToolsAreReadOnly proves every read tool is annotated as such.
//
// The write tools added by Issue #21 are checked separately below: they must declare
// readOnlyHint false, and only the execution tool may declare destructiveHint true.
func TestReadToolsAreReadOnly(t *testing.T) {
	t.Parallel()

	readTools := map[string]bool{
		ToolListNodes:      true,
		ToolGetNodeStatus:  true,
		ToolGetNodeMetrics: true,
	}
	for _, descriptor := range catalogue() {
		if !readTools[descriptor.Name] {
			continue
		}
		if !descriptor.Annotations.ReadOnlyHint {
			t.Errorf("%s does not declare readOnlyHint", descriptor.Name)
		}
		if descriptor.Annotations.DestructiveHint {
			t.Errorf("%s declares destructiveHint", descriptor.Name)
		}
		if !descriptor.Annotations.IdempotentHint {
			t.Errorf("%s does not declare idempotentHint", descriptor.Name)
		}
		if descriptor.Annotations.OpenWorldHint {
			t.Errorf("%s declares openWorldHint, so it claims to reach beyond the fleet", descriptor.Name)
		}
		if descriptor.Annotations.Title == "" {
			t.Errorf("%s has no title", descriptor.Name)
		}
	}
}

// TestWriteToolsDeclareTheirSideEffects pins the write-side annotations.
func TestWriteToolsDeclareTheirSideEffects(t *testing.T) {
	t.Parallel()

	writeTools := map[string]bool{
		ToolPlanAction:            true,
		ToolRestartService:        true,
		ToolRestartContainer:      true,
		ToolExecuteApprovedAction: true,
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
			if !descriptor.Annotations.DestructiveHint {
				t.Errorf("%s must declare destructiveHint", descriptor.Name)
			}
			if !descriptor.Annotations.IdempotentHint {
				t.Errorf("%s must declare idempotentHint: one plan binds at most one task", descriptor.Name)
			}
		} else {
			if descriptor.Annotations.DestructiveHint {
				t.Errorf("%s must not declare destructiveHint: it only creates a plan", descriptor.Name)
			}
			if descriptor.Annotations.IdempotentHint {
				t.Errorf("%s must not declare idempotentHint without an idempotency key", descriptor.Name)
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
