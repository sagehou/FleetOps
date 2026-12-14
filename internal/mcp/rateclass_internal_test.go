package mcp

import "testing"

// TestEveryPublishedToolDeclaresItsRateClass is the anti-drift gate for quota classification.
//
// Every tool descriptor must declare Mutating explicitly. The runtime charges an undeclared
// tool as a write, and this test fails before that fallback can hide a missing declaration.
// The declaration must also agree with the standard read-only annotation, so a tool cannot
// claim to be read-only while charging write quota (or the reverse).
func TestEveryPublishedToolDeclaresItsRateClass(t *testing.T) {
	t.Parallel()

	for _, descriptor := range catalogue() {
		if descriptor.Mutating == nil {
			t.Fatalf("%s does not declare whether it mutates system state", descriptor.Name)
		}
		if *descriptor.Mutating == descriptor.Annotations.ReadOnlyHint {
			t.Errorf("%s: mutating=%t but readOnlyHint=%t; they must be opposites",
				descriptor.Name, *descriptor.Mutating, descriptor.Annotations.ReadOnlyHint)
		}
		want := RateClassRead
		if *descriptor.Mutating {
			want = RateClassWrite
		}
		if got := rateClassFor(MethodToolsCall, descriptor.Name); got != want {
			t.Errorf("%s spent %s, want %s from its mutating declaration", descriptor.Name, got, want)
		}
	}

	if got := rateClassFor(MethodToolsCall, "fleetops_unknown_tool"); got != RateClassWrite {
		t.Errorf("an unknown tool was charged %s, want the conservative write class", got)
	}
	if got := rateClassFor(MethodTasksCancel, ""); got != RateClassWrite {
		t.Errorf("tasks/cancel was charged %s, want write", got)
	}
}
