package fixtures

import (
	"strings"
	"testing"
)

func TestMCPVectorsAreWellFormed(t *testing.T) {
	t.Parallel()

	vectors := MCPVectors()
	if len(vectors) == 0 {
		t.Fatal("the conformance table must not be empty")
	}

	names := make(map[string]bool, len(vectors))
	for _, vector := range vectors {
		if vector.Name == "" {
			t.Error("a vector has no name")
		}
		if names[vector.Name] {
			t.Errorf("duplicate vector name %q", vector.Name)
		}
		names[vector.Name] = true

		if vector.Method == "" {
			t.Errorf("vector %s has no HTTP method", vector.Name)
		}
		if vector.Note == "" {
			t.Errorf("vector %s has no note explaining why it exists", vector.Name)
		}
		if vector.ExpectedStatus < 100 {
			t.Errorf("vector %s has no expected status", vector.Name)
		}
	}
}

func TestMCPVectorsCoverTheSupportedRevisions(t *testing.T) {
	t.Parallel()

	// A conformance table that only exercises one revision would let the
	// compatibility adapter rot unnoticed.
	var saw2026, saw2025, sawLegacyRefusal bool
	for _, vector := range MCPVectors() {
		switch vector.Revision {
		case MCPProtocol2026:
			saw2026 = true
		case MCPProtocol2025:
			saw2025 = true
		}
		if vector.Method == "GET" && vector.ExpectedStatus == 405 {
			sawLegacyRefusal = true
		}
	}

	if !saw2026 {
		t.Error("no 2026-07-28 vector")
	}
	if !saw2025 {
		t.Error("no 2025-11-25 vector")
	}
	if !sawLegacyRefusal {
		t.Error("no vector proving the deprecated transport is refused")
	}
}

func TestAuthorizationMatrixIsDenialHeavy(t *testing.T) {
	t.Parallel()

	matrix := AuthorizationMatrix()
	if len(matrix) == 0 {
		t.Fatal("the authorization matrix must not be empty")
	}

	deny, allow := 0, 0
	names := make(map[string]bool, len(matrix))
	for _, row := range matrix {
		if row.Name == "" {
			t.Error("a matrix row has no name")
		}
		if names[row.Name] {
			t.Errorf("duplicate matrix row %q", row.Name)
		}
		names[row.Name] = true

		if row.Invariant == "" {
			t.Errorf("row %s has no invariant", row.Name)
		}
		if !strings.HasPrefix(row.Issue, "#") {
			t.Errorf("row %s has no owning issue (%q)", row.Name, row.Issue)
		}
		switch row.Expected {
		case Deny:
			deny++
		case Allow:
			allow++
		default:
			t.Errorf("row %s has an unknown expectation %q", row.Name, row.Expected)
		}
	}

	if deny <= allow {
		t.Errorf("matrix has %d deny and %d allow rows; it must be denial-heavy", deny, allow)
	}
}

func TestAuthorizationMatrixCoversEveryPrincipalKind(t *testing.T) {
	t.Parallel()

	kinds := make(map[PrincipalKind]int)
	for _, row := range AuthorizationMatrix() {
		kinds[row.Principal.Kind]++
	}

	for _, kind := range []PrincipalKind{User, Agent, Service} {
		if kinds[kind] == 0 {
			t.Errorf("the matrix has no %s principal", kind)
		}
	}
}

func TestAgentRowsNameAnOwner(t *testing.T) {
	t.Parallel()

	for _, row := range AuthorizationMatrix() {
		if row.Principal.Kind == Agent && row.Principal.Owner == "" {
			t.Errorf("agent row %s has no owning user", row.Name)
		}
	}
}

func TestThreatModelRegistryIsConsistent(t *testing.T) {
	t.Parallel()

	entries := ThreatModel()
	if len(entries) == 0 {
		t.Fatal("the registry must not be empty")
	}

	if problems := RegistryProblems(entries, nil); len(problems) != 0 {
		t.Fatalf("registry problems: %v", problems)
	}
}

func TestRegistryProblemsDetectsDefects(t *testing.T) {
	t.Parallel()

	entries := []ThreatModelEntry{
		{ID: "a.1", Summary: "first", Issue: "#1"},
		{ID: "a.1", Summary: "duplicate id", Issue: "#2"},
		{ID: "a.2", Summary: "no issue"},
		{ID: "a.3", Issue: "#3"},
		{ID: "a.4", Summary: "unknown case", Issue: "#4", Cases: []string{"missing/case"}},
	}

	known := map[string]bool{"present/case": true}
	problems := RegistryProblems(entries, known)
	if len(problems) < 4 {
		t.Fatalf("problems = %v, want at least four", problems)
	}

	joined := strings.Join(problems, "\n")
	for _, want := range []string{"duplicate invariant id", "no owning issue", "no summary", "unknown case"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems do not mention %q: %v", want, problems)
		}
	}
}

func TestSummarizeCoverageUsesRuntimeOutcomes(t *testing.T) {
	t.Parallel()

	entries := []ThreatModelEntry{
		{ID: "passed.1", Cases: []string{"s/passed"}},
		{ID: "skipped.1", Cases: []string{"s/skipped"}},
		{ID: "pending.1"},
		{ID: "failed.1", Cases: []string{"s/failed"}},
		{ID: "missing.1", Cases: []string{"s/never-reported"}},
		{ID: "mixed.1", Cases: []string{"s/skipped", "s/passed"}},
	}

	coverage := SummarizeCoverage(entries, map[string]Outcome{
		"s/passed":  OutcomePassed,
		"s/skipped": OutcomeSkipped,
		"s/failed":  OutcomeFailed,
	})

	if !slicesEqual(coverage.Covered, []string{"mixed.1", "passed.1"}) {
		t.Errorf("covered = %v, want [mixed.1 passed.1]", coverage.Covered)
	}
	if !slicesEqual(coverage.Skipped, []string{"skipped.1"}) {
		t.Errorf("skipped = %v, want [skipped.1]", coverage.Skipped)
	}
	if !slicesEqual(coverage.Pending, []string{"pending.1"}) {
		t.Errorf("pending = %v, want [pending.1]", coverage.Pending)
	}
	if !slicesEqual(coverage.Failed, []string{"failed.1", "missing.1"}) {
		t.Errorf("failed = %v, want [failed.1 missing.1]", coverage.Failed)
	}
}

// TestCoverageNeverCountsSkippedAsCovered is the regression test for the defect
// where an invariant whose only case was skipped was reported as covered. That
// made the coverage table claim more than the case table beside it proved.
func TestCoverageNeverCountsSkippedAsCovered(t *testing.T) {
	t.Parallel()

	entries := []ThreatModelEntry{
		{ID: "identity.7", Cases: []string{"authz/evidence-export-matrix"}},
		{ID: "identity.8", Cases: []string{"e2e/revocation-cancels-pending"}},
		{ID: "execution.5", Cases: []string{"e2e/fingerprint-change-invalidates-approval"}},
		{ID: "execution.7", Cases: []string{"e2e/duplicate-plan-submission-returns-original-task"}},
		{ID: "execution.8", Cases: []string{"e2e/unknown-result-reconciled"}},
		{ID: "mcp.1", Cases: []string{"mcp/recheck-on-call"}},
	}

	outcomes := make(map[string]Outcome, len(entries))
	for _, entry := range entries {
		outcomes[entry.Cases[0]] = OutcomeSkipped
	}

	coverage := SummarizeCoverage(entries, outcomes)

	if len(coverage.Covered) != 0 {
		t.Fatalf("covered = %v, want none: every case of these invariants was skipped", coverage.Covered)
	}
	if len(coverage.Skipped) != len(entries) {
		t.Fatalf("skipped = %v, want all %d invariants", coverage.Skipped, len(entries))
	}
	if got := coverage.Describe(); got != "0 covered, 6 skipped, 0 pending, 0 failed" {
		t.Errorf("Describe() = %q, want the skipped count to be reported", got)
	}
}

// TestCoverageTreatsAnUnreportedCaseAsAFailure ensures a renamed or dropped case
// cannot silently reduce coverage to a benign state.
func TestCoverageTreatsAnUnreportedCaseAsAFailure(t *testing.T) {
	t.Parallel()

	coverage := SummarizeCoverage(
		[]ThreatModelEntry{{ID: "a.1", Cases: []string{"gone/case"}}},
		map[string]Outcome{},
	)

	if len(coverage.Covered) != 0 {
		t.Errorf("covered = %v, want none", coverage.Covered)
	}
	if !slicesEqual(coverage.Failed, []string{"a.1"}) {
		t.Errorf("failed = %v, want [a.1]", coverage.Failed)
	}
}

func slicesEqual(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}

	return true
}
