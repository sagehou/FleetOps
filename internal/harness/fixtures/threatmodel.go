package fixtures

import (
	"fmt"
	"sort"
	"strings"
)

// ThreatModelEntry ties one security invariant to the harness cases that must
// stay green for it.
//
// The registry is what makes "threat-model regression" more than a phrase: each
// entry names the invariant, the owning Issue and the case ids that exercise it.
// A case that disappears, or an invariant with no case, is a failure the harness
// itself reports.
type ThreatModelEntry struct {
	// ID is the invariant id from docs/SECURITY-INVARIANTS.md, for example
	// "identity.7" or "persistence.2".
	ID      string
	// Section is the document section the invariant lives in.
	Section string
	// Summary restates the invariant in one line.
	Summary string
	// Issue is the GitHub Issue that implements the control.
	Issue   string
	// Cases are the harness case ids that protect it. An empty list means the
	// invariant is registered but not yet executable, which the harness reports
	// as pending rather than passing.
	Cases   []string
}

// ThreatModel returns the registry covering every reviewed invariant group.
//
// This is the initial foundation: the registration is complete so the report
// names every invariant, while most cases are pending until the feature issues
// land. Pending entries are visible in the summary; they never count as covered.
func ThreatModel() []ThreatModelEntry {
	return []ThreatModelEntry{
		{
			ID:      "identity.1",
			Section: "Identity and authorization",
			Summary: "Human users, Agent identities and service identities are separate principals.",
			Issue:   "#8",
			Cases:   []string{"authz/principal-separation"},
		},
		{
			ID:      "identity.3",
			Section: "Identity and authorization",
			Summary: "An Agent's effective permissions cannot exceed its owning user's.",
			Issue:   "#31",
			Cases:   []string{"authz/agent-permission-ceiling"},
		},
		{
			ID:      "identity.4",
			Section: "Identity and authorization",
			Summary: "Resource scopes are enforced on every read and write.",
			Issue:   "#31",
			Cases:   []string{"authz/resource-scope-matrix"},
		},
		{
			ID:      "identity.5",
			Section: "Identity and authorization",
			Summary: "Resource graph data is visible only when both endpoints are authorized.",
			Issue:   "#41",
			Cases:   []string{"authz/graph-both-endpoints"},
		},
		{
			ID:      "identity.7",
			Section: "Identity and authorization",
			Summary: "Viewer cannot export evidence.",
			Issue:   "#44",
			Cases:   []string{"authz/evidence-export-matrix"},
		},
		{
			ID:      "identity.8",
			Section: "Identity and authorization",
			Summary: "Permission reductions apply immediately; pending tasks are canceled.",
			Issue:   "#31",
			Cases:   []string{"e2e/revocation-cancels-pending"},
		},
		{
			ID:      "execution.5",
			Section: "Execution",
			Summary: "Plan ID and fingerprint bind targets, steps, parameters and impact snapshot.",
			Issue:   "#42",
			Cases:   []string{"e2e/fingerprint-change-invalidates-approval"},
		},
		{
			ID:      "execution.7",
			Section: "Execution",
			Summary: "One Plan ID creates at most one execution task; duplicates return the existing task.",
			Issue:   "#42",
			Cases:   []string{"fault/duplicate-delivery-idempotent"},
		},
		{
			ID:      "execution.8",
			Section: "Execution",
			Summary: "An uncertain operation result becomes Unknown; never blindly retried.",
			Issue:   "#43",
			Cases:   []string{"e2e/unknown-result-reconciled"},
		},
		{
			ID:      "data.3",
			Section: "Data and trust",
			Summary: "Secrets are never written to logs, prompts, Skills, evidence README or ordinary configuration.",
			Issue:   "#2",
			Cases:   []string{"redaction/artifacts-contain-no-registered-secret"},
		},
		{
			ID:      "persistence.1",
			Section: "Persistence and delivery",
			Summary: "Accepted tasks, outbox records and critical events are persisted before acknowledgement.",
			Issue:   "#20",
			Cases:   []string{"store/restart-recovers-committed-records"},
		},
		{
			ID:      "persistence.2",
			Section: "Persistence and delivery",
			Summary: "At-least-once delivery is deduplicated by stable batch/sample/task IDs.",
			Issue:   "#10",
			Cases:   []string{"fault/duplicate-delivery-idempotent"},
		},
		{
			ID:      "persistence.4",
			Section: "Persistence and delivery",
			Summary: "Agent and Control Plane databases are separate.",
			Issue:   "#4",
			Cases:   []string{"topology/agent-and-controlplane-separate-databases"},
		},
		{
			ID:      "mcp.1",
			Section: "MCP",
			Summary: "Every call is authorized again server-side; list filtering is not authorization.",
			Issue:   "#34",
			Cases:   []string{"mcp/recheck-on-call"},
		},
		{
			ID:      "mcp.2",
			Section: "MCP",
			Summary: "Primary revision 2026-07-28 with 2025-11-25 compatibility; HTTP+SSE is refused.",
			Issue:   "#34",
			Cases:   []string{"mcp/cross-revision-conformance"},
		},
	}
}

// RegistryProblems reports structural problems in the registry: duplicate ids,
// an entry with no owning Issue, or a case id that appears nowhere else.
func RegistryProblems(entries []ThreatModelEntry, knownCases map[string]bool) []string {
	var problems []string
	seen := make(map[string]bool, len(entries))
	for _, entry := range entries {
		if entry.ID == "" {
			problems = append(problems, "registry entry with an empty invariant id")

			continue
		}
		if seen[entry.ID] {
			problems = append(problems, fmt.Sprintf("duplicate invariant id %q", entry.ID))
		}
		seen[entry.ID] = true

		if entry.Summary == "" {
			problems = append(problems, fmt.Sprintf("invariant %q has no summary", entry.ID))
		}
		if !strings.HasPrefix(entry.Issue, "#") {
			problems = append(problems, fmt.Sprintf("invariant %q has no owning issue (%q)", entry.ID, entry.Issue))
		}
		for _, name := range entry.Cases {
			if name == "" {
				problems = append(problems, fmt.Sprintf("invariant %q references an empty case id", entry.ID))
				continue
			}
			// A registered case that no suite actually reports is a stale
			// promise: reviewers read the registry as evidence of coverage.
			if knownCases != nil && !knownCases[name] {
				problems = append(problems, fmt.Sprintf("invariant %q references unknown case %q", entry.ID, name))
			}
		}
	}

	sort.Strings(problems)

	return problems
}

// Coverage reports which invariants have at least one executable case and which
// are registered but pending.
type Coverage struct {
	Covered []string
	Pending []string
}

// SummarizeCoverage splits entries by whether they name any case.
func SummarizeCoverage(entries []ThreatModelEntry) Coverage {
	var coverage Coverage
	for _, entry := range entries {
		if len(entry.Cases) == 0 {
			coverage.Pending = append(coverage.Pending, entry.ID)
			continue
		}
		coverage.Covered = append(coverage.Covered, entry.ID)
	}
	sort.Strings(coverage.Covered)
	sort.Strings(coverage.Pending)

	return coverage
}
