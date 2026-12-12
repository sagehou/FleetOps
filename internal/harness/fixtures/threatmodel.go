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
	ID string
	// Section is the document section the invariant lives in.
	Section string
	// Summary restates the invariant in one line.
	Summary string
	// Issue is the GitHub Issue that implements the control.
	Issue string
	// Cases are the harness case ids that protect it. An empty list means the
	// invariant is registered but not yet executable, which the harness reports
	// as pending rather than passing.
	Cases []string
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
			// Plan-ID deduplication is task creation, not telemetry batch
			// idempotency: the latter is persistence.2 and belongs to #10. Using
			// the batch case here would report a passing case for an invariant it
			// does not exercise.
			Cases: []string{"e2e/duplicate-plan-submission-returns-original-task"},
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
			// The only case that could prove this reads the datastore test double,
			// which cannot show that the product persisted a task before
			// acknowledging it. It is skipped until the real repository exists.
			Cases: []string{"fault/control-plane-restart-preserves-accepted-work"},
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
			// Pending until the real repository exists. The topology case of the
			// same name proves the harness wires two separate stores, which is a
			// wiring self-check rather than evidence about the product's driver.
			// Registering it here would report the invariant as covered on the
			// strength of the test double.
			Cases: []string{},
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

// Outcome is the runtime result of one harness case.
type Outcome string

// Runtime outcomes a case can report.
const (
	// OutcomePassed means the case ran and its expectations held.
	OutcomePassed Outcome = "passed"
	// OutcomeSkipped means the case did not execute, typically because a module
	// it depends on is not merged. A skip proves nothing about the invariant.
	OutcomeSkipped Outcome = "skipped"
	// OutcomeFailed means the case ran and an expectation did not hold.
	OutcomeFailed Outcome = "failed"
	// OutcomeMissing means the registry names a case the run did not report,
	// for example because it was renamed or dropped from the catalogue.
	OutcomeMissing Outcome = "missing"
)

// Coverage is the runtime coverage of the threat-model registry.
//
// The three counts are deliberately separate. An invariant is covered only when
// one of its cases actually passed in this run; an invariant whose only case was
// skipped is reported as skipped, because a skip proves nothing. Collapsing the
// two would make the coverage number disagree with the case table beside it,
// which is exactly the kind of report that cannot be trusted.
type Coverage struct {
	Covered []string
	Skipped []string
	Pending []string
	// Failed lists invariants whose cases failed or were not reported at all.
	// They are never counted as covered or skipped: a failure is a failure, and a
	// missing case is a harness defect.
	Failed []string
}

// Describe renders the three-way counts for a report line.
func (c Coverage) Describe() string {
	return fmt.Sprintf("%d covered, %d skipped, %d pending, %d failed",
		len(c.Covered), len(c.Skipped), len(c.Pending), len(c.Failed))
}

// caseOutcomes maps a case id to what the run actually did with it.
type caseOutcomes map[string]Outcome

// SummarizeCoverage classifies every invariant from the runtime outcome of its
// cases.
//
// The classification per invariant is:
//
//   - covered: at least one registered case passed;
//   - skipped: cases are registered, none passed, and every one was skipped;
//   - pending: no case is registered yet;
//   - failed: a case failed or a registered case never reported a result.
//
// An invariant with several cases is covered as soon as one of them passes,
// because one passing case is positive evidence. A skipped sibling never
// subtracts from that, and a failed sibling is still reported by its own case.
func SummarizeCoverage(entries []ThreatModelEntry, outcomes map[string]Outcome) Coverage {
	var coverage Coverage

	for _, entry := range entries {
		if len(entry.Cases) == 0 {
			coverage.Pending = append(coverage.Pending, entry.ID)

			continue
		}

		passed, skipped, broken := false, 0, 0
		for _, id := range entry.Cases {
			switch outcomes[id] {
			case OutcomePassed:
				passed = true
			case OutcomeSkipped:
				skipped++
			default:
				// Failed, missing, or an id the run never reported.
				broken++
			}
		}

		switch {
		case passed:
			coverage.Covered = append(coverage.Covered, entry.ID)
		case broken > 0:
			coverage.Failed = append(coverage.Failed, entry.ID)
		case skipped > 0:
			coverage.Skipped = append(coverage.Skipped, entry.ID)
		default:
			// Unreachable with a populated outcome map, but a case with no
			// recorded result must never be read as coverage.
			coverage.Failed = append(coverage.Failed, entry.ID)
		}
	}

	sort.Strings(coverage.Covered)
	sort.Strings(coverage.Skipped)
	sort.Strings(coverage.Pending)
	sort.Strings(coverage.Failed)

	return coverage
}
