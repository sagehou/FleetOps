// Package integration is the executable integration-harness suite.
//
// It runs via `make integration` and via the `integration` job in the required CI
// workflow. Every case writes its result into the shared report, so a failing
// case still leaves redacted logs, a JUnit document and a summary behind.
//
// Cases that need a module another Issue still owns are reported as skipped with
// that Issue named. They become executable the moment the module lands, and the
// report never presents them as passing.
package integration

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/fixtures"
	"github.com/sagehou/FleetOps/internal/harness/report"
	"github.com/sagehou/FleetOps/internal/harness/topology"
)

// suite is the per-process harness state.
type suite struct {
	report *report.Recorder
	dir    string
}

// shared is nil until TestMain prepares the artifact directory. A case that runs
// without it fails rather than silently passing.
var shared *suite

// TestMain prepares the report, runs the cases and always writes artifacts.
func TestMain(m *testing.M) {
	dir := os.Getenv("FLEETOPS_HARNESS_ARTIFACTS")
	cleanup := false
	if dir == "" {
		var err error
		dir, err = os.MkdirTemp("", "fleetops-harness-")
		if err != nil {
			fmt.Fprintf(os.Stderr, "harness: create artifact directory: %v\n", err)
			os.Exit(1)
		}
		cleanup = true
	}

	rep, err := report.NewRecorder(dir, "fleetops-integration")
	if err != nil {
		fmt.Fprintf(os.Stderr, "harness: create report recorder: %v\n", err)
		os.Exit(1)
	}
	shared = &suite{report: rep, dir: dir}

	// A focused run (FLEETOPS_HARNESS_CASE_FILTER) is used by a job that owns one
	// slice, for example the `mcp` job. The required `integration` job never sets
	// it, so the full catalogue is always verified there.
	expected := focusedCatalogue()
	known := catalogueSet()
	for _, id := range expected {
		if !known[id] {
			fmt.Fprintf(os.Stderr, "harness: case filter names unknown case %q\n", id)
			if cleanup {
				_ = os.RemoveAll(dir)
			}
			os.Exit(1)
		}
	}

	code := m.Run()

	// A case that was declared for this run but never reported means a test was
	// renamed or dropped without updating the catalogue; that is a harness
	// defect, so it fails the run.
	for _, problem := range rep.Verify(expected) {
		fmt.Fprintf(os.Stderr, "harness: %s\n", problem)
		rep.Log("harness", "catalogue problem: %s", problem)
		if code == 0 {
			code = 1
		}
	}

	if os.Getenv("FLEETOPS_HARNESS_CASE_FILTER") != "" {
		// A partial run proves only the cases it executed, so it must not publish
		// threat-model coverage: a number derived from a subset would overstate
		// what the run verified.
		rep.Log("fixtures", "focused run: threat-model coverage is published only by the full integration suite")
		rep.AddSection("Threat-model coverage", []string{
			"This was a focused run. Threat-model coverage is deliberately not",
			"published here because a subset cannot prove the full registry; the",
			"required `integration` job runs the complete catalogue and publishes it.",
		})
	} else {
		// Publish the authoritative coverage now that every case has run, and fail
		// the run if the numbers could overstate what was proven. A skipped case
		// must never appear as coverage: that is the one failure mode a coverage
		// report must not have.
		for _, problem := range publishCoverage() {
			fmt.Fprintf(os.Stderr, "harness: %s\n", problem)
			rep.Log("harness", "coverage problem: %s", problem)
			if code == 0 {
				code = 1
			}
		}
	}

	if _, err := rep.WriteArtifacts(); err != nil {
		fmt.Fprintf(os.Stderr, "harness: write artifacts: %v\n", err)
		if code == 0 {
			code = 1
		}
	}

	if cleanup {
		if err := os.RemoveAll(dir); err != nil {
			fmt.Fprintf(os.Stderr, "harness: remove artifact directory: %v\n", err)
		}
	}

	os.Exit(code)
}

// focusedCatalogue returns the case ids this run must report.
//
// The default is the complete catalogue. A focused job sets
// FLEETOPS_HARNESS_CASE_FILTER to the comma-separated ids it runs, so a suite run
// that deliberately covers one slice still verifies that every case it selected
// actually executed. The filter never narrows the required `integration` job.
func focusedCatalogue() []string {
	raw := strings.TrimSpace(os.Getenv("FLEETOPS_HARNESS_CASE_FILTER"))
	if raw == "" {
		return Catalogue()
	}

	ids := make([]string, 0, 8)
	for _, part := range strings.Split(raw, ",") {
		if id := strings.TrimSpace(part); id != "" {
			ids = append(ids, id)
		}
	}

	return ids
}

// newCase starts a case and returns a recorder that writes its result into the
// shared report.
func newCase(t *testing.T, name, suiteName, issue, invariant, description string) *caseRecorder {
	t.Helper()

	if shared == nil {
		t.Fatal("harness: shared report is not initialized")
	}

	return &caseRecorder{
		t:           t,
		report:      shared.report,
		name:        name,
		suite:       suiteName,
		issue:       issue,
		invariant:   invariant,
		description: description,
		started:     time.Now(),
		details:     make(map[string]string),
	}
}

// caseRecorder accumulates one case's evidence and records it exactly once.
type caseRecorder struct {
	t           *testing.T
	report      *report.Recorder
	name        string
	suite       string
	issue       string
	invariant   string
	description string
	started     time.Time
	steps       []string
	details     map[string]string
	recorded    bool
}

// Step records one observable step of the case.
func (c *caseRecorder) Step(format string, args ...any) {
	c.t.Helper()

	line := fmt.Sprintf(format, args...)
	c.steps = append(c.steps, line)
	c.report.Log(c.suite, "%s: %s", c.name, line)
}

// Detail records a structured key/value fact for the report.
func (c *caseRecorder) Detail(key string, value any) {
	c.details[key] = fmt.Sprint(value)
}

// Skip records the case as skipped and stops it.
func (c *caseRecorder) Skip(reason string) {
	c.t.Helper()

	c.finish(report.StatusSkipped, reason)
	c.t.Skipf("%s: %s", c.name, reason)
}

// Fail records the case as failed with a diagnostic and stops it.
func (c *caseRecorder) Fail(format string, args ...any) {
	c.t.Helper()

	message := fmt.Sprintf(format, args...)
	c.finish(report.StatusFailed, message)
	c.t.Fatal(message)
}

// NoError records the case as failed unless err is nil.
func (c *caseRecorder) NoError(err error, context string) {
	c.t.Helper()

	if err != nil {
		c.Fail("%s: %v", context, err)
	}
}

// Require records the case as failed unless condition holds.
func (c *caseRecorder) Require(condition bool, format string, args ...any) {
	c.t.Helper()

	if !condition {
		c.Fail(format, args...)
	}
}

// finish writes the final result for the case.
func (c *caseRecorder) finish(status report.Status, failure string) {
	if c.recorded {
		return
	}
	c.recorded = true

	c.report.Record(report.Case{
		Name:        c.name,
		Suite:       c.suite,
		Description: c.description,
		Issue:       c.issue,
		Invariant:   c.invariant,
		Status:      status,
		Duration:    time.Since(c.started),
		Steps:       c.steps,
		Failure:     failure,
		Details:     c.details,
	})
}

// Pass records the case as passed.
func (c *caseRecorder) Pass() {
	c.finish(report.StatusPassed, "")
}

// timeoutContext bounds one case.
func timeoutContext(t *testing.T, d time.Duration) (context.Context, context.CancelFunc) {
	t.Helper()

	return context.WithTimeout(context.Background(), d)
}

// startTopology starts a topology wired to the shared report and registers its
// cleanup. Cases never construct a topology directly, so a report can never be
// forgotten and every topology is guaranteed to be torn down.
func startTopology(ctx context.Context, t *testing.T, opts topology.Options) *topology.Topology {
	t.Helper()

	opts.Report = shared.report

	topo, err := topology.Setup(ctx, opts)
	if err != nil {
		t.Fatalf("set up topology: %v", err)
	}

	t.Cleanup(func() {
		if err := topo.Close(); err != nil {
			t.Logf("topology cleanup: %v", err)
		}
	})

	return topo
}

// publishCoverage writes the final threat-model coverage into the run summary and
// returns any problem that would make the numbers overstate the run.
//
// It runs after every case, so unlike the in-suite check it sees the complete
// outcome set rather than the cases that happened to run first.
func publishCoverage() []string {
	entries := fixtures.ThreatModel()
	outcomes := recordedOutcomes()

	// Name every registered case the run never reported. Without this the
	// classification would silently treat a dropped case the same as a failing
	// one; both are defects, but only one is a harness plumbing problem.
	var missing []string
	for _, entry := range entries {
		for _, id := range entry.Cases {
			if _, ok := outcomes[id]; !ok {
				outcomes[id] = fixtures.OutcomeMissing
				missing = append(missing, id)
			}
		}
	}

	// Unit runs have no product binaries. The full integration job supplies
	// both paths, so losing either one cannot silently waive the gate.
	coverage := fixtures.SummarizeCoverage(entries, outcomes)
	var isolationErr error
	if binariesDir() != "" || os.Getenv("FLEETOPS_HARNESS_WEB_DIST") != "" {
		isolationErr = requireDatabaseIsolation(entries, shared.report.Cases())
		// A passed case with missing observations or the wrong registration
		// must not leave a green coverage entry in the failed run's report.
		if i := slices.Index(coverage.Covered, "persistence.4"); isolationErr != nil && i >= 0 {
			coverage.Covered = slices.Delete(coverage.Covered, i, i+1)
			coverage.Failed = append(coverage.Failed, "persistence.4")
			slices.Sort(coverage.Failed)
		}
	}

	shared.report.Log("fixtures", "threat-model coverage: %s", coverage.Describe())
	shared.report.AddSection("Threat-model coverage", []string{
		"Coverage is derived from what this run actually executed. A case that was",
		"skipped proves nothing, so its invariant is counted as skipped, never as",
		"covered: the numbers below always agree with the case table above.",
		"",
		fmt.Sprintf("- %s", coverage.Describe()),
		"",
		coverageDetail("covered", coverage.Covered),
		coverageDetail("skipped", coverage.Skipped),
		coverageDetail("pending", coverage.Pending),
		coverageDetail("failed", coverage.Failed),
	})

	if err := writeRegistryArtifact(entries, coverage); err != nil {
		return []string{fmt.Sprintf("write threat-model artifact: %v", err)}
	}

	var problems []string
	const submissionCase = "e2e/duplicate-plan-submission-returns-original-task"
	if outcomes[submissionCase] != fixtures.OutcomePassed {
		problems = append(problems, submissionCase+" must run and pass")
	}
	// product-transport also covers mcp.1, so the invariant total alone
	// cannot establish that the post-discovery scope change was exercised.
	const recheck = "mcp/recheck-on-call"
	// The package-wide race run precedes go-build and has no product binary.
	// Every full report requested by the integration target must include a pass.
	if (binariesDir() != "" || os.Getenv("FLEETOPS_HARNESS_ARTIFACTS") != "") && outcomes[recheck] != fixtures.OutcomePassed {
		problems = append(problems, recheck+" must run and pass")
	}
	const unknownCase = "e2e/unknown-result-reconciled"
	if outcomes[unknownCase] != fixtures.OutcomePassed {
		problems = append(problems, unknownCase+" must run and pass")
	}
	for _, id := range coverage.Covered {
		if !passedCase(entries, outcomes, id) {
			problems = append(problems, fmt.Sprintf(
				"invariant %s is reported covered but none of its cases passed", id))
		}
	}
	const driftCase = "e2e/fingerprint-change-invalidates-approval"
	if outcomes[driftCase] != fixtures.OutcomePassed {
		problems = append(problems, driftCase+" must run and pass")
	}
	total := len(coverage.Covered) + len(coverage.Skipped) + len(coverage.Pending) + len(coverage.Failed)
	if total != len(entries) {
		problems = append(problems, fmt.Sprintf(
			"coverage accounts for %d of %d invariants", total, len(entries)))
	}

	for _, id := range missing {
		// A registered case with no result means the suite and the registry
		// disagree. It is reported as a coverage defect rather than assumed
		// covered or skipped.
		problems = append(problems, fmt.Sprintf("registered case %s reported no result", id))
	}

	// The explicit guard for the failure this report class exists to prevent: an
	// invariant whose only cases were skipped must be reported as skipped, not as
	// covered. Written as its own check so it fails loudly even if the
	// classification logic is later changed to fold skip into cover.
	for _, entry := range entries {
		isCovered := containsString(coverage.Covered, entry.ID)
		if !isCovered {
			continue
		}
		passed := false
		skippedOnly := len(entry.Cases) > 0
		for _, id := range entry.Cases {
			switch outcomes[id] {
			case fixtures.OutcomePassed:
				passed = true
				skippedOnly = false
			case fixtures.OutcomeSkipped:
			default:
				skippedOnly = false
			}
		}
		if !passed && skippedOnly {
			problems = append(problems, fmt.Sprintf(
				"invariant %s counts as covered although every case of it was skipped (%v)",
				entry.ID, entry.Cases))
		}
	}

	if isolationErr != nil {
		problems = append(problems, isolationErr.Error())
	}
	return problems
}

// coverageDetail renders one coverage bucket for the report.
func coverageDetail(label string, ids []string) string {
	if len(ids) == 0 {
		return fmt.Sprintf("- %s: none", label)
	}

	return fmt.Sprintf("- %s: %s", label, strings.Join(ids, ", "))
}
