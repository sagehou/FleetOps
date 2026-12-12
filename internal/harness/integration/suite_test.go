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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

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

	code := m.Run()

	// A case that was declared in the catalogue but never reported means a test
	// was renamed or dropped without updating the catalogue; that is a harness
	// defect, so it fails the run.
	for _, problem := range rep.Verify(Catalogue()) {
		fmt.Fprintf(os.Stderr, "harness: %s\n", problem)
		rep.Log("harness", "catalogue problem: %s", problem)
		if code == 0 {
			code = 1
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
func startTopology(t *testing.T, ctx context.Context, opts topology.Options) *topology.Topology {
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

// isBusy reports whether err matches sentinel.
func isBusy(err error, sentinel error) bool {
	return errors.Is(err, sentinel)
}

// containsAll reports whether haystack contains every needle.
func containsAll(haystack string, needles ...string) bool {
	for _, needle := range needles {
		if !strings.Contains(haystack, needle) {
			return false
		}
	}

	return true
}

// sortedStrings returns a sorted copy.
func sortedStrings(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)

	return out
}

// artifactPath resolves a file under the artifact directory.
func artifactPath(name string) string {
	return filepath.Join(shared.dir, name)
}
