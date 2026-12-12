// Package report writes the harness artifacts that CI publishes and reviewers
// read: redacted component logs, a JUnit XML report and a machine-readable JSON
// summary.
//
// Every write goes through the shared redactor, so an artifact cannot leak a
// token the topology issued. A failed case still produces a complete report:
// the workflow uploads artifacts with `if: always()`.
package report

import (
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/sagehou/FleetOps/internal/harness/redact"
)

// Status is the outcome of one harness case.
type Status string

const (
	// StatusPassed means every expectation of the case held.
	StatusPassed Status = "passed"
	// StatusFailed means an expectation did not hold.
	StatusFailed Status = "failed"
	// StatusSkipped means the case was not applicable, for example because a
	// dependency it needs is not merged yet. A skip is reported explicitly and
	// never counts as a pass.
	StatusSkipped Status = "skipped"
)

// Case is one harness result.
type Case struct {
	// Name is the stable identifier shown in CI, for example
	// "topology/restart-control-plane". It never contains a timestamp.
	Name string
	// Suite groups cases in the report.
	Suite string
	// Description explains what invariant the case protects.
	Description string
	// Issue is the GitHub Issue that owns the covered behavior; feature issues
	// use it to find the cases they must keep green.
	Issue string
	// Invariant is the reviewed security or behavior invariant under test.
	Invariant string
	Status    Status
	Duration  time.Duration
	// Steps records what the case did, in order, for failure diagnosis.
	Steps []string
	// Failure is the diagnostic message when Status is StatusFailed.
	Failure string
	// Details holds redacted structured evidence, such as the injected fault and
	// the observed state.
	Details map[string]string
}

// Recorder accumulates cases and writes artifacts.
type Recorder struct {
	mu        sync.Mutex
	redactor  *redact.Redactor
	dir       string
	suiteName string
	started   time.Time
	cases     []Case
	logFiles  map[string]*logFile

	// sections are extra Markdown blocks appended to the human-readable report,
	// for facts that are not per-case results, such as threat-model coverage.
	sections []section
}

// section is one titled block of already-redacted Markdown lines.
type section struct {
	title string
	lines []string
}

// Options configures a recorder.
type Options struct {
	// Dir is the artifact directory. It is created if missing and must be
	// outside the repository.
	Dir string
	// SuiteName is the top-level name in the JUnit report.
	SuiteName string
	// Redactor sanitizes every artifact. A nil redactor is replaced by an empty
	// one rather than skipping redaction.
	Redactor *redact.Redactor
}

// NewRecorder creates a recorder writing into dir.
func NewRecorder(dir, suiteName string) (*Recorder, error) {
	return New(Options{Dir: dir, SuiteName: suiteName})
}

// New creates a recorder writing into opts.Dir.
func New(opts Options) (*Recorder, error) {
	if opts.Dir == "" {
		return nil, errors.New("report: empty artifact directory")
	}
	if err := os.MkdirAll(opts.Dir, 0o750); err != nil {
		return nil, fmt.Errorf("report: create artifact directory: %w", err)
	}

	name := opts.SuiteName
	if name == "" {
		name = "fleetops-integration"
	}
	redactor := opts.Redactor
	if redactor == nil {
		redactor = redact.New()
	}

	return &Recorder{
		redactor:  redactor,
		dir:       opts.Dir,
		suiteName: name,
		started:   time.Now().UTC(),
		logFiles:  make(map[string]*logFile),
	}, nil
}

// Redactor exposes the shared redactor so components log through the same
// instance the report uses.
func (r *Recorder) Redactor() *redact.Redactor {
	return r.redactor
}

// Dir reports the artifact directory.
func (r *Recorder) Dir() string {
	return r.dir
}

// Record appends a finished case. Steps, failure and details are redacted here,
// which is the last point before they reach disk.
func (r *Recorder) Record(c Case) {
	if c.Name == "" {
		c.Name = "unnamed"
	}
	if c.Status == "" {
		c.Status = StatusFailed
	}
	if len(c.Steps) > 0 {
		steps := make([]string, len(c.Steps))
		for i, step := range c.Steps {
			steps[i] = r.redactor.String(step)
		}
		c.Steps = steps
	}
	c.Failure = r.redactor.String(c.Failure)
	if len(c.Details) > 0 {
		details := make(map[string]string, len(c.Details))
		for key, value := range c.Details {
			details[r.redactor.String(key)] = r.redactor.String(value)
		}
		c.Details = details
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.cases = append(r.cases, c)
}

// AddSection appends a titled Markdown block to the human-readable report.
//
// It exists for run-level facts that the per-case table cannot express, such as
// how much of the threat model was actually proven. Lines are redacted at write
// time like every other artifact.
func (r *Recorder) AddSection(title string, lines []string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.sections = append(r.sections, section{title: title, lines: append([]string(nil), lines...)})
}

// Cases returns a copy of the recorded cases.
func (r *Recorder) Cases() []Case {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]Case(nil), r.cases...)
}

// Verify compares the recorded cases with the declared catalogue.
//
// A catalogue entry that was never reported means a case was renamed, removed or
// silently skipped by a build constraint. A recorded case that is not in the
// catalogue means the catalogue is stale. Either way the harness reports a
// defect, because coverage that shrinks without a diff is exactly the failure a
// required check must catch.
func (r *Recorder) Verify(catalogue []string) []string {
	recorded := make(map[string]bool, len(r.cases))
	for _, c := range r.cases {
		recorded[c.Suite+"/"+c.Name] = true
	}

	var problems []string
	declared := make(map[string]bool, len(catalogue))
	for _, id := range catalogue {
		declared[id] = true
		if !recorded[id] {
			problems = append(problems, fmt.Sprintf("catalogue case %q was not reported", id))
		}
	}
	for id := range recorded {
		if !declared[id] {
			problems = append(problems, fmt.Sprintf("case %q is reported but missing from the catalogue", id))
		}
	}
	sort.Strings(problems)

	return problems
}

// Summary counts cases by status.
type Summary struct {
	Total   int `json:"total"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
}

// Summarize counts the recorded cases.
func (r *Recorder) Summarize() Summary {
	var summary Summary
	for _, c := range r.Cases() {
		summary.Total++
		switch c.Status {
		case StatusPassed:
			summary.Passed++
		case StatusSkipped:
			summary.Skipped++
		default:
			summary.Failed++
		}
	}

	return summary
}

// Log appends a redacted line to the named component log. Components call it
// with a stable name such as "controlplane" or "mock-oidc".
func (r *Recorder) Log(component, format string, args ...any) {
	line := r.redactor.String(fmt.Sprintf(format, args...))

	r.mu.Lock()
	logf, ok := r.logFiles[component]
	if !ok {
		path := filepath.Join(r.dir, "logs", sanitize(component)+".log")
		file, err := openLogFile(path)
		if err != nil {
			// A log write never fails a case; the error path itself is the
			// diagnostic, and it carries no secret.
			r.mu.Unlock()
			fmt.Fprintf(os.Stderr, "harness: cannot open log %s: %v\n", path, err)

			return
		}
		logf = &logFile{file: file}
		r.logFiles[component] = logf
	}
	r.mu.Unlock()

	logf.write(time.Now().UTC(), line)
}

// Sanitize converts a case name into a file-system-safe fragment.
func Sanitize(name string) string {
	return sanitize(name)
}

func sanitize(name string) string {
	replacer := strings.NewReplacer("/", "-", " ", "-", ":", "-", "\\", "-", "..", "-")
	cleaned := replacer.Replace(strings.TrimSpace(name))
	if cleaned == "" {
		return "unnamed"
	}

	return cleaned
}

// WriteArtifacts writes every artifact and returns their paths.
//
// The returned error reports an I/O problem; case failures are data, not
// errors, and are read back from the summary.
func (r *Recorder) WriteArtifacts() ([]string, error) {
	r.closeLogs()

	var written []string
	junitPath := filepath.Join(r.dir, "junit.xml")
	if err := r.writeJUnit(junitPath); err != nil {
		return written, err
	}
	written = append(written, junitPath)

	summaryPath := filepath.Join(r.dir, "summary.json")
	if err := r.writeSummary(summaryPath); err != nil {
		return written, err
	}
	written = append(written, summaryPath)

	reportPath := filepath.Join(r.dir, "report.md")
	if err := r.writeMarkdown(reportPath); err != nil {
		return written, err
	}
	written = append(written, reportPath)

	sort.Strings(written)

	return written, nil
}

type junitSuites struct {
	XMLName  xml.Name     `xml:"testsuites"`
	Name     string       `xml:"name,attr"`
	Tests    int          `xml:"tests,attr"`
	Failures int          `xml:"failures,attr"`
	Skipped  int          `xml:"skipped,attr"`
	Time     string       `xml:"time,attr"`
	Suites   []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr"`
	Time     string      `xml:"time,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitProblem `xml:"failure,omitempty"`
	Skipped   *junitProblem `xml:"skipped,omitempty"`
	SystemOut string        `xml:"system-out,omitempty"`
}

type junitProblem struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

func (r *Recorder) writeJUnit(path string) error {
	cases := r.Cases()
	bySuite := make(map[string][]Case)
	order := make([]string, 0, 4)
	for _, c := range cases {
		suite := c.Suite
		if suite == "" {
			suite = "harness"
		}
		if _, ok := bySuite[suite]; !ok {
			order = append(order, suite)
		}
		bySuite[suite] = append(bySuite[suite], c)
	}
	sort.Strings(order)

	doc := junitSuites{Name: r.suiteName}
	elapsed := time.Since(r.started)
	for _, suiteName := range order {
		suiteCases := bySuite[suiteName]
		suite := junitSuite{Name: suiteName, Tests: len(suiteCases)}
		var suiteTime time.Duration
		for _, c := range suiteCases {
			suiteTime += c.Duration
			testCase := junitCase{
				Name:      c.Name,
				Classname: c.Suite,
				Time:      seconds(c.Duration),
				SystemOut: strings.Join(c.Steps, "\n"),
			}
			switch c.Status {
			case StatusPassed:
			case StatusSkipped:
				suite.Skipped++
				testCase.Skipped = &junitProblem{Message: "not applicable yet"}
			default:
				suite.Failures++
				testCase.Failure = &junitProblem{Message: c.Failure}
			}
			suite.Cases = append(suite.Cases, testCase)
		}
		suite.Time = seconds(suiteTime)
		doc.Tests += suite.Tests
		doc.Failures += suite.Failures
		doc.Skipped += suite.Skipped
		doc.Suites = append(doc.Suites, suite)
	}
	doc.Time = seconds(elapsed)

	body, err := xml.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("report: encode JUnit: %w", err)
	}

	return writeFile(path, append([]byte(xml.Header), append(body, '\n')...))
}

func seconds(d time.Duration) string {
	return fmt.Sprintf("%.3f", d.Seconds())
}

type summaryDocument struct {
	Suite      string            `json:"suite"`
	StartedAt  time.Time         `json:"startedAt"`
	FinishedAt time.Time         `json:"finishedAt"`
	DurationMS int64             `json:"durationMs"`
	Summary    Summary           `json:"summary"`
	Redactions int               `json:"redactions"`
	Cases      []summaryCaseFile `json:"cases"`
}

type summaryCaseFile struct {
	Name       string            `json:"name"`
	Suite      string            `json:"suite"`
	Status     Status            `json:"status"`
	Issue      string            `json:"issue,omitempty"`
	Invariant  string            `json:"invariant,omitempty"`
	DurationMS int64             `json:"durationMs"`
	Steps      []string          `json:"steps,omitempty"`
	Failure    string            `json:"failure,omitempty"`
	Details    map[string]string `json:"details,omitempty"`
}

func (r *Recorder) writeSummary(path string) error {
	finished := time.Now().UTC()
	doc := summaryDocument{
		Suite:      r.suiteName,
		StartedAt:  r.started,
		FinishedAt: finished,
		DurationMS: finished.Sub(r.started).Milliseconds(),
		Summary:    r.Summarize(),
		Redactions: r.redactor.Secrets(),
	}
	for _, c := range r.Cases() {
		doc.Cases = append(doc.Cases, summaryCaseFile{
			Name:       c.Name,
			Suite:      c.Suite,
			Status:     c.Status,
			Issue:      c.Issue,
			Invariant:  c.Invariant,
			DurationMS: c.Duration.Milliseconds(),
			Steps:      c.Steps,
			Failure:    c.Failure,
			Details:    c.Details,
		})
	}

	body, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("report: encode summary: %w", err)
	}

	return writeFile(path, append(body, '\n'))
}

func (r *Recorder) writeMarkdown(path string) error {
	summary := r.Summarize()

	var buf strings.Builder
	buf.WriteString("# FleetOps integration harness\n\n")
	fmt.Fprintf(&buf, "Suite: `%s`\n\n", r.suiteName)
	fmt.Fprintf(&buf, "| total | passed | failed | skipped |\n| --- | --- | --- | --- |\n| %d | %d | %d | %d |\n\n",
		summary.Total, summary.Passed, summary.Failed, summary.Skipped)

	buf.WriteString("| case | status | issue | invariant |\n| --- | --- | --- | --- |\n")
	for _, c := range r.Cases() {
		fmt.Fprintf(&buf, "| `%s/%s` | %s | %s | %s |\n", c.Suite, c.Name, c.Status, c.Issue, c.Invariant)
	}

	r.mu.Lock()
	sections := append([]section(nil), r.sections...)
	r.mu.Unlock()

	for _, block := range sections {
		fmt.Fprintf(&buf, "\n## %s\n\n", block.title)
		for _, line := range block.lines {
			fmt.Fprintf(&buf, "%s\n", r.redactor.String(line))
		}
	}

	failed := make([]Case, 0, summary.Failed)
	for _, c := range r.Cases() {
		if c.Status == StatusFailed {
			failed = append(failed, c)
		}
	}
	if len(failed) > 0 {
		buf.WriteString("\n## Failures\n\n")
		for _, c := range failed {
			fmt.Fprintf(&buf, "### `%s/%s`\n\n```text\n%s\n```\n\n", c.Suite, c.Name, c.Failure)
			if len(c.Steps) > 0 {
				buf.WriteString("Steps:\n\n```text\n")
				buf.WriteString(strings.Join(c.Steps, "\n"))
				buf.WriteString("\n```\n\n")
			}
		}
	}

	return writeFile(path, []byte(buf.String()))
}

func writeFile(path string, body []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("report: create %s: %w", dir, err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		return fmt.Errorf("report: write %s: %w", path, err)
	}

	return nil
}

// WriteFile writes an artifact with redaction applied.
func (r *Recorder) WriteFile(name string, body []byte) (string, error) {
	path := filepath.Join(r.dir, name)
	if err := writeFile(path, r.redactor.Bytes(body)); err != nil {
		return "", err
	}

	return path, nil
}

// WriteFileRaw writes an artifact without additional redaction for already-safe
// content, such as a SHA-256 manifest.
func (r *Recorder) WriteFileRaw(name string, body []byte) (string, error) {
	path := filepath.Join(r.dir, name)
	if err := writeFile(path, body); err != nil {
		return "", err
	}

	return path, nil
}

type logFile struct {
	mu   sync.Mutex
	file *os.File
}

func openLogFile(path string) (*os.File, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open log file: %w", err)
	}

	return file, nil
}

func (l *logFile) write(at time.Time, line string) {
	if l.file == nil {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	_, _ = io.WriteString(l.file, at.Format("2006-01-02T15:04:05.000Z07:00")+" "+line+"\n")
}

func (r *Recorder) closeLogs() {
	r.mu.Lock()
	defer r.mu.Unlock()

	for name, logf := range r.logFiles {
		logf.mu.Lock()
		if logf.file != nil {
			_ = logf.file.Sync()
			_ = logf.file.Close()
			logf.file = nil
		}
		logf.mu.Unlock()
		delete(r.logFiles, name)
	}
}
