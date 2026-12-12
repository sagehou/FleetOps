package report

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newRecorder(t *testing.T) *Recorder {
	t.Helper()

	recorder, err := New(Options{Dir: t.TempDir(), SuiteName: "test-suite"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	return recorder
}

func TestRecordRedactsFailureAndSteps(t *testing.T) {
	t.Parallel()

	recorder := newRecorder(t)
	secret := "registered" + "-" + "secret" + "-" + "value"
	recorder.Redactor().Register(secret)

	recorder.Record(Case{
		Name:    "case-1",
		Suite:   "suite",
		Status:  StatusFailed,
		Failure: "failed with " + secret,
		Steps:   []string{"used " + secret},
		Details: map[string]string{"token": secret},
	})

	cases := recorder.Cases()
	if len(cases) != 1 {
		t.Fatalf("cases = %d, want 1", len(cases))
	}
	if strings.Contains(cases[0].Failure, secret) {
		t.Errorf("failure still contains the secret: %q", cases[0].Failure)
	}
	if strings.Contains(strings.Join(cases[0].Steps, " "), secret) {
		t.Errorf("steps still contain the secret: %v", cases[0].Steps)
	}
	if strings.Contains(cases[0].Details["token"], secret) {
		t.Errorf("details still contain the secret: %q", cases[0].Details["token"])
	}
}

func TestSummarizeCountsEveryStatus(t *testing.T) {
	t.Parallel()

	recorder := newRecorder(t)
	recorder.Record(Case{Name: "a", Suite: "s", Status: StatusPassed})
	recorder.Record(Case{Name: "b", Suite: "s", Status: StatusFailed})
	recorder.Record(Case{Name: "c", Suite: "s", Status: StatusSkipped})

	summary := recorder.Summarize()
	if summary.Total != 3 || summary.Passed != 1 || summary.Failed != 1 || summary.Skipped != 1 {
		t.Errorf("summary = %+v, want 1 of each", summary)
	}
}

func TestWriteArtifactsProducesJUnitAndSummary(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	recorder, err := New(Options{Dir: dir, SuiteName: "test-suite"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	secret := "artifact-" + "secret-" + "value"
	recorder.Redactor().Register(secret)
	recorder.Log("component", "connecting with %s", secret)
	if _, err := recorder.WriteFile("notes.txt", []byte("value "+secret)); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	recorder.Record(Case{Name: "passing", Suite: "s", Status: StatusPassed, Steps: []string{"ok"}})
	recorder.Record(Case{Name: "skipped", Suite: "s", Status: StatusSkipped, Failure: "pending #9"})

	paths, err := recorder.WriteArtifacts()
	if err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}
	if len(paths) != 3 {
		t.Fatalf("artifacts = %d, want 3", len(paths))
	}

	for _, path := range []string{
		filepath.Join(dir, "junit.xml"),
		filepath.Join(dir, "summary.json"),
		filepath.Join(dir, "report.md"),
		filepath.Join(dir, "notes.txt"),
		filepath.Join(dir, "logs", "component.log"),
	} {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("artifact %s missing: %v", path, err)
		}
	}

	// Nothing written may contain the registered secret.
	walkErr := filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		body, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if strings.Contains(string(body), secret) {
			t.Errorf("artifact %s leaked a secret", path)
		}

		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk artifacts: %v", walkErr)
	}
}

func TestJUnitIsValidXML(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	recorder, err := New(Options{Dir: dir, SuiteName: "test-suite"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	recorder.Record(Case{Name: "case", Suite: "s", Status: StatusPassed, Duration: 5 * time.Millisecond})

	if _, err := recorder.WriteArtifacts(); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(dir, "junit.xml"))
	if err != nil {
		t.Fatalf("read JUnit: %v", err)
	}

	var doc junitSuites
	if err := xml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("JUnit is not valid XML: %v", err)
	}
	if doc.Tests != 1 {
		t.Errorf("tests = %d, want 1", doc.Tests)
	}
	if doc.Name != "test-suite" {
		t.Errorf("suite name = %q, want test-suite", doc.Name)
	}
}

func TestSummaryJSONIsValid(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	recorder, err := New(Options{Dir: dir, SuiteName: "test-suite"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	recorder.Record(Case{
		Name: "case", Suite: "s", Status: StatusPassed,
		Issue: "#53", Invariant: "persistence.1", Details: map[string]string{"k": "v"},
	})

	if _, err := recorder.WriteArtifacts(); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}

	body, err := os.ReadFile(filepath.Join(dir, "summary.json"))
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}

	var doc summaryDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("summary is not valid JSON: %v", err)
	}
	if len(doc.Cases) != 1 {
		t.Fatalf("cases = %d, want 1", len(doc.Cases))
	}
	if doc.Cases[0].Issue != "#53" {
		t.Errorf("issue = %q, want #53", doc.Cases[0].Issue)
	}
}

func TestVerifyDetectsMissingAndUnknownCases(t *testing.T) {
	t.Parallel()

	recorder := newRecorder(t)
	recorder.Record(Case{Name: "reported", Suite: "s", Status: StatusPassed})

	problems := recorder.Verify([]string{"s/reported", "s/declared-but-missing"})
	if len(problems) != 1 {
		t.Fatalf("problems = %v, want exactly one missing case", problems)
	}
	if !strings.Contains(problems[0], "declared-but-missing") {
		t.Errorf("problem should name the missing case: %v", problems)
	}

	problems = recorder.Verify([]string{"other/declared"})
	if len(problems) != 2 {
		t.Fatalf("problems = %v, want one for each mismatch", problems)
	}
}

func TestVerifyPassesWhenCatalogueMatches(t *testing.T) {
	t.Parallel()

	recorder := newRecorder(t)
	recorder.Record(Case{Name: "a", Suite: "s", Status: StatusPassed})
	recorder.Record(Case{Name: "b", Suite: "s", Status: StatusSkipped})

	if problems := recorder.Verify([]string{"s/a", "s/b"}); len(problems) != 0 {
		t.Fatalf("problems = %v, want none", problems)
	}
}

func TestNewRejectsEmptyDirectory(t *testing.T) {
	t.Parallel()

	if _, err := New(Options{}); err == nil {
		t.Fatal("expected an error for an empty artifact directory")
	}
}

func TestSanitizeProducesSafeNames(t *testing.T) {
	t.Parallel()

	cases := map[string]string{
		"a/b":      "a-b",
		"a b":      "a-b",
		"":         "unnamed",
		"..":       "-",
		"ok:value": "ok-value",
	}
	for input, want := range cases {
		if got := Sanitize(input); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", input, got, want)
		}
	}
}
