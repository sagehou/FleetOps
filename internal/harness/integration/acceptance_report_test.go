package integration

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const acceptedHeading = "## Accepted (verified)"

func requireReportIO(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readRenderedReport(t *testing.T, report *acceptanceReport) (string, acceptanceReportJSON) {
	t.Helper()
	dir := t.TempDir()
	mdPath := filepath.Join(dir, "report.md")
	jsonPath := filepath.Join(dir, "report.json")
	requireReportIO(t, writeAcceptanceJSON(jsonPath, report))
	requireReportIO(t, report.write(mdPath))
	md, err := os.ReadFile(mdPath)
	requireReportIO(t, err)
	raw, err := os.ReadFile(jsonPath)
	requireReportIO(t, err)
	var doc acceptanceReportJSON
	requireReportIO(t, json.Unmarshal(raw, &doc))
	return string(md), doc
}

func TestAcceptanceReportEarlyStop(t *testing.T) {
	for _, status := range []string{"", "failed", "passed"} {
		report := newAcceptanceReport()
		report.Status = status
		md, doc := readRenderedReport(t, report)
		if doc.Status != "failed" || !strings.Contains(md, "| status | failed |") ||
			strings.Contains(md, acceptedHeading) || !strings.Contains(md, "## Partial execution") {
			t.Errorf("empty report with status %q did not fail closed", status)
		}
	}
}

func TestAcceptanceReportFailureStates(t *testing.T) {
	cases := []struct{ name, status, failure string }{
		{"unset", "", ""},
		{"skipped", "skipped", ""},
		{"conflict", "passed", "failure-detail-152"},
		{"failed", "failed", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := newAcceptanceReport()
			report.Status, report.Failure = tc.status, tc.failure
			stepName := "custom step-" + tc.name
			report.step(stepName, "evidence-152", time.Now())
			assertion := "partial assertion " + tc.name + " <b>&|*_#"
			report.section("custom-section-"+tc.name, "Segment <152> & |", "TestAcceptanceReportFailureStates").assertion(assertion)

			md, doc := readRenderedReport(t, report)
			if doc.Status != "failed" {
				t.Errorf("JSON status = %q, want failed", doc.Status)
			}
			if !strings.Contains(md, "| status | failed |") {
				t.Errorf("Markdown status is not failed:\n%s", md)
			}
			if !strings.Contains(md, stepName) || !strings.Contains(md, "partial assertion "+tc.name) {
				t.Errorf("Markdown lost partial step or assertion")
			}
			if len(doc.Steps) != 1 || doc.Steps[0].Name != stepName {
				t.Errorf("JSON lost partial step")
			}
			if len(doc.Sections) != 1 || len(doc.Sections[0].Assertions) != 1 || doc.Sections[0].Assertions[0] != assertion {
				t.Errorf("JSON lost partial assertion")
			}
			if strings.Contains(md, acceptedHeading) {
				t.Errorf("failed report contains %q", acceptedHeading)
			}
			if strings.Contains(md, "can be closed") {
				t.Errorf("failed report advises closing the issue")
			}
			if tc.failure != "" && !strings.Contains(md, tc.failure) {
				t.Errorf("Markdown lost failure detail %q", tc.failure)
			}
		})
	}
}

func TestAcceptanceReportPassed(t *testing.T) {
	report := newAcceptanceReport()
	report.Status = "passed"
	started := time.Now()
	specialStep := "custom step <strong>sample</strong> & | * _ # [link](url)\nline2"
	report.step(specialStep, "evidence-only-152 | <b>&</b>\nline2", started)
	report.step("second step", "evidence-plain-152", started)

	assertionA := "first assertion <em>value</em> & | * _ # [link](url)\nline2"
	assertionB := "second assertion plain"
	report.section("custom-seg-a-152", "Segment <A> & | * _ #", "TestAcceptanceReportPassed").assertion(assertionA)
	report.section("custom-seg-b-152", "Segment B", "TestAcceptanceReportPassed").assertion(assertionB)

	md, doc := readRenderedReport(t, report)
	if doc.Status != "passed" {
		t.Errorf("JSON status = %q, want passed", doc.Status)
	}
	if !strings.Contains(md, "| status | passed |") {
		t.Errorf("Markdown status is not passed:\n%s", md)
	}
	_, accepted, ok := strings.Cut(md, acceptedHeading)
	if !ok {
		t.Fatalf("Markdown missing %q", acceptedHeading)
	}
	accepted, _, _ = strings.Cut(accepted, "\n## ")
	for _, token := range []string{"custom step", "second step", "first assertion", "second assertion"} {
		if !strings.Contains(accepted, token) {
			t.Errorf("Accepted section missing real entry %q", token)
		}
	}
	if len(doc.Steps) != 2 || doc.Steps[0].Name != specialStep || doc.Steps[1].Name != "second step" {
		t.Errorf("JSON lost recorded top-level steps")
	}
	if len(doc.Sections) != 2 ||
		len(doc.Sections[0].Assertions) != 1 || doc.Sections[0].Assertions[0] != assertionA ||
		len(doc.Sections[1].Assertions) != 1 || doc.Sections[1].Assertions[0] != assertionB {
		t.Errorf("JSON lost recorded section assertions")
	}
	for _, fixed := range []string{
		"First-run Web-protocol setup", "Native authentication", "Node draft and one-time enrollment", "Agent install contract", "Duplicate enrollment", "Signed telemetry",
		"Duplicate delivery", "Policy application", "Notification pipeline", "REST readback", "Agent reconnect and Control Plane restart", "SQLite busy", "Local CLI recovery",
		"Production Web bundle", "Signed Agent envelope", "Scoped RBAC", "Audit hash chain", "MCP 2026-07-28 transport",
	} {
		if strings.Contains(md, fixed) {
			t.Errorf("report contains fixed success entry %q", fixed)
		}
	}
	if strings.Contains(md, "can be closed") {
		t.Errorf("passed report advises closing the issue")
	}
	if strings.Contains(md, "<strong>") || strings.Contains(md, "<em>") || strings.Contains(md, "[link](url)") {
		t.Errorf("Markdown contains raw markup from recorded content")
	}
}
