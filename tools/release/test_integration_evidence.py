#!/usr/bin/env python3
"""Unit tests for the Issue #150 integration evidence checker."""

from __future__ import annotations

import contextlib
import copy
import hashlib
import io
import json
import pathlib
import tempfile
import unittest
import xml.etree.ElementTree as ET

import integration_evidence as evidence

COMMIT_A = "a" * 40
COMMIT_B = "b" * 40
RUN_A = "1001"
RUN_B = "1002"

SKIPPED_CASES = (
    ("e2e", "duplicate-plan-submission-returns-original-task"),
    ("e2e", "fingerprint-change-invalidates-approval"),
    ("e2e", "unknown-result-reconciled"),
    ("mcp", "recheck-on-call"),
)


def base_cases() -> list[dict[str, str]]:
    cases: list[dict[str, str]] = []
    for case_id in evidence.REQUIRED_CASES:
        suite, name = case_id.split("/", 1)
        cases.append({"name": name, "suite": suite, "status": "passed"})
    for suite, name in SKIPPED_CASES:
        cases.append({"name": name, "suite": suite, "status": "skipped", "failure": "pending"})
    return cases


def build_summary(cases: list[dict[str, str]], *, suite: str = "fleetops-integration") -> dict:
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    for case in cases:
        counts[case["status"]] += 1
    return {
        "suite": suite,
        "startedAt": "2026-01-01T00:00:00Z",
        "finishedAt": "2026-01-01T00:00:01Z",
        "durationMs": 1000,
        "summary": {"total": len(cases), **counts},
        "redactions": 0,
        "cases": cases,
    }


def build_junit(cases: list[dict[str, str]], *, suite: str = "fleetops-integration") -> bytes:
    root = ET.Element(
        "testsuites",
        {
            "name": suite,
            "tests": str(len(cases)),
            "failures": str(sum(1 for case in cases if case["status"] == "failed")),
            "skipped": str(sum(1 for case in cases if case["status"] == "skipped")),
            "time": "1.000",
        },
    )
    grouped: dict[str, list[dict[str, str]]] = {}
    for case in cases:
        grouped.setdefault(case["suite"], []).append(case)
    for suite_name in sorted(grouped):
        group = grouped[suite_name]
        suite_element = ET.SubElement(
            root,
            "testsuite",
            {
                "name": suite_name,
                "tests": str(len(group)),
                "failures": str(sum(1 for case in group if case["status"] == "failed")),
                "skipped": str(sum(1 for case in group if case["status"] == "skipped")),
                "time": "1.000",
            },
        )
        for case in group:
            testcase = ET.SubElement(
                suite_element,
                "testcase",
                {"name": case["name"], "classname": suite_name, "time": "0.000"},
            )
            if case["status"] == "skipped":
                ET.SubElement(testcase, "skipped", {"message": "synthetic skip"})
            elif case["status"] == "failed":
                ET.SubElement(testcase, "failure", {"message": "synthetic failure"})
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def base_report() -> dict:
    step = {"Name": "synthetic step", "Evidence": "synthetic evidence", "Duration": 1}
    return {
        "status": "passed",
        "started": "2026-01-01T00:00:00Z",
        "steps": [dict(step)],
        "sections": [
            {
                "id": section_id,
                "title": "synthetic section",
                "test": "TestSynthetic",
                "started": "2026-01-01T00:00:00Z",
                "duration": 1,
                "steps": [dict(step)],
                "assertions": ["synthetic assertion"],
            }
            for section_id in evidence.REQUIRED_SECTIONS
        ],
        "versions": {},
        "details": {},
    }


def write_fixture(
    root: pathlib.Path,
    *,
    cases: list[dict[str, str]] | None = None,
    summary: dict | None = None,
    junit_xml: bytes | None = None,
    report: dict | None = None,
    raw_summary: bytes | None = None,
    raw_junit: bytes | None = None,
    raw_report: bytes | None = None,
    omit: tuple[str, ...] = (),
) -> pathlib.Path:
    root = pathlib.Path(root)
    cases = base_cases() if cases is None else cases
    summary_bytes = (
        raw_summary
        if raw_summary is not None
        else json.dumps(summary if summary is not None else build_summary(cases)).encode("utf-8")
    )
    junit_bytes = (
        raw_junit
        if raw_junit is not None
        else (junit_xml if junit_xml is not None else build_junit(cases))
    )
    report_bytes = (
        raw_report
        if raw_report is not None
        else json.dumps(report if report is not None else base_report()).encode("utf-8")
    )
    payloads = {
        "summary.json": summary_bytes,
        "junit.xml": junit_bytes,
        "acceptance/report.json": report_bytes,
    }
    for relative in evidence.REPORT_FILES:
        if relative in omit:
            continue
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payloads[relative])
    return root


class IntegrationEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._temporary.name)

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def run_cli(self, *arguments: str) -> tuple[int, str, str]:
        stdout, stderr = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            code = evidence.main(list(arguments))
        return code, stdout.getvalue(), stderr.getvalue()

    def assertRejected(self, callable_, *args: object) -> None:
        with self.assertRaises(evidence.EvidenceError):
            callable_(*args)

    def release_cli(self, commit: str = COMMIT_A, run_id: str = RUN_A) -> tuple[int, str, str]:
        return self.run_cli(
            "verify-release", "--directory", str(self.root), "--commit", commit, "--run-id", run_id
        )

    def test_release_requires_all_four_cases_and_the_original_binding(self) -> None:
        cases = base_cases()
        for case in cases:
            case["status"] = "passed"
            case.pop("failure", None)
        write_fixture(self.root, cases=cases)
        evidence.record(self.root, COMMIT_A, RUN_A)
        code, out, err = self.release_cli()
        self.assertEqual((code, err), (0, ""))
        for suite, name in SKIPPED_CASES:
            self.assertIn(f"release required: {suite}/{name}", out)
        self.assertEqual(self.release_cli(commit=COMMIT_B)[0], 1)
        self.assertEqual(self.release_cli(run_id=RUN_B)[0], 1)

    def test_release_rejects_each_absent_skipped_or_failed_case(self) -> None:
        for suite, name in SKIPPED_CASES:
            for fault in ("missing", "skipped", "failed"):
                with self.subTest(case=name, fault=fault):
                    cases = base_cases()
                    for case in cases:
                        case["status"] = "passed"
                        case.pop("failure", None)
                        if (case["suite"], case["name"]) != (suite, name):
                            continue
                        if fault == "missing":
                            # Preserve the total and substitute an unrelated passing case.
                            case["name"] = "SECRET-SUBSTITUTE"
                        else:
                            case.update(status=fault, failure="SECRET-DETAIL")
                    write_fixture(self.root, cases=cases)
                    if fault == "failed":
                        self.assertRejected(evidence.record, self.root, COMMIT_A, RUN_A)
                    else:
                        # A valid daily binding must not satisfy the release gate.
                        evidence.record(self.root, COMMIT_A, RUN_A)
                    code, out, err = self.release_cli()
                    self.assertEqual(code, 1)
                    self.assertIn("failed integration case" if fault == "failed" else "release case", err)
                    self.assertNotIn("SECRET", out + err)

    def test_record_and_verify_roundtrip(self) -> None:
        write_fixture(self.root)
        code, out, err = self.run_cli(
            "record", "--directory", str(self.root), "--commit", COMMIT_A, "--run-id", RUN_A
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for case_id in evidence.REQUIRED_CASES:
            self.assertIn(f"required: {case_id}", out)
        self.assertIn("skipped: 4", out)
        for label in ("S01", "S06", "W04", "S07"):
            self.assertIn(f"skip: {label}", out)

        record_path = self.root / evidence.EVIDENCE_FILE
        record_bytes = record_path.read_bytes()
        document = json.loads(record_bytes)
        self.assertEqual(document["commit"], COMMIT_A)
        self.assertEqual(document["run_id"], RUN_A)
        self.assertEqual(document["required"], list(evidence.REQUIRED_CASES))
        self.assertEqual(document["skipped"], ["S01", "S06", "W04", "S07"])
        for relative in evidence.REPORT_FILES:
            expected = hashlib.sha256((self.root / relative).read_bytes()).hexdigest()
            self.assertEqual(document["digests"][relative], expected)

        before = sorted(path.relative_to(self.root).as_posix() for path in self.root.rglob("*"))
        validation = evidence.verify(self.root, COMMIT_A, RUN_A)
        self.assertEqual(validation.skipped, ["S01", "S06", "W04", "S07"])
        after = sorted(path.relative_to(self.root).as_posix() for path in self.root.rglob("*"))
        self.assertEqual(before, after)
        self.assertEqual(record_path.read_bytes(), record_bytes)

        code, out, err = self.run_cli(
            "verify", "--directory", str(self.root), "--commit", COMMIT_A, "--run-id", RUN_A
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for case_id in evidence.REQUIRED_CASES:
            self.assertIn(f"required: {case_id}", out)
        self.assertIn("skipped: 4", out)

    def test_unknown_skip_uses_safe_placeholder(self) -> None:
        cases = base_cases() + [
            {
                "name": "SECRET-SKIP-NAME",
                "suite": "e2e",
                "status": "skipped",
                "failure": "SECRET-SKIP-REASON",
            }
        ]
        write_fixture(self.root, cases=cases)
        validation = evidence.record(self.root, COMMIT_A, RUN_A)
        self.assertEqual(validation.skipped[-1], evidence.SAFE_SKIP_PLACEHOLDER)
        record_text = (self.root / evidence.EVIDENCE_FILE).read_text(encoding="utf-8")
        self.assertNotIn("SECRET", record_text)
        code, out, err = self.run_cli(
            "verify", "--directory", str(self.root), "--commit", COMMIT_A, "--run-id", RUN_A
        )
        self.assertEqual(code, 0)
        self.assertNotIn("SECRET", out + err + record_text)
        self.assertIn("skipped: 5", out)
        self.assertIn(f"skip: {evidence.SAFE_SKIP_PLACEHOLDER}", out)

    def test_contradictory_results_rejected(self) -> None:
        failed = base_cases()
        failed[0]["failure"] = "unexpected failure"
        suite = "other-suite"
        junit = build_junit(base_cases())
        variants = {
            "passed-with-failure": {"cases": failed},
            "wrong-suite-in-both": {
                "summary": build_summary(base_cases(), suite=suite),
                "junit_xml": build_junit(base_cases(), suite=suite),
            },
            "unexpected-status": {
                "raw_junit": junit.replace(b"<testcase ", b'<testcase status="skipped" ', 1)
            },
            "nested-skip": {
                "raw_junit": junit.replace(b" />", b"><system-out><skipped/></system-out></testcase>", 1)
            },
        }
        for label, options in variants.items():
            with self.subTest(label=label):
                root = self.root / label
                write_fixture(root, **options)
                self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

    def test_required_cases_must_pass(self) -> None:
        first = evidence.REQUIRED_CASES[0]
        missing_both = [case for case in base_cases() if f"{case['suite']}/{case['name']}" != first]
        required_skipped = copy.deepcopy(base_cases())
        required_skipped[0]["status"] = "skipped"
        required_failed = copy.deepcopy(base_cases())
        required_failed[0]["status"] = "failed"
        junit_missing = [case for case in base_cases() if f"{case['suite']}/{case['name']}" != first]

        variants = {
            "missing-both": {"cases": missing_both},
            "required-skipped": {"cases": required_skipped},
            "required-failed": {"cases": required_failed},
            "junit-missing": {
                "summary": build_summary(base_cases()),
                "junit_xml": build_junit(junit_missing),
            },
        }
        for label, options in variants.items():
            with self.subTest(label=label):
                root = self.root / label
                write_fixture(root, **options)
                self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)
                self.assertFalse((root / evidence.EVIDENCE_FILE).exists())

    def test_failed_case_and_failed_acceptance_rejected(self) -> None:
        failed_cases = base_cases() + [
            {"name": "optional-failure", "suite": "e2e", "status": "failed"}
        ]
        root = self.root / "failed-case"
        write_fixture(root, cases=failed_cases)
        self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

        failed_report = base_report()
        failed_report["status"] = "failed"
        root = self.root / "failed-report"
        write_fixture(root, report=failed_report)
        self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

    def test_metadata_counts_uniqueness_and_types(self) -> None:
        total_wrong = build_summary(base_cases())
        total_wrong["summary"]["total"] = 11
        skipped_as_pass = build_summary(base_cases())
        skipped_as_pass["summary"]["passed"] = 10
        skipped_as_pass["summary"]["skipped"] = 0
        wrong_suite = build_summary(base_cases(), suite="other-suite")
        duplicate_summary = base_cases() + [copy.deepcopy(base_cases()[0])]
        duplicate_junit = base_cases() + [copy.deepcopy(base_cases()[0])]
        duplicate_section = base_report()
        duplicate_section["sections"].append(copy.deepcopy(duplicate_section["sections"][0]))
        wrong_type_summary = build_summary(base_cases())
        wrong_type_summary["summary"]["total"] = "10"
        bool_summary = build_summary(base_cases())
        bool_summary["summary"]["passed"] = True
        wrong_type_step = base_report()
        wrong_type_step["steps"][0]["Duration"] = "1"

        variants = {
            "total-wrong": {"summary": total_wrong},
            "skipped-as-pass": {"summary": skipped_as_pass},
            "wrong-suite": {"summary": wrong_suite},
            "duplicate-summary": {"cases": duplicate_summary},
            "duplicate-junit": {
                "summary": build_summary(base_cases()),
                "junit_xml": build_junit(duplicate_junit),
            },
            "duplicate-json-key": {
                "raw_summary": b'{"suite": "fleetops-integration", "suite": "fleetops-integration"}'
            },
            "duplicate-section": {"report": duplicate_section},
            "junit-root-count": {
                "raw_junit": build_junit(base_cases()).replace(b'tests="10"', b'tests="9"', 1)
            },
            "junit-type": {
                "raw_junit": build_junit(base_cases()).replace(b'tests="10"', b'tests="ten"', 1)
            },
            "summary-type": {"summary": wrong_type_summary},
            "summary-bool": {"summary": bool_summary},
            "step-type": {"report": wrong_type_step},
        }
        for label, options in variants.items():
            with self.subTest(label=label):
                root = self.root / label
                write_fixture(root, **options)
                self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

    def test_status_alignment_rejected(self) -> None:
        summary_cases = copy.deepcopy(base_cases())
        summary_cases[-1]["status"] = "passed"
        del summary_cases[-1]["failure"]
        root = self.root / "summary-passed"
        write_fixture(
            root,
            summary=build_summary(summary_cases),
            junit_xml=build_junit(base_cases()),
        )
        self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

        junit_cases = copy.deepcopy(base_cases())
        junit_cases[-1]["status"] = "passed"
        root = self.root / "junit-passed"
        write_fixture(
            root,
            summary=build_summary(base_cases()),
            junit_xml=build_junit(junit_cases),
        )
        self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

    def test_acceptance_steps_and_sections_required(self) -> None:
        missing_steps = base_report()
        missing_steps["steps"] = []
        missing_section = base_report()
        missing_section["sections"] = missing_section["sections"][:-1]
        empty_section_steps = base_report()
        empty_section_steps["sections"][0]["steps"] = []
        empty_assertions = base_report()
        empty_assertions["sections"][0]["assertions"] = []
        blank_assertion = base_report()
        blank_assertion["sections"][0]["assertions"] = ["  "]
        missing_evidence = base_report()
        del missing_evidence["steps"][0]["Evidence"]
        bool_duration = base_report()
        bool_duration["steps"][0]["Duration"] = True

        variants = {
            "missing-file": {"omit": ("acceptance/report.json",)},
            "missing-steps": {"report": missing_steps},
            "missing-section": {"report": missing_section},
            "empty-section-steps": {"report": empty_section_steps},
            "empty-assertions": {"report": empty_assertions},
            "blank-assertion": {"report": blank_assertion},
            "missing-evidence": {"report": missing_evidence},
            "bool-duration": {"report": bool_duration},
        }
        for label, options in variants.items():
            with self.subTest(label=label):
                root = self.root / label
                write_fixture(root, **options)
                self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)

    def test_corrupt_and_untrusted_reports_rejected(self) -> None:
        entity_xml = b"""<?xml version="1.0"?>
<!DOCTYPE testsuites [<!ENTITY secret "SECRET-ENTITY-VALUE">]>
<testsuites name="fleetops-integration" tests="1" failures="0" skipped="0" time="0">
  <testsuite name="e2e" tests="1" failures="0" skipped="0" time="0">
    <testcase name="x" classname="e2e" time="0"/>
  </testsuite>
</testsuites>"""
        external_xml = b"""<?xml version="1.0"?>
<!DOCTYPE testsuites SYSTEM "http://example.invalid/evil.dtd">
<testsuites name="fleetops-integration" tests="0" failures="0" skipped="0" time="0"/>"""

        variants = {
            "bad-summary-json": {"raw_summary": b"{not json"},
            "bad-junit-xml": {"raw_junit": b"<testsuites>"},
            "junit-entity": {"raw_junit": entity_xml},
            "junit-external": {"raw_junit": external_xml},
            "missing-summary": {"omit": ("summary.json",)},
            "missing-junit": {"omit": ("junit.xml",)},
        }
        for label, options in variants.items():
            with self.subTest(label=label):
                root = self.root / label
                write_fixture(root, **options)
                self.assertRejected(evidence.record, root, COMMIT_A, RUN_A)
                self.assertFalse((root / evidence.EVIDENCE_FILE).exists())

        root = self.root / "entity-cli"
        write_fixture(root, raw_junit=entity_xml)
        code, out, err = self.run_cli(
            "record", "--directory", str(root), "--commit", COMMIT_A, "--run-id", RUN_A
        )
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", out + err)
        self.assertFalse((root / evidence.EVIDENCE_FILE).exists())

        root = self.root / "secret-error"
        write_fixture(root, raw_summary=b'{"suite": "SECRET-VALUE"}')
        code, out, err = self.run_cli(
            "record", "--directory", str(root), "--commit", COMMIT_A, "--run-id", RUN_A
        )
        self.assertEqual(code, 1)
        self.assertNotIn("SECRET", out + err)

    def test_cross_commit_run_and_content_changes_rejected(self) -> None:
        write_fixture(self.root)
        evidence.record(self.root, COMMIT_A, RUN_A)
        record_path = self.root / evidence.EVIDENCE_FILE
        original_record = record_path.read_bytes()

        for commit, run_id in ((COMMIT_B, RUN_A), (COMMIT_A, RUN_B), (COMMIT_B, RUN_B)):
            with self.subTest(commit=commit, run_id=run_id):
                self.assertRejected(evidence.verify, self.root, commit, run_id)
                self.assertEqual(record_path.read_bytes(), original_record)

        changed_report = base_report()
        changed_report["steps"].append(
            {"Name": "changed step", "Evidence": "changed evidence", "Duration": 2}
        )
        write_fixture(self.root, report=changed_report)
        self.assertRejected(evidence.verify, self.root, COMMIT_A, RUN_A)
        self.assertEqual(record_path.read_bytes(), original_record)

        write_fixture(self.root, raw_summary=b"{broken")
        self.assertRejected(evidence.verify, self.root, COMMIT_A, RUN_A)
        self.assertEqual(record_path.read_bytes(), original_record)

    def test_tampered_evidence_record_rejected(self) -> None:
        variants = ("commit", "run-id", "digest", "required", "skipped", "type", "duplicate")
        for label in variants:
            with self.subTest(label=label):
                root = self.root / label
                write_fixture(root)
                evidence.record(root, COMMIT_A, RUN_A)
                record_path = root / evidence.EVIDENCE_FILE
                original = record_path.read_bytes()
                if label == "duplicate":
                    tampered = b'{"commit": "a", "commit": "a"}'
                else:
                    document = json.loads(original)
                    if label == "commit":
                        document["commit"] = COMMIT_B
                    elif label == "run-id":
                        document["run_id"] = RUN_B
                    elif label == "digest":
                        document["digests"]["summary.json"] = "0" * 64
                    elif label == "required":
                        document["required"] = document["required"][:-1]
                    elif label == "skipped":
                        document["skipped"] = []
                    elif label == "type":
                        document["commit"] = 123
                    tampered = json.dumps(document).encode("utf-8")
                record_path.write_bytes(tampered)
                self.assertRejected(evidence.verify, root, COMMIT_A, RUN_A)
                self.assertEqual(record_path.read_bytes(), tampered)

    def test_missing_record_and_invalid_arguments_rejected(self) -> None:
        write_fixture(self.root)
        self.assertRejected(evidence.verify, self.root, COMMIT_A, RUN_A)
        self.assertFalse((self.root / evidence.EVIDENCE_FILE).exists())

        code, out, err = self.run_cli(
            "record", "--directory", str(self.root), "--commit", "short", "--run-id", RUN_A
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertNotIn("short", err)
        self.assertFalse((self.root / evidence.EVIDENCE_FILE).exists())

        code, out, err = self.run_cli(
            "verify", "--directory", str(self.root), "--commit", COMMIT_A, "--run-id", "12a"
        )
        self.assertEqual(code, 1)
        self.assertEqual(out, "")

        self.assertRejected(evidence.record, self.root / "missing-directory", COMMIT_A, RUN_A)


if __name__ == "__main__":
    unittest.main()
