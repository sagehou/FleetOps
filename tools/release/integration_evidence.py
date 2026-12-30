#!/usr/bin/env python3
"""Validate FleetOps integration-harness evidence for Issue #150.

The required integration job publishes three reports: ``summary.json``,
``junit.xml`` and ``acceptance/report.json``.  ``record`` validates them and
binds their SHA-256 digests to the tested commit and Actions run ID in
``integration-evidence.json``.  ``verify`` re-validates both the reports and
the binding without ever writing to the directory. The release workflow uses
``verify-release`` to additionally enforce the V1 task and MCP cases.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass

# Minimum required evidence, Issue #150.
REQUIRED_CASES = (
    "e2e/cross-module-vertical-slice",
    "e2e/enrollment-bootstrap",
    "mcp/product-transport",
    "mcp/cross-revision-conformance",
    "mcp/legacy-transport-is-refused",
    "mcp/compatibility-session-handshake",
)
REQUIRED_SECTIONS = (
    "rbac-scoped-accounts",
    "mcp-2026-transport",
    "identity-signed-authorization",
    "audit-hash-chain",
)

# V1 release requirements beyond the everyday CI baseline (#181).
# Only these fixed labels, or a safe placeholder, are ever emitted; a case
# name or failure text from a report is never echoed.
RELEASE_CASES = {
    "e2e/duplicate-plan-submission-returns-original-task": "S01",
    "e2e/fingerprint-change-invalidates-approval": "S06",
    "e2e/unknown-result-reconciled": "W04",
    "mcp/recheck-on-call": "S07",
}
SAFE_SKIP_PLACEHOLDER = "UNMAPPED"

REPORT_FILES = ("summary.json", "junit.xml", "acceptance/report.json")
EVIDENCE_FILE = "integration-evidence.json"

COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
RUN_ID_RE = re.compile(r"^[0-9]+$")
XML_INT_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
XML_TIME_RE = re.compile(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$")
XML_DECLARATION_RE = re.compile(
    r"<!\s*(?:DOCTYPE|ENTITY|ELEMENT|ATTLIST|NOTATION)\b", re.IGNORECASE
)

VALID_STATUSES = frozenset({"passed", "failed", "skipped"})


class EvidenceError(Exception):
    """A validation rejection with a fixed, safe diagnostic code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class Validation:
    suite: str
    cases: dict[str, str]
    skipped: list[str]


def _fail(code: str) -> None:
    raise EvidenceError(code)


# ---------------------------------------------------------------------------
# Strict parsers
# ---------------------------------------------------------------------------


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            _fail("duplicate JSON key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> object:
    _fail("invalid JSON constant")


def _strict_json(data: bytes, description: str) -> object:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        _fail(f"{description} is not UTF-8 JSON")
    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
        )
    except EvidenceError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError):
        _fail(f"{description} is not valid JSON")


def _object(value: object, label: str) -> dict[str, object]:
    if type(value) is not dict:
        _fail(f"{label} must be a JSON object")
    return value


def _array(value: object, label: str) -> list[object]:
    if type(value) is not list:
        _fail(f"{label} must be a JSON array")
    return value


def _string(value: object, label: str, *, nonempty: bool = False) -> str:
    if type(value) is not str or (nonempty and not value.strip()):
        if nonempty:
            _fail(f"{label} must be a non-empty string")
        _fail(f"{label} must be a string")
    return value


def _integer(value: object, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        _fail(f"{label} must be an integer >= {minimum}")
    return value


def _optional_string(obj: dict[str, object], key: str, label: str, *, nonempty: bool = False) -> None:
    if key in obj:
        _string(obj[key], label, nonempty=nonempty)


def _optional_integer(obj: dict[str, object], key: str, label: str) -> None:
    if key in obj:
        _integer(obj[key], label)


def _optional_string_map(obj: dict[str, object], key: str, label: str) -> None:
    if key not in obj:
        return
    mapping = _object(obj[key], label)
    for map_key, map_value in mapping.items():
        if type(map_key) is not str or type(map_value) is not str:
            _fail(f"{label} must map strings to strings")


def _read_relative(directory: pathlib.Path, relative: str) -> bytes:
    path = directory / relative
    try:
        root = directory.resolve(strict=True)
        target = path.resolve(strict=True)
        target.relative_to(root)
        if path.is_symlink() or not target.is_file():
            _fail(f"missing {relative}")
        return target.read_bytes()
    except EvidenceError:
        raise
    except (OSError, ValueError, RuntimeError):
        _fail(f"missing {relative}")


# ---------------------------------------------------------------------------
# Report validation
# ---------------------------------------------------------------------------


def _validate_summary(data: bytes) -> tuple[str, dict[str, str]]:
    doc = _object(_strict_json(data, "summary.json"), "summary.json")
    suite = _string(doc.get("suite"), "summary suite", nonempty=True)
    meta = _object(doc.get("summary"), "summary metadata")
    total = _integer(meta.get("total"), "summary total")
    passed = _integer(meta.get("passed"), "summary passed")
    failed = _integer(meta.get("failed"), "summary failed")
    skipped = _integer(meta.get("skipped"), "summary skipped")

    _optional_string(doc, "startedAt", "summary startedAt")
    _optional_string(doc, "finishedAt", "summary finishedAt")
    _optional_integer(doc, "durationMs", "summary durationMs")
    _optional_integer(doc, "redactions", "summary redactions")

    raw_cases = _array(doc.get("cases"), "summary cases")
    cases: dict[str, str] = {}
    counts = {"passed": 0, "failed": 0, "skipped": 0}
    for raw_case in raw_cases:
        case = _object(raw_case, "summary case")
        name = _string(case.get("name"), "summary case name", nonempty=True)
        case_suite = _string(case.get("suite"), "summary case suite", nonempty=True)
        status = _string(case.get("status"), "summary case status", nonempty=True)
        if status == "passed" and case.get("failure"):
            _fail("passed case includes failure details")
        if status not in VALID_STATUSES:
            _fail("summary case has an invalid status")

        _optional_string(case, "issue", "summary case issue")
        _optional_string(case, "invariant", "summary case invariant")
        _optional_string(case, "failure", "summary case failure")
        _optional_integer(case, "durationMs", "summary case durationMs")
        if "steps" in case:
            for step in _array(case["steps"], "summary case steps"):
                _string(step, "summary case step")
        _optional_string_map(case, "details", "summary case details")

        case_id = f"{case_suite}/{name}"
        if case_id in cases:
            _fail("duplicate summary case id")
        cases[case_id] = status
        counts[status] += 1

    if (
        total != len(cases)
        or passed != counts["passed"]
        or failed != counts["failed"]
        or skipped != counts["skipped"]
    ):
        _fail("summary metadata counts do not match cases")
    if counts["failed"] > 0:
        _fail("failed integration case")
    return suite, cases


def _xml_int(element: ET.Element, attr: str, label: str) -> int:
    value = element.get(attr)
    if value is None or len(value) > 12 or not XML_INT_RE.fullmatch(value):
        _fail(f"{label} {attr} must be a non-negative integer")
    return int(value)


def _xml_time(element: ET.Element, label: str) -> None:
    value = element.get("time")
    if value is not None and not XML_TIME_RE.fullmatch(value):
        _fail(f"{label} time must be a non-negative number")


def _validate_junit(data: bytes) -> tuple[str, dict[str, str]]:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        _fail("junit.xml is not UTF-8 XML")
    if "\x00" in text or XML_DECLARATION_RE.search(text):
        _fail("junit.xml contains an untrusted XML declaration")
    try:
        root = ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError, LookupError):
        _fail("junit.xml is not valid XML")

    if root.tag != "testsuites":
        _fail("junit.xml root must be testsuites")
    suite_name = root.get("name")
    if not suite_name:
        _fail("junit.xml root name is missing")
    root_tests = _xml_int(root, "tests", "junit.xml")
    root_failures = _xml_int(root, "failures", "junit.xml")
    root_skipped = _xml_int(root, "skipped", "junit.xml")
    _xml_time(root, "junit.xml")
    if root.get("errors") is not None and _xml_int(root, "errors", "junit.xml") > 0:
        _fail("failed integration case")

    cases: dict[str, str] = {}
    seen_suites: set[str] = set()
    total_cases = 0
    total_failures = 0
    total_skipped = 0

    for suite in list(root):
        if suite.tag != "testsuite":
            _fail("junit.xml has an unexpected element")
        name = suite.get("name")
        if not name:
            _fail("junit.xml suite name is missing")
        if name in seen_suites:
            _fail("duplicate junit.xml suite name")
        seen_suites.add(name)

        suite_tests = _xml_int(suite, "tests", "junit.xml suite")
        suite_failures = _xml_int(suite, "failures", "junit.xml suite")
        suite_skipped = _xml_int(suite, "skipped", "junit.xml suite")
        _xml_time(suite, "junit.xml suite")
        if suite.get("errors") is not None and _xml_int(suite, "errors", "junit.xml suite") > 0:
            _fail("failed integration case")

        actual_tests = 0
        actual_failures = 0
        actual_skipped = 0
        for testcase in list(suite):
            if testcase.tag != "testcase":
                _fail("junit.xml suite has an unexpected element")
            case_name = testcase.get("name")
            if not case_name:
                _fail("junit.xml testcase name is missing")
            if testcase.get("classname") != name:
                _fail("junit.xml testcase classname does not match suite")
            _xml_time(testcase, "junit.xml testcase")

            if testcase.get("status") is not None or testcase.get("result") is not None:
                _fail("unexpected junit.xml status attribute")
            status_children: list[str] = []
            for item in list(testcase):
                if len(item):
                    _fail("junit.xml testcase has nested content")
                if item.tag in ("failure", "error", "skipped"):
                    status_children.append(item.tag)
                elif item.tag not in ("system-out", "system-err"):
                    _fail("junit.xml testcase has an unexpected element")
            if len(status_children) > 1:
                _fail("junit.xml testcase has conflicting status elements")
            if status_children and status_children[0] in ("failure", "error"):
                status = "failed"
            elif status_children:
                status = "skipped"
            else:
                status = "passed"

            case_id = f"{name}/{case_name}"
            if case_id in cases:
                _fail("duplicate junit.xml case id")
            cases[case_id] = status
            actual_tests += 1
            if status == "failed":
                actual_failures += 1
            elif status == "skipped":
                actual_skipped += 1

        if (
            suite_tests != actual_tests
            or suite_failures != actual_failures
            or suite_skipped != actual_skipped
        ):
            _fail("junit.xml suite metadata counts do not match testcases")
        total_cases += actual_tests
        total_failures += actual_failures
        total_skipped += actual_skipped

    if (
        root_tests != total_cases
        or root_failures != total_failures
        or root_skipped != total_skipped
    ):
        _fail("junit.xml metadata counts do not match testcases")
    if total_failures > 0:
        _fail("failed integration case")
    return suite_name, cases


def _validate_step(raw_step: object, label: str) -> None:
    step = _object(raw_step, label)
    _string(step.get("Name"), f"{label} Name", nonempty=True)
    _string(step.get("Evidence"), f"{label} Evidence", nonempty=True)
    _integer(step.get("Duration"), f"{label} Duration")


def _validate_acceptance(data: bytes) -> None:
    doc = _object(_strict_json(data, "acceptance/report.json"), "acceptance/report.json")
    status = _string(doc.get("status"), "acceptance status", nonempty=True)
    if status != "passed" or doc.get("failure"):
        _fail("acceptance report did not pass")

    _optional_string(doc, "started", "acceptance started")
    _optional_string_map(doc, "details", "acceptance details")
    if "versions" in doc:
        _object(doc["versions"], "acceptance versions")

    steps = _array(doc.get("steps"), "acceptance steps")
    if not steps:
        _fail("acceptance report has no steps")
    for raw_step in steps:
        _validate_step(raw_step, "acceptance step")

    raw_sections = _array(doc.get("sections"), "acceptance sections")
    if len(raw_sections) < len(REQUIRED_SECTIONS):
        _fail("acceptance report has too few sections")
    seen: set[str] = set()
    for raw_section in raw_sections:
        section = _object(raw_section, "acceptance section")
        section_id = _string(section.get("id"), "acceptance section id", nonempty=True)
        if section_id in seen:
            _fail("duplicate acceptance section id")
        seen.add(section_id)
        _optional_string(section, "title", "acceptance section title")
        _optional_string(section, "test", "acceptance section test")
        _optional_string(section, "started", "acceptance section started")
        _optional_integer(section, "duration", "acceptance section duration")

        section_steps = _array(section.get("steps"), "acceptance section steps")
        if not section_steps:
            _fail("acceptance section has no steps")
        for raw_step in section_steps:
            _validate_step(raw_step, "acceptance section step")

        assertions = _array(section.get("assertions"), "acceptance section assertions")
        if not assertions:
            _fail("acceptance section has no assertions")
        for assertion in assertions:
            _string(assertion, "acceptance assertion", nonempty=True)

    for required in REQUIRED_SECTIONS:
        if required not in seen:
            _fail("acceptance report is missing a required section")


# ---------------------------------------------------------------------------
# Combined validation and evidence binding
# ---------------------------------------------------------------------------


def _load_reports(directory: pathlib.Path) -> tuple[dict[str, bytes], Validation]:
    if not directory.is_dir():
        _fail("artifact directory is missing")
    raw = {name: _read_relative(directory, name) for name in REPORT_FILES}
    summary_suite, summary_cases = _validate_summary(raw["summary.json"])
    junit_suite, junit_cases = _validate_junit(raw["junit.xml"])
    _validate_acceptance(raw["acceptance/report.json"])

    if summary_suite != "fleetops-integration" or junit_suite != summary_suite:
        _fail("unexpected integration suite")
    if summary_cases != junit_cases:
        _fail("summary and junit case ids or statuses do not match")

    for required in REQUIRED_CASES:
        status = summary_cases.get(required)
        if status is None:
            _fail("required integration case is missing")
        if status != "passed":
            _fail("required integration case did not pass")

    skipped_labels = [
        RELEASE_CASES.get(case_id, SAFE_SKIP_PLACEHOLDER)
        for case_id, status in summary_cases.items()
        if status == "skipped"
    ]
    return raw, Validation(summary_suite, summary_cases, skipped_labels)


def _validate_binding(commit: str, run_id: str) -> None:
    if type(commit) is not str or not COMMIT_RE.fullmatch(commit):
        _fail("commit must be 40 lowercase hex characters")
    if type(run_id) is not str or not RUN_ID_RE.fullmatch(run_id):
        _fail("run id must be digits")


def _write_evidence(path: pathlib.Path, document: dict[str, object]) -> None:
    try:
        payload = json.dumps(document, indent=2, ensure_ascii=True) + "\n"
        fd, temporary = tempfile.mkstemp(prefix=".integration-evidence.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise
    except EvidenceError:
        raise
    except OSError:
        _fail("cannot write integration evidence")


def _evidence(root: pathlib.Path, commit: str, run_id: str) -> tuple[dict, Validation]:
    _validate_binding(commit, run_id)
    raw, validation = _load_reports(root)
    return {
        "commit": commit,
        "run_id": run_id,
        "digests": {name: hashlib.sha256(data).hexdigest() for name, data in raw.items()},
        "required": list(REQUIRED_CASES),
        "skipped": validation.skipped,
    }, validation


def record(directory: str | pathlib.Path, commit: str, run_id: str) -> Validation:
    root = pathlib.Path(directory)
    document, validation = _evidence(root, commit, run_id)
    _write_evidence(root / EVIDENCE_FILE, document)
    return validation


def verify(directory: str | pathlib.Path, commit: str, run_id: str) -> Validation:
    """Rebuild the entire expected binding using only the trusted run inputs and reports."""
    root = pathlib.Path(directory)
    expected, validation = _evidence(root, commit, run_id)
    recorded = _object(_strict_json(_read_relative(root, EVIDENCE_FILE), EVIDENCE_FILE), EVIDENCE_FILE)
    for key, value in expected.items():
        if recorded.get(key) != value:
            _fail(f"evidence mismatch in {key}")
    if recorded.keys() != expected.keys():
        _fail("unexpected evidence fields")
    return validation


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate FleetOps integration evidence.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("record", "verify", "verify-release"):
        command = commands.add_parser(name)
        command.add_argument("--directory", required=True)
        command.add_argument("--commit", required=True)
        command.add_argument("--run-id", required=True)
    return parser


def _print_success(action: str, validation: Validation) -> None:
    print(f"integration evidence {action}")
    for case_id in REQUIRED_CASES:
        print(f"required: {case_id}")
    print(f"skipped: {len(validation.skipped)}")
    for label in validation.skipped:
        print(f"skip: {label}")


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "record":
            validation = record(args.directory, args.commit, args.run_id)
            action = "recorded"
        else:
            validation = verify(args.directory, args.commit, args.run_id)
            action = "verified"
            if args.command == "verify-release":
                # The release policy is fixed by the verifier. Never trust a
                # report to declare its own required cases or skip exemptions.
                for case_id, label in RELEASE_CASES.items():
                    if validation.cases.get(case_id) != "passed":
                        _fail(f"release case {label} missing or not passed")
                action = "verified for release"
    except EvidenceError as exc:
        print(f"integration evidence rejected: {exc.code}", file=sys.stderr)
        return 1
    _print_success(action, validation)
    if args.command == "verify-release":
        for case_id in RELEASE_CASES:
            print(f"release required: {case_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
