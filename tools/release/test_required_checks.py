"""Exercise the real gate entry points and synthetic GitHub job pages."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import required_checks as gate


def job(name, number):
    return dict(id=number, name=name, status="completed", conclusion="success",
                head_sha="abc", run_id=42, run_attempt=1)


class RequiredChecksTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def parse(self, items):
        workflow = self.root / "workflow.yml"
        workflow.write_text("jobs:\n  ci-required:\n    needs:\n" + items +
                            "    runs-on: ubuntu-latest\n", encoding="utf-8")
        return gate.required_checks(workflow)

    def test_comments_do_not_truncate(self):
        self.assertEqual(self.parse("      - go # race\n      # web\n      - web\n"),
                         ["go", "web", "ci-required"])

    def test_bad_or_ambiguous_dependency_list(self):
        for items in ("", "      - go\n      - go\n", "      - ci-required\n",
                      "      - go\n      - 'web'\n      - mcp\n",
                      "      - go\n    needs: [web]\n"):
            with self.subTest(items=items), self.assertRaises(SystemExit):
                self.parse(items)

    def test_aggregate_rejects_name_substitution_and_unfinished_results(self):
        ok = {"result": "success"}
        for data in ({}, {"go": ok}, {"go": ok, "other": ok}, {"go": ok, "web": ok, "other": ok},
                     *({"go": ok, "web": {"result": value}}
                       for value in ("failure", "skipped", "cancelled", None))):
            with self.subTest(data=data), self.assertRaises(SystemExit):
                gate.aggregate(["go", "web"], data, io.StringIO())

    def test_real_workflow_through_both_commands(self):
        workflow = str(Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml")
        checks = self.root / "required-checks.txt"
        with checks.open("w", encoding="utf-8") as output, contextlib.redirect_stdout(output):
            gate.main(["gate", workflow])
        names = checks.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(names), 51)
        self.assertTrue({"go", "integration", "workflow-lint", "cli-integration"} <= set(names))
        self.assertEqual(names[-1], "ci-required")
        summary = self.root / "summary"
        needs = {name: {"result": "success", "outputs": {"data": "hidden-value"}}
                 for name in names[:-1]}
        with patch.dict(os.environ, DECLARED_NEEDS=json.dumps(needs), GITHUB_STEP_SUMMARY=str(summary)):
            gate.main(["gate", "aggregate", workflow])
        text = summary.read_text(encoding="utf-8")
        self.assertNotIn("hidden-value", text)
        self.assertEqual(text.count(" | success |"), len(needs))

        jobs = [job(name, n) for n, name in enumerate(names, 1)]
        jobs[-1]["run_attempt"] = 2
        pages = [{"total_count": len(jobs), "jobs": batch} for batch in (jobs[:20], jobs[20:])]
        evidence = self.root / "ci-jobs.json"
        evidence.write_text(json.dumps(pages), encoding="utf-8")
        gate.main(["gate", "verify", str(checks), str(evidence), "42", "abc"])

    def test_required_job_must_belong_to_the_run_and_succeed(self):
        for change in ({"head_sha": "other"}, {"run_id": 99}, {"status": "in_progress"},
                       {"conclusion": None}, {"conclusion": "cancelled"},
                       {"conclusion": "skipped"}, {"conclusion": "failure"}):
            jobs = [job("go", 1) | change, job("ci-required", 2)]
            with self.subTest(change=change), self.assertRaises(SystemExit):
                gate.verify(["go", "ci-required"], [{"total_count": 2, "jobs": jobs}], 42, "abc")

    def test_missing_duplicate_or_inconsistent_pages(self):
        first = job("go", 1)
        last = job("ci-required", 2)
        for pages in ([], [{"total_count": 1, "jobs": [last]}],
                      [{"total_count": 1, "jobs": [first]}],
                      [{"total_count": 3, "jobs": [first, last]}],
                      [{"total_count": 3, "jobs": [first, first, last]}],
                      [{"total_count": 3, "jobs": [first, job("go", 3), last]}],
                      [{"total_count": 2, "jobs": [first]}, {"total_count": 3, "jobs": [last]}]):
            with self.subTest(pages=pages), self.assertRaises(SystemExit):
                gate.verify(["go", "ci-required"], pages, 42, "abc")
