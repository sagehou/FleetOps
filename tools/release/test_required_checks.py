"""Exercise the real gate entry points and synthetic GitHub job pages."""

import contextlib
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import required_checks as gate


def job(name, number):
    return dict(id=number, name=name, status="completed", conclusion="success",
                head_sha="abc", run_id=42, run_attempt=1)


class RequiredChecksTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.workflow = Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml"

    def aggregate(self, data):
        # Run the actual isolated inline script, with no repository imports.
        block = self.workflow.read_text(encoding="utf-8").split("  ci-required:\n", 1)[1]
        self.assertNotIn("uses:", block)
        script = block.split("python3 -I - <<'PY'\n", 1)[1].split("\n          PY\n", 1)[0]
        return subprocess.run(
            [sys.executable, "-I", "-"], input=textwrap.dedent(script), text=True,
            capture_output=True, check=False,
            env={**os.environ, "DECLARED_NEEDS": json.dumps(data),
                 "GITHUB_STEP_SUMMARY": str(self.root / "summary")},
        )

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

    def test_aggregate_rejects_empty_or_unsuccessful_results(self):
        self.assertNotEqual(self.aggregate({}).returncode, 0)
        for value in ("failure", "skipped", "cancelled", None):
            with self.subTest(value=value):
                result = self.aggregate({"go": {"result": "success"}, "web": {"result": value}})
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("required checks not successful: web", result.stderr)

    def test_all_workflow_jobs_have_stable_names_and_are_required(self):
        text = self.workflow.read_text(encoding="utf-8").split("\njobs:\n", 1)[1]
        jobs = re.findall(r"^  ([\w-]+):\s*$", text, re.MULTILINE)
        names = re.findall(r"^    name: (.+)$", text, re.MULTILINE)
        self.assertEqual(jobs, names)
        self.assertCountEqual(jobs, gate.required_checks(self.workflow))
        self.assertNotIn("\n    strategy:", text)

    def test_dependency_list_can_end_the_job(self):
        workflow = self.root / "ci.yml"
        workflow.write_text("jobs:\n  ci-required:\n    runs-on: ubuntu-latest\n    needs:\n      - web\n")
        self.assertEqual(gate.required_checks(workflow), ["web", "ci-required"])

    def test_real_workflow_through_both_commands(self):
        workflow = str(self.workflow)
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
        result = self.aggregate(needs)
        self.assertEqual(result.returncode, 0, result.stderr)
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

    def test_missing_job_fields(self):
        for name in ("id", "name", "run_id", "head_sha", "status", "conclusion"):
            incomplete = job("go", 1)
            del incomplete[name]
            page = {"total_count": 2, "jobs": [incomplete, job("ci-required", 2)]}
            with self.subTest(name=name), self.assertRaises(SystemExit):
                gate.verify(["go", "ci-required"], [page], 42, "abc")

    def test_missing_duplicate_or_inconsistent_pages(self):
        first = job("go", 1)
        last = job("ci-required", 2)
        for pages in ([], [{"total_count": 1, "jobs": [last]}],
                      [{"total_count": 1, "jobs": [first]}],
                      [{"total_count": 3, "jobs": [first, last]}],
                      [{"total_count": 3, "jobs": [first, first, last]}],
                      [{"total_count": 3, "jobs": [first, last]}, {"total_count": 3, "jobs": [job("go", 3)]}],
                      [{"total_count": 3, "jobs": [first, job("go", 3), last]}],
                      [{"total_count": 2, "jobs": [first]}, {"total_count": 3, "jobs": [last]}]):
            with self.subTest(pages=pages), self.assertRaises(SystemExit):
                gate.verify(["go", "ci-required"], pages, 42, "abc")
