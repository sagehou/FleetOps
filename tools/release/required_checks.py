#!/usr/bin/env python3
"""Use the same dependency list for the CI aggregate and release preflight."""

from __future__ import annotations

import json
import os
import pathlib
import re
import sys

GATE = "ci-required"


def required_checks(workflow: pathlib.Path) -> list[str]:
    """Read the repository's block-list format, refusing ambiguous declarations."""
    lines = []
    for raw in workflow.read_text(encoding="utf-8").splitlines():
        line = re.sub(r"\s+#.*$", "", raw).rstrip()
        if line and not line.startswith("#"):
            lines.append(line)
    if lines.count("  ci-required:") != 1:
        raise SystemExit("expected one ci-required job")
    block = []
    for line in lines[lines.index("  ci-required:") + 1:]:
        if not line.startswith("    "):
            break
        block.append(line)
    if [line for line in block if line.startswith("    needs:")] != ["    needs:"]:
        raise SystemExit("expected a single ci-required.needs block list")

    needs = []
    for line in block[block.index("    needs:") + 1:]:
        if re.match(r"^    [a-zA-Z_][\w-]*:", line):
            break
        item = re.fullmatch(r"      - ([A-Za-z_][A-Za-z0-9_-]*)", line)
        if not item:
            raise SystemExit("unsupported ci-required.needs syntax")
        needs.append(item[1])
    else:
        raise SystemExit("unterminated ci-required.needs block")

    if not needs or GATE in needs or len(set(needs)) != len(needs):
        raise SystemExit("empty, recursive or duplicate ci-required dependency")
    return needs + [GATE]


def aggregate(required: list[str], needs: dict, stream) -> None:
    """Check the GitHub needs context without printing any upstream outputs."""
    if not needs or not isinstance(needs, dict) or set(needs) != set(required):
        raise SystemExit("GitHub dependency names differ from ci-required.needs")
    rows = ["### Required checks", "| job | result |", "| --- | --- |"]
    failed = []
    for name in required:
        job = needs[name]
        result = job.get("result") if isinstance(job, dict) else None
        if result not in ("success", "failure", "cancelled", "skipped"):
            result = "invalid"
        if result != "success":
            failed.append(name)
        rows.append(f"| {name} | {result} |")
    print("\n".join(rows), file=stream)
    if failed:
        raise SystemExit("required checks not successful: " + ", ".join(failed))


def verify(required: list[str], pages: list, run_id: int, commit: str) -> None:
    """Validate the latest jobs for a single selected main push across all pages."""
    expected = set(required)
    if GATE not in expected or len(expected) != len(required) or len(expected) < 2:
        raise SystemExit("invalid required check list")
    if not isinstance(pages, list) or not pages:
        raise SystemExit("no CI job pages")
    seen = set()
    ids = set()
    total = pages[0]["total_count"]
    for page in pages:
        if page["total_count"] != total or not isinstance(page["jobs"], list):
            raise SystemExit("inconsistent CI job pages")
        for job in page["jobs"]:
            if job["run_id"] != run_id or job["head_sha"] != commit:
                raise SystemExit("CI job belongs to another run or commit")
            if job["id"] in ids:
                raise SystemExit("duplicate CI job record")
            ids.add(job["id"])
            name = job["name"]
            if name not in expected:
                continue
            if name in seen:
                raise SystemExit(f"duplicate required check: {name}")
            seen.add(name)
            if job["status"] != "completed" or job["conclusion"] != "success":
                raise SystemExit(f"required check not successful: {name}")
    if len(ids) != total:
        raise SystemExit("incomplete CI job pages")
    if expected != seen:
        raise SystemExit("required checks missing: " + ", ".join(sorted(expected - seen)))


def main(argv: list[str]) -> int:
    if len(argv) == 2:
        print(*required_checks(pathlib.Path(argv[1])), sep="\n")
    elif len(argv) == 3 and argv[1] == "aggregate":
        required = required_checks(pathlib.Path(argv[2]))
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            aggregate(required[:-1], json.loads(os.environ["DECLARED_NEEDS"]), stream)
    elif len(argv) == 6 and argv[1] == "verify":
        required = pathlib.Path(argv[2]).read_text(encoding="utf-8").splitlines()
        pages = json.loads(pathlib.Path(argv[3]).read_text(encoding="utf-8"))
        verify(required, pages, int(argv[4]), argv[5])
        print(f"all {len(required)} required checks are green")
    else:
        raise SystemExit("expected a workflow path, aggregate or verify")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
