#!/usr/bin/env python3
"""Use the same dependency list for the CI aggregate and release preflight."""

from __future__ import annotations

import json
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

    if not needs or GATE in needs or len(set(needs)) != len(needs):
        raise SystemExit("empty, recursive or duplicate ci-required dependency")
    return needs + [GATE]


def verify(required: list[str], pages: list, run_id: int, commit: str) -> None:
    """Validate the latest jobs for a single selected main push across all pages."""
    expected = set(required)
    if GATE not in expected or len(expected) != len(required) or len(expected) < 2:
        raise SystemExit("invalid required check list")
    if not isinstance(pages, list) or not pages:
        raise SystemExit("no CI job pages")
    seen = set()
    ids = set()
    total = pages[0].get("total_count") if isinstance(pages[0], dict) else None
    if type(total) is not int or total < len(expected):
        raise SystemExit("missing or invalid CI job count")
    for page in pages:
        if not isinstance(page, dict) or page.get("total_count") != total or not isinstance(page.get("jobs"), list):
            raise SystemExit("inconsistent CI job pages")
        for job in page["jobs"]:
            if not isinstance(job, dict) or type(job.get("id")) is not int or not isinstance(job.get("name"), str):
                raise SystemExit("malformed CI job record")
            if job.get("run_id") != run_id or job.get("head_sha") != commit:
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
            if job.get("status") != "completed" or job.get("conclusion") != "success":
                raise SystemExit(f"required check not successful: {name}")
    if len(ids) != total:
        raise SystemExit("incomplete CI job pages")
    if expected != seen:
        raise SystemExit("required checks missing: " + ", ".join(sorted(expected - seen)))


def main(argv: list[str]) -> int:
    if len(argv) == 2:
        print(*required_checks(pathlib.Path(argv[1])), sep="\n")
    elif len(argv) == 6 and argv[1] == "verify":
        required = pathlib.Path(argv[2]).read_text(encoding="utf-8").splitlines()
        pages = json.loads(pathlib.Path(argv[3]).read_text(encoding="utf-8"))
        verify(required, pages, int(argv[4]), argv[5])
        print(f"all {len(required)} required checks are green")
    else:
        raise SystemExit("expected a workflow path or verify")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
