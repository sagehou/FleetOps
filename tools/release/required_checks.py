#!/usr/bin/env python3
"""Print the job ids the CI aggregate gate waits on.

The release gate must not keep its own copy of the required-check list: a job added to
`ci-required.needs` has to become a release precondition without a second edit. This parser reads
the single source of truth, `.github/workflows/ci.yml`, and prints the declared needs one per line,
followed by `ci-required` itself.

The parser is intentionally small and indentation-aware rather than a general YAML loader: the
repository pins its workflow format, and a release gate that needs a third-party YAML package on a
GitHub-hosted runner is one more dependency that can fail.
"""

from __future__ import annotations

import pathlib
import re
import sys

JOB = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
NEEDS = re.compile(r"^    needs:\s*$")
NEED_ITEM = re.compile(r"^      - ([A-Za-z0-9_-]+)\s*$")


def required_checks(workflow: pathlib.Path) -> list[str]:
    lines = workflow.read_text(encoding="utf-8").splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if line.rstrip() == "  ci-required:")
    except StopIteration as exc:
        raise SystemExit("ci-required job not found") from exc

    needs: list[str] = []
    index = start + 1
    while index < len(lines):
        line = lines[index]
        if JOB.match(line) and not line.startswith("  ci-required:"):
            raise SystemExit("ci-required has no needs block")
        match = NEEDS.match(line)
        if match:
            index += 1
            break
        index += 1
    else:
        raise SystemExit("ci-required has no needs block")

    while index < len(lines):
        line = lines[index]
        item = NEED_ITEM.match(line)
        if item:
            needs.append(item.group(1))
            index += 1
            continue
        if not line.strip() or line.lstrip().startswith("#"):
            index += 1
            continue
        break

    if not needs:
        raise SystemExit("ci-required declares no needs")
    if len(set(needs)) != len(needs):
        raise SystemExit("ci-required declares a duplicate job")
    return needs + ["ci-required"]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} .github/workflows/ci.yml", file=sys.stderr)
        return 2
    for name in required_checks(pathlib.Path(argv[1])):
        print(name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))