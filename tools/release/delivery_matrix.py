"""Check the traceability of the v0.1.0 review, independently of product tests."""

from collections import Counter
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
PLAN = "FLEETOPS-EXECUTION-PLAN.zh-CN.md"
REVIEW = "FLEETOPS-DELIVERY-REVIEW.zh-CN.md"
ISSUES = set(range(2, 56)) - {7} | {57, 84}
GROUPS = {"S": 11, "G": 5, "M": 14, "W": 15, "E": 7, "X": 4, "R": 4, "D": 3}
WORK = {f"{prefix}{i:02d}" for prefix, end in GROUPS.items() for i in range(1, end + 1)}


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def rows(text, pattern, width):
    for line in text.splitlines():
        if not re.match(pattern, line):
            continue
        cells = [part.strip() for part in line.strip("|").split("|")]
        require(len(cells) == width and all(cells), f"incomplete row: {cells[0]}")
        yield cells


def exact(label, values, expected):
    counts = Counter(values)
    missing = expected - counts.keys()
    extra = counts.keys() - expected
    duplicates = sorted(key for key, count in counts.items() if count > 1)
    require(not (missing or extra or duplicates),
            f"{label}: missing={sorted(missing)} extra={sorted(extra)} duplicates={duplicates}")
    print(f"{label}: {len(counts)} unique entries")


def check_review(review):
    numbers, verdicts = [], []
    for issue, verdict, _, _, evidence in rows(review, r"^\| \[#\d+", 5):
        match = re.fullmatch(r"\[#(\d+) [^]]+\]\(https://github.com/sagehou/FleetOps/issues/\1\)", issue)
        require(match, f"issue link mismatch: {issue}")
        require("/actions/runs/" in evidence, f"missing CI reference: {issue}")
        numbers.append(int(match[1]))
        verdicts.append(verdict)
    exact("Reviewed issues", numbers, ISSUES)
    require(Counter(verdicts) == {"较强": 13, "部分": 29, "阻断": 12, "待证": 1},
            "review counts differ from the v0.1.0 summary")


def check_plan(plan):
    tasks = []
    for title, _, _ in rows(plan, r"^\| [A-Z]\d{2} ", 3):
        key, _, sources = title.partition(" ")
        require(re.search(r"#\d+", sources), f"missing original issue: {key}")
        tasks.append(key)
    exact("Tasks and decisions", tasks, WORK)
    claims = []
    for title, _, references, _ in rows(plan, r"^\| \d{2} ", 4):
        claims.append(title.split()[0])
        for item in references.split("、"):
            bounds = item.split("–")
            require(len(bounds) <= 2 and all(key in WORK for key in bounds),
                    f"{title}: unknown task {item}")
            require(bounds[0][0] == bounds[-1][0] and bounds[0] <= bounds[-1],
                    f"{title}: invalid task range {item}")
        print(f"{title} -> {references}")
    exact("v0.1.0 scope", claims, {f"{i:02d}" for i in range(1, 23)})


def check_links(text):
    links = set(re.findall(r"\]\(([^)]+)\)", text))
    local = {link.split("#")[0] for link in links if not link.startswith(("https://", "#"))}
    for path in sorted(local):
        target = (ROOT / path).resolve()
        require(target.is_relative_to(ROOT) and target.exists(), f"missing local target: {path}")
    print(f"Local targets: {len(local)}")


def main():
    review = (ROOT / REVIEW).read_text(encoding="utf-8")
    plan = (ROOT / PLAN).read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for target in (REVIEW, PLAN):
        require(f"]({target})" in readme, f"missing README link: {target}")
    check_review(review)
    check_plan(plan)
    check_links(review + "\n" + plan)
    print("Traceability only. Product acceptance requires separate evidence.")


if __name__ == "__main__":
    main()
