"""Assert that both rehearsal jobs exercised revocation on the product transport."""

import json
import sys
from pathlib import Path

report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
cases = [
    case
    for case in report["cases"]
    if case["suite"] == "mcp" and case["name"] == "product-transport"
]
if len(cases) != 1 or cases[0]["status"] != "passed":
    sys.exit("missing unique passing MCP product transport case")
steps = cases[0]["steps"]
for kind in ("static_token", "oauth_client"):
    evidence = (
        f"{kind} credential revocation closed the live subscription, "
        "rejected reconnect and preserved signed Agent access"
    )
    if steps.count(evidence) != 1:
        sys.exit(f"missing or duplicate {kind} lifecycle evidence")
    print(evidence)
if "revoking the Agent ended its listen stream with the graceful result" not in steps:
    sys.exit("missing independent Agent identity revocation evidence")
