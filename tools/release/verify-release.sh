#!/usr/bin/env bash
# Pre-release runtime validation on a disposable local data directory.
#
# It exercises the shipped binaries rather than unit-test doubles:
#   * an empty data directory installs the current schema and mints the first-run setup token;
#   * an older schema (default 0034) migrates to the current one with a verified backup first;
#   * a scheduled backup restores into an isolated workspace;
#   * SIGTERM stops the Control Plane with exit code 0 and the database passes integrity_check;
#   * the Agent opens and closes its own local state with a healthy report.
#
# The script is called by `make release-verify` and by the release workflow. It never touches a
# real data directory: everything lives under mktemp and is removed on exit.
set -euo pipefail

bin_dir=${RELEASE_BIN_DIR:?RELEASE_BIN_DIR is required}
web_dir=${RELEASE_WEB_DIR:?RELEASE_WEB_DIR is required}
repo_root=${RELEASE_REPO_ROOT:-$(pwd)}
olddb_version=${RELEASE_OLDDB_VERSION:-34}
version=${RELEASE_VERSION:-"(local build)"}

for binary in fleetops-controlplane fleetops-agent fleetopsctl; do
  [[ -x "$bin_dir/$binary" ]] || {
    echo "missing release binary: $bin_dir/$binary" >&2
    exit 1
  }
done
[[ -f "$web_dir/index.html" ]] || {
  echo "missing built Web application: $web_dir/index.html" >&2
  exit 1
}
command -v curl >/dev/null || {
  echo "curl is required" >&2
  exit 1
}
command -v python3 >/dev/null || {
  echo "python3 is required" >&2
  exit 1
}

work=$(mktemp -d "${TMPDIR:-/tmp}/fleetops-release-verify.XXXXXX")
check_log="$work/checks.tsv"
report_path=${RELEASE_REPORT_PATH:-$work/validation-report.json}
mkdir -p "$(dirname "$report_path")"
: >"$check_log"

cp_pid=""
port=""

record() {
  printf '%s\t%s\n' "$1" "$2" >>"$check_log"
}

write_report() {
  local status=$1 detail=${2:-}
  python3 - "$check_log" "$report_path" "$status" "$detail" "$version" "$olddb_version" <<'PY'
import json
import pathlib
import sys

checks_path, report_path, status, detail, version, olddb_version = sys.argv[1:]
checks = []
for line in pathlib.Path(checks_path).read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    name, _, outcome = line.partition("\t")
    checks.append({"name": name, "outcome": outcome})
report = {
    "status": status,
    "version": version,
    "old_schema_version": int(olddb_version),
    "checks": checks,
}
if detail:
    report["detail"] = detail
pathlib.Path(report_path).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
PY
  echo "validation report: $report_path"
}

fail() {
  local name=$1 detail=$2
  record "$name" "failed: $detail"
  write_report failed "$name: $detail"
  echo "release validation failed at ${name}: ${detail}" >&2
  exit 1
}

cleanup() {
  if [[ -n "$cp_pid" ]] && kill -0 "$cp_pid" 2>/dev/null; then
    kill -KILL "$cp_pid" 2>/dev/null || true
    wait "$cp_pid" 2>/dev/null || true
  fi
  rm -rf "$work"
}
trap cleanup EXIT

pick_port() {
  python3 - <<'PY'
import socket

sock = socket.socket()
sock.bind(("127.0.0.1", 0))
print(sock.getsockname()[1])
sock.close()
PY
}

port=$(pick_port)
[[ -n "$port" ]] || fail port "could not reserve a loopback port"

start_controlplane() {
  local data=$1 log=$2
  "$bin_dir/fleetops-controlplane" \
    -data-dir "$data" \
    -listen "127.0.0.1:$port" \
    -web-dir "$web_dir" \
    -log-format json >"$log" 2>&1 &
  cp_pid=$!
}

wait_ready() {
  local log=$1
  for _ in $(seq 1 300); do
    if ! kill -0 "$cp_pid" 2>/dev/null; then
      echo "control plane exited before becoming ready" >&2
      cat "$log" >&2
      return 1
    fi
    if curl -fsS --max-time 2 "http://127.0.0.1:${port}/api/v1/health/ready" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  echo "control plane did not become ready within 60s" >&2
  cat "$log" >&2
  return 1
}

stop_controlplane() {
  local name=$1 log=$2
  kill -TERM "$cp_pid" 2>/dev/null || fail "$name" "control plane was already gone"
  for _ in $(seq 1 300); do
    if ! kill -0 "$cp_pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
  done
  if kill -0 "$cp_pid" 2>/dev/null; then
    kill -KILL "$cp_pid" 2>/dev/null || true
    wait "$cp_pid" 2>/dev/null || true
    cp_pid=""
    fail "$name" "did not exit within 30s after SIGTERM"
  fi
  local code=0
  wait "$cp_pid" || code=$?
  cp_pid=""
  [[ $code -eq 0 ]] || fail "$name" "exit code after SIGTERM was $code"
  grep -q 'controlplane stopped' "$log" || fail "$name" "shutdown log line is missing"
}

status_json() {
  local data=$1 destination=$2
  "$bin_dir/fleetopsctl" --data-dir "$data" maintenance status >"$destination" ||
    fail status "maintenance status failed for $data"
}

assert_schema() {
  local document=$1 expected=$2 name=$3 require_health=${4:-yes}
  python3 - "$document" "$expected" "$name" "$require_health" <<'PY' || fail "$name" "schema assertion failed"
import json
import sys

document, expected, name, require_health = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4] == "yes"
data = json.load(open(document, encoding="utf-8"))
database = data["database"]
current = database["schema_version"]
latest = database["latest_version"]
if current != latest:
    raise SystemExit(f"{name}: schema {current} is not current (latest {latest})")
if expected and latest != expected:
    raise SystemExit(f"{name}: latest schema {latest}, want {expected}")
if require_health and database.get("health_state") != "ok":
    raise SystemExit(f"{name}: health state {database.get('health_state')!r}")
PY
}

backup_and_restore() {
  local data=$1 name=$2
  local backup_json="$work/$name-backup.json" restore_json="$work/$name-restore.json"
  "$bin_dir/fleetopsctl" --data-dir "$data" maintenance backup --retain 3 >"$backup_json" ||
    fail "$name" "maintenance backup failed"
  local snapshot
  snapshot=$(python3 - "$backup_json" <<'PY'
import json
import os
import sys

run = json.load(open(sys.argv[1], encoding="utf-8"))
if run.get("status") != "succeeded":
    raise SystemExit(f"backup status {run.get('status')!r}")
if not run.get("verified") or not run.get("restore_verified"):
    raise SystemExit("backup was not verified and restore-verified")
path = run.get("path") or ""
if not path or not os.path.isfile(path):
    raise SystemExit("backup snapshot path is missing")
print(path)
PY
  ) || fail "$name" "backup document is not a verified restore point"

  "$bin_dir/fleetopsctl" --data-dir "$data" maintenance verify-restore --backup "$snapshot" >"$restore_json" ||
    fail "$name" "verify-restore failed"
  python3 - "$restore_json" <<'PY' || fail "$name" "restore document did not confirm a restore"
import json
import sys

report = json.load(open(sys.argv[1], encoding="utf-8"))
if report.get("status") != "succeeded":
    raise SystemExit(f"restore status {report.get('status')!r}")
if int(report.get("tables") or 0) < 1:
    raise SystemExit("restore reported no tables")
PY
}

# ---------------------------------------------------------------------------
# 1. Empty installation.
# ---------------------------------------------------------------------------
empty_data="$work/empty"
empty_log="$work/empty-controlplane.log"
mkdir -p "$empty_data"
start_controlplane "$empty_data" "$empty_log"
wait_ready "$empty_log" || fail empty-install "control plane did not become ready"

token="$empty_data/bootstrap/setup-token"
[[ -s "$token" ]] || fail empty-install "setup token was not created"
token_mode=$(stat -c '%a' "$token")
[[ "$token_mode" == "600" ]] || fail empty-install "setup token mode is $token_mode, want 600"
record empty-install "succeeded: schema installed, setup token 0600"

status_json "$empty_data" "$work/empty-status.json"
assert_schema "$work/empty-status.json" 0 empty-install
record empty-schema "succeeded"

backup_and_restore "$empty_data" empty-backup
record backup-restore "succeeded: verified snapshot and isolated restore"

stop_controlplane safe-shutdown "$empty_log"
record safe-shutdown "succeeded: SIGTERM exit 0"

"$bin_dir/fleetopsctl" --data-dir "$empty_data" maintenance integrity-check >"$work/empty-integrity.json" ||
  fail integrity "integrity-check failed after shutdown"
python3 - "$work/empty-integrity.json" <<'PY' || fail integrity "integrity-check did not report ok"
import json
import sys

outcome = json.load(open(sys.argv[1], encoding="utf-8"))
if outcome.get("status") != "succeeded" or not outcome.get("ok"):
    raise SystemExit(f"integrity outcome = {outcome}")
PY
record integrity "succeeded: integrity_check ok"

# ---------------------------------------------------------------------------
# 2. Cross-version migration from an older schema.
# ---------------------------------------------------------------------------
old_data="$work/old"
old_log="$work/old-controlplane.log"
mkdir -p "$old_data"
if ! command -v go >/dev/null 2>&1; then
  fail old-migration "go is required to build the old-schema fixture"
fi
(
  cd "$repo_root"
  go run ./tools/release/olddb \
    -repo "$repo_root" \
    -out "$old_data/fleetops.db" \
    -version "$olddb_version"
) >"$work/olddb.json" || fail old-migration "could not build a schema ${olddb_version} fixture"

python3 - "$work/olddb.json" "$olddb_version" <<'PY' || fail old-migration "old fixture has the wrong schema"
import json
import sys

fixture = json.load(open(sys.argv[1], encoding="utf-8"))
want = int(sys.argv[2])
if fixture.get("schema_version") != want:
    raise SystemExit(f"fixture schema {fixture.get('schema_version')}, want {want}")
PY

status_json "$old_data" "$work/old-before.json"
python3 - "$work/old-before.json" "$olddb_version" <<'PY' || fail old-fixture "fixture does not start at schema ${olddb_version}"
import json
import sys

document = json.load(open(sys.argv[1], encoding="utf-8"))
current = int(document["database"]["schema_version"])
want = int(sys.argv[2])
if current != want:
    raise SystemExit(f"fixture schema {current}, want {want}")
PY
record old-fixture "succeeded: schema ${olddb_version} ledger written by the real migration runner"

start_controlplane "$old_data" "$old_log"
wait_ready "$old_log" || fail old-migration "control plane could not migrate the old database"
status_json "$old_data" "$work/old-after.json"
assert_schema "$work/old-after.json" 0 old-migration
python3 - "$work/old-after.json" "$olddb_version" <<'PY' || fail old-migration "migration did not advance the schema"
import json
import sys

document = json.load(open(sys.argv[1], encoding="utf-8"))
latest = int(document["database"]["latest_version"])
old = int(sys.argv[2])
if latest <= old:
    raise SystemExit(f"latest schema {latest} did not advance past {old}")
PY
pre_migration=$(find "$old_data/backups" -maxdepth 1 -type f -name "pre-migration-v${olddb_version}-*.sqlite" -print -quit)
[[ -n "$pre_migration" ]] || fail old-migration "pre-migration backup is missing"
record old-migration "succeeded: schema ${olddb_version} migrated to current with a pre-migration backup"

backup_and_restore "$old_data" old-backup
record old-backup-restore "succeeded"

stop_controlplane old-shutdown "$old_log"
record old-shutdown "succeeded: SIGTERM exit 0"

# ---------------------------------------------------------------------------
# 3. Agent local state opens, reports healthy and closes.
# ---------------------------------------------------------------------------
agent_data="$work/agent"
mkdir -p "$agent_data"
"$bin_dir/fleetops-agent" -check -data-dir "$agent_data" >"$work/agent-check.json" ||
  fail agent-check "fleetops-agent -check failed"
python3 - "$work/agent-check.json" <<'PY' || fail agent-check "agent report is not healthy"
import json
import sys

# agent -check writes its structured log stream first and the health report as the
# final JSON object on stdout, the same shape the integration harness reads. Take
# the last JSON object rather than loading the whole file.
report = None
for line in reversed(open(sys.argv[1], encoding="utf-8").read().splitlines()):
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        candidate = json.loads(line)
    except json.JSONDecodeError:
        continue
    if isinstance(candidate, dict) and "State" in candidate:
        report = candidate
        break
if report is None:
    raise SystemExit("agent -check produced no health report")
if report.get("State") != "ok":
    raise SystemExit(f"agent state {report.get('State')!r}")
if not report.get("Version"):
    raise SystemExit("agent report has no build version")
PY
record agent-check "succeeded: local state opened, reported ok and closed"

write_report succeeded ""
echo "release validation passed for ${version}"