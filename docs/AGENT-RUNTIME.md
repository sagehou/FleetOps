# Agent Runtime (Issue #5)

This page records what the Agent runtime guarantees, the exact durability settings it
uses, and the operational limits an operator must respect. It is the reference a
reviewer needs in order to check the claims in the code; the normative sources remain
Issue #1 and the documents in `docs/`.

## What this Issue delivers, and what it does not

Delivered:

- `internal/agent/config` — the accepted configuration revision, its validation, and
  the durable store that keeps it.
- `internal/agent/state` — the Agent's own SQLite database: identity reference,
  accepted revision, task records, outbox and acknowledgements.
- `internal/agent/scheduler` — independent loops with jitter, bounded backoff,
  per-run timeouts, cancellation and runtime cadence changes.
- `internal/agent/adapters` — the typed host-capability interfaces plus fakes.
- `internal/agent/health` — liveness and readiness reporting.
- `internal/agent` — the assembly and ordered shutdown.
- `internal/agent/logs` — the bounded file source, the Docker/journal/file router and the
  on-demand claim/chunk poller for #19; see [LOGS.md](LOGS.md).
- `internal/agent/config` (Issue #11) — the fetch-and-apply syncer, the category gate and the
  `config` loop that reapplies a policy without a restart.
- `deploy/systemd/` — the unit and the install layout.

Deliberately **not** delivered, because another Issue owns it:

| Concern | Issue |
|---|---|
| Adaptive sampling tiers, aggregation and anomaly detection | Delivered by #32; see [TELEMETRY.md](TELEMETRY.md) |
| Docker/Compose discovery | #17 |
| Full systemd management (start, stop, enable) | #54 — read-only inventory is delivered, see [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md) |
| Privileged helper operations | Delivered by #52; see [PRIVILEGED-HELPER.md](PRIVILEGED-HELPER.md) |
| Narrow whitelisted container/unit start, stop and restart | #21, see [OPERATIONS.md](OPERATIONS.md) |
| Agent identity keys and ML-DSA-65 | #30 |

Issue #10 replaced the heartbeat, collection, upload, inventory and event placeholders
with real jobs. Issue #11 adds the `config` loop and the heartbeat-triggered immediate
configuration sync; the effective policy, its precedence rules and the rollback behaviour are
documented in [COLLECTION-POLICY.md](COLLECTION-POLICY.md). Issue #20 replaced the `task_poll`
placeholder with a real claim-and-report loop; it runs only when a signed transport, an executor,
a stored Agent identity and the local attempt ledger are all present, and it is documented in
[TASK-ENGINE.md](TASK-ENGINE.md). None of the jobs fabricates a network result: telemetry is
enabled only when an authenticated transport is injected and a stored Agent identity exists, and
it is disabled with an explicit log line otherwise. The exact ingestion guarantees are documented
in [TELEMETRY.md](TELEMETRY.md).

## Durability

The Agent database is separate from the Control Plane database and is never shared.
Pragmas are applied on every pooled connection through the DSN, not once on the pool:

| Pragma | Value | Why |
|---|---|---|
| `journal_mode` | `WAL` | readers do not block the writer; crash recovery from the WAL |
| `synchronous` | `FULL` | a commit is on disk before the call returns |
| `foreign_keys` | `ON` | a dependent row cannot outlive its parent |
| `busy_timeout` | `5000` ms | bounded wait for the writer lock instead of an immediate `SQLITE_BUSY` |

`PRAGMA synchronous` is reported numerically by SQLite; `FULL` is `2`. The open path
reads all four values back and fails startup if a driver silently ignored a DSN
parameter, so the Agent cannot claim durability it does not have.

The database and its directory are `0600` and `0700`. The state directory must be on a
local persistent disk. Never point it at NFS: a live WAL database on a shared
filesystem corrupts.

## Bounded offline buffer

The outbox is bounded three ways, all enforced on every insert:

1. total payload bytes (`offline_buffer_max_bytes` from the contract),
2. row count,
3. age (`offline_buffer_retention_hours`, default 168 hours = 7 days).

When it is full, eviction starts from the least important class and never removes an
item at or above the incoming item's priority. The order, fixed by
`docs/PROJECT-BASELINE.md`, is: task results → anomaly raw data → important events →
ordinary metric batches. A burst of ordinary metric batches therefore cannot destroy a
task result.

An item leaves the buffer only after a durable server acknowledgement. Submission is
never enough, and shutdown never deletes unacknowledged rows.

## Scheduler

The independently scheduled loops include `heartbeat`, `collection`, `upload`,
`inventory`, `systemd`, `packages`, `watchtower`, `event`, `health`, plus `config`
and `identity` when their transports exist. There is no shared ticker; a slow collection cycle
cannot delay a heartbeat. The `systemd` loop (#18) is a registered-scope snapshot on its own
cadence; see [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md). The `packages` loop (#24) is a
read-only cache simulation on a six-hour local cadence; see
[PACKAGE-UPDATES.md](PACKAGE-UPDATES.md). The `watchtower` loop (#23) reads a bounded instance log
tail on a five-minute cadence and never touches a container; see [WATCHTOWER.md](WATCHTOWER.md).

- The cadence is read from the accepted revision before every tick, so a new revision
  changes the next wait without a restart.
- A configuration change interrupts a pending wait. Without that, a loop with a 24 hour
  inventory interval would keep the old cadence for a day.
- Jitter is symmetric and defaults to 10%, clamped to ±50%.
- A failing loop backs off exponentially from 1s to 5 minutes with jitter, and its
  failure is reported through health. Failures never stop the other loops.
- Every run is bounded by its own timeout, and every wait is cancellable.

The interval is measured from the end of the previous run, so an overrunning run delays
its own next tick instead of stacking runs.

### Task polling health

At startup, inspect `Runtime.Health().Capabilities["task_poll"]`. The first missing
prerequisite determines the detail. Disabled polling does not register a scheduler job,
increment successful runs or change overall readiness or liveness.

| Detail | Meaning |
| --- | --- |
| `disabled_polling_off` | Task polling is not enabled: neither an explicit task client nor `-task-polling` was supplied. This is the standalone default. |
| `disabled_no_transport` | Polling is enabled but no signed task client exists: the Agent is not enrolled. An enrolled Agent without a Control Plane URL fails startup instead. |
| `disabled_no_identity` | An explicitly supplied task client is present but the local enrollment record is missing. |
| `disabled_no_executor` | An enrolled Agent has a signed task client but no executor for its configured adapters. |
| `enabled` | The client, identity, executor and local attempt ledger are present. |

An enabled loop polls at startup. An empty response counts as a successful poll.
Inspect the periodic `Loops` snapshot for runs and failures. The startup detail cannot
prove queue depth, authorization or host readiness for an individual operation.
The standalone Agent builds the task client from the same stored enrollment identity and
key it uses for telemetry only when `-task-polling` opts in (#169); an explicitly injected
client keeps precedence and needs no flag. Keep `-task-polling` off by default; the
per-write confirmation of #291 is enforced before every executor write and persisted in
the local `agent_task_write` ledger, and the restricted helper protocol v5 consumes each
confirmation id durably. A host without a qualifying executor stays at
`disabled_no_executor` instead of claiming work.

### Task claim timeouts

With a task client and executor configured, the scheduler gives the claim its requested
wait plus 30 seconds for transport. Execution and reporting share a separate 30 seconds.
A shorter caller deadline or cancellation applies throughout. The runtime defaults to
a 25-second wait. The wire protocol also allows immediate claims and waits up to 60 seconds.

| Requested wait | Claim deadline | Execution and reporting | Maximum cycle |
| --- | --- | --- | --- |
| 0 s | 30 s | 30 s | 60 s |
| 25 s | 55 s | 30 s | 85 s |
| 60 s | 90 s | 30 s | 120 s |

Positive waits use a dedicated signed HTTP client with 90-second request and response-header
limits. Other default requests retain 30 seconds. A supplied HTTP client keeps its own limits.
For `POST /api/v1/agent/tasks/claim`, configure the reverse proxy upstream read timeout
above 90 seconds, for example 95 seconds. Preserve client cancellation. The Control Plane
sets the response write deadline after authentication and validation to the requested positive
wait plus 30 seconds. Middleware must expose the underlying writer through `Unwrap` or support
`SetWriteDeadline`. If setting the deadline fails, the handler returns an error before leasing.

These budgets apply to the configured task path. See [server-side waiting](TASK-ENGINE.md#agent-long-polling).
With `-task-polling`, the standalone Agent signs task requests with the stored enrollment
key, the same transport it uses for telemetry; the server still decides whether a claim
receives work.

## Unprivileged operation

The Agent runs as a dedicated unprivileged system account. The unit sets
`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, a syscall filter and exactly
one writable path (`ReadWritePaths=/var/lib/fleetops-agent`). There is no `ExecReload`:
configuration is delivered by the Control Plane and applied by the Agent, and a reload
signal could half-apply a revision.

There is no arbitrary shell interface anywhere in the runtime, and this is enforced by
tests that inspect interface method sets and package imports rather than trusting a
convention.

### Docker access is an explicit decision

Docker socket access is root-equivalent. The service account is **not** added to the
`docker` group by the install layout. If Docker observation (#17) is enabled, the
operator adds it deliberately and records the decision, accepting that whoever controls
the Agent process effectively controls the Docker daemon.

The adapter itself is read-only regardless of the grant: it issues only `GET` requests over
the local socket and has no method that changes a container, so the grant decides *whether*
discovery runs, never *what* it can do. The collected fields, the withheld fields and the
six availability states are documented in [DOCKER-DISCOVERY.md](DOCKER-DISCOVERY.md).

The controlled lifecycle adapter (#21) is a separate type and is wired only with
`-docker-operations` or `-systemd-operations`. It exposes exactly one container's start/stop/restart
or one registered unit's start/stop/restart, and it never accepts a command, an Engine path or an
unregistered unit. The plan/approval/task pipeline, the protected-target denylist, the capability
grant and the current process-privilege boundary are documented in [OPERATIONS.md](OPERATIONS.md).

The Agent can delegate those mutations to the restricted privileged helper (#52) instead. The
helper is a separate root-owned program reached over a 0660 Unix socket; it requires `SO_PEERCRED`
plus an ML-DSA-65 signature from the pinned Agent key, accepts only the catalogue, re-derives the
approved Resource identity from the concrete target, recomputes the plan binding digest from the
signed plan projection and the impact digest the claim published, and journals every attempt. The Agent keeps its read-only observation
adapters and never gains the mutation privilege itself. `Runtime.PrivilegedHelperStatus()` reports
the decision the Agent took at start-up (mode, connection, advertised operations, fallback). Modes,
installation and the exact refusal vocabulary are in
[PRIVILEGED-HELPER.md](PRIVILEGED-HELPER.md).

## Cross-architecture builds

The Agent is a static, CGO-free binary. The SQLite driver (`modernc.org/sqlite`) is pure
Go, so `CGO_ENABLED=0 GOOS=linux GOARCH=amd64|arm64` produces both targets from one
runner. `make cross-build` builds both, GitHub Actions executes the `amd64` binary
natively and the `arm64` binary under QEMU, and verifies the ELF `e_machine` of each
artifact. No physical ARM hardware is required and none is a merge condition.

## Diagnostics

`fleetops-agent --check --data-dir=<dir>` opens local state, prints a health report as
JSON and exits non-zero when the report is not `ok`. The systemd unit runs it as
`ExecStartPost`, so a broken install fails at start instead of after the first
collection cycle.

Liveness deliberately describes the process only: an unreachable Control Plane must not
cause a restart, because the bounded offline buffer exists precisely so the Agent can
keep working through an outage.

For an enrolled Agent, pass the same transport flags to the diagnostic as
to the service. Both use the stored Control Plane origin unless `--server`
overrides it, validate `--tls-mode`, and fail if the identity key cannot be
loaded. The diagnostic closes the database without starting loops or sending
queued reports. It does not check network reachability. An `ok` report can include `task_poll` with
`disabled_polling_off` by default; with `-task-polling`, an unenrolled Agent reports
`disabled_no_transport` and an enrolled Agent whose diagnostic configures no executor
reports `disabled_no_executor`.

Enrollment and signed delivery accept a bare HTTPS origin. Omit credentials,
paths, queries and fragments. Only a loopback IP or `localhost` can use HTTP,
and signed delivery and its diagnostic also require the explicit test flag
`--allow-insecure-http`. Keep the flag off in production.
