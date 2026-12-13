# systemd inventory (Issue #18)

This page records what the Agent's systemd collector guarantees, the four availability states
it reports, the scope boundary that keeps a query bounded by registration, and which parts
another Issue owns. The normative sources remain Issue #1, the frozen contract in
`api/openapi` and the documents it points to; this page explains how the implementation
satisfies them.

## Scope

Delivered:

- `internal/host/systemd` — the read-only adapter: a fixed-argv `systemctl show` /
  `list-units` reader, the parser, the registered-scope validator and the four-state error
  taxonomy. It depends on a `systemd.Runner` interface and never on a live service manager.
- `internal/host/execrun` — the one production implementation of that runner. It is the only
  package in the Agent tree that imports `os/exec`, and only `cmd/fleetops-agent` wires it.
- `internal/agent/collector/systemd.go` — the collector: maps adapter results onto typed unit
  state, drops implausible trigger instants and derives stable resource identities.
- `internal/agent/telemetry/systemd.go` — the reporting path: `systemd.unit.*` state and gauge
  samples gated by the `systemd` metric category, plus the `systemd_unit` resources that travel
  in the inventory snapshot.
- `internal/persistence/sqlitestore/resources.go` and
  `internal/controlplane/telemetry` `ListResources` — the authorized read-back of what was
  collected.
- `config.LoopSystemd` — an independent loop with its own persisted cadence.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| REST route and node-detail UI for resources | #3/#41 (the frozen contract publishes no resource read route; the service method exists so the route is a thin adapter when it lands) |
| Resource Graph queries and impact analysis | #41 (`ListResources` reads the current snapshot; #40 stores the `contains`/`runs_on` edges and relationships are read through `ResourceGraphService`) |
| Starting, stopping, enabling or otherwise changing a unit | #54 (`systemd_lifecycle`); the read adapter has no mutating method by construction |
| Per-collector cadence in the contract | #3 (see [COLLECTION-POLICY.md](COLLECTION-POLICY.md); the cadence is a local default and the policy control is the category gate) |
| Unit dependency edges (`requires`, `wants`, `after`) | #41 (the collector does not collect them; the graph owns dependency queries) |

Issue #21 adds a separate `internal/host/systemd.Lifecycle` type for a narrow
start/stop/restart of one registered unit through the plan/approval/task pipeline. The read-only
`Adapter` on this page remains unchanged and still has no mutating method; see
[OPERATIONS.md](OPERATIONS.md).

## The four availability states

The distinction is the point of the Issue. "No units were returned" answers a different
question from "this host cannot be asked", and collapsing the two produces a false claim:
either that a host has no service manager, or that it runs no services.

| State | Meaning | Adapter sentinel |
|---|---|---|
| `available` | The host answered; the result is complete. An empty list genuinely means no registered unit matched. | nil |
| `unavailable` | The host does not provide systemd at all. | `adapters.ErrCapabilityUnavailable` |
| `restricted` | systemd exists on the host but this process's environment confines it — typically a container that ships the tools without access to the host's manager. | `adapters.ErrCapabilityRestricted` |
| `permission_denied` | The host refused the Agent's account. | `adapters.ErrPermissionDenied` |
| `failed` | The capability exists but the query failed. | `adapters.ErrQueryFailed`, `ErrUnsupportedVersion`, anything unrecognised |

`available` and the four non-available states are reported as five values but four *conditions*
to distinguish; `failed` is deliberately the catch-all so that no unrecognised error is ever
guessed as "the host has none". A cancelled context is returned as an error, never as a state:
a shutdown is not a host condition.

The state reaches three places, so an operator can read it wherever they look:

- the scheduling loop's health (`health.Report.Capabilities["systemd"]`), with a stable machine
  detail such as `systemd_restricted`;
- the Agent's structured log, once per transition — a permanently restricted container logs
  once rather than every cadence;
- the inventory snapshot: a non-available collector is reported as the `systemd` collector
  state, marks the snapshot `incomplete` and contributes no unit resource, which is how "we
  could not ask" stays distinguishable from "there are none" after persistence. An
  unconfigured collector reports no status at all, so Issue #40 does not treat its silence as
  evidence that units disappeared.

## The scope boundary

There is no "list every unit on this host" path. That is a property of the validator, not a
convention:

- `systemd.New` requires at least one registered pattern and rejects an empty registration;
- a pattern must carry a literal before its first wildcard, so `*`, `*.*`, `*.service` and `?`
  are refused;
- a pattern may not start with `-` (which a command-line parser would read as an option), and
  may not contain a path separator, a traversal segment or whitespace;
- the caller's scope may *narrow* the registration but never widen it — an unregistered
  pattern is refused with `adapters.ErrDenied` **before** any host access happens;
- every `show` argv element is a re-validated unit name, so external list output cannot become
  an option or a path;
- one query is bounded by a unit limit (default 64, ceiling 1024) and by an output byte bound.

Registration happens at the process entrypoint, so the boundary is operator-controlled rather
than request-controlled:

```
fleetops-agent -systemd-units 'nginx.*,certbot.timer' -systemd-limit 64
```

An empty `-systemd-units` registers no collector at all rather than an unbounded one. The
inventory snapshot then carries no `systemd` collector status; the Resource Graph therefore
never ages or tombstones a previously reported unit merely because this host configuration does
not collect them.

## Nothing sensitive is collected

`systemctl show` prints every property it knows unless it is told which ones to print, so the
adapter requests a closed list and the parser keeps only those keys. Never requested, and
therefore never in the Agent's memory, its logs or the wire payload:

- a unit `Description` (operator-written prose, and often free-form secrets in the field);
- `Environment`, `EnvironmentFile`, `PassEnvironment`;
- `ExecStart`, `ExecStop`, `ExecReload`, any command line and any argument;
- `LoadCredential`, `SetCredential`, `StandardInput`;
- `User`, `Group`, `SupplementaryGroups`.

Two tests hold the line: one asserts the request list itself contains no sensitive property,
and one asserts that a host violating `--property` still produces no sensitive value in the
parsed result or the encoded batch.

## What is collected

Per unit, the reported state only:

| Sample series | Kind | Unit | Value |
|---|---|---|---|
| `systemd.unit.active_state` | state | count | `state_value` = the systemd `ActiveState` |
| `systemd.unit.sub_state` | state | count | `state_value` = the `SubState` |
| `systemd.unit.unit_file_state` | state | count | `state_value` = the enablement state |
| `systemd.unit.last_trigger_age_seconds` | gauge | seconds | seconds since the last activation |
| `systemd.unit.next_trigger_in_seconds` | gauge | seconds | seconds until the next scheduled activation |

Every sample carries exactly one label, `unit=<name>`. Trigger instants travel as ages and
countdowns rather than timestamps: the contract has no timestamp metric unit, and an age is
also what an operator alerts on.

The adapter reads the timestamp form its own command produces. `systemctl show --timestamp=us+utc`
renders a wall-clock property as `Day YYYY-MM-DD HH:MM:SS.ffffff UTC` (systemd's
`TIMESTAMP_US_UTC`), for example `Sat 2021-12-11 14:25:57.177848 UTC`. The parser accepts that
form, with or without the microseconds and with or without the leading weekday; the weekday is
dropped rather than matched, because `%a` follows the host locale. A value that is not a
wall-clock instant is reported as absent rather than guessed:

- a monotonic rendering (`@…`) counts from an unspecified boot and can never become wall time,
  so the monotonic properties are not requested at all;
- a value without the literal `UTC` suffix may be local time, and reading it as UTC would move
  the instant by the host's offset;
- `n/a` is what systemd prints for a value the unit does not have.

Only two values are dropped as impossible after parsing: a *last* activation beyond a small
clock skew in the future, and any instant before the Unix epoch. A *next* elapse has no upper
bound, because a weekly or monthly timer legitimately schedules days or weeks ahead and a
symmetric bound would silently zero every one of them.

Only Services and Timers are in scope. Sockets, mounts, devices, targets and every other unit
kind are dropped rather than reported with an invented kind.

Each unit also becomes one `systemd_unit` Resource in the inventory snapshot, with the unit
name as its display name and `agent_discovery` provenance. Its identity is a name-based UUID
over `(node, unit name)`, so a rediscovered unit keeps its identity across restarts while the
same unit name on two nodes is two resources. Issue #40 adopts this value unchanged and derives
`node contains unit` and `unit runs_on node` edges from it.

## Cadence and the policy gate

The contract carries no per-collector cadence. Two controls therefore apply, and neither is
invented here:

- the **category gate** from the accepted collection policy (#11). A policy that does not list
  `systemd` in `categories` produces no systemd sample; the collection still runs so the
  availability state stays known, but nothing is buffered or uploaded. Before the first policy
  arrives the gate is open, matching the pre-#11 behaviour.
- a **local default cadence** of 15 minutes (`config.DefaultSystemdInterval`), stored with the
  accepted revision as `systemd_interval_seconds`, so an upgrade or a restart does not change
  the schedule. An out-of-range value is rejected, never clamped.

The loop runs at start so a freshly enrolled node shows its units without waiting a cadence.
Adding a per-category cadence to the contract would let the Control Plane set this value; until
then it is a documented local default, exactly as [COLLECTION-POLICY.md](COLLECTION-POLICY.md)
records for the other deferred collectors.

## Read-back

Collection is verifiable rather than write-only. `TelemetryService.ListResources` returns one
cursor page of the current snapshot:

- the caller must be a human principal holding `resources.read` with a non-empty node scope;
  an Agent principal has no read path, because that would be a second authorization edge;
- the scope predicate is applied **in the storage query**, before the page is cut, so an
  inaccessible resource never consumes a page slot or exposes a cursor boundary;
- a concrete node filter outside the caller's scope is refused rather than narrowed, because a
  narrowed answer looks like an empty node;
- an undeclared resource kind and an unsupported sort order are rejected.

This is not the Resource Graph. It answers "what does the current snapshot say this node has"
and is not the relationship graph. Issue #40 stores the unit's `contains`/`runs_on` edges; the
graph read surface is `internal/controlplane/resourcegraph` and stays service-only until #3/#41
publishes a route.

The REST route is deliberately absent: the frozen contract publishes no resource read route,
and adding one would fork a contract that #3 owns. When #3/#41 publish it, the handler is a
thin adapter over the method that already exists.

## Idempotency and ordering

Nothing new is invented for delivery:

- units travel in the existing inventory path, so the `batch_id` deduplication and the
  per-resource `excluded.provenance_observed_at >= resources.provenance_observed_at` guard
  already protect a replayed or late snapshot. A stale snapshot is retained as history and does
  not overwrite a newer observation of the same unit.
- unit resource identities are stable across cycles, so a repeated collection updates one row
  per unit instead of accumulating duplicates.

## Configuration

| Flag | Default | Meaning |
|---|---|---|
| `-systemd-units` | empty | Comma-separated registered unit patterns. Empty disables the collector. |
| `-systemd-limit` | 64 | Maximum units one collection may return (adapter ceiling 1024). |

The adapter's runtime-directory check and its `--version` probe need no privilege. Reading
units needs whatever access the host grants `systemctl`; the unit file mounts the database
writable and nothing else (see [AGENT-RUNTIME.md](AGENT-RUNTIME.md)).
