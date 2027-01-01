# Integration harness

Owned by Issue #53. This document describes the reusable harness that every
feature branch tests against, how to add a case, and what the required `integration`
check guarantees.

## Why it exists

Individual modules can pass their own unit tests and still break when composed:
authorization that is checked on a list endpoint but not on a read, a task that is
acknowledged before it is persisted, an MCP client that silently downgrades to the
deprecated transport. The harness gives every Agent one place to prove those
composition properties without a real VPS, a production credential, physical ARM
hardware or a manually maintained environment.

## Where it runs

The required check is the `integration` job in `.github/workflows/ci.yml`. It is
part of the same `ci-required` aggregate gate as `go`, `web`, `cross-build`,
`security` and `workflow-lint`, so there is one quality gate, not a second
unrelated one. A local run is convenience only:

```sh
make go-build     # the topology starts the real binaries
make harness-verify   # harness package unit tests with the race detector
make integration
```

## Layout

```
internal/harness/
  topology/    disposable Control Plane + Agent + databases + mocks + proxies
  mock/        mock OIDC, Gotify, Healthchecks and MCP servers
  mcpclient/   MCP 2026-07-28 and 2025-11-25 client
  fault/       duplicate delivery, network, restart, SQLite busy, disk pressure
  store/       datastore fixture with busy and capacity injection
  report/      redacted logs, JUnit XML, JSON summary, Markdown report
  process/     restartable process supervisor
  redact/      shared secret redaction
  fixtures/    MCP conformance vectors, authorization matrix, threat-model registry
  integration/ the executable suite
```

## The topology

`topology.Setup` returns a `*Topology` with:

| Field | Status | What it is |
|---|---|---|
| `OIDC`, `Gotify`, `Healthchecks`, `MCP` | present | loopback mock services on ephemeral ports |
| `ControlPlaneDB`, `AgentDB` | test double | the topology still opens two separate `store` handles for fault-injection cases. The vertical acceptance observes the **product's** real SQLite files under the supervised components' data directories instead |
| `Disk` | present | a simulated filesystem with reservable capacity |
| `ControlPlane`, `Agent` | present | supervised real binaries, started together with `StartBinaries` or staged with `StartControlPlane`/`StartAgent` |
| Web console | product built, not DOM-driven | the binary serves `web/dist` via `-web-dir`; the acceptance drives the same JSON endpoints the Web wizard and console call |

Everything lives under one temporary root that is removed on `Close`. Nothing
writes into the repository and nothing binds a fixed port, so parallel Agents
cannot collide.

### What is a test double, and what it does not prove

`internal/harness/store` is deliberately a test double, not a product API (see its
package comment). It reproduces the *behaviour* the harness needs to inject —
commit-then-fsync ordering, an exclusive writer lock, a capacity limit and
torn-append recovery — using the standard library only. It is not the product's
driver: #4's real SQLite store lives under the supervised component data
directories, and the vertical acceptance reads that file directly.

`topology/agent-and-controlplane-separate-databases` checks the two fault-injection
stores. Only `e2e/cross-module-vertical-slice` supplies evidence for `persistence.4`.
After enrollment and again after both processes restart and reconnect, the case opens
fresh read-only connections to the existing `fleetops.db` and `agent-state.db` files.
It checks that they are distinct regular files by file identity, that each uses WAL
and that the two sets of application table names are disjoint. The comparison ignores
ASCII case and excludes SQLite's reserved `sqlite_` prefix. A future deliberate reuse
of a table name requires review of this assertion. The case reads the enrolled
Agent's heartbeat on the Control Plane and matches that identity to accepted revision 1
on the Agent. This covers the supervised deployment with separate local data directories.
Deployment safeguards against operator misconfiguration and backup recovery require
separate tests.

The full integration job requires both observations and a passing vertical case.
Missing, skipped, failed or misregistered evidence fails the job. The acceptance report
records both phases. The harness publishes the case result in JUnit and the coverage
mapping in `threat-model.json`. Unit runs without binaries can skip the vertical case.
Focused MCP runs omit suite-wide coverage.

## First-enrollment vertical acceptance (Issue #16)

`e2e/cross-module-vertical-slice` is the executable form of the Issue #16 acceptance. It
uses the real `fleetops-controlplane`, `fleetops-agent` and `fleetopsctl` binaries, two real
SQLite databases, the mock Gotify endpoint and a temporary data root:

1. Start the Control Plane on a reserved loopback port with an empty data directory.
2. Read the one-time setup token from the data volume and drive the same setup endpoints the
   Web wizard calls: `setup/status`, `setup/begin`, TOTP setup and `setup/complete`.
3. Log in with native credentials, complete the mandatory MFA challenge, and keep the
   session cookie and CSRF token like a browser.
4. Create a pending node, issue a node-bound one-time bootstrap token, and create a global
   collection policy.
5. Run the real `fleetops-agent enroll` subcommand with the token in a 0600 file. The
   private ML-DSA-65 key never leaves the Agent data directory.
6. Start the real Agent. It signs heartbeat, metric, inventory and configuration requests
   with the enrolled key.
7. Assert the committed result: heartbeat, metric samples, inventory snapshot,
   `node.enrolled` event, the Agent's accepted configuration revision, the Gotify delivery,
   and the node/Agent/effective-policy/event REST readbacks.
8. Run the four final integration sections against the same live chain:
   - `identity-signed-authorization` (#30): the first signed heartbeat is accepted, the same
     nonce is refused on replay, and revoking the Agent refuses the next signed request.
   - `rbac-scoped-accounts` (#31): an instance-scoped owner reads both nodes while a viewer
     scoped to one node is refused the other over REST, MCP `tools/call` and MCP
     `resources/read`; each refusal must leave an `authz.denied` audit event. The case creates
     the viewer with one node, reads its stored scope and uses two versioned REST writes
     to clear and restore it before login.
   - `mcp-2026-transport` (#34): a real HTTP client runs `server/discover`, `tools/list`,
     `tools/call`, `resources/list`, `resources/read` and a `subscriptions/listen` stream
     with an acknowledgement and keep-alive.
   - `audit-hash-chain` (#33): `--verify-audit` reports a verified chain with a signed
     checkpoint, then a modified record in a real database copy is located as the first
     broken sequence.

The case writes `acceptance/report.md` (four labelled sections, full-pipeline steps,
durations, binary versions and the runnable commands) and `acceptance/report.json` next to
the harness JUnit and summary. GitHub Actions uploads them as the `acceptance-report`
artifact and appends the Markdown to the job summary. The `integration-harness` artifact
still contains the same files, so a failed run is diagnosable even if the dedicated upload
step is skipped.

There is deliberately no fixed sleep in the case. Every asynchronous effect is a bounded
poll for a predicate: a committed row, a mock delivery or an HTTP response. A timeout names
the predicate that never became true.

### Web first-run acceptance

The `web` CI job builds `web/dist`, builds the Go binaries and runs
`web/src/test/real-cp-e2e.test.ts` with `FLEETOPS_WEB_ACCEPTANCE=1`. That test:

- starts a real `fleetops-controlplane` with `-web-dir web/dist`;
- asserts the served HTML is the production bundle;
- imports the built bundle into jsdom and installs only a cookie-preserving fetch shim;
- drives the rendered `/setup` wizard (token, owner, TOTP, recovery codes), native login,
  recovery-code MFA, node creation and the node list.

No API response is mocked. The shim only supplies browser behaviour jsdom lacks: resolving
relative URLs against the loopback origin and retaining `Set-Cookie` values. The Go vertical
acceptance separately starts the Control Plane with `-web-dir` and asserts the same bundle is
served, so the topology layer and the UI layer are both covered.

### Local CLI recovery and fault matrix

After the normal enrollment/telemetry flow, the same case runs the interactive
`fleetopsctl --data-dir ... auth reset-...` command through a pseudo-terminal. It asserts the
new credential is not echoed, old sessions return 401, the TOTP factor and every recovery
code are gone, the old credential is refused, and the new credential can complete MFA
enrollment.

The case also exercises: two concurrent setup completions with exactly one winner, setup
token replay, a group/world-readable bootstrap token file refusal, idempotent re-enrollment,
duplicate signed metric and heartbeat reports, Agent restart while the Control Plane is
down (last accepted revision retained), Control Plane restart persistence/reconnect, and an
external SQLite write lock producing a bounded `503 dependency_unavailable` followed by a
successful retry.

### Interpreting the acceptance report

The Markdown and JSON files use one verdict. The case must record at least one step,
reach its final success assertion and have no failure. Only then does the Markdown
show **Accepted (verified)**. An interrupted run or a failure shows **Partial execution**
with the steps and section assertions recorded before it stopped. Failure messages
pass through the harness redactor before being logged.

The tables are populated from this run. Inspect each step and its evidence before
drawing a conclusion about a feature. Serving the production Web bundle and calling
the setup API exercise different paths from driving the rendered wizard in the Web
job. Local password recovery does not test CLI login. Check **Not covered by this run**
and the separate job reports for the remaining scope. Closing issues and approving
a release require independent review.

## Adding a case

1. Add the case id to `Catalogue()` in `internal/harness/integration/catalogue.go`.
   The id is `<suite>/<name>` and is stable, for example `fault/duplicate-delivery-idempotent`.
2. Write the case with `newCase(t, name, suite, issue, invariant, description)`.
3. Call `c.Step(...)` for each observable step and `c.Detail(...)` for a structured
   fact. These become the redacted failure diagnosis.
4. Register the case in the threat-model registry (`fixtures.ThreatModel`) if it
   protects a reviewed invariant.
5. Finish with `c.Pass()`, or `c.Skip(reason)` when another Issue must land first.
   Never leave a case silently passing when it did not run. A skipped case keeps its
   invariant out of the `covered` bucket: the report says what ran, not what exists.

The suite's `TestMain` compares the recorded cases with the catalogue. A case that
was renamed, dropped or skipped out of existence fails the run.

### Cases that are not implementable yet

A case whose dependency is not merged calls `c.Skip` with the owning Issue, for
example:

```go
c.Skip("pending #42: the immutable plan and execution pipeline is not merged yet")
```

A skip is reported as `skipped` in JUnit and in `summary.json`; it is never counted
as a pass. The case turns green when the feature lands, with no harness edit.

## Fault injection

| Injector | Entry point | What it proves |
|---|---|---|
| Duplicate delivery | `fault.Duplication.Deliver` | a redelivered batch is deduplicated by stable identity |
| Network interruption | `fault.NewNetwork` | a reset, refusal, garbage reply or outage is classified as retryable |
| Process restart | `fault.Restart` | accepted work survives a graceful stop or a crash |
| SQLite busy | `store.Options.BusyTimeout` + `fault.Busy` | retries are bounded and observable, and a failed write leaves nothing behind |
| Disk pressure | `store.CapacityBytes` and `fault.Disk` | a full store refuses the commit and never acknowledges unpersisted work |

## MCP conformance

`fixtures.MCPVectors()` is the shared wire-level table. The mock server and the
client implement both revisions against it, and the vectors are checked against the
published contract (`internal/domain/contract` and the committed bundle), so a
revision, header or rejection-code change fails the harness.

Covered by the current vectors: the 2026 stateless profile, its mandatory
`Mcp-Method` header, the optional `Mcp-Name`, rejection of a leaked protocol
session, the isolated 2025 compatibility session, and refusal of the deprecated
HTTP+SSE transport.

`mcp/product-transport` (Issue #34) replays the same vocabulary against the real
`fleetops-controlplane`: a browser session and a signed enrolled Agent identity drive
`server/discover`, `tools/list`, `tools/call`, `resources/list` and `resources/read`, then the
negative cases (unauthenticated, missing routing metadata, unknown method, wrong revision,
oversized body, foreign Origin, legacy HTTP+SSE) and the 2025-11-25 handshake, session
requirement and termination. The Agent's catalogue is visible while every node read is
denied and identical for an unknown and an unauthorized node, so "list filtering is not
authorization" is asserted rather than described.

It also drives the 2026-07-28 listen channel over real HTTP: an owner stream and a signed
Agent stream receive `notifications/subscriptions/acknowledged` with the request id as
`subscriptionId`, the Agent stream stays open through a keep-alive, a reconnect opens a new
stream with a new id, and revoking the Agent identity ends the stream with the graceful JSON-RPC
result. Package tests add the buffering-proxy, host-bound-address, lease-limit and viewer
metrics-separation cases.

### Agent startup task execution (Issue #169)

`e2e/agent-startup-signed-task` starts the production Agent runtime from the
enrolled data directory without injecting a task client, with the explicit
`TaskPolling` opt-in, so the runtime must build the signed transport from the stored
identity and key. It enrolls the real Agent binary, grants the discovery and
telemetry capabilities plus `systemd_lifecycle` with no host write permission, and
starts the runtime against the
real Control Plane binary and a restricted helper on a private Unix socket whose
host simulates one `nginx.service` unit. The first approved task must be refused
with an audited denial, no lease and only the helper handshake in its audit log.
After the explicit `systemd.unit.write` grant the runtime must claim, checkpoint,
restart the unit once through the helper and report a matching result. The helper
audit records must carry the same request, step, plan fingerprint and binding.
Restarting the runtime with a second approved task must execute that task once and
leave the finished task and its helper records unchanged. The Control Plane permit
row and `task.write_confirmed` audit, the Agent local write record and the helper
accepted/result records must share one confirmation id. No host command runs.

### Agent write confirmation (#291)

`e2e/agent-write-confirmation` drives the real Control Plane, enrolled Agent key and
restricted helper through the signed task loop. It requires one confirmed restart to
execute once with matching Control Plane permit/audit, Agent `agent_task_write` state
and helper accepted/result correlation. A mismatched confirmation response, a lost
confirmation response and a grant revocation committed between progress and
confirmation must each leave the helper with zero new calls and the Agent write
record refused. After restarting both the helper and the Agent, an idle poll must not
re-execute finished or revoked work, and a new approved task must execute once with a
fresh confirmation id while the finished task's records and durable confirmation
markers stay intact.

### Focused runs

`FLEETOPS_HARNESS_CASE_FILTER` lets a job that owns one slice run only its named cases
(the `mcp` job does this through `make mcp-conformance`). In a focused run `TestMain`
verifies exactly the selected catalogue ids and deliberately does not publish threat-model
coverage, because a subset cannot prove the full registry. The required `integration` job
never sets the filter, so it always runs and verifies the complete catalogue.

## Threat-model regression

`fixtures.ThreatModel()` maps each `docs/SECURITY-INVARIANTS.md` invariant to the
cases that protect it and the Issue that implements the control. The harness:

- rejects duplicate invariant ids, an invariant with no owning Issue, and a case id
  that does not exist;
- publishes the registry as `threat-model.json` in the artifacts;
- reports coverage in four buckets derived from what the run **actually executed**.

### Coverage semantics

| Bucket | Meaning |
|---|---|
| covered | at least one registered case of the invariant **passed** in this run |
| skipped | cases are registered, none passed, and every one was skipped |
| pending | no case is registered yet |
| failed | a case failed, or a registered case reported no result |

A case that did not execute proves nothing, so a skipped case is never counted as
coverage. This is enforced twice: `SummarizeCoverage` derives every bucket from the
runtime outcomes rather than from the registry, and `TestMain` re-checks the result
after the last case and fails the run if any invariant is covered without a passing
case. `threat-model.json` and the `Threat-model coverage` section of `report.md`
carry the same numbers, and they always agree with the case table in that report.

An invariant with several cases is covered as soon as one of them passes; a
skipped or failed sibling does not erase positive evidence, and the sibling is
still visible in its own row.

When a coverage number looks surprising, check the owning Issue in
`threat-model.json`: `skipped` there means "the case exists and is waiting for a
module", not "the control is missing".

## Artifacts

Every run uploads `integration-harness` with:

| File | Content |
|---|---|
| `junit.xml` | one test case per harness case, with steps as `system-out` |
| `summary.json` | machine-readable result, durations, details and redaction count |
| `report.md` | a table of cases plus a failure section, mirrored to the job summary |
| `threat-model.json` | the registry and coverage |
| `acceptance/report.md` | the Issue #16 vertical acceptance, with steps, durations and versions |
| `acceptance/report.json` | the machine-readable companion of the acceptance report |
| `logs/*.log` | redacted component logs |

Artifacts are uploaded with `if: always()`, so a failing run still has the diagnosis.
Every artifact passes through `redact.Redactor`: a registered token cannot appear in
a log, a report or a summary. A case even scans the whole artifact directory for a
registered secret and fails if one is found.

## What this Issue deliberately does not do

Hard gaps, registered rather than hidden. The vertical acceptance now runs the composed
first-enrollment path; the remaining gaps are owned by later Issues and are stated in its
report as well.

| Gap | Owner | Effect on the report |
|---|---|---|
| Web console DOM driven by a headless browser | #6/#16 follow-up | the setup and console JSON workflow is proven; DOM behaviour stays with the Web tests |
| Metrics read endpoint | #3/#32 | the case proves ingestion in SQLite rather than inventing an unapproved route |

| Task/approval/evidence chain after enrollment | #20/#25/#42–#49 | not part of the first-enrollment vertical slice |

- It does not define a competing authorization model. The matrix is a shared fixture; the
  `rbac` job executes the concrete scope, Agent-ceiling and MCP decisions against the real
  authorizer, and this harness validates the fixture's shape.
- It does not own the MCP transport (#34), the Task Engine (#20) or evidence export
  (#44–#49). It owns the seams they plug into.

No required check here needs a real VPS, a production credential, physical ARM
hardware or a manual step. The `cross-build` job already proves both architectures
under QEMU; the harness runs on an ordinary GitHub-hosted runner.
