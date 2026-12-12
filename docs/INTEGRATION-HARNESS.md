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

| Field | What it is |
|---|---|
| `OIDC`, `Gotify`, `Healthchecks`, `MCP` | loopback mock services on ephemeral ports |
| `ControlPlaneDB`, `AgentDB` | two separate datastore files |
| `Disk` | a simulated filesystem with reservable capacity |
| `ControlPlane`, `Agent` | supervised real binaries, when `StartBinaries` is set |

Everything lives under one temporary root that is removed on `Close`. Nothing
writes into the repository and nothing binds a fixed port, so parallel Agents
cannot collide.

## Adding a case

1. Add the case id to `Catalogue()` in `internal/harness/integration/catalogue.go`.
   The id is `<suite>/<name>` and is stable, for example `fault/duplicate-delivery-idempotent`.
2. Write the case with `newCase(t, name, suite, issue, invariant, description)`.
3. Call `c.Step(...)` for each observable step and `c.Detail(...)` for a structured
   fact. These become the redacted failure diagnosis.
4. Register the case in the threat-model registry (`fixtures.ThreatModel`) if it
   protects a reviewed invariant.
5. Finish with `c.Pass()`, or `c.Skip(reason)` when another Issue must land first.
   Never leave a case silently passing when it did not run.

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

## Threat-model regression

`fixtures.ThreatModel()` maps each `docs/SECURITY-INVARIANTS.md` invariant to the
cases that protect it and the Issue that implements the control. The harness:

- rejects duplicate invariant ids, an invariant with no owning Issue, and a case id
  that does not exist;
- publishes the registry as `threat-model.json` in the artifacts;
- counts covered and pending invariants in the run summary.

## Artifacts

Every run uploads `integration-harness` with:

| File | Content |
|---|---|
| `junit.xml` | one test case per harness case, with steps as `system-out` |
| `summary.json` | machine-readable result, durations, details and redaction count |
| `report.md` | a table of cases plus a failure section, mirrored to the job summary |
| `threat-model.json` | the registry and coverage |
| `logs/*.log` | redacted component logs |

Artifacts are uploaded with `if: always()`, so a failing run still has the diagnosis.
Every artifact passes through `redact.Redactor`: a registered token cannot appear in
a log, a report or a summary. A case even scans the whole artifact directory for a
registered secret and fails if one is found.

## What this Issue deliberately does not do

- It does not implement the cross-module vertical slice. That is `e2e/cross-module-vertical-slice`,
  skipped until #8, #9, #10 and #16 land.
- It does not define a competing authorization model. The matrix is a fixture that
  #31 executes.
- It does not own the MCP transport (#34), the Task Engine (#20) or evidence export
  (#44–#49). It owns the seams they plug into.

No required check here needs a real VPS, a production credential, physical ARM
hardware or a manual step. The `cross-build` job already proves both architectures
under QEMU; the harness runs on an ordinary GitHub-hosted runner.
