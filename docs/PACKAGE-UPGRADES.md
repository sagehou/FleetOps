# Controlled package upgrades (Issue #26)

This page records what an approved package upgrade guarantees on the Agent and at the Control
Plane, and which parts another Issue owns. The normative sources remain Issue #1, the frozen
contract in `api/openapi` and `docs/APPROVALS.md`; this page explains how the implementation
satisfies them.

## Scope

Delivered:

- `internal/agent/package_executor.go` — the Agent half of an approved `package.upgrade` task:
  plan-binding recomputation, read-only preflight, bounded batches, read-back verification and the
  post-upgrade health report.
- `internal/agent/executor_router.go` — dispatch by immutable task type, so a package task can
  never be handed to the Docker/systemd executor and vice versa.
- `internal/host/packages/upgrade.go` — the typed mutation surface: one fixed argv per manager,
  exact-version operands, and the installed-version read-back.
- `internal/controlplane/tasks/package_plan.go` — the submission preflight that makes a package
  plan executable only against a live node with current inventory.
- `internal/persistence/sqlitestore/migrations/packages/0024_package_upgrade_lock.sql` — the
  per-node upgrade lock and its release triggers.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| Detection and plan generation | #24 (see [PACKAGE-UPDATES.md](PACKAGE-UPDATES.md)) |
| Risk grading, Dry Run plans and the approval fingerprint | #25 (see [APPROVALS.md](APPROVALS.md)) |
| The durable task state machine, leases and result recording | #20 |
| A REST route or MCP tool that submits an upgrade | #3/#35 (the frozen contract publishes no package route; the service is the implementation a future adapter calls) |
| `dpkg --configure -a`, forced downgrade, `--fix-broken` or any rollback | never implemented; the security invariants forbid it |

## What "the plan is the operand set" means

A task carries only the step's parameter hash, not the parameters themselves. The Agent therefore
cannot read "which packages were approved" from the task; it must re-derive it. Three checks run
before the first mutation, and each one can only pass by recomputing something:

1. **The target list resolves against a fresh observation.** The task names stable package
   Resource IDs. The executor takes its own `DetectUpdates`, derives the same identity for every
   observed package, and resolves each target. A target that is no longer pending is a refusal
   (`package_not_pending`), never a best-effort skip.
2. **The parameter set is recomputed, not compared to a stored copy.** `StepParameters` is the same
   pure function the Control Plane used. A changed candidate version, repository, security
   classification, package kind or reboot signal changes a value, so the hash differs and nothing
   executes (`parameter_binding_mismatch`).
3. **The host is ready.** A lock, missing metadata, an unsupported distribution, an unreadable disk
   or free space below the floor is refused before any mutation.

The declared parameter set is closed. An unknown name is refused rather than ignored, because the
approval fingerprint covers the parameter hash and a hidden value would authorize content no
executor can reproduce.

## The manager invocation

The adapter builds one argv per manager and validates every operand before it becomes input:

| Manager | Program | Exact-version operand |
|---|---|---|
| apt | `apt-get` with `--quiet=2 --yes --no-install-recommends --no-remove`, `Dpkg::Options::=--force-confdef/--force-confold`, `install --` | `name:arch=version` |
| dnf | `dnf --quiet --assumeyes --cacheonly --setopt=install_weak_deps=False install` | `name-version.arch` |

There is no shell, no command string and no arbitrary argument. A package name must start with an
alphanumeric character, so a value like `-oAPTPolicy` cannot be read as an option; a version
accepts only the union of the Debian and RPM version alphabets. The manager may install a package's
declared dependency closure — that is not optional — but the Agent never adds a package of its own
choosing, and `--no-remove` (apt) / the absence of `--allowerasing` (dnf) keep the operation from
removing unrelated packages.

## Bounded failure, not implicit recovery

- Batches run with a bounded timeout and are verified before the next batch starts.
- The first failed batch stops the remaining batches. There is no retry loop inside one task.
- Every approved target is read back after a failure, so the result names the exact
  applied/not-applied partition with a per-package reason (`not_installed`, `unchanged`,
  `unexpected_version`).
- An uncertain side effect — a timeout, a cancellation mid-command, or an unreadable read-back —
  reports `unknown`, never `failed`. A definite refusal reports `failed`.
- No repair, downgrade, autoremove or rollback command exists to run. The operator gets a stable
  reason code and decides.

## Post-upgrade health

The health report is evidence in the result, not a second fuse: an applied batch is not undone
because readiness degraded. Five components are reported with a stable state:

| Component | `ok` | `degraded` | `unknown` |
|---|---|---|---|
| `agent` | the executor's own readiness is ok | readiness degraded | readiness unavailable |
| `systemd` | every baseline-active unit is still active | a baseline-active unit stopped, or a unit is failed | not configured, or the probe failed |
| `docker` | the Engine is available | restricted, permission denied, failed, or went from available to unavailable | not configured, or an undeclared state |
| `disk` | free space is above the floor | free space fell below the floor | capacity unreadable |
| `network` | the Control Plane path answered | the probe failed | no probe configured |

A component the process cannot observe is `unknown`, never `ok`. The overall state is
`unavailable` if any component is unavailable, otherwise `degraded` if any is degraded, otherwise
`unknown` when neither systemd nor Docker could be observed, otherwise `ok`.

## One live upgrade per node

Two executions of one plan are already impossible: one plan binds one task and the Agent's attempt
ledger refuses a replay. Migration 0024 closes the remaining gap — two *different* approved plans
for the same node — as a storage fact rather than a service check:

- `package_upgrade_locks` is keyed by `node_id`. Submission inserts the row in the same transaction
  as the task; a second insert fails on the primary key and the losing submission rolls back with
  no task and no audit row.
- The row is released by a trigger on the task's terminal state. `unknown` is deliberately absent
  from that list: an uncertain upgrade may have applied packages, so reconciliation owns the node
  until a human resolves it.
- `ON DELETE CASCADE` plus an explicit delete trigger keep the lock from outliving the row it
  describes.

## Verification

`make packages-verify` runs the whole gate. The upgrade half is `packages-upgrade-test` and
`packages-upgrade-repeat`; the `packages` job in `.github/workflows/ci.yml` asserts every
acceptance test by name and treats a skipped test as missing. Every test drives the adapter through
an injected scripted runner, and a job step fails if a test constructs the production runner or
imports `os/exec`, so no check can upgrade the runner's host.
