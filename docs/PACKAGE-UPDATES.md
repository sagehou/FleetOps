# Linux package update detection and planning (Issue #24)

This page records what the Agent's package-update detection guarantees, how a snapshot becomes an
immutable #25 plan, and which parts another Issue owns. The normative sources remain Issue #1, the
frozen contract in `api/openapi` and `docs/APPROVALS.md`; this page explains how the implementation
satisfies them.

## Scope

Delivered:

- `internal/host/packages` — the read-only apt/dnf adapter: fixed argv, the os-release manager
  choice, the apt/dnf/rpm parsers, the reboot and disk probes, and the four-state error taxonomy.
- `internal/host/execrun/packages.go` — the one production runner. It executes only an absolute
  `apt-get`, `dnf` or `rpm` path, with a replaced environment and no shell.
- `internal/agent/collector/packages.go` — the bounded collector: normalized updates, stable
  `package` resource identities, reboot-relevant classification and the availability state.
- `internal/agent/telemetry/packages.go` — the reporting path: the additive
  `package.updates_detected` event, the package resources in the inventory snapshot, the package
  collector status and aggregate metrics.
- `internal/packages` — the shared payload parser, batch digest, package classifier and the pure
  upgrade-plan builder.
- `internal/controlplane/packages` — the authorized service that reads the projection and calls
  #25's `CreatePlan`; it does not run a package manager or approve its own plan.
- `internal/persistence/sqlitestore/migrations/packages/0021_package_update_state.sql` — the
  current-state projection and the additive event-type CHECK. 0016-0020 belong to #19, #37, #40,
  #22 and #32, so this Issue takes the next free number.
- `config.LoopPackages` — an independent six-hour local cadence; the first cycle runs at start.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| Installing or upgrading packages, failure fuses and post-upgrade health checks | #26 |
| A REST route, Web node-detail panel or MCP tool for package updates | #3/#12/#35 (the frozen contract publishes no package route; the service is the implementation a future adapter calls) |
| Resource Graph relationships and impact traversal beyond the explicit package/node impact snapshot | #40/#41 |
| Per-collector cadence in the contract | #3 (the six-hour cadence is a documented local default, like systemd's) |
| Automatic metadata refresh (`apt-get update`, `dnf makecache`) | not implemented by design; see below |
| Automatic `dpkg --configure -a`, downgrade, rollback or repair | #26 and the security invariants explicitly forbid it |

## Read-only detection

The adapter invokes only these fixed argv forms:

```text
apt-get --version
apt-get --simulate --quiet upgrade
dnf --version
dnf --quiet --cacheonly check-update
dnf --quiet --cacheonly updateinfo list --updates
rpm --queryformat '%{NAME}\t%{EPOCH}:%{VERSION}-%{RELEASE}\t%{ARCH}\n' -qa
```

There is no shell, no `sh -c`, no caller-supplied command and no install/upgrade/repair verb.
`apt-get --simulate` does not change dpkg state. `dnf --cacheonly` never refreshes metadata. The
Agent deliberately does not run `apt-get update` or `dnf makecache`: that would write to the host
and turn an observation into a host mutation. The consequence is explicit in every snapshot:
`metadata_cache_only` is true, so an old cache can produce an old answer.

The production runner replaces the environment rather than inheriting it, sets
`DEBIAN_FRONTEND=noninteractive`, `LC_ALL=C`, a fixed `PATH` and `HOME=/nonexistent`, and bounds
stdout and stderr. A diagnostic is single-line, length-bounded and strips URL credentials and
credential-shaped `key=value` fragments before it can reach a log or an error.

One command is wrapped in the collector's timeout (default 30 seconds, maximum 5 minutes). A
timeout, an output overflow, a lock, a missing metadata cache, a missing manager, a restricted
container and a permission refusal are separate conditions; none of them is guessed as "no
updates".

### Supported distributions

Known families are explicit:

- apt: Debian, Ubuntu, Raspbian, Linux Mint, Pop!_OS, elementary, Neon, Kali, MX, Deepin and
  Devuan (by `ID` or `ID_LIKE`).
- dnf: RHEL, CentOS, Rocky, AlmaLinux, Fedora, Oracle Linux, Scientific Linux and CloudLinux.

An unknown or experimental distribution is still probed for an existing `apt-get` or `dnf`, so
its updates remain visible. It is marked `supported=false`, and the plan builder refuses it: the
Issue's rule is "detect only, do not upgrade".

## The four availability conditions

The Agent reports the same four conditions as every other host collector, plus `failed` as the
catch-all. A lock, a timeout, an output overflow and a missing metadata cache are `failed` with a
stable detail rather than new states: they are transient query conditions, not a different
capability.

| State | Meaning | Stable detail examples |
|---|---|---|
| `available` | the host answered; the update list is complete | `collected`, `unsupported_distribution` |
| `unavailable` | the host has no supported package manager | `package_manager_absent` |
| `restricted` | the manager exists but the environment confines it | `package_manager_restricted` |
| `permission_denied` | the host refused the Agent's account | `package_manager_permission_denied` |
| `failed` | the manager exists but the query failed | `package_manager_locked`, `package_metadata_unavailable`, `package_query_timeout`, `package_output_too_large`, `package_query_failed` |

A non-available snapshot carries no updates and marks the inventory snapshot `incomplete`. "We
could not ask" is never published as "there are none". A cancelled context is returned as an
error, never as a host state.

## What is reported

Each available update carries the package name, architecture, installed version, candidate
version, repository identifier, a bounded `kernel`/`driver`/`firmware`/`library`/`application`
class and the security evidence (`repository`, `advisory` or `none`).

Security classification is deliberately evidence-based:

- apt: the repository identifier contains the documented `security` marker
  (`jammy-security`, `noble-security`, ...).
- dnf: `dnf --cacheonly updateinfo list --updates` is consulted when its metadata is cached;
  a `security` advisory marks the package with source `advisory`. When updateinfo is absent, the
  repository marker remains the documented fallback.

The classification is a heuristic, not a vulnerability verdict. A RHEL-family security advisory
is not distinguishable by repository id alone; the `security_source` field tells a reviewer which
evidence was used.

Each update also becomes one `package` Resource with a name-based UUID over
`(node, name, architecture)`, so a rediscovery keeps the identity while the same package on two
nodes is two resources. `PackageResourceID` is the single derivation used by the Agent and the
Control Plane.

### Event and inventory channels

The frozen `Resource` has no attributes, so the update details travel in the contract's structured
event payload, not in a display name:

- `package.updates_detected` is an additive event type with a versioned payload (`version: "1"`).
  It carries the distribution, manager, availability state, updates, reboot evidence, disk
  evidence and the cache-only/truncated flags.
- The inventory snapshot carries the `package` resources (identity) and a `collectors` entry for
  `packages` (availability), following Issue #18's pattern.
- Aggregate metrics (`package.updates.available`, `package.updates.security`,
  `package.reboot_required`, `package.disk.free_bytes`, `package.disk.total_bytes`,
  `package.availability`, ...) make the state observable without high-cardinality version labels.

The Control Plane validates the event shape before accepting it. The projection is written in the
same transaction as the event, so a stored event always has a current-state row and a replayed
event cannot create a second snapshot. An out-of-order older event is retained in history but does
not replace the current state.

## Plan generation

The plan builder is pure and deterministic. It selects the requested updates (all, security-only,
or an explicit package-name subset), refuses an unsupported/unavailable/stale snapshot, and emits:

- **Targets**: the node plus one stable `resource` target per package. The package resources are
  what a later #26 executor resolves; the task contract carries targets, not raw parameter values.
- **Step**: `package-batch-1` / `package.upgrade`, failure policy `stop_dependents`.
- **Parameters** (names and hashes only; values are never stored): `batch_digest`,
  `package_count`, `security_only`, `security_count`, `kernel_updates`, `driver_updates`,
  `reboot_required`, `package_manager`, `distribution_id` and `distribution_version`.
- **Impact snapshot**: every package as a directly changed resource. When the host reports
  reboot-required, or a kernel/driver/firmware update is present, the node itself is also recorded
  as directly changed.

The `batch_digest` is a canonical SHA-256 over the exact package set, versions, repositories,
security evidence and classes. #26 recomputes it from its current observation; a changed
candidate version makes the step's parameter hash no longer match the approved plan.

### Risk mapping

Risk is not re-graded here. The plan feeds #25's existing inputs:

- `package.upgrade` is a `deploy` operation, so the floor is `high`.
- Every package is a target; a batch above five targets reaches #25's documented `many_targets`
  escalation, and a large direct-impact snapshot reaches `large_direct_impact`.
- Kernel/driver/firmware and reboot evidence add the node to the frozen impact snapshot and the
  step parameters; they do not invent a parallel risk scale.

The resulting plan needs the normal human approval with fresh MFA for high/critical. The package
service never approves, submits or executes it.

### Freshness and limits

- One plan may carry at most 499 package targets (the task contract allows 500 targets and the
  node occupies one). A larger batch is refused with a stable precondition; the operator can select
  a smaller set.
- The snapshot must be no older than 24 hours by default (`DefaultMaxSnapshotAge`); a stale
  snapshot is refused rather than silently approving versions the host may no longer offer.
- Every package target must exist in the current inventory for the same node. A missing resource
  means the inventory has not caught up with the detection; the plan is refused instead of naming
  an unobserved target.

## Persistence and read-back

Migration `0021_package_update_state.sql` adds `package_update_state`, keyed by node, with the
availability, manager/distribution, counts, reboot/disk evidence, the validated payload and the
receive instant. It also rebuilds the `events` table's CHECK constraint to accept the additive
`package.updates_detected` type; SQLite cannot alter a CHECK in place, so the table is recreated
with the same columns, foreign keys, bounds and indexes and its rows are copied. No existing event
type is removed and no row changes meaning.

Read-back is service-only: `app.PackageService.GetPackageUpdates` applies the human
`resources.read` permission and node scope, and `CreateUpgradePlan` applies `plans.create` plus the
node scope. A nonempty frozen resource snapshot requires `resources.read`; graph dependencies
also require `graph.read` and scope over all endpoints. The frozen contract publishes no package route, so no competing REST path is invented;
when #3/#35 publish one, the handler is a thin adapter over these methods. The Control Plane
constructs this service at startup and injects it into `app.Services` in
`cmd/fleetops-controlplane/main.go`, so a future adapter receives the production bundle rather
than a second implementation.

## Configuration

| Flag | Default | Meaning |
|---|---|---|
| `-package-limit` | 500 | maximum updates one detection cycle may return (hard ceiling 2000) |

The package loop is independent and runs every six hours (`config.DefaultPackagesInterval`), with
the first cycle at start. The adapter's command timeout is 30 seconds and its stdout bound is
1 MiB; both are construction-time bounds, not request values.

## Verification

`make packages-verify` runs the parser, adapter, collector, event/reporting, projection and
package-service tests against the real SQLite store and the real #25 plan service. The adapter
takes an injectable runner and every test supplies a fixture; no test constructs the production
runner or executes a real package manager. CI runs the `packages` job and asserts the named
acceptance tests, so a renamed or removed test fails the gate. The integration suite also runs
`TestPackageUpdateReadAndPlan` against the real Control Plane binary: a signed package report is
ingested, the projection is read through the production service, and the #25 upgrade plan is
created. See [CI-REQUIRED-CHECKS.md](CI-REQUIRED-CHECKS.md).
