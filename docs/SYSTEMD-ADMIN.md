# systemd management and protected drop-ins (Issue #54)

This page records the administrative systemd surface added on top of the read-only inventory
(#18) and the controlled lifecycle slice (#21). The normative sources remain Issue #1,
[ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md),
[APPROVALS.md](APPROVALS.md), [TASK-ENGINE.md](TASK-ENGINE.md) and
[PRIVILEGED-HELPER.md](PRIVILEGED-HELPER.md).

## Scope

Delivered:

- `internal/domain/operations.go` — the administrative verbs in the closed catalogue:
  `systemd.unit.enable`, `.disable`, `.mask`, `.unmask`, `systemd.daemon.reload` and
  `systemd.unit.dropin.apply`. Each has one target kind (`systemd_unit`), a declared parameter
  schema and the same risk/approval rule as every other controlled operation.
- `internal/host/systemd/lifecycle.go` — fixed argv for the four enablement verbs and a
  daemon-reload that carries no unit operand. The unit is still validated against the registered
  scope, so daemon-reload is not a manager-wide escape hatch.
- `internal/host/systemd/dropin.go` — the transactional drop-in writer: exact-content digest,
  `<unit>.d/<name>` derivation, symlink and traversal refusal, staged verification, atomic rename,
  `.bak` retention, daemon-reload, health probe and rollback.
- `internal/operations/systemd` — the application service that records the operator's adoption
  decision and turns one exact drop-in body into an immutable plan. It never executes a command.
- `internal/controlplane/operations` — the #54 administrative verbs require an adopted (`managed`)
  unit; the #21 start/stop/restart path keeps its existing contract.
- `internal/controlplane/tasks` — a drop-in plan seeds the approved content into the task's opaque
  checkpoint, and a reported result closes the revision and appends the hashes to the audit chain.
- `internal/privileged/helper` and `internal/privileged/protocol` — protocol version 4, the fixed
  drop-in envelope (name, content, revision, before) and the optional `DropinHost` surface.
- Migration `0031_systemd_admin` — the management decision and the immutable revision body.

Deliberately **not** delivered in this slice:

| Concern | Owner / status |
|---|---|
| REST and OpenAPI routes for adopting a unit or proposing a drop-in | #3 contract extension. The application service is not mounted by an HTTP adapter; callers receive it through the same `app` boundary once the route is published. |
| A generic MCP tool that accepts a drop-in body | The existing `fleetops_plan_action` accepts only resource targets, so it cannot smuggle content. The dedicated tool is a #3/#54 surface extension, not a second planner. |
| Editing a vendor unit file | Never. Drop-ins below `/etc/systemd/system/<unit>.d/` are the only write path. |
| Automatic rollback of an unapproved change | Never. Rollback happens only inside the approved apply transaction, and an uncertain outcome is reported `unknown`, not retried. |
| Reconciliation of an unknown outcome | #43. |
| Compose or package changes | Out of scope. |

## Management state

A discovered unit is not manageable. `systemd_unit_management` stores one decision per
`(node, resource)`:

| State | Meaning | Administrative verbs |
|---|---|---|
| `discovered` | Observed but not reviewed; the default when no row exists. | Refused. |
| `managed` | A human adopted the unit. | Allowed, subject to the protected floor and approval. |
| `ignored` | A human removed it from management. | Refused. |

`SetManagement` requires `nodes.write`, a user principal and a node inside the caller's scope.
The state change and `systemd.unit.management_changed` commit in one SQLite transaction. An Agent
cannot write the decision: the service rejects a non-user principal and the migration gives an
Agent report no write path.

## Drop-in workflow

```
operator proposes exact bytes
  -> domain validation: name, UTF-8, NUL, 16 KiB bound
  -> unit must be observed, in scope, not protected, and managed
  -> content digest = sha256(body)
  -> immutable Plan: resource_id + dropin_name + dropin_revision [+ dropin_before]
  -> approval shows the bounded diff and binds the plan fingerprint
  -> task creation copies the approved body into the step checkpoint
  -> Agent recomputes the parameter hash from target + name + revision
  -> fixed drop-in adapter (or privileged helper) applies:
       read current -> conflict-check -> write O_EXCL temp -> systemd-analyze verify
       -> rename over live file -> read-back digest -> daemon-reload -> health probe
       -> on failure after the rename: restore .bak
  -> task result and audit: unit, file, before/after hashes, backup, outcome
```

The body is stored in `systemd_dropin_revisions` because the task needs the exact approved bytes.
It is never copied into `audit_events`, the helper journal or a task result summary. The audit
records the file name and the before/after digests; the helper journal does the same. A read-back
of the latest revision masks `Environment=`, `EnvironmentFile=`, `PassEnvironment=` and credential
directives before it crosses the application boundary, while keeping the exact content digest.

The diff is rendered by the planning service from the last FleetOps-managed version (or an empty
baseline) to the proposed body. It is a review aid, not the approval binding: the fingerprint
covers the content digest, and the helper re-checks the actual current file. A stale approval
fails with `dropin_conflict` before anything is written.

## Path and scope protections

- The approved step binds the file name, the exact content digest and an expected prior digest
  (`absent`, a concrete digest, or `unknown` when neither the caller nor FleetOps has a prior
  version). `unknown` is not a wildcard write: the host reads and records the actual prior digest
  before replacing it, and a caller-supplied concrete digest is still checked.
- The caller supplies a unit name and a file name, never a path. The only path is
  `<resolved root>/<unit>.d/<name>`; the root defaults to `/etc/systemd/system`.
- Unit names use the #18 grammar: no path separator, traversal, whitespace or leading `-`, and
  the name must match the registered unit scope.
- Drop-in names must end in `.conf`, be 6–96 bytes, start with an alphanumeric character, and may
  contain only `[A-Za-z0-9._-]`. `..`, `/`, `\`, whitespace and a leading `-` are refused.
- Every existing component below the resolved root is checked with `Lstat`. A symlinked `.d`
  directory, a symlinked destination or a non-regular `.bak` is refused rather than followed.
- The built-in `domain.IsProtectedSystemdUnit` floor applies before planning and again on the
  host. `systemd-*` and `fleetops-*`, SSH, Docker/containerd, the bus, networking and the
  audit/log units cannot receive a drop-in, even when their allowlist pattern matches.
- `systemd-analyze verify` runs on the staged bytes in a 0700 temporary directory with the fixed
  argv `systemd-analyze verify --man=no -- <staged-unit>`. The production verifier therefore uses
  the same fixed-argv, no-shell property as systemctl; a fake verifier is used in tests.

## Privilege boundary

The drop-in operation follows the #52 rule. The request has no path field and no command field:
the helper derives the path from its own root, validates the unit against its allowlist and the
protected floor, re-hashes the exact content, applies the same transactional writer and records
the hashes in its append-only journal. An Agent that is configured with the helper gets a typed
`UnitDropin` client; it cannot fall back to its own privilege in required mode. A helper that does
not implement the drop-in host does not advertise the operation.

## Failure semantics

| Condition | Result |
|---|---|
| Unit not managed / ignored / protected / outside scope | Refused before a plan or before a host call. |
| Path is a symlink, `..`, absolute or has a separator | Refused before a filesystem write (`ErrDropinDenied`). |
| Body is not valid UTF-8, contains NUL or exceeds 16 KiB | Refused at planning and again at the host. |
| Current digest differs from `dropin_before` | `dropin_conflict`; nothing written. |
| `systemd-analyze verify` fails | `dropin_verification_failed`; temp removed, live file untouched. |
| Read-back digest differs from the approved revision | Rollback to `.bak`; `dropin_rolled_back`. |
| daemon-reload fails | Rollback to `.bak`; `dropin_rolled_back`. |
| Health probe fails | Rollback to `.bak`; `dropin_rolled_back`. |
| Rollback itself fails | `unknown`; the task is not reported as a clean failure or success. |
| Uncertain host call | `unknown`; never retried automatically. |
| Any of the above through the privileged helper | The helper maps a restored rollback to `dropin_rolled_back` and an unprovable final state to `uncertain`, so the Agent reaches the same task outcome as the in-process path. |

## Audit

One plan records `systemd.dropin.planned` with plan id, unit, file name, before/after digests and
the revision id. The task result path appends `systemd.dropin.applied`, `.failed` or
`.rolled_back` with the same identifiers plus the task id and outcome. The helper journal records
accepted and result phases with the same hashes. `systemd.dropin.read` is declared for the future
authorized read route and is not emitted by the current unmounted service.

## Verification

`systemdadmin` is a required GitHub Actions job (`make systemdadmin-verify`). It asserts every
named acceptance test ran and passed, including adoption, protected units, traversal and symlink
refusal, verification-before-write, rollback, helper path refusal, the fixed argv, the migration
and the full plan/task/Agent chain. Every test uses a temporary directory, a fake runner and an
in-process SQLite store; no test needs root, a live systemd or a VPS.
