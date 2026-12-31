# Immutable Dry Run Plans, Impact Snapshots and Execution Binding

Owner: Issue #42. The plan/approval contract is shared with #25; the Resource Graph analysis is
owned by #41; task execution and its state machine by #20. This page explains how the three fit
together without a second planning or execution pipeline.

The Dry Run is side-effect-free: it reads the current inventory and Resource Graph, validates the
declared operations, freezes the impact result and writes only the plan/approval/audit rows. It
never calls a host adapter, Agent or executor.

## Position in the pipeline

```
create (validate -> capture #41 impact -> risk -> fingerprint -> proposed)
   ├── low:             approval_not_required -> approved
   └── medium+:         pending approval
                              approve -> approved / reject -> rejected
                              expire  -> expired / revoke -> invalidated

submit (permission and scope -> fingerprint -> duplicate? -> approval -> targets -> impact -> bind one task)
```

A material target, parameter, operation, risk or impact change produces a **new plan with a new
Plan ID and fingerprint**. Content is never edited in place: the base schema's
`plans_content_immutable` trigger refuses a rewrite, and migration `0027` adds a complete
immutable-column trigger covering the fingerprint, targets, steps, impact/provenance, target
version key, creation metadata, approval window and flags. The approval and task bindings and the
supersession marker are write-once; only `status` remains a lifecycle column.

A new plan with the same `task_type` and target set is a newer version of the same intent. Plan
creation marks every older **unbound** proposed/approved version `invalidated`, records
`superseded_by`/`superseded_at`, and audits `plan.superseded`. The old version is refused at
submission with `plan_not_executable` / `plan_superseded`; the old approval cannot authorize the
new content because it stores the old fingerprint.

Expiry is a lifecycle boundary. A proposed or approved plan whose window closed is refused at
submission; the sweeper records the terminal state for plans nobody bound. Plans with different
task types, different target sets, or already-bound plans are not superseded; revoke their approval
or let them expire.

## Frozen impact and its provenance

`PlanService.CreatePlan` captures the snapshot once:

1. If the caller supplies `PlanInput.Impact`, it is a planner-owned snapshot (the package planner
   in #24 knows the exact package resources) and is content-bound as supplied.
2. Otherwise the target set is translated into Resource Graph seeds and #41's `AnalyzeImpact` runs
   at the documented depth (3). Resource targets are the seeds; a node is seeded only when the plan
   has no resource target, so a container restart does not claim every container on its node is
   directly changed.
3. A target set with no graph seed (a node group or the whole instance), or a deployment with no
   wired analyzer, records the explicit empty snapshot. It is never guessed.

The snapshot keeps the directly changed resources, the indirectly affected resources with their
deterministic shortest paths, the confidence of every entry, the depth-limit fact and the
unverified/stale relationships that block a Critical plan. `CapturedAt` is provenance.

The plan also stores `impact_provenance` (migration `0027`):

| Field | Meaning |
|---|---|
| `source` | `graph`, `caller` or `empty` |
| `seeds` | the exact graph analysis input, sorted and de-duplicated |
| `depth` | the traversal depth (3 for a graph capture) |
| `types` | relationship-type restriction; empty means every declared kind |
| `graph_version` | SHA-256 content digest of the frozen snapshot |

`graph_version` is the plan's graph version: replaying the same graph at a later instant produces
the same digest because `CapturedAt` is excluded. A material change to the affected set, a path, a
confidence or a blocked relationship changes it; an unrelated relationship that is not part of the
affected closure does not. The value is stored as plan provenance and copied into `plan.created`,
`task.created` and `plan.execution_refused` audit detail. It is not a new frozen REST field; the
plan response's `impact.captured_at` and the plan fingerprint remain the public contract.

Plan creation with a graph-derived snapshot requires `graph.read` and `resources.read` as well as
`plans.create`: the snapshot is the caller's authorized view of the affected resources. A caller
without those permissions receives #41's refusal; the service does not silently substitute an
unauthorized snapshot.

## Execution precheck

`SubmitTask` requires the caller's current `tasks.operate` permission and scope for every
stored target, including on retries. Frozen dependencies also require `graph.read` and
`resources.read` for the full path and both endpoints of blocked relationships. It then checks any supplied fingerprint. An authorized
retry of a bound plan returns the original task in its current state with
`Idempotency-Replayed: true`, even after cancellation. A denied retry returns no task.
For a new binding the service re-derives:

| Check | Refusal |
|---|---|
| the plan carries reproducible impact provenance (a legacy `{}` row does not) | `precondition_failed` / `plan_provenance_missing` |
| the plan is not superseded by a newer version | `plan_not_executable` / `plan_superseded` |
| stored plan content hashes to the stored fingerprint | `precondition_failed` / `plan_fingerprint_drift` |
| the approval row is `granted` for the same plan and fingerprint, and inside its window | `precondition_failed` / `approval_binding_drift` or `approval_expired` |
| every node/resource/group target still exists and is executable, and a resource still belongs to the declared node | `precondition_failed` / `plan_target_drift` |
| the stored impact matches its recorded `graph_version` | `precondition_failed` / `plan_record_integrity` |
| a graph-derived impact re-runs to the same content digest | `precondition_failed` / `impact_snapshot_drift` |

`VerifyImpactComplete` also fails closed when the affected graph is truncated or contains a
resource the caller cannot see; that refusal keeps #41's redacted authorization error instead of
being relabelled as drift. The caller's `tasks.operate` permission and every target's scope are
checked before the precheck.

A refusal is a real security event: `plan.execution_refused` is appended with `outcome=denied`, the
plan id, the fingerprint, the stable `reason_code` and the compared digests. It never contains
parameter values or resource content. A missing provenance is refused explicitly rather than
treated as "nothing to verify": the legacy row does not have the analysis input needed to reproduce
its snapshot.

### Confirmed drift

A confirmed target or impact change closes an approved, unbound plan permanently. The
writer re-reads its binding and commits `invalidated`, revocation of any granted approval
and the corresponding audit events together. The first refusal is `precondition_failed`.
A later attempt returns `plan_not_executable` even if the target or graph returns to its
previous state. Create a new preview and obtain any required approval.

If the write or its audit fails, the entire transaction rolls back. The request returns
`dependency_unavailable` without binding a task or consuming an override. A later request
runs the checks again. A failed transaction cannot preserve the observation of drift.

A wrong caller fingerprint, a scope denial, unavailable analysis or a stale package node
heartbeat does not establish a material change. A package that disappeared, changed kind
or moved to another node does. Unrelated graph updates leave the impact digest unchanged.
The graph read precedes the SQLite writer transaction. Changes after that read still
require execution-side checks. If a task was already bound when the writer acquired the
lock, the refusal does not rewrite its plan or revoke its grant.

## One plan, one execution

`tasks.plan_id` is unique and `plans.task_id` is write-once. The task row and the plan binding
commit in one transaction, and the binding is a compare-and-set on `status = 'approved'`, an
unbound plan and the expiry window. A plan revoked, expired or superseded between the precheck and
the write therefore cannot gain a task. The task carries the plan fingerprint, and the Agent's local attempt ledger records it too, so
a later delivery of different approved content is refused. Reusing an `Idempotency-Key` for a
different plan is `idempotency_conflict`, not a second task.

A plan that required approval cannot be submitted with a missing or mismatched approval row. A
plan whose target moved to another node, whose node was retired, or whose affected graph changed
is refused rather than executed against a stale preview.

## Verification

`make dryrun-verify` runs the immutability, impact provenance, reproducible fingerprint, single
binding, expiry, fingerprint drift, target drift, impact drift, legacy-provenance refusal,
column-by-column immutability, supersession and audit tests against the real SQLite store, the real
Resource Graph service and the real audit chain. The `dryrun` GitHub Actions job runs the same
target with the race detector, repeats the suite and asserts all 16 named tests.
The full integration harness requires `e2e/fingerprint-change-invalidates-approval`
to pass. It uses synthetic authenticated actors and SQLite without executing host actions.
See `docs/CI-REQUIRED-CHECKS.md`.

## Limits and remaining work

- **No graph seed for a group or instance target.** Such a plan records the explicit empty
  snapshot. Widening impact analysis to expand a group into member nodes is a #41/RBAC decision, not
  a silent fallback here.
- **Planner-owned snapshots are not re-analysed.** The package planner's resource-specific snapshot
  cannot be reconstructed from the graph; its target set and content digest are still checked.
- **Legacy plans.** A row written before migration `0027` has an empty provenance object. It is
  accepted on read so the deployment still starts, but it is **refused at execution** with
  `plan_provenance_missing`; there is no fail-open "skip the precheck" branch. Recreate the plan to
  obtain provenance.
- **Graph availability.** A node-only plan seeds the node resource reported by inventory. If the
  node has not been observed yet, #41 refuses the capture rather than inventing an empty impact.
- **Owner emergency override and Unknown reconciliation.** Implemented by #43. A Critical plan
  whose frozen snapshot still blocks an Unverified/Stale relationship is refused at submission with
  `blocked_relationships_unconfirmed` until an Owner grants the one-time override for exactly that
  block; an `unknown` task is resolved only from a frozen #44 evidence decision (see
  [APPROVALS.md](APPROVALS.md#emergency-override) and
  [TASK-ENGINE.md](TASK-ENGINE.md#unknown-outcome-reconciliation)). The precheck itself still has no
  fail-open branch for either case.
- **Approval window policy.** The risk-to-window table and MFA/self-approval rules remain #25/#43;
  the precheck consumes them, it does not redefine them.
