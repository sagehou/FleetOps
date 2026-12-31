# Dry Run Plans, Risk and Approval

Owner: Issue #25. The frozen shapes remain owned by Issue #3
(`api/openapi/components/operations.yaml`), task execution by Issue #20, impact-graph content by
#42 and Unknown/override reconciliation by #43.

This page explains how the plan-first workflow satisfies the security invariants: every operation
is classified, fingerprinted, approved by the right person with fresh MFA, bound to exactly one
execution and audited in the same transaction as its state change.

## Position in the pipeline

```
create (validate -> risk -> impact snapshot -> fingerprint -> proposed)
   ├── low:             approval_not_required -> approved
   └── medium+:         pending approval
                              approve -> approved / reject -> rejected
                              expire  -> expired / revoke -> invalidated
approved + unexpired + unbound + fingerprint matches -> submit -> task
```

The Task Engine's submission rule is unchanged: a task is created only from an approved plan, and
the task carries the plan fingerprint and approval id. The contract's `awaiting_approval` task
state remains supported for a later task-first flow (#43); the plan-first route never creates a
task before the decision, so it does not enter that state.

## Risk classification

Risk is computed from declared operation verbs, the target set and the frozen impact snapshot. An
adapter cannot supply a risk level. An operation whose verb is not declared is refused, so a new
operation cannot inherit a permissive default merely by being named.

| Operation class | Example verbs | Floor |
|---|---|---|
| `read` | `get`, `list`, `inspect`, `status`, `query`, `diff`, `discover`, `logs`, `metrics` | low |
| `operate` | `start`, `stop`, `restart`, `reload`, `enable`, `disable`, `sync` | medium |
| `deploy` | `install`, `update`, `upgrade`, `pull`, `deploy`, `apply`, `configure`, `migrate` | high |
| `admin` | `delete`, `remove`, `purge`, `prune`, `reboot`, `shutdown`, `wipe` | critical |

Documented escalations raise the highest class by one level, capped at critical:

- a `node_group` or `instance` target (broad blast radius);
- more than five targets;
- an operation with no declared reverse action (`migrate`, destructive verbs);
- an impact snapshot that hit its depth limit;
- more than 50 directly changed resources.

`requires_approval` is true for medium, high and critical. Approval windows are contract data:
low 24h, medium 2h, high 30m, critical 15m. A low-risk plan is approved by policy
(`approval_not_required`); it still expires with its window.

### Package upgrade plans (Issue #24)

A package upgrade plan uses the existing rules rather than a parallel risk scale:

- the task type and step operation are `package.upgrade`, a `deploy` operation, so the floor is
  `high`;
- the node plus one stable package `resource` target per update form the target set. A batch
  larger than five targets reaches the documented `many_targets` escalation, and a large
  direct-impact snapshot reaches `large_direct_impact`;
- a kernel, driver or firmware update, or a host reboot-required signal, records the node in the
  frozen impact snapshot and in the step parameters. Those facts do not choose a level; #25 does.

The package service creates the plan and never approves, submits or executes it. The step binds a
canonical batch digest of the exact package set; a changed candidate version makes the approved
parameter hash no longer match.

The assessment returns stable reason codes (`base_operation_class`, `broad_target_scope`,
`many_targets`, `irreversible_operation`, `impact_depth_limit_reached`, `large_direct_impact`) so a
screen and the audit chain can explain the level rather than showing an unexplained label.

## The fingerprint is the binding

An approval is granted for a plan **fingerprint**, not a plan id or a text description. The
fingerprint is a SHA-256 digest of canonical content:

- task type, risk, `requires_approval`, `dry_run_only`;
- targets, sorted by scope type and id;
- steps in execution order, each with id, operation, sorted dependencies, failure policy, parameter
  hash, declared parameter names and declared reversibility;
- the impact snapshot's resource sets and blocked relationships, with each list sorted. The
  snapshot's `captured_at` is provenance and is deliberately excluded.

Excluded from the fingerprint: plan id, lifecycle status, approval/task binding, creation/expiry
instants and creator. Those are provenance, not content. That exclusion is what lets a retry with
the same `Idempotency-Key` reproduce the same fingerprint while a changed parameter, target,
operation or impact snapshot produces a different one.

Each step's parameter hash is a SHA-256 digest of the canonicalized **effective** parameters. The
plan-level `parameters` map supplies defaults and each step's map overrides them. Raw values are
never stored on the plan, the task, an audit event or a log: only the digest and the parameter
names travel with the plan.

`PlanFingerprint` is implemented in `internal/domain/risk.go` with a hand-written canonical encoder.
The domain package is not allowed to import `encoding/json` (see `internal/domain/layering_test.go`),
and a local encoder makes "same content, same fingerprint" independent of a library's map ordering.

## Execution precheck

Submission is the last point at which the Control Plane can refuse work. Before binding an
approved plan to its one task, `SubmitTask` re-derives the material facts:

1. the plan carries reproducible impact provenance; a legacy empty row is refused with
   `plan_provenance_missing`;
2. the plan was not superseded by a newer version of the same task type and target set
   (`plan_superseded`);
3. the stored content still hashes to the stored fingerprint;
4. the approval row is still `granted`, bound to the same plan and fingerprint, and inside its
   window;
5. every target still exists, a node target is still executable, and a resource target still
   belongs to the declared node;
6. the frozen impact snapshot still matches its recorded graph version, and a graph-derived
   snapshot re-runs the same #41 analysis and produces the same content digest.

A duplicate submission is answered before these checks, so a retry of an already bound plan returns
the original task. A drift refusal uses `precondition_failed` with a stable reason code in the
`plan.execution_refused` audit event: `plan_provenance_missing`, `plan_superseded`,
`plan_fingerprint_drift`, `approval_binding_drift`, `plan_target_drift`,
`impact_snapshot_drift` or `plan_record_integrity`. An expired approval uses the existing
`approval_expired` code. A graph whose affected scope cannot be fully authorized or
traversed keeps the redacted authorization error from #41 instead of being reported as drift.

## Approval decisions

A decision requires all of the following; any refusal is a stable problem code:

| Check | Failure |
|---|---|
| caller holds `plans.approve` | `permission_denied` |
| caller is a human principal | `permission_denied` |
| caller covers every target and frozen impact resource, with `resources.read` for snapshots and `graph.read` for dependencies | `permission_denied` |
| fresh MFA in the authenticated session | `step_up_required` |
| approval row and plan row fingerprints agree | `plan_fingerprint_mismatch` |
| client's `expected_fingerprint`, when supplied, matches | `plan_fingerprint_mismatch` |
| approval is still `pending` and inside its window | `approval_expired` / state conflict |
| plan is still `proposed` | `plan_not_executable` |

The service accepts MFA when `verified_at <= now < verified_at + 5 minutes`. It checks the
session's `MFAAt` against the service clock and checks again inside the write transaction.
Both approval and rejection store this instant as `step_up_at`. The decision has its own
`decided_at` timestamp. REST approval, rejection and renewal require the authenticated
user's session. The required `step_up_method` must exactly match its verified `totp` or
`recovery_code`. A generic IdP claim or legacy session without a verified local method
requires fresh local verification. A rejected assertion yields `403 step_up_required`
and an `authz.denied` event without changing the plan or approval.

**Self-approval** is allowed only when the requester also holds `plans.approve` (the Owner/Admin
presets) and has fresh MFA. The decision is marked `self_approved` on the approval row and in audit.
A requester without approval authority cannot self-approve; self-approval is a permission, not an
alternative to one. An Agent never holds a human permission, so AI/MCP can propose a plan but
cannot approve it.

A plan is also the **confirmation batch**: one decision binds every step and target in the
fingerprint. There is no per-step approval that could be reused for a different combination.

A repeated identical decision returns the stored approval (retry-safe). The opposite decision, a
decision after expiry and a decision on a revoked approval are conflicts; no terminal approval is
silently rewritten.

## Expiry, rejection and revocation

- **Expiry.** The sweeper (`internal/controlplane/tasks/sweeper.go`) calls `ExpireDuePlans` every
  interval. Pending approvals and unbound proposed/approved plans become `expired`; a bound plan is
  left to the task TTL sweep so two sweeps cannot move the same work. A decision attempted after
  the window lazily records the same expiry and returns `approval_expired`.
- **Rejection.** A reject decision moves the approval to `rejected` and the plan to `rejected`; the
  plan can never be submitted.
- **Revocation.** `RevokeApproval` moves a `granted` approval to `revoked` and its plan to
  `invalidated`. It is refused once the plan is bound to a task; the task surface is then the way to
  stop execution. The frozen contract has no revocation endpoint, so the service operation is the
  interface an adapter or a permission-revocation hook calls; no competing REST path is invented.
- **Plan content changes.** Content is immutable at the schema level (base migration 0001's
  `plans_content_immutable` trigger). A material change requires a new plan; the old approval cannot
  be transferred. Superseding an unbound plan revokes its granted approval in the same
  transaction. Pending approvals have no grant to revoke. Confirmed target and impact
  drift use `material_change_detected` on the plan and `material_plan_change` on a granted
  approval. See [Confirmed drift](DRY-RUN.md#confirmed-drift) for retries and failure handling.

## Audit

Every accepted plan/approval decision is appended through the Issue #33 hash chain in the same
transaction as the state change. A database write that cannot be audited does not commit.

| Action | When |
|---|---|
| `plan.created` | a Dry Run produced a plan |
| `approval.requested` | a medium/high/critical plan created its pending approval |
| `approval.granted` | an approve decision succeeded |
| `approval.rejected` | a reject decision succeeded |
| `approval.expired` | the window closed (decision attempt or sweep) |
| `approval.revoked` | a granted approval was withdrawn |
| `plan.expired` | a plan window closed |
| `plan.invalidated` | a plan was invalidated by revocation or a material change |
| `plan.superseded` | a newer version with the same task type and target set invalidated an unbound plan |
| `plan.execution_refused` | submission refused because provenance was missing, the plan was superseded, or the fingerprint, approval, target or impact snapshot drifted (`denied`) |
| `approval.failed` | a decision was refused for a fingerprint mismatch or a terminal/undecidable state (`denied`) |

The detail carries identifiers, risk, fingerprint, target key, superseded plan ids, operation
class, risk reasons, decision, `self_approved`, `step_up_method` and the bounded
decision/revocation reason — never parameter values or plan content.

## Persistence

Migration `0015_plan_approval_workflow.sql` adds:

- `plans.idempotency_key` and its per-creator partial unique index;
- a partial unique index allowing at most one `pending` approval per plan;
- the expiry indexes for approvals and plans.

Migration `0027_dryrun_impact_provenance.sql` adds `plans.impact_provenance`: the exact analysis
input (seeds, depth, relationship types) and the snapshot's content digest, which makes the frozen
impact reproducible at submission. It also adds `plans.target_key` and the write-once
`superseded_by`/`superseded_at` marker used to version plans with the same task type and targets.
A complete immutable-column trigger covers the approval window, flags, idempotency key, creator
metadata and target/version columns; `approval_id`, `task_id` and the supersession marker are
write-once. Only the lifecycle `status` remains mutable.

The `plans` and `approvals` tables themselves are the base schema. Every write is a compare-and-set
on the state the caller observed.

## REST surface

The frozen paths are mounted in `internal/controlplane/httpapi/plan_handlers.go`:

- `POST /api/v1/plans` — create a Dry Run plan; `Idempotency-Key` optional;
- `GET /api/v1/plans/{planId}` — read one plan after scope authorization;
- `POST /api/v1/plans/{planId}/approval` — approve or reject.

`POST /api/v1/tasks` remains the only execution-binding route and requires an approved, unexpired,
unbound plan plus the matching fingerprint.

## Execution step-up

For high and critical plans, task submission requires the approval's verification to remain
fresh. A verification at 10:00 UTC followed by approval at 10:04 and a retry at 10:04:59 expires
at 10:05. At that instant submission returns `403 step_up_required` and records a denied
`plan.execution_refused` with reason `step_up_expired`. Missing evidence yields `step_up_missing`.
The approval lifetime stays at 30 minutes for high risk and 15 minutes for critical risk.

The original decider can POST `approve` to `/api/v1/plans/{planId}/approval` again with current
authority over every target and frozen impact resource. The same `resources.read` and
`graph.read` requirements apply as for the original decision. Only a later verification renews the execution window. An identical
fresh verification returns the existing approval without a new audit event. An earlier verification
or a different method at the same instant is refused. The service reads the latest grant inside
the write transaction, preserving any Owner override and recording one `approval.step_up` event
per renewal. The decision, plan fingerprint and approval expiry remain fixed. A superseded, expired
or task-bound plan cannot be renewed.

On upgrade from versions that stored decision or renewal time as verification time, old records
cannot establish the original instant. Pause high and critical submissions until five minutes
after the last old writer stops, so those windows have elapsed before resuming execution.

## Emergency override

A Critical plan whose frozen impact snapshot still contains Unverified or Stale relationships is not
executable. `GrantEmergencyOverride` (service-only; the frozen contract publishes no route) lets an
**Owner** clear exactly that block once:

- the caller is a human Owner with `plans.approve`, fresh MFA, `resources.read` and
  `graph.read` over all targets, frozen resources, paths and both endpoints of every blocked edge;
- the plan is Critical, approved, unbound, unexpired and not superseded;
- the requested `plan_id`/`plan_fingerprint` match the row (a client-supplied binding is never
  widened), the reason is 8..1024 characters, and the cleared list is exactly the plan's uncertain
  relationship set - not a subset (an uncertain edge would remain) and not a superset (the override
  would cover edges the Owner never reviewed);
- the override inherits the approval's expiry and is consumed by the single plan-to-task binding,
  audited as `plan.override_consumed`. There is no second override: a granted one refuses another.

Every rejected attempt is audited as a denied `plan.override_refused` with a stable reason code,
including the gates that run before the plan is loaded: `permission_not_granted`,
`role_not_owner`, `human_principal_required`, `step_up_required`, `plan_not_found`,
`scope_not_granted`, `approval_window_closed` and `override_scope_mismatch`. A privileged exception
to a Critical safety gate has to leave the same evidence when it is refused as when it is granted.

## Verification

`make approval-verify` runs the risk matrix, fingerprint stability, idempotency, fresh-MFA,
self-approval, scope, parameter-change, rejection, expiry, revocation and audit tests against the
real SQLite store and the real audit chain. CI runs it as the `approval` job and asserts the named
list, so a renamed or removed acceptance test fails the gate instead of shrinking it. The
`stepup` job asserts the execution step-up, the one-time override and the reconciliation gates
(`make stepup-verify`). See `docs/CI-REQUIRED-CHECKS.md`.

## Limits and remaining work

- **Impact content.** Resource Graph traversal is implemented by #41
  ([IMPACT-ANALYSIS.md](IMPACT-ANALYSIS.md)) and wired into plan creation and the execution
  precheck by #42 ([DRY-RUN.md](DRY-RUN.md)). A planner-owned snapshot (the package planner in
  #24) is content-bound as supplied; a graph-derived snapshot records its analysis input and is
  re-run at submission.
- **Resource-scope targets.** A plan may name a `resource` target; the service resolves it to its
  node and checks the caller's node/group scope before accepting it (#21). A resource-scoped
  *grant* still does not widen to a node in this release, so an operator with only a resource grant
  cannot authorize the target. The Resource Graph scope semantics remain #40/#41.
- **Task-first `awaiting_approval`.** Not delivered: the frozen contract has no task-first request
  path, so the plan-first route creates the task only after the decision. The approval service still
  advances a task in that state if one exists, and the state and its edges remain declared.
- **Execution step-up.** For a high or critical plan the approval's MFA evidence must still be
  inside `StepUpWindow` when the task binds. Posting the approval decision again with a fresh factor
  renews it and records `approval.step_up`; the plan fingerprint, approval window and decision are
  unchanged. This is the #43 "re-verify before execution" rule (see "Execution step-up" above).
- **Emergency override and Unknown reconciliation.** Implemented by #43; see
  [TASK-ENGINE.md](TASK-ENGINE.md#unknown-outcome-reconciliation) and "Emergency override" above.
