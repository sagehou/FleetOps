# Durable Task Engine

Owner: Issue #20. Consumed by #21 (controlled Docker/systemd operations), #25/#42 (plan and
approval), #36 (MCP Tasks extension), #43 (Unknown reconciliation) and #52 (privileged helper).

The normative sources remain Issue #1, `docs/ARCHITECTURE.md`, `docs/SECURITY-INVARIANTS.md` and
`docs/PROJECT-BASELINE.md`. This page explains how the implementation satisfies them.

## Position in the pipeline

```
plan (approved, fingerprinted)  ->  task (queued/approved)  ->  claim (lease)  ->  running
                                        |                          |                 |
                                        +--- cancel / TTL ---+     |                 |
                                                             v     v                 v
                                                       cancelled/expired        result
```

Every write path still follows the pipeline in `docs/ARCHITECTURE.md`
(`authenticate -> authorize -> validate -> dry-run -> impact -> plan -> approval -> preflight ->
execute -> verify -> audit`). The Task Engine owns the part from the approved plan onward. It does
not create plans and it does not decide approvals: `CreatePlan`, `DecideApproval`,
`ReconcileUnknown` and `GrantEmergencyOverride` are declared on the service and **refuse with
`dependency_unavailable`** until #25/#42/#43 land. That is deliberate — a missing implementation
that silently succeeded would let an adapter treat "no approval" as "no approval needed".

## State machine

The vocabulary is generated from `api/openapi/components/operations.yaml` (`TaskStatus`,
`TaskLifecycle`). The engine never writes a status directly; every change goes through
`domain.Task.ApplyTrigger`, so an undeclared edge is impossible from inside the engine as well as
from an adapter.

| From | Trigger | To | Driver |
|---|---|---|---|
| `queued` | `approval_required` / `approval_not_required` | `awaiting_approval` / `approved` | submission |
| `awaiting_approval` | `approval_granted` | `approved` | #43 |
| `queued`, `awaiting_approval`, `approved` | `cancelled_before_start` | `cancelled` | operator, permission revocation |
| `queued`, `approved` | `ttl_elapsed` | `expired` | sweeper |
| `awaiting_approval` | `approval_expired` | `expired` | sweeper |
| `approved` | `agent_claimed` | `claimed` | Agent claim |
| `claimed` | `execution_started` | `running` | first progress report or explicit start |
| `claimed`, `running` | `cancel_requested` | `cancelling` | operator, permission revocation |
| `claimed`, `running` | `lease_expired` | `approved` | sweeper |
| `claimed`, `running` | `permission_revoked` | `cancelled` | permission revocation |
| `running`, `cancelling` | `completed` / `completed_before_stop` | `succeeded` | Agent result |
| `running` | `completed_with_partial_application`, `cancelling` | `partially_succeeded` | Agent result |
| `running`, `cancelling` | `failed` | `failed` | Agent result |
| `running`, `cancelling` | `outcome_uncertain` / `stop_unconfirmed` | `unknown` | Agent result |
| `cancelling` | `stopped_at_checkpoint` | `cancelled` | Agent confirms the stop |
| `cancelling` | `lease_expired` | `cancelled` | sweeper (Agent never confirmed) |
| `unknown` | `reconciled_*` | `succeeded` / `failed` / `partially_succeeded` / `cancelled` | #43 |

Terminal states (`succeeded`, `failed`, `cancelled`, `expired`, `partially_succeeded`) are frozen:
the domain refuses every trigger from them, and `RecordResult` returns the stored task unchanged
instead of rewriting it.

### The cancellation edges this Issue added

The pre-#20 contract had no operator cancellation for `approved` or `claimed`: an accepted task
could only be cancelled by revoking a permission. The REST description simultaneously promised
"queued tasks cancel immediately; running tasks stop cooperatively", which the table could not
express below `running`. ADR-0010 records the decision and this Issue adds exactly five edges:

- `awaiting_approval -> cancelled` (`cancelled_before_start`)
- `approved -> cancelled` (`cancelled_before_start`)
- `claimed -> cancelling` (`cancel_requested`)
- `cancelling -> cancelled` (`lease_expired`)
- `cancelling -> failed` (`failed`)

No edge was removed and no state was added. The generated vocabulary, the bundle, the manifest and
the TypeScript client are regenerated from the same source, so the contract has one definition.

## The queue is the database

There is no in-memory work list. A claim is:

```sql
UPDATE tasks SET status = 'claimed', claimed_by_agent_id = ?, lease_expires_at = ?, updated_at = ?
 WHERE id = ? AND status = 'approved' AND lease_expires_at IS NULL
```

The `WHERE` clause is the compare-and-set. Two Agents racing for one task produce one winner and
one `ErrConflict`; the attempt row is inserted in the same transaction, so an attempt number cannot
exist without the lease that granted it. `TestTaskClaimIsCompareAndSet` runs eight concurrent
claimers and asserts exactly one winner and one attempt row.

An expired lease is discovered by reading stored rows (`tasks.lease_expires_at <= now`),
not by a timer that a crash would forget. `lease_expired` returns the task to `approved` — it never
marks it failed — and the next claim takes attempt 2
(`TestExpiredLeaseReturnsTaskToTheQueue`).

## Claim validation

An Agent is offered a candidate only if all of these hold. Each failure has its own stable reason
(`domain.ClaimRejection`), so a refusal is diagnosable instead of an empty queue.

| Check | Reason | Notes |
|---|---|---|
| task is `approved` | `task_not_approved` | a leased or terminal task is not claimable |
| no live lease | `task_leased` | another Agent holds it |
| TTL not passed | `task_expired` | checked against the server clock |
| target covers the Agent's node | `task_node_mismatch` | node, node-group or instance target |
| the Agent's own grant covers its node | `agent_scope_revoked` | checked before the scan and returned as `403`, so a narrowed grant is audited instead of reported as "no work" |
| steps are executable | `task_integrity_failed` | non-empty, unique, no self-dependency, no cycle, no dangling dependency, every step has an operation and a declared failure policy, and the plan fingerprint is present |
| parameters satisfy the declared schema | `task_schema_invalid` | every step carries a bounded `parameters_hash`, a schema-safe `step_id`, a bounded operation and no more than 64 unique dependencies |
| capability for the task type | `task_capability_missing` | `domain.CapabilityForTaskType`; an unmapped type is refused, never assumed harmless |

Integrity is checked before the schema so a structurally broken task is not reported as a parameter
problem; both are refusals and neither takes a lease.

### The parameter schema the contract actually defines

Issue #20 requires the claim to validate the task's "parameter schema". The frozen contract does
**not** publish per-operation parameter schemas: a plan step carries `parameters_hash` — a hash of
the canonicalized parameters — and deliberately never the values, so a plan can be fingerprinted
without persisting secrets. Parameter *values* therefore do not exist at claim time, and a
values-level check is not implementable without a contract change owned by #3.

What is frozen, and what the claim enforces, is the declared parameter **shape**: `parameters_hash`
present and ≤128 bytes, `step_id` matching the contract's pattern, `operation` ≤128 bytes, and
`depends_on` ≤64 unique entries. Those are copied from the plan step onto the task step at creation
(migration 0012) so the claim validates what it will hand the Agent rather than what a plan used to
say. A per-operation value schema belongs to the operation catalogue in #21/#26/#52; when it lands,
`domain.StepOperationSchema` is the seam it fills, and `TestClaimRefusesATaskWhoseParametersViolateTheSchema`
is the test that keeps the current check honest.

The Agent identity, node, capabilities and scopes all come from the authenticated request. The body
names an `agent_id`, but the service refuses a claim where the authenticated principal is not that
Agent, so a signed Agent cannot claim on another's behalf.

## Idempotency

Two keys, and they are not interchangeable:

- **Creation.** `SubmitTask` is bound by the plan. A duplicate submission returns the original task
  with `Idempotency-Replayed: true`; the `plans.task_id` unique index and the
  `tasks_plan_unique` index make a second task on one plan impossible even under a race. The
  `Idempotency-Key` header additionally binds a caller key to the created task. A reused key with a
  different plan is `idempotency_conflict`, not a silent second task.
- **Reporting.** Results are idempotent per `(task, attempt)`. `task_attempts` is the stored
  attempt ledger, so "attempt 1" is a row rather than a number an Agent chose. A duplicate report
  for the current attempt is acknowledged without rewriting the outcome; a report from a superseded
  attempt is `ErrLeaseLost` (HTTP `409 state_transition_rejected`).

`unknown` is terminal for *reporting*: a further plain result is refused with `task_unknown_outcome`
until #43 reconciles it. `unknown` is not a failure and never carries a `finished_at`.

## Expiry and TTL

Every submitted task gets a deadline, written by the submission path as
`min(now + DefaultTaskTTL, plan.expires_at)`. Two properties follow:

- **A task can never outlive its approval.** The plan's approval window bounds execution, so a task
  whose deadline would fall later is clamped to it. Executing after the window closed would be
  executing on a lapsed authorization.
- **A task can never live forever.** Without a deadline the expiry sweep would skip the row (it
  reads only `expires_at IS NOT NULL`), and an accepted-but-abandoned operation would stay claimable
  indefinitely — pickable hours later, against a situation it was never planned for.

The storage layer refuses a task with no `expires_at` (`ErrInvalidRecord`), so "every task expires"
is an invariant of the boundary rather than a convention the submission path is trusted to follow.
`DueTasks` finds `queued`/`awaiting_approval`/`approved` rows past their deadline and applies
`ttl_elapsed` (`approval_expired` while awaiting approval) to `expired`, which is terminal. A task
that already ran keeps its result: expiry only ends work nobody started.

The TTL is configurable with `--task-ttl` (1m..24h, default 2h).

## Restart recovery

A Control Plane restart changes nothing about the queue: the lease, the attempt row and the state
are all stored before the Agent is told it holds the work. After a restart the sweeper runs one pass
immediately, so a task whose lease lapsed while the process was down returns to `approved` before an
Agent's first poll. `TestTaskStateSurvivesReopen` closes and reopens the database and asserts the
claim and attempt are still readable.

The Agent side mirrors the rule: the task loop polls on start, tracks the attempt it was granted,
and stops when its lease is lost instead of retrying a report against an attempt it no longer owns.

## Bounded logs

`task_logs` is bounded per task by `MaxLogLinesPerTask` (500 hard cap, configurable down). The bound
is enforced inside the insert transaction, and `AppendTaskLogs` returns how many lines were
**dropped** — a silent truncation would be evidence loss. One line is capped at 4096 bytes; an
over-long line is truncated rather than failing the whole report.

Log text is untrusted data. It is stored as an opaque string, never parsed into an instruction, a
permission or a state, and it is never copied into the audit chain.

## Audit

Every accepted transition and every cancellation decision is appended through the Issue #33 chain
in the same write transaction as the state change. The actions are `task.created` and
`task.transitioned`; the detail carries stable machine values (`from`, `to`, `trigger`, `attempt`,
`lease_expires_at`, `node_id`, `reason_code`) and the task id, never task parameters or log text.

A refusal is audited when it is a decision about the *caller*:

| Refusal | Audited | Why |
|---|---|---|
| not an Agent, claiming for another identity, inactive identity | yes, `authz.denied` (403) | an identity assertion the Control Plane rejected |
| the Agent's grant no longer covers its node | yes, `authz.denied` (403) | a narrowed grant must be visible, not reported as an empty queue |
| a candidate for another node, another Agent's live lease, an expired task, a Capability the Agent lacks, a broken task | **no** — counted and logged | the candidate list is global, so every poll legitimately skips work that is not for this Agent; chaining those would write an event per candidate per poll and bury the denials that matter |

The counts are returned to the Agent as `refusals` and logged with the candidate count, so an Agent
that keeps polling against work it can never run is still diagnosable — from its own log and from
the Control Plane's, without turning a routine poll into audit-chain noise.

`TestAuditFailureRollsBackTheStateChange` injects an audit writer that always fails and asserts that
no task row and no plan binding survive. That is the rule from `docs/SECURITY-INVARIANTS.md`:
"an audit write commits in the same transaction as the state change it describes".

## Authorization

| Operation | Rule |
|---|---|
| list / get | `tasks.read` plus every target inside the caller's scope; a partially covered target set is refused rather than returned |
| submit / cancel | `tasks.operate` plus every plan or task target inside the caller's scope |
| claim / progress / result | the authenticated principal must be the leased Agent itself, and its resolved grant must cover the node it runs on |

An Agent sees only the task it holds. A narrow human caller sees no task that targets a node outside
its scope, and list filtering is applied in SQL before the page is cut, so a page boundary cannot
leak a row's existence.

Permission revocation (security invariant 8) calls `CancelOnPermissionRevocation`: pending tasks for
that Agent are cancelled immediately and running ones move to `cancelling` at a safe checkpoint.

## Operational limits

| Limit | Value | Why |
|---|---|---|
| task TTL | 2h (`--task-ttl`, 1m..24h) | clamped to the plan approval window; a task never outlives its approval |
| default lease | 60s (`--task-lease`, 15s..10m) | short enough to recover fast, long enough to survive a slow step |
| sweep cadence | 15s (`--task-sweep-interval`) | bounds how long work sits behind a dead lease |
| claim candidates per poll | 32 | bounds one poll's work while keeping refusal diagnostics meaningful |
| steps per task | 100 | matches the contract's `maxItems` |
| targets per task | 500 | matches the contract's `maxItems` |
| log lines per task | 500 | hard cap; configurable down via `--task-max-log-lines` |
| log lines per report | 200 | bounds one request |
| line length | 4096 bytes | one hostile line cannot exhaust the row budget |
| sweep batch | 100 rows | keeps one pass cheap on a large backlog |

## Agent side

`internal/agent` polls through `telemetry.TaskClient` (the same signed transport as telemetry) and
executes through a `TaskExecutor`. The executor interface is the seam #21/#26/#52 implement; this
package never runs a shell.

- One task at a time. A duplicate claim is exactly how one operation runs twice.
- An executor that returns no outcome produces `unknown`, and a panic in an executor is recovered
  into `unknown`. Neither is ever reported as a success or a failure.
- A lost lease stops the work instead of retrying the report.
- The loop is disabled when there is no transport, no executor or no enrolled identity: an Agent
  that takes a lease it cannot perform strands the work until the lease expires.

## Testing

`make tasks-verify` runs the state machine, claim, lease, restart, idempotency, cancellation,
log-bound, audit and Agent-loop tests with `-race` against a migrated SQLite database and the real
audit chain, then asserts every named acceptance test ran. The required check is `tasks`; see
`docs/CI-REQUIRED-CHECKS.md`.

## What this Issue does not own

- Plan creation, fingerprints, approvals and their expiry windows: #25/#42/#43.
- Unknown reconciliation and emergency overrides: #43.
- The concrete Docker/systemd/package operations and the privileged helper: #21/#26/#52.
- MCP Tasks extension, MRTR and subscription leases: #36. It consumes this engine's states.
- Task retention and archival: #28.
