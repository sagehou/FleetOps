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
| capability for the task type | `task_capability_missing` | `domain.CapabilityForTaskType`; an unmapped type is refused, never assumed harmless |
| steps are executable | `task_integrity_failed` | non-empty, unique, no self-dependency, no cycle, no dangling dependency, every step has an operation and a declared failure policy, and the plan fingerprint is present |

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

Every accepted transition, every claim and every cancellation decision is appended through the
Issue #33 chain in the same write transaction as the state change. The actions are
`task.created` and `task.transitioned`; the detail carries stable machine values (`from`, `to`,
`trigger`, `attempt`, `lease_expires_at`, `node_id`, `reason_code`) and the task id, never task
parameters or log text.

`TestAuditFailureRollsBackTheStateChange` injects an audit writer that always fails and asserts that
no task row and no plan binding survive. That is the rule from `docs/SECURITY-INVARIANTS.md`:
"an audit write commits in the same transaction as the state change it describes".

## Authorization

| Operation | Rule |
|---|---|
| list / get | `tasks.read` plus every target inside the caller's scope; a partially covered target set is refused rather than returned |
| submit / cancel | `tasks.operate` plus every plan or task target inside the caller's scope |
| claim / progress / result | the authenticated principal must be the leased Agent itself |

An Agent sees only the task it holds. A narrow human caller sees no task that targets a node outside
its scope, and list filtering is applied in SQL before the page is cut, so a page boundary cannot
leak a row's existence.

Permission revocation (security invariant 8) calls `CancelOnPermissionRevocation`: pending tasks for
that Agent are cancelled immediately and running ones move to `cancelling` at a safe checkpoint.

## Operational limits

| Limit | Value | Why |
|---|---|---|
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
