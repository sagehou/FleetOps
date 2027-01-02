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
execute -> verify -> audit`). The Task Engine owns the part from the approved plan onward. Plan
creation, fingerprinting and approval decisions are Issue #25 and are implemented on the same
service (see [APPROVALS.md](APPROVALS.md)); the plan is approved before a task can be submitted.
`ReconcileUnknown` and `GrantEmergencyOverride` are implemented by #43 (see
"Unknown outcome reconciliation" below and [APPROVALS.md](APPROVALS.md#emergency-override)); every
refusal still carries a stable problem code and an audit record.

## State machine

The vocabulary is generated from `api/openapi/components/operations.yaml` (`TaskStatus`,
`TaskLifecycle`). The engine never writes a status directly; every change goes through
`domain.Task.ApplyTrigger`, so an undeclared edge is impossible from inside the engine as well as
from an adapter.

| From | Trigger | To | Driver |
|---|---|---|---|
| `queued` | `approval_required` / `approval_not_required` | `awaiting_approval` / `approved` | submission |
| `awaiting_approval` | `approval_granted` | `approved` | approval service (#25/#43) |
| `queued`, `awaiting_approval`, `approved` | `cancelled_before_start` | `cancelled` | operator |
| `queued`, `approved` | `ttl_elapsed` | `expired` | sweeper |
| `awaiting_approval` | `approval_expired` | `expired` | sweeper |
| `approved` | `agent_claimed` | `claimed` | Agent claim |
| `claimed` | `execution_started` | `running` | first progress report or explicit start |
| `claimed`, `running` | `cancel_requested` | `cancelling` | operator |
| `awaiting_approval`, `approved`, `claimed` | `permission_revoked` | `cancelled` | permission revocation |
| `running` | `permission_revoked` | `cancelling` | permission revocation |
| `claimed` | `lease_expired` | `approved` | sweeper |
| `running` | `outcome_uncertain` | `unknown` | sweeper (Agent vanished mid-execution) |
| `cancelling` | `lease_expired` | `cancelled` | sweeper (Agent never confirmed) |
| `running`, `cancelling` | `completed` / `completed_before_stop` | `succeeded` | Agent result |
| `running`, `cancelling` | `completed_with_partial_application` / `stopped_at_checkpoint_with_partial_application` | `partially_succeeded` | Agent result |
| `running`, `cancelling` | `failed` | `failed` | Agent result |
| `running`, `cancelling` | `outcome_uncertain` / `stop_unconfirmed` | `unknown` | Agent result |
| `cancelling` | `stopped_at_checkpoint` | `cancelled` | Agent confirms the stop |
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

An expired lease is discovered by reading stored rows (`tasks.lease_expires_at <= now`), not by a
timer that a crash would forget. What happens next depends on where the task was, because "the Agent
went silent" means different things before and during execution:

| State | Trigger | To | Why |
|---|---|---|---|
| `claimed` | `lease_expired` | `approved` | nothing started, so the work is safe to offer again; the next claim takes attempt 2 (`TestExpiredLeaseReturnsTaskToTheQueue`) |
| `running` | `outcome_uncertain` | `unknown` | the Agent was executing. The side effect may or may not have landed, so the task must not return to the queue (that applies it twice) and must not be marked failed (a missing answer is not evidence of failure). Only reconciliation (#43) resolves it (`TestExpiredLeaseOfARunningTaskBecomesUnknown`) |
| `cancelling` | `lease_expired` | `cancelled` | the stop was requested and the Agent that would confirm it is gone |

Every trigger in that table is a transition the frozen `TaskLifecycle` already declares; the engine
does not invent an edge, and `leaseExpiryTransition` returns "undeclared" rather than defaulting when
a state has none.

### A bad row never stops the sweep

Lease and TTL expiry both run through one batch that continues past per-row failures, collects them
and reports them together. This is not defensive padding: the sweep's failure mode matters more than
its happy path, and an earlier revision returned on the first error, so one task in a state with no
expiry edge aborted the whole pass — no lease and no TTL was ever swept again while that row existed.
A row another writer already moved is skipped silently, because the next pass reads the new state.

### Current authority at execution time

Submission and retries reload the submitter's current role union and scopes in
the writer. A retry must still cover the plan before it can return the bound
task. Claims, repeated claims and progress check the creator's current
`tasks.operate` permission. Both the creator and the executing Agent must
cover all task targets. A single matching node only selects a candidate.
Every write step must match the exact task type and the
[host write catalogue](adr/ADR-0011-agent-write-authorization.md). Submission and
replay require the corresponding permission in both the request and the current
grants. The claim and progress writers check each step again for both the creator
and the executor. Agent authority comes from an explicit snapshot intersected
with the current owner and requires the corresponding lifecycle capability.
A missing write permission prevents a lease even when the Agent advertises support.
An unregistered operation may appear in a dry run but cannot authorize dispatch.
The cancelling holder can still learn that it must stop without renewing its lease.

The frozen impact also constrains plan access, approval, submission, lease
checks and grant changes. Resolve current ownership for direct and indirect
resources, intermediate path entries and both ends of blocked edges. A graph
dependency requires both `resources.read` and `graph.read` across the entire
snapshot. A partial match cannot authorize a filtered copy of a frozen plan.
Reading an impact grants no additional write authority. The write-confirmation path
now covers each single-resource side effect; the remaining Compose/daemon-reload/
drop-in/package effect manifests and formal production enablement remain tracked
under #291. Production polling remains disabled by default.

Changes to preset roles, custom roles, Agent grants and server capabilities
compare the registered host operations before and after the edit in the same
writer. The scan follows the task cursor across tied timestamps, ignores
expired work, and checks active Agent identities across all pages. A held
task can only keep its present executor. An unclaimed task may retain another
eligible executor. Loss of the last authorization cancels pending work and
requests a cooperative stop for running work. Notifications follow commit.
This scan currently reads every live task and can increase writer latency
on large queues.

### A progress report renews the lease

The first progress report, the transition to running, its audit event and the renewal
commit in one SQLite write transaction. A failed write publishes no event. Retrying
after a committed start updates progress without repeating the start transition.

The writer rechecks the current Agent, its node scope and capability, the lease holder,
the attempt number and both persisted deadlines. The optional attempt number may only
be omitted on the first lease. Progress at or after expiry is rejected even before a
sweep. A cancelling task returns the stop signal without advancing progress or renewing.
The default lease is 60 seconds, capped at 30 minutes from the original claim.

## Agent long polling

The HTTP adapter authenticates the signed request once. It checks for work immediately.
A zero wait returns that result. With a positive wait up to 60 seconds, an empty poll
checks the durable queue again each second until the original deadline. No task transaction
or broker subscription remains open between checks. A dropped event cannot prevent the
next check. Short waits of one second finish after the initial scan. With a 60-second
wait there are at most 60 scans, each subject to the existing candidate limit. Budget for
one authorization read and one queue scan per waiting Agent per second under light load.
The interval bounds the check frequency, not database or network latency.

Before each retry the server resolves the signed Agent ID again without replaying the
nonce. It requires the same resolved identity, owner, permissions, scopes and capabilities,
including their order. A changed snapshot requires a new signed poll. The server checks
the recovery write freeze before trying again. Cancellation or Control Plane shutdown
interrupts idle waiting. The wait deadline prevents starting another scan after expiry.
An already started lease transaction may still complete.

Each retry also checks the current node scope before returning a held lease (#157).
[ADR-0011](adr/ADR-0011-agent-write-authorization.md) defines host write permissions.
Claim and renewal enforcement is tracked in #289.
See [Agent timeouts](AGENT-RUNTIME.md#task-claim-timeouts) for the proxy and HTTP budgets.

## Claim validation

### Signed capability declarations (#197)

Upgrade older clients before deploying this server. Every caller must provide
`supported_capabilities`. Missing, null, unknown, mis-cased or over 128 entries
return `validation_failed` (422) after authentication. Check the raw length
before deduplicating. An explicit empty array still requires authorization and
returns an empty task list immediately. The declaration stays fixed for this
signed poll. It cannot grant permissions or prove that a helper is available.

Read the Agent, owner, effective grants, current node and any live lease from
one SQLite snapshot. Require the same grants as at signature verification,
including on the first scan. A grant change between authentication or refresh
and the scan requires a new signed request. End the poll immediately if no
capability matches or a live lease lacks local support. On new work, intersect persisted capabilities with the
declaration for both candidate ordering and eligibility. The lease writer
reads the grants again and checks the candidate and competing leases under
the same lock as the attempt and audit writes. A changed grant cannot pass
using a stale candidate. The server stores no client capability override.

If a held task loses only local support, return no work, count
`task_capability_missing` internally and leave the lease untouched. Do not
offer other work, renew, release or change state. Restoring support while
the lease is valid returns the same attempt after authorization. Loss of
server capability or node coverage denies replay (403), even with an empty
declaration. Expiry and Unknown handling still belong to the existing sweeper.
This change neither enables production polling nor approves host writes.

### Current grants and candidate selection

Every claim request checks the active Agent identity and the authenticated scope for its
current node before reading a held lease or scanning the queue. An empty grant or a grant
covering only another node returns HTTP 403 (`permission_denied`). The HTTP adapter records
an `authz.denied` event with reason `agent_403`. A denied retry returns no task data and
does not change the lease. An authorized retry of a live lease returns the same task,
attempt and expiry, including during cancellation. Revocation and cooperative stopping
remain separate from this read check.

`TestClaimReplayDenialIsAudited` signs fresh HTTP requests with the same ephemeral
Agent key before and after a scope change. The `agent` case uses `SetGrants` to remove
the local node. The `owner` case changes the owning account's scope in SQLite and
checks that the next request loses the overbroad Agent grant. Neither case exercises
an administrator UI or changes the permission mapping for task operations.

SQLite first selects approved, unleased, unexpired tasks targeting the authenticated Agent's
node, its direct group or the instance. Multiple matches count once. A resource alone does
not match. Within this set, tasks supported by the intersection of stored and declared capability kinds come
first. The case-sensitive segment before the first dot (or the whole type without a dot)
uses the same mapping as `CapabilityForTaskType`. Unsupported and unknown families fill
remaining slots before other targets, preserving refusal diagnostics even with no capabilities.
Each tier is ordered by creation time then task ID.

The service loads steps and validates at most 32 candidates. Sparse matches can still require
scanning the entire approved backlog, and 32 supported tasks with invalid steps or parameters
can delay later work. Ranking does not establish runtime readiness or authorize execution.
Long polling remains separate.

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
| parameters satisfy the declared schema | `task_schema_invalid` | the contract bounds on the step, the declared parameter names, and the operation's registered schema when one exists |
| capability for the task type | `task_capability_missing` | `domain.CapabilityForTaskType`; an unmapped type is refused, never assumed harmless |

Integrity is checked before the schema so a structurally broken task is not reported as a parameter
problem; both are refusals and neither takes a lease.

### The parameter schema the contract actually defines

Issue #20 requires the claim to validate the task's "parameter schema". The frozen contract does
**not** publish per-operation parameter schemas: a plan step carries `parameters_hash` — a hash of
the canonicalized parameters — and deliberately never the values, so a plan can be fingerprinted
without persisting secrets. Parameter *values* therefore do not exist at claim time, and a
values-level check is not implementable without a contract change owned by #3.

What is frozen, and what the claim enforces, is the declared parameter **shape**, in two layers:

1. **Contract bounds**, always enforced: `parameters_hash` present and ≤128 bytes, `step_id` matching
   the contract's pattern, `operation` ≤128 bytes, and `depends_on` ≤64 unique entries. They are
   copied from the plan step onto the task step at creation (migration 0014) so the claim validates
   what it will hand the Agent rather than what a plan used to say.
2. **Declared parameter names**, always enforced structurally: ≤64 names, each schema-safe and unique.
   Additionally, when the step's operation has a registered `domain.StepOperationSchema`, every
   required parameter must be present and the count must be within that schema's limit
   (`TestValidateSchemaEnforcesARegisteredOperationSchema`).

The registry is still empty, and it is empty *deliberately*: a guessed required-parameter list
would refuse valid work or, worse, accept a step that cannot execute. Issue #21 validates the one
parameter its controlled plans declare (`resource_id`) in the plan service, where the value is
present and can be bound; the claim still enforces every contract bound. An operation whose
parameters must be checked by value at claim time cannot do so without a contract change that
persists them, so `RegisterStepOperationSchema` remains the seam #26/#52 fill when such values
exist. `TestClaimRefusesATaskWhoseParametersViolateTheSchema` keeps the claim-side check honest.

The server resolves identity, node, grants and scopes independently of the declaration. The body
names an `agent_id`, but the service refuses a claim where the authenticated principal is not that
Agent, so a signed Agent cannot claim on another's behalf.

A claimed task exposes each step's `parameters_hash` (added additively for #21). The controlled
operation executor recomputes the binding from the target and refuses a mismatch before calling a
host adapter; the local attempt ledger also records the plan fingerprint, so a later delivery with
different approved content is refused.

## Idempotency

Two keys, and they are not interchangeable:

- **Creation.** `SubmitTask` is bound by the plan. A duplicate submission returns the original task
  with `Idempotency-Replayed: true`; the `plans.task_id` unique index and the
  `tasks_plan_unique` index make a second task on one plan impossible even under a race. The
  task row and the plan binding commit together, and the binding is a compare-and-set on
  `status = 'approved'` plus the expiry window, so a plan revoked or expired between the precheck
  and the write cannot gain a task. The `Idempotency-Key` header additionally binds a caller key to
  the created task. A reused key with a different plan is `idempotency_conflict`, not a silent
  second task.
- **Reporting.** Results are idempotent per `(task, attempt)`. `task_attempts` is the stored
  attempt ledger, so "attempt 1" is a row rather than a number an Agent chose. A duplicate report
  for the current attempt is acknowledged without rewriting the outcome; a plain report from a
  superseded attempt is `ErrLeaseLost` (HTTP `409 state_transition_rejected`). The one exception is
  an `unknown` from the attempt that actually started and was owned by the same Agent, while the
  newer attempt is still `claimed`: the older attempt is the only evidence about that side effect,
  so the report closes the task as `unknown` and the newer attempt cannot run over it. A replacement
  identity cannot speak for the old attempt, and once the newer attempt has started a stale report
  is still refused.

`unknown` is terminal for *reporting*: a further plain result is refused with
`task_unknown_outcome`. It is resolved only by an evidence-backed reconciliation, which is an
explicit decision rather than a report (see below). `unknown` is not a failure and never carries a
`finished_at`.

## Unknown outcome reconciliation

`unknown` means the side effect may or may not have landed. `ReconcileUnknown` is the only path out
of it, and it is a decision, never an inferred retry:

- **Role boundary.** Admin may reconcile Low/Medium/High; only an Owner may reconcile Critical. An
  Operator, a custom role and an Agent principal are refused (403). Re-verifying MFA is mandatory
  on every decision, with the same server-side step-up window as an approval.
- **Evidence.** The resolution must cite a frozen #44 evidence snapshot of *this* task. Four facts
  are re-derived, not merely present: the repository re-verifies the snapshot digest; the snapshot
  must cover exactly the task's node targets (the same all-or-nothing scope rule the evidence
  service applies); its `plan_fingerprint` must equal the task's; and the attempt frozen in the
  task-record item must equal the attempt being resolved. An unknown outcome belongs to one
  attempt, so a package frozen before that attempt (or for a different one) is refused with
  `evidence_snapshot_attempt_mismatch` and audited. For a first decision the task is necessarily
  unfinished `unknown`, and the frozen task record must itself be `unknown`: a package collected
  while the task was still running describes a different moment, not the unresolved run
  (`evidence_snapshot_status_mismatch`). A correction after a confirmed decision follows the
  newer-window rule below instead.
- **Decisions and edges.** `confirmed_applied -> reconciled_present -> succeeded`,
  `confirmed_not_applied -> reconciled_absent -> failed`,
  `partially_applied -> reconciled_partial -> partially_succeeded`,
  `cancelled -> reconciled_and_cancelled -> cancelled`. `unresolved` is the explicit "looked and
  could not confirm" result: it keeps the task `unknown` and records the attempt.
- **No silent failure.** Nothing maps `unknown` to `failed` implicitly. `failed` requires a human
  `confirmed_not_applied` decision with evidence; a plain result report on an unknown task stays
  refused with `task_unknown_outcome`.
- **One execution.** A resolved task stays bound to its plan. Re-submitting that plan returns the
  original (now terminal) task; running the work again requires a new plan and approval, because the
  contract declares no `unknown -> approved` retry edge.
- **Bounded automatic check.** The sweeper re-reads the newest frozen snapshot of an unknown task
  at most `MaxAutomaticUnknownChecks` (3) times. Selection excludes tasks at that limit
  before taking the oldest 100 candidates by update time and task ID. Manual unresolved
  decisions do not spend the automatic budget. Each writer rechecks the current state
  and budget before appending the ledger row and audit event in one transaction. It reads through the same digest and exact-scope
  rules, checks the frozen attempt and plan fingerprint, and records what it found as an
  `unresolved` row: `automatic_evidence_missing` (no package yet), `automatic_evidence_unreadable`,
  `automatic_evidence_inadmissible` (digest/scope/attempt/fingerprint disagreement) or
  `automatic_evidence_inconclusive` (an intact package that still cannot confirm the outcome). The
  ledger and the `task.unknown_checked` audit event name the snapshot id, cutoff, item count and
  frozen attempt. The check never changes the task state. The Control Plane has no host read-back
  channel after an Agent vanished, and inventing one here would be the failure mode this state
  exists to prevent.
- **Durable ledger and corrections.** `task_reconciliations` (migration 0030) is append-only:
  decision, from/to status, attempt, the evidence snapshot id, the operator and role, the
  step-up evidence and the instant. After a confirmed decision the task row is terminal and
  immutable; a later conclusion is appended as a **correction** that names the row it supersedes
  (`correction = 1`, `supersedes = <old id>`) and observes the frozen terminal state. The original
  row is never updated, the task state is never rewritten, and the correction is audited with
  `correction: true`/`applied_to_task: false` so a reader can see which conclusion actually took
  effect. The same facts go into the audit chain as `task.reconciled` (or a denied record for a
  refused attempt).


### Manual reconciliation API (#162 W04c slice)

`GET /api/v1/tasks/{taskId}/reconciliations` returns the append-only reconciliation ledger after
human `tasks.read` authorization and current target-scope checks. `POST
/api/v1/tasks/{taskId}/reconciliations` records one manual decision with the next contract:

- requires `tasks.operate`, a human principal, current target scope and the existing role ceiling
  (Admin for Low/Medium/High, Owner for Critical);
- requires fresh MFA evidence matching the request's `step_up_method` and the session's verified
  method (TOTP or recovery code); no header or factor refresh is accepted as a substitute;
- requires a frozen evidence snapshot of the same task, fingerprint, target scope and attempt;
  a first decision's snapshot must record the Unknown state; `confirmed_applied`,
  `confirmed_not_applied`, `partially_applied`, `cancelled` and `unresolved` map to the declared
  four `reconciled_*` edges plus `unresolved`;
- a correction may re-cite the previous (superseded) decision's snapshot or cite a newer frozen
  snapshot whose cutoff is strictly after the previous snapshot's cutoff and whose frozen state
  is Unknown or the frozen terminal state being corrected; older windows and unrelated states
  are refused. The old snapshot and prior decision are preserved as append-only history and the
  task row stays frozen;
- requires `Idempotency-Key` (8–128 characters). Migration 0044 adds the per-task unique
  `idempotency_key` column; replaying the same key and content returns the stored task with
  `Idempotency-Replayed: true` without appending another ledger row, while different content
  returns `409 idempotency_conflict`;
- concurrency is protected by the existing task-state/attempt checks and ledger constraints; a
  correction after a confirmed decision appends a new row and never rewrites the original;
- Agent, MCP and service credentials are refused; the human CLI commands `tasks reconciliations`
  and `tasks reconcile` use the #317 stored browser session Cookie + CSRF and refuse the read-only
  `FLEETOPS_SESSION` environment credential for mutations. MCP remains unexpanded.

### Read-only field observation (#162 W04b slice)

The automatic sweep may also queue one bounded, persisted read-only observation request for an
Unknown task whose operation has a registered validator (`systemd_unit_state` or
`docker_container_state`) and whose last attempt Agent is still active on the task node. The
request binds the task, attempt, plan fingerprint, node, owning Agent, exact target resource ids,
request id and validity window; it carries no command, path or write permission.

- Delivery uses the existing signed Agent transport: `POST /api/v1/agent/observations/claim`
  claims up to four pending requests for the authenticated Agent, and `POST
  /api/v1/agent/observations/{observationId}/result` stores one terminal structured result. The
  Agent loop only calls read-only adapter methods (`ListUnits`, `ListContainers`) and never touches
  a lifecycle/package mutation adapter.
- Authorization is rechecked at dispatch and storage: an inactive identity, another Agent, another
  node, an expired request, a pending (unclaimed) request, mismatched task/attempt/fingerprint
  binding, out-of-target findings, unbounded state or a changed duplicate is refused. The same
  terminal result replays as a duplicate without rewriting the row; terminal rows are immutable.
- Remote attempts are persisted in `unknown_observations` (migration 0045) with a separate budget
  of 2 requests per task and a 2-minute backoff after a terminal result, counted on request creation
  (including expired or failed requests). They do not share the 3-check local snapshot re-read
  budget and never transition the task: automatic checks remain `unresolved`.
- A completed observation is included as an optional `resource_snapshot` evidence item with an
  `ObservationEvidenceReference` when a new evidence snapshot is frozen, preserving source time,
  finding fields and result digest. Older snapshots and earlier decisions remain immutable; a later
  evidence window can support a correction under the rule above.
- Scheduling requires an active same-node Agent identity on the last attempt; the Control Plane
  queues requests independently of the Agent runtime loop. An Agent only claims when its
  observation client is enabled (explicit transport or opted-in `-task-polling`); unpolled requests
  expire and count against the persisted remote budget. Production `-task-polling` stays off by
  default. Package batches have no registered observation validator yet and remain
  local-snapshot-only.

## Execution precheck

A duplicate submission is answered first, so a retry returns the original task. A *new* binding first
rejects a plan without reproducible impact provenance (`plan_provenance_missing`) and a plan
superseded by a newer version of the same task type/target set (`plan_superseded`), then re-derives
the approved facts: plan content against its fingerprint, the approval row against the same plan and
fingerprint, every target against current node/resource state, and the frozen impact snapshot
against its recorded graph version. A graph-derived snapshot is re-analysed with
`VerifyImpactComplete`. Drift refuses the submission with `precondition_failed` and records a
denied `plan.execution_refused` event; an expired approval keeps `approval_expired`. See
[DRY-RUN.md](DRY-RUN.md) for the reason codes.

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

The Agent side mirrors the rule, and adds the piece the Control Plane cannot see: the task loop
writes a local attempt row before it calls the executor. The row moves from `claimed` to `running`
before the side effect starts, so after a restart the loop can tell a task it never started
(safe to run) from one this Agent already began (report `unknown`, never run again).

The local attempt follows the lease, not the local state: every new lease advances the local counter
to match the attempt the Control Plane granted. This closes the divergence where a `running` local
row kept attempt 1 while the Control Plane reissued the task as attempt 2 — the Agent would report a
stale number and the result could not land. When a new lease arrives after the local attempt had
already started, the local row moves to the new attempt but remembers the old one in
`previous_attempt`; the loop does not execute the new attempt. It reports the old attempt as
`unknown` (reason `previous_attempt_unknown`), the Control Plane accepts it while the newer attempt
is still `claimed`, and the task closes as `unknown` for #43 to reconcile. A lost lease still stops
the work and drops its result; a `cancelling` response on a progress report stops the executor at a
safe checkpoint and reports the outcome.

## Task logs are not stored yet

An earlier revision of this document claimed a bounded per-task log store. It was removed: the
frozen `TaskProgressReport` and `TaskResultReport` are `additionalProperties: false` and carry no log
field, so an Agent has no way to send log lines and the store could only ever be empty. Keeping a
table and a read API that nothing can populate is the same class of problem as claiming a feature
that does not run.

What this means in practice:

- the Control Plane stores no task log text; `GetTask` returns progress, steps and the structured
  result only;
- the executor's output is not captured by this engine at all: there is no local bounded log store
  either. #19 (bounded log query and live log streaming) owns the ingestion contract and any
  bounded local handling; until that contract exists, no code pretends to store a line;
- ingestion needs a contract addition on the Agent report (or a separate log route) owned by #3, and
  #19 is where that work belongs.

If such a field lands, the bound is a property of the store rather than of a caller's discipline: a
per-task ceiling enforced inside the insert transaction, with the number of dropped lines returned so
a truncation is never silent. Log text would be untrusted data — opaque, never parsed into an
instruction, permission or state, and never copied into the audit chain.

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
| a candidate for another node, another Agent's live lease, an expired task, a Capability the Agent lacks, a broken task | **no** — counted and logged | spare candidate slots can include work for other nodes. chaining those would write an event per candidate per poll and bury the denials that matter |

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
| submit / replay | `tasks.operate`, the exact write permission and coverage of all plan targets |
| cancel | `tasks.operate` plus every plan or task target inside the caller's scope |
| claim / replay / progress | the authenticated Agent must cover its node and every task target, with current operation authority for the creator, owner and executor |
| result | the authenticated principal must be the leased Agent itself, and its resolved grant must cover the node it runs on |

An Agent also needs an unexpired lease on the task in claimed, running or cancelling
state. The lease deadline applies even before the next sweep. Internal revocation
queries still include unswept leases.

The list applies the same all-target rule as the detail read in SQL before computing
the page and its next cursor. A group grant covers that group and its member nodes.
Resources resolve through their current owning node. A narrow grant cannot cover
an instance target, an unresolved resource or an empty target set. Each page uses
the current grants, including when the caller supplies a previously issued cursor.

Task lists use a strict pair of UTC creation time and task ID. Both comparisons
reverse for descending reads. Equal timestamps can span any number of pages.
An insertion before the previous position will be visible on a fresh traversal.
This is a live list, so later changes to permissions, leases or task status can
change the next page.

The Task Engine returns a random opaque handle bound to the principal, direction
and filters. The client can change page size. Each request rechecks current access.
The engine keeps up to 4,096 positions in memory for up to 15 minutes and evicts
the oldest first. It stores a handle digest, query digest, position and expiry.
Reusing a handle does not renew its lifetime. A restart discards all positions.
The prior timestamp-only cursors cannot identify the last task in a tie. Clients
must start again without a cursor after a `422 validation_failed` response with
`recovery: refresh_cursor`, including after upgrade, expiry or eviction.
The MCP list tool uses the same field, code and recovery hint for rejected
handles. A cursor outside its input schema (empty or over 512 bytes) fails
before the tool runs with JSON-RPC invalid params. REST also reports the
refresh hint for a malformed URL escape in the cursor value.

Permission revocation (security invariant 8) is wired through `RevokeAgent`: it calls
`CancelOnPermissionRevocation` and refuses to revoke an identity when that dependency is absent.
A `claimed` task is cancelled immediately (`permission_revoked -> cancelled`); a `running` task moves
to `cancelling` (`permission_revoked -> cancelling`) and is confirmed by the Agent.

For unclaimed approved work, a direct node target selects candidates for review.
Keep the task only if the creator still has authority and another active Agent
can claim it with the exact operation grants and scope over every target. A
partial match on a second node is insufficient. Group-only and instance-only
targets remain outside this direct-node scan.

The identity and key revocation commit first. The Task Engine then drains both
eligible sets in one write transaction. The scan advances by creation time and
task ID so it can retain a full page and still reach later tasks with tied times.
The transaction caches current grants for the creators and Agents it examines.
State and audit roll back together on failure, with zero committed transitions
reported and no task change notifications. Retrying the explicit revocation after
a restart uses the stored revocation time and leaves later approvals untouched.
The write lock lasts for this transaction. Page size bounds each read, while
post-commit notifications require memory proportional to the number of changes.

### Account deactivation

The administrative user PATCH stages task changes inside the account transaction
before bulk Agent revocation. The creator can be the user or any Agent owned by
that user. Their work and all work leased to their Agents are affected regardless
of target. Other creators' unclaimed work is affected only if a direct node target
belongs to an identity being revoked in this transaction and no fully authorized
replacement can execute it. The same eligibility check applies here. Previously revoked
identities do not select replacement work by node. A group or instance alone
does not identify a particular executor.

Queued tasks use `cancelled_before_start`. Awaiting approval, approved and claimed
tasks use `permission_revoked` to reach cancelled. Running work moves only to
cancelling. Unknown outcomes, existing stop requests and terminal records stay
unchanged. The audit reason is `owner_disabled`. Submission and new lease writes
recheck the principal under the same SQLite writer lock. Natural credential
expiry does not invoke this operation.

All pages, account changes and audits commit together. Only the committed
attempt publishes events and calls observers. The lock and notification memory
costs above apply to the whole edit. A revoked Agent may be unable to confirm a
safe stop. Keep such outcomes subject to lease expiry and reconciliation.

## Operational limits

| Limit | Value | Why |
|---|---|---|
| task TTL | 2h (`--task-ttl`, 1m..24h) | clamped to the plan approval window; a task never outlives its approval |
| default lease | 60s (`--task-lease`, 15s..10m) | short enough to recover fast; renewed by progress reports |
| attempt ceiling | 30m | caps lease renewal, so a chatty Agent cannot hold a task forever |
| sweep cadence | 15s (`--task-sweep-interval`) | bounds how long work sits behind a dead lease |
| claim candidates per poll | 32 | bounds domain checks while keeping refusal diagnostics meaningful |
| steps per task | 100 | matches the contract's `maxItems` |
| targets per task | 500 | matches the contract's `maxItems` |
| sweep batch | 100 rows | keeps one pass cheap on a large backlog |

## Agent side

`internal/agent` polls through `telemetry.TaskClient` (the same signed transport as telemetry) and
executes through a `TaskExecutor`. The executor interface is the seam #21/#26/#52 implement; this
package never runs a shell. Issue #21 supplies the first executor: it resolves the plan's Resource
IDs against the Agent's own observation, runs one fixed adapter method per step, verifies the
post-condition and reports structured step outcomes. See [OPERATIONS.md](OPERATIONS.md).

- One task at a time. A duplicate claim is exactly how one operation runs twice.
- An executor that returns no outcome produces `unknown`, and a panic in an executor is recovered
  into `unknown`. Neither is ever reported as a success or a failure.
- A locally started attempt is never executed twice. The local row is written before the executor
  is called; after a restart the same task is reported as `unknown` (or confirmed `cancelled` when
  the attempt had not started). When the Control Plane reissues the task with a higher attempt while
  the local previous attempt had started, the loop reports that previous attempt as `unknown` and
  leaves the new attempt unexecuted; it does not report the stale number against the new attempt and
  it does not silently discard the evidence. This is the Agent-side half of "restart recovery must
  not fabricate a result".
- A lost lease stops the work: the loop cancels the executor's context, waits for it to return at a
  safe checkpoint (bounded by a grace period) and reports nothing. Continuing would be a real hazard
  rather than a cosmetic one — the Control Plane may already have given the task to another Agent, so
  keeping on is applying the same operation twice.
- A cancellation request is carried on the progress response: the loop cancels the executor's
  context, waits for its safe-checkpoint result (bounded by the same grace period) and reports it.
  A cancelled task is not reported as succeeded, and an executor that ignores the stop is reported
  `unknown` with `stop_unconfirmed` rather than assumed to have stopped.
- One loop admits a single poll through result delivery. A competing poll returns a busy error
  before contacting the server. After a stop timeout, later polls also return busy until the
  executor actually returns. The cancellation grace starts when the stop is requested.
  A return at or after that deadline counts as unconfirmed even when the timer and result
  are both ready. A known lease loss takes precedence over cancellation in either order.
  The loop drops the report even when the lease is lost during the cancellation wait.
  The scheduler can back off and retry. A permanently stuck executor
  keeps that loop unavailable. This guard cannot terminate a host operation or coordinate separate
  loops or processes. The durable attempt ledger and server leases still govern recovery.
- The loop is disabled when there is no transport, no executor or no enrolled identity: an Agent
  that takes a lease it cannot perform strands the work until the lease expires.

## Testing

### Confirming execution before the first host change (#202)

The lifecycle and upgrade executors report progress before the first change and
check cancellation immediately afterwards. The task loop requires the response
to name this task and show `running`. A recorded progress update can still return
`claimed` if its separate start transition failed. The sweeper could requeue a
claimed task, so acting on that response could repeat a host change.

On an unconfirmed start the loop cancels the executor, suppresses its result
and retains the local started marker. Replaying the same lease after restart
reports Unknown without dispatching the operation. This conservative outcome
can require reconciliation even when no change occurred.

### Confirming each subsequent checkpoint (#295)

[ADR-0011 D2](adr/ADR-0011-agent-write-authorization.md) supersedes the
previous retry allowance. Each progress checkpoint requires a fresh response.
A timeout, broken connection or retryable error (including HTTP 408, 425,
429 and 503) stops dispatch even within the last confirmed lease. A missing
reply can hide a permission change. The loop retains the started marker and
suppresses the result. Reopening the same attempt reports Unknown without
repeating any earlier change. `TestSignedProgressRetryBudget` exercises both
sides of the lease boundary and `TestSignedCheckpointConfirmation` verifies
two successful changes with two acknowledgements.

A matching `cancelling` response still requests cooperative stop.

A progress refusal with `task_unknown_outcome` also stops dispatch at any
checkpoint, including after a confirmed start. The executor must check its
context before the next change. The loop discards the executor result and
retains the started marker. If the same claim is replayed after restart,
the Agent can only report Unknown. Earlier effects are not rolled back,
and a report cannot resolve an Unknown task. Reconciliation remains required.

A running response must identify this Agent as the holder and supply a
positive interval from server `updated_at` to `lease_expires_at`. The Agent
counts that interval from the local request start, conservatively charging
the entire round trip. Each budget applies only to the corresponding
response. Both server times use the same clock, so an
offset between hosts does not grant extra time. This check runs at progress
checkpoints. It cannot interrupt an in-flight operation or change how the
server accepts late reports and sweeps expired leases.

Custom executors must invoke the provided progress callback before each dispatch and
honour cancellation on return. The loop cannot protect an executor that bypasses
this checkpoint. These checks do not enable production polling or grant write access.

### Access refused at a progress checkpoint (#179)

A signed progress request that receives HTTP 401 or 403 stops the executor
even when the response body is empty or malformed. The Agent cannot continue
under that lease. It keeps the started attempt in its ledger and drops the
result, leaving the server responsible for the task state. A rejected progress
request alone does not establish whether earlier host operations took effect.
The existing result-delivery and claim error handling is unchanged.

The lifecycle executor checks cancellation after progress and before calling
the helper. Package upgrades now check again after each batch progress report,
before dispatching that batch. Previously applied packages remain subject to
version readback. These checks cannot undo an operation already in flight.

The integration harness delays delivery of a real signed claim until the owner
revokes the Agent. It requires a 401 on progress, no helper operation or result
request, a 401 on the next claim and a cancelled task on owner readback. This
covers full identity revocation. Scope and individual capability reductions
require separate verification.

### Lost task responses (#198)

The MCP integration case drops two HTTP 200 responses from the real Control Plane
for a separate approved task. After the lost claim, the server holds attempt one
and the local ledger is empty. A signed retry declaring only inventory must
leave the lease deadline unchanged and the helper idle. With local support
restored, the test reopens the Agent database, reloads its
identity and key, and constructs a new signed task loop. The same attempt performs
one simulated systemd restart through the restricted helper. After the lost result,
the server records success while the local attempt remains started without an
acknowledged outcome. Reopening and polling again sends only a claim. The test
checks the five request paths, the stored attempt and each Agent audit transition.

This exercises ledger recovery with a test-injected client. It does not start
production polling or clean up an unacknowledged local row. The row remains a
guard against repeating a side effect.

### Stored Agent transport (#169)

The standalone Agent builds one signed HTTP client from the enrolled identity and
key and uses it for telemetry, configuration and, with the explicit `-task-polling`
opt-in, task polling (#169). The runtime assigns that client to the task loop only
when polling is opted in; an explicitly injected client keeps precedence and needs
no flag. Task polling stays off by default; the per-write confirmation required by
#291 is now enforced by the Agent and helper whenever a task does run, while formal
production enablement remains a separate owner decision. An Agent with no enrolled
identity has no task transport and does not poll. The signed loop uses temporary SQLite
state, a temporary identity key and a loopback HTTP peer. All host effects are
simulated.

- `TestSignedClaimRefreshesCapabilities` checks the next signed claim after
  applying, narrowing, rejecting a stale revision and restoring a policy.
  The runtime reads one accepted snapshot per claim, filters it by the local
  adapters and uses that revision for the attempt ledger. An in-flight request
  keeps its original declaration. The server still owns authorization.
- `TestSignedHelperCheckpoint` persists a validated policy and opens the Agent
  runtime with the required Unix helper and a fake container host. It drives
  one poll directly. A 403 at the first checkpoint must prevent dispatch.
  After an unacknowledged result, both runtime and helper close and reopen.
  The next poll must report Unknown with one host call in total. The helper
  journal must retain the matching acceptance and result, including request,
  resource, plan fingerprint and binding digest.
- `TestSignedHelperAuditFailure` injects a failure on the acceptance write.
  The helper must record the refusal, the Agent must report failure, and
  neither the helper host nor a local adapter may perform the operation.
- `TestClaimTaskWireSupportedCapabilities` checks the exact advertised list,
  including an explicit empty array. `TestClaimTaskForbiddenReturnsNoTasks`
  rejects a task-shaped body on HTTP 403. These client tests leave the
  server-side intersection and existing lease policy to #197.

- `TestStoredTaskClientSignsClaims` verifies the signatures, identity, distinct nonces,
  task and attempt bindings across five claims, one progress report and two results.
  An empty response and a 403 leave the executor untouched. A 503 on the first result
  leaves the local attempt started. After reopening the data directory, another
  403 must cause no report or execution. A subsequent replay of the same lease
  produces an unknown result without executing twice. The peer scripts that 403,
  so this case does not establish server-side revocation of held leases. The test
  helper never injects a task client: `withStoredTransport` must supply it.
- `TestStoredTaskStartupGuards` checks that an unenrolled Agent skips the task job,
  an enrolled Agent with a missing key refuses startup without replacing it, and
  an injected signed client cannot poll when the required helper is unavailable.
- `TestStoredTaskCapabilityAdvertisement` checks signed requests against an empty
  queue. Read-only observers alone cannot poll. Docker and systemd declarations
  require their local adapters, including drop-in support for systemd. Disabled
  package upgrades are omitted. Signed non-empty queue tests separately verify
  server intersection, validation, and selection behind 33 unsupported tasks.
- `TestStoredTaskTransportPreservesExplicitClient` checks that a missing executor
  disables polling even with the stored task client present, and an injected client
  takes precedence.
- `TestTaskPollingRequiresStoredKey` opts in to polling and opens an enrolled Agent
  with no executor: the health report must say `disabled_no_executor`, which is only
  reachable after the runtime built the task client from the stored key.
- `TestTaskPollingDisabledAtStartup` keeps the four states distinct:
  `disabled_polling_off` without the opt-in, `disabled_no_transport` when an opted-in
  Agent has no enrollment, `disabled_no_identity` for an injected client without an
  enrollment record and `disabled_no_executor` for an enrolled Agent without an
  executor.

In the integration job, `TestMCPProductTransport` enrolls the Agent binary and
uses its stored key with the signed HTTP client and an explicitly constructed
`TaskLoop` against the Control Plane binary. A different signing key must return
401. Removing the server lifecycle capability must leave the approved task
unclaimed even when the client advertises it. Restoring the grant permits one
restart through the operation executor and a restricted helper listening on a
private temporary Unix socket. The helper pins the enrolled key and runner UID.
Both rejected polls must leave only the handshake in its in-memory audit log.
The production systemd adapter calls a simulated runner that accepts a fixed
restart of `nginx.service` only after the helper records acceptance. The test
checks the matching result, approval fingerprint, target, inactive-to-active
readback, three Control Plane audit transitions and no second restart on repoll.
No host command runs.

`TestMCPProductTransport` constructs the loop and helper client explicitly. The
separate `TestAgentStartupSignedTask` case opens the production runtime from the
enrolled data directory without injecting a task client, enables the explicit
`TaskPolling` opt-in, connects the required restricted helper over its Unix socket
and lets the runtime claim, run and report one approved restart through the signed
stored transport. A capability-only claim
must be audited as denied with no lease and only the helper handshake recorded;
after the explicit `systemd.unit.write` grant one restart must succeed with matching
helper acceptance and result records and three Control Plane audit transitions.
Restarting the runtime must run the new approved task once and leave the finished
task and its helper records unchanged. These tests still do not exercise the
packaged helper service or power-loss recovery, and they do not approve host writes
for a real host.

`make tasks-verify` runs the state machine, claim, lease, restart, idempotency, revocation,
cancellation, audit and Agent-loop tests with `-race` against migrated Control Plane and Agent
SQLite databases and the real audit chain, then asserts every named acceptance test ran. The
Agent restart case reopens the local database and starts a second loop, so "it does not execute
twice" is not an in-memory assertion. The required check is `tasks`; see
`docs/CI-REQUIRED-CHECKS.md`.

### Write confirmation endpoint (#291)

`POST /api/v1/agent/tasks/{taskId}/steps/{stepId}/confirm` issues a short-lived single-use permit
for one fixed step write. Only `agentSignature` is accepted. The request binds task, attempt, step,
fixed `sub_operation`, operation, parameter hash, plan fingerprint, plan binding digest and the
complete modified resource set. The server recomputes that resource set from the frozen plan and
the current Resource Graph. Only operations whose effect is exactly the step's single resource are
confirmable today (`docker.container.*` and `systemd.unit.start/stop/restart/enable/disable/mask/unmask`).
Compose service expansion, `systemd.daemon.reload`, drop-in apply and package upgrade batches have
no authoritative effect manifest yet and are refused.

The step is mapped to its resource target in the frozen plan's declaration order, never by the
storage order of task steps, and the task targets and step set must equal the approved plan's.
The frozen impact snapshot is checked for integrity and shape inside the writer transaction: any
`IndirectlyAffected`, `BlockedRelationships`, depth limit, direct change outside the approved
targets or path outside the targets refuses confirmation. Graph-sourced snapshots are re-run as
the task creator's current scope inside that same transaction through the non-auditing task
verifier, and a drifted digest or hidden scope refuses; caller-supplied or unknown provenance is
refused. Exclusive empty provenance remains valid for hosts with no graph analysis. Re-running the
analysis while the single SQLite writer lock is held removes the drift window and the non-auditing
variant avoids both a denial-audit duplicate and a writer/reader self-lock.

Inside one write transaction the server checks that the task is running, the current attempt holds
a live lease, the caller is still that lease holder with fresh grants, both submitter and executor
still hold the operation permission, capability and scope, the frozen plan and step match the task,
the target is owned by the task node and is active and not tombstoned in the current graph, and no
earlier permit for the same key has expired. A refusal writes no permit and no success audit; an
authorization refusal is recorded once by the existing Agent denial audit. A retry with identical
content returns the original permit and its fixed expiry without a second audit event while all
preconditions still hold; drift or expiry refuses the replay. Different content for the same
`(task, attempt, step, sub_operation)` conflicts, and an expired permit is never reissued for that
key. Expiry is the earliest of 30 seconds, the task and attempt leases,
the attempt ceiling and the task deadline. The response carries only the confirmation id, binding
digest, expiry and audit id; the `task.write_confirmed` audit detail carries the task, attempt,
step, fixed sub-operation, operation, confirmation id, binding digest, expiry and resource list,
never command output or configuration content.

The Agent task loop attaches a per-attempt confirmation gate to every executor. Before one host
write, the executor asks the gate; the gate persists the fixed write identity in the Agent's
`agent_task_write` ledger (migration level 12), calls the confirm route, validates the returned
binding digest and expiry against the exact request, persists the permit as confirmed, and only
then lets the executor invoke a host adapter. A refused, mismatched, expired, lost or unpersisted
permit stops before the helper call. The helper protocol version 5 requires the same confirmation
fields on every catalogue request, recomputes the binding, re-checks the expiry before the host
call, and persists each consumed confirmation id in a root-owned marker directory that survives
restart, concurrency and journal rotation. Helper accepted/result/denial records carry the
confirmation id, attempt, sub-operation and binding digest so they join the Control Plane's
`task.write_confirmed` audit. Package and compose writes are refused by the server effect boundary
before any batch/container call, and an in-process executor without the gate fails closed.
`-task-polling` remains off by default and production rollout is not enabled by this evidence.

## What this Issue does not own

- Plan impact-graph traversal and resource-level impact detail: #41/#42. Issue #25 creates the
  immutable plan, risk classification, fingerprint and approval workflow; #42 freezes the #41
  snapshot into the plan and revalidates it before submission.
- Task-first `awaiting_approval` routing: #43. The plan-first route creates the task only after the
  approval, so a task reaches `approved` without visiting `awaiting_approval`; the state and its
  edges remain supported for the later flow.
- The narrow Docker/systemd lifecycle slice is #21 and is documented in
  [OPERATIONS.md](OPERATIONS.md); package operations and the privileged helper are #26/#52.
- MCP Tasks extension, MRTR and subscription leases: #36. It consumes this engine's states
  and its post-commit events; it never writes a task state of its own.
- Task retention and archival: #28.

### Revocation evidence (#289)

`TestSharedRoleTaskRevocation` follows two owners through shared role changes,
removal of the last independent grant, explicit reauthorization and archival.
It checks persisted Agent grants and per-task revocation audits across a page
boundary and a restart. Restoring authority never reschedules cancelled tasks.

`TestRevocationStopOutcomeAfterRestart` distinguishes a persisted stop request
from a reported host outcome. After restart, progress returns the stop signal
without renewing the lease. A checkpoint acknowledgement records cancellation.
An explicit unknown result requires reconciliation. A late success cannot
overwrite either outcome. Lease expiry without a report follows ADR-0010.

### Role and capability audit correlation (#289)

A server-generated `grant_change_id` links the management action to the
task transitions in its transaction. Role changes compare each owner's
effective permissions across all roles. When an owner loses host writes,
the writer scans identity pages once for the affected owners, including
inactive identities. Each changed Agent gets a separate grant audit with
owner, node, Agent, removal count and the stored grant versions before and
after pruning. A retained grant emits no pruning event. Any failure rolls
back the change and its audit records before task notifications are sent.

Capability replacement records the same correlation ID and the Agent grant
versions. Those versions identify the permission and scope snapshot. They
can be equal when the capability change removes no permission rows.

### Web reconciliation presentation (#162 W04c slice)

The Web Tasks inspector reads the same reconciliation history route, shows automatic and manual
records with evidence/reason/actor/correction metadata, and offers a manual decision form for an
Unknown task using the current verified MFA method and an idempotency key retained across retries
and reset when the form changes or the selected task changes.
