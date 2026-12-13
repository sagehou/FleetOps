# ADR-0010: Add the missing operator-cancellation edges to the frozen TaskLifecycle

Status: Accepted (Issue #20)
Supersedes: nothing. Amends the `TaskLifecycle` table in `api/openapi/components/operations.yaml`.
Owner of the contract: Issue #3. Owner of this change: Issue #20.

## Context

`api/openapi/components/operations.yaml` freezes `TaskLifecycle`, and Issue #3 owns it. The Task
Engine (#20) must implement it. Reading the two together exposed a gap that cannot be closed by
implementation alone:

- `POST /api/v1/tasks/{taskId}/cancel` documents: "Queued tasks cancel immediately; running tasks
  stop cooperatively at a safe checkpoint and become `cancelled` only after the Agent confirms. A
  terminal task fails with `409 task_not_cancellable`." This promises cancellation for every
  non-terminal task.
- The transition table could not express that promise. Before this change, the only operator
  cancellation edge was `queued + cancelled_before_start`. `awaiting_approval` and `approved` had no
  cancellation edge at all; they could reach `cancelled` only through `permission_revoked`. `claimed`
  had no `cancel_requested` edge, so an Agent that had leased work could be stopped only by revoking
  a permission.
- Two additional holes made a stop unrecoverable rather than merely awkward. `cancelling` had no
  `lease_expired` edge, so an Agent that vanished while stopping left the task in `cancelling`
  forever: not claimable, not terminal, and invisible to the expiry sweep. And `cancelling` had no
  `failed` edge, so a step that failed before the safe checkpoint was unrepresentable — the only
  outcomes were `unknown` or a fabricated stop.

The result was a conflict between a frozen document's prose and its own state table. `AGENTS.md`
requires such a conflict to be reported and resolved through an Issue/ADR rather than silently
chosen. The owner chose to add the edges and record the decision here.

## Decision

Add exactly five transitions to `TaskLifecycle` and change nothing else:

| From | Trigger | To | Meaning |
|---|---|---|---|
| `awaiting_approval` | `cancelled_before_start` | `cancelled` | the requester withdraws before any decision |
| `approved` | `cancelled_before_start` | `cancelled` | accepted work that no Agent leased |
| `claimed` | `cancel_requested` | `cancelling` | leased but not started: cooperative stop |
| `cancelling` | `lease_expired` | `cancelled` | the Agent never confirmed and its lease lapsed |
| `cancelling` | `failed` | `failed` | a step failed before the safe checkpoint |

No state was added. No terminal state was made non-terminal. The trigger names are the ones already
declared, so the change is visible as five new rows rather than a new vocabulary.

The generated Go vocabulary, the bundled contract, the manifest and the TypeScript client are
regenerated from the same YAML source (`tools/contract-gen`), so there is still exactly one
definition of the machine. `TestTaskCancellationEdgesAreDeclaredForEveryLiveState` pins the added
edges so a future edit cannot quietly remove them.

## Alternatives considered

1. **Implement only the frozen table.** Approved and claimed tasks become uncancellable by an
   operator; `cancelling` can hang forever on a vanished Agent. Rejected: it contradicts the REST
   description of the same document and leaves a live state with no exit.
2. **Add only `claimed -> cancelling`.** Closes the most visible gap but leaves accepted, unleased
   work uncancellable until its TTL. Rejected: the TTL default is two hours for a High-risk plan, so
   an operator who notices a mistake would have to wait.
3. **Route operator cancellation through `permission_revoked`.** Reachable but dishonest: it claims a
   permission was revoked when it was not, and it would corrupt the audit trail's meaning.
4. **Drop the `cancelling -> lease_expired` and `cancelling -> failed` edges and treat an
   unconfirmed stop as `unknown`.** Keeps the table smaller but makes "an Agent crashed while
   stopping" indistinguishable from "the side effect may or may not have happened", which forces an
   unnecessary reconciliation for a task that never started.

## Consequences

- An operator can cancel any non-terminal task, which is what the REST description already promised.
- A `cancelling` task always leaves that state: either the Agent confirms (`stopped_at_checkpoint`,
  `completed_before_stop`, `stopped_at_checkpoint_with_partial_application`, `stop_unconfirmed`) or
  the sweeper ends it (`lease_expired`, `failed`).
- `permission_revoked` keeps its meaning: it is a system action, not an operator choice, and it
  cancels pending work immediately (security invariant 8). The new operator edges are separate rows,
  so the two causes remain distinguishable in audit.
- Consumers that enumerate `TaskLifecycle` (the MCP Tasks extension in #36, the Web console, the CLI)
  see five more edges. None of them changes a state name, a payload field or an error code, so no
  client change is required beyond regenerating the vocabulary.
- `approval_rejected` remains the edge for a rejected decision (#43) and is unchanged; the new
  `awaiting_approval -> cancelled` row is for withdrawal, not for a decision.

## Migration

None. This is a contract and code change with no persisted column and no data change: the
`tasks.status` CHECK already allowed every state involved, and an existing task simply gains legal
paths it did not have. `docs/TASK-ENGINE.md` documents the resulting table. The PR that adds this ADR
regenerates the contract artefacts and ships the tests that pin the edges.
