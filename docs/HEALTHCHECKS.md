# Healthchecks integration (Issue #27)

This page records what the Healthchecks.io integration guarantees, how a task is bound to a check,
and which parts remain with another Issue. The normative sources remain Issue #1, the frozen
contract in `api/openapi` and `docs/CONTRACTS.md`; this page explains the implementation.

## Scope

Delivered:

- `internal/domain/healthcheck.go` — the binding, check-in queue, retry/queue policy and the
  task-state-to-check-in mapping.
- Migration `0025` and `internal/persistence/healthcheck.go` — durable bindings and check-ins.
- `internal/controlplane/healthchecks` — the Healthchecks HTTP adapter, the binding lifecycle and
  the bounded delivery pass.
- A post-commit transition observer in the Task Engine. A task transition enqueues a local row;
  it never calls Healthchecks inline.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| A REST/Web route for bindings or check-ins | #9/#30 — the frozen contract publishes no healthcheck route, so none is mounted |
| Renaming or rescheduling an existing check | not implemented: an existing check is never rewritten by default |
| Deleting a remote check | never — node disable pauses a managed check and unbinds a linked one |
| Resuming a paused check | the Healthchecks UI; FleetOps pauses, it does not resume |
| A new wire event type for a ping failure | #3 owns the event vocabulary; no competing type is invented |

No existing wire type, enum or OpenAPI document is changed.

## Binding

A binding associates one **node** and one **task type** with exactly one remote check. Two live
bindings may not share a check, and one node/task-type pair may not have two live bindings. An
`unbound` row is retained as history, so the same check or task type can be bound again later
without deleting evidence.

| Field | Meaning |
|---|---|
| `check_uuid` | The remote check identifier. It is not a credential. |
| `node_id`, `task_type` | The routing key. A task with no binding is never pinged. |
| `management_mode` | `managed` (FleetOps created it) or `linked` (an existing check). |
| `state` | `active`, `paused` or `unbound`. |
| `ping_url` | The check-in URL returned by the API. The API key is never attached to it. |
| `period_seconds`, `grace_seconds` | The observed remote values, kept as a snapshot. |
| last ping fields | The most recent outcome, status code and latency, plus the consecutive terminal-failure count. |

Creating a managed check calls `POST /api/v3/checks/`. Binding an existing check only calls
`GET /api/v3/checks/<uuid>`; it never writes to the remote check. Pausing calls
`POST /api/v3/checks/<uuid>/pause`. A remote check is never deleted.

Each binding transition commits its audit event and any pending queue cancellations in the same
SQLite transaction. The service checks the current binding again after a remote call. A late pause
cannot reactivate an unbound row. The observer checks that the original binding is still active
inside the enqueue transaction. It rejects new work on disabled or retired nodes before any
queue eviction, including when an automatic pause failed. Reconciliation also checks that the
node is still disabled or retired. Concurrent inserts that lose a live binding uniqueness
race return the same conflict as a sequential duplicate.

All remote calls run outside the write transaction. After a failed local create, the service tries
to pause the newly created check only if a lookup confirms no live binding for its UUID. A failed
lookup leaves the remote check alone. Linked checks receive no such compensation. This lookup
cannot exclude a concurrent remote change or a binding created after the lookup.

## Secret handling

- The project API key is read from a Secret **file** on every request (`X-Api-Key` header), so a
  rotated mount is picked up without a restart.
- No table has a token column. Bindings and check-ins contain identifiers, state and counters only.
- The key is never placed in a URL, a log line, an audit detail, a stored error or an API response.
- A ping request deliberately carries no API key: the stored ping URL is a capability URL and may
  point at a different host (`hc-ping.com` for the hosted service).
- The HTTP client refuses redirects, so neither the key header nor a ping body can be forwarded to
  another host. Every request has a bounded timeout and a bounded response drain.
- Plain HTTP is allowed only through the explicit `--allow-insecure-healthchecks` test override.

## Check-in timing

The Task Engine commits the task row, its audit record and then calls the observer. The observer
maps the committed status:

| Task status | Check-in |
|---|---|
| `running` (start, including an implicit start before a result) | `start` (`/start`) |
| `succeeded` | `success` (the bare ping URL) |
| `failed` | `fail` (`/fail`) |
| `cancelled` | `fail` |
| `unknown` | `fail` |
| `expired` | `fail` |
| `partially_succeeded` | `fail` — never report success for unconfirmed or partial work |

A task type with no binding does nothing. A task transition on a paused or unbound binding does
nothing. The observer only enqueues; the external service is never called on the task path.

The enqueue call is bounded (2 s), uses a context detached from the client disconnect (the task is
already durable) and recovers a panic. It returns nothing, so it cannot change a task result.

## Deduplication and retry

The dedup key is `binding + task + kind + the exact committed transition instant`. A replayed
report of a terminal state does not advance the task row, so it produces the same key and is
ignored. A second attempt of the same task has a new instant and therefore its own check-in.

Retry defaults:

| Setting | Default |
|---|---|
| `MaxAttempts` | 5 (the first delivery is attempt 1) |
| `BaseDelay` | 30 seconds |
| `MaxDelay` | 30 minutes |
| Delay after attempt n | `min(BaseDelay × 2^(n−1), MaxDelay)` |

A transient failure schedules the next attempt. Exhausting the budget marks the ping `failed`
with `retry_exhausted`. A permanent failure marks it `failed` immediately. An adapter outcome the
service cannot classify is treated as permanent. A pending ping older than `PendingTTL` expires
with `ttl_expired`; when the queue reaches `MaxPending`, the oldest pending row expires with
`queue_full`. Pausing or unbinding a binding expires its pending pings with
`binding_paused`/`binding_unbound`.

Response classification for a check-in:

| Response | Outcome |
|---|---|
| 2xx | delivered |
| 409 | delivered — an identical check-in is safe |
| 408, 425, 429, 5xx | retryable |
| 401/403/404/400/3xx, other status | permanent |
| transport error | retryable |
| unreadable Secret file | retryable (`credentials_unavailable`) |

## Failure isolation

Three boundaries keep Healthchecks out of the task state machine:

1. Ingestion into the check-in queue is a local insert; the remote API is not called.
2. Delivery runs on its own pass, not in a task request or transaction.
3. A task change is already committed (with its audit record) before the observer runs. An
   observer failure or a remote outage is recorded as a ping/binding state, never as a task error.

A disabled or retired node is reconciled on the delivery pass: a managed check is paused and kept,
a linked check is unbound locally. Neither is deleted. If the remote pause fails, the binding stays
active, the failure is stored, and the next pass retries. The due queue excludes disabled and
retired nodes before applying the batch limit. Their pending rows remain subject to TTL and queue
limits until a successful stop expires them.

## Observability and alerting

`Status` reports binding counts by mode/state, ping counts by state, the oldest pending ping, the
last delivery and failure instants, and how many bindings are above the failure threshold.
`ListBindings` exposes each binding's last ping outcome, status code, latency and consecutive
failure count; `ListPings` exposes the bounded check-in history.

`ConsecutiveFailures` counts **terminal delivery** failures (a permanent rejection or an
exhausted retry budget). A scheduled retry updates the last observed result but does not increment
it. A delivered ping resets it. A ping that expired while pending (TTL or queue bound) is visible
as an expired row and in the status counters, but it does not increment a binding's consecutive
failures: the queue, not one binding, dropped it.

When the count crosses `FailureThreshold` (default 3), the service appends one
`healthcheck.ping.failed` audit event and a warning log. A later delivery appends
`healthcheck.ping.recovered`. The crossing is edge-triggered: a continuing outage does not write an
audit event per retry. Attempt comparison, queue update, current binding counter and threshold
audit event share a single write transaction. The log and pass totals report only committed
changes. A storage or audit failure aborts the pass and leaves the failed transaction pending.

An alert is not sent through the Gotify notification pipeline: the frozen contract has no
healthcheck event type, and inventing one would make a second producer of a wire value #3 owns.
The audit event and the status query are the observable alert surface; routing them to a push is a
future contract change.

## Configuration

`fleetops-controlplane` accepts:

| Flag | Meaning |
|---|---|
| `--healthchecks-url` | Healthchecks root (for example `https://healthchecks.io`). Empty disables the feature. |
| `--healthchecks-token-file` | Required with the URL; the Secret file holding the project API key. |
| `--allow-insecure-healthchecks` | Loopback plain HTTP for the integration harness only. |
| `--healthchecks-interval` | Cadence of the reconciliation and delivery pass (default 30 s). |
| `--healthchecks-failure-threshold` | Consecutive terminal failures before an alert (0 uses the default 3). |

## Evidence

The `healthchecks` job in `.github/workflows/ci.yml` runs with the race detector, repeats the
deduplication/retry/transition cases, and asserts each named test ran:

| Acceptance item | Named test |
|---|---|
| Adapter status classification (transient/permanent) | `TestHealthchecksAdapterClassifiesTransientAndPermanentFailures` |
| API key never stored, logged, viewed or placed in a URL | `TestHealthchecksAdapterNeverLeaksTheAPIKey`, `TestHealthchecksAPIKeyNeverReachesStorageLogsOrViews` |
| Create a check and bind it without rewriting existing checks | `TestHealthchecksCreateCheckCreatesAndBindsWithoutUpdatingExistingChecks` |
| Duplicate binding of one check is refused | `TestHealthchecksBindExistingCheckRejectsASecondLiveBinding` |
| Unbind keeps the remote check and survives a pause failure | `TestHealthchecksUnbindKeepsTheRemoteCheckAndSurvivesAPauseFailure` |
| Pause is confirmed remotely before the local state changes | `TestHealthchecksPauseIsConfirmedBeforeTheLocalStateChanges` |
| Disabled node: managed pauses, linked unbinds | `TestHealthchecksDisabledNodePausesManagedAndUnbindsLinkedChecks` |
| Check-in timing for start/success/fail/cancel/unknown | `TestHealthchecksPingsOnTaskStartAndEveryTerminalOutcome` |
| A replayed transition produces one check-in | `TestHealthchecksPingDeduplicatesAReplayedTransition` |
| Bounded retry and observable outcome | `TestHealthchecksRetryIsBoundedAndObservable` |
| An external outage does not change a task terminal state | `TestHealthchecksOutageDoesNotChangeTheTaskTerminalState` |
| Binding changes are audited | `TestHealthchecksBindingChangesAreAudited` |
| Failure threshold produces one audited alert and one recovery | `TestHealthchecksPingFailureThresholdIsObservable` |
| A failing pass does not lose or mis-deliver queued work | `TestHealthchecksProcessIsolatesAnExternalOutageFromTheQueue` |
| Post-append failure, reopen and retry | `TestHealthchecksInsertAuditRollback`, `TestHealthchecksStopAuditRollback`, `TestHealthchecksThresholdAuditRollback` |
| Overlapping workers and stale results | `TestHealthchecksLateWorkAfterUnbind`, `TestHealthchecksOverlappingDelivery` |
| Concurrent managed and linked inserts | `TestHealthchecksLateBindingConflict` |
| A late event on a disabled node cannot evict pending work | `TestHealthchecksDisabledNodeCannotEvictPendingWork` |
| Failed automatic pause and unavailable orphan lookup | `TestHealthchecksAutomaticPauseFailure`, `TestHealthchecksOrphanRequiresConfirmedAbsence` |
| Additive, contiguous migration | `TestHealthcheckMigrationIsAdditiveAndContiguous` |

## Operational limits

- One Control Plane instance is supported in this release. Two overlapping delivery passes can
  both call the check-in endpoint (at-least-once); the unique dedup key prevents a second queue
  row. The attempt counter advances with a compare-and-set. A remote ping can repeat after
  rollback or process loss. The retry budget counts committed attempts. The pending TTL still
  applies. A repeated request can affect remote history.
- A remote pause or create can succeed even if local persistence fails. Check remote state before
  repeating an uncertain operation. A lost create response can leave the UUID unknown. There is
  no durable remote operation reconciliation yet. No local transaction can undo a remote call.
  An operator pause already in flight can still affect a linked check after local unbind.
  A node re-enabled during an automatic pause may need its remote status reconciled. A ping
  already in flight can resume a remote check configured for automatic resume.
- A remote pause that fails leaves a managed binding active; the failure is stored and retried on
  the next pass. It is never silently treated as paused.
- An unbind is local and authoritative. For a managed check the remote pause is best effort; if it
  fails, the stored error explains why the check may still alert.
- There is no resume and no remote update. A check created by FleetOps can be resumed in the
  Healthchecks UI; FleetOps will not overwrite it.
- The check-in queue is bounded by `MaxPending` (1 000), `PendingTTL` (24 hours) and
  `MaxPingsPerRun` (50). The binding reconciliation pass is bounded by `MaxBindingsPerRun` (200).
- A real Healthchecks account, credential or VPS is never required for a check. Adapter and
  service tests use `httptest` on loopback; the shared harness mock already exposes the ping path.
