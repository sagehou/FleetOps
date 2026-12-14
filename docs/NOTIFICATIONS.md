# Notifications (Issue #15)

This page records what the notification pipeline guarantees, how delivery is bounded, and which
parts another Issue owns. The normative sources remain Issue #1, the frozen contract in
`api/openapi` and `docs/CONTRACTS.md`; this page explains the implementation.

## Scope

Delivered:

- `internal/domain/notification.go` — the event-to-episode routing table, deduplication key,
  retry/queue policies and the notification/attempt model.
- `internal/persistence/notification.go` and migration `0005` — observation markers, alert
  episodes, the outbound queue and the append-only attempt ledger.
- `internal/controlplane/notify` — the pipeline sweep, localized rendering, the Gotify adapter and
  the authorized operator query surface.
- `NotificationService` in `internal/app` — the application surface an adapter calls.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| Mounting a REST route for the queue or failure inspection | #9/#30 (the frozen contract defines no notification route) |
| Group/resource scope resolution for notification reads | not planned for v1; reads stay instance-scoped |
| Long-term retention and pruning of delivered notifications | #28 |
| Hash-chained audit storage | #33 (this Issue keeps an append-only delivery ledger instead) |
| Emitting anomaly events | Delivered by #32 as `metric.anomaly.detected` / `metric.anomaly.recovered`; other threshold events stay with their producers |
| Emitting threshold events | #11/#32 (they emit declared contract event types) |
| Emitting configuration-drift events | #22 (see [CONFIGURATION-DRIFT.md](CONFIGURATION-DRIFT.md)) |
| Emitting Watchtower observation events | #23 (see [WATCHTOWER.md](WATCHTOWER.md)) |

No existing wire type, enum or OpenAPI document is changed. The pipeline consumes the event types
the frozen contract already declares.

## Pipeline

```
Agent report ──> Telemetry ingestion ──> events table        (always acknowledged first)
                                                │
                            notification sweep  │  (separate pass, never in the ingest tx)
                                                v
                         observe → route → aggregate → render → queue
                                                                   │
                                              bounded delivery pass │
                                                                   v
                                                            Gotify adapter
```

The sweep is a separate bounded pass (`Service.Process`) over committed events:

1. Scan unobserved, node-scoped events received within `EventLookback`.
2. Mark every scanned event observed (a marker keyed by `event_id`) and apply its routing
   decision in one transaction. An event excluded by the route table or the severity floor is
   still marked, so it is not rescanned forever.
3. Expire pending messages older than `PendingTTL`.
4. Deliver due messages, up to `MaxDeliveriesPerRun`.
5. Prune observation markers older than `SeenRetention`.

Because ingestion never calls the notifier, a Gotify outage cannot delay, fail or roll back an
Agent report. The reverse is also true: a report is acknowledged only after the event commit, and
the notification queue is populated from that committed row, never from in-memory state.

## Routing

Only declared contract event types are routed. `metric.anomaly.detected` carries threshold
crossings (including disk thresholds); `config.drift_detected` carries collection/config failures.
No competing wire event type is invented.

| Event type | Episode | Kind | Severity floor |
|---|---|---|---|
| `node.enrolled` | itself | alert | info |
| `node.disabled`, `node.retired` | itself | alert | warning |
| `node.unreachable` | itself | alert | error |
| `node.recovered` | `node.unreachable` | recovery | — |
| `agent.revoked`, `agent.suspended`, `agent.rotation_due` | itself | alert | warning |
| `metric.anomaly.detected` | itself | alert | warning |
| `metric.anomaly.recovered` | `metric.anomaly.detected` | recovery | — |
| `config.drift_detected` | itself | alert | warning |
| `config.drift_cleared` | `config.drift_detected` | recovery | — |
| `watchtower.update_failed` | itself | alert | error |
| `watchtower.update_recovered` | `watchtower.update_failed` | recovery | — |
| `watchtower.inactive` | itself | alert | warning |
| `watchtower.activity_resumed` | `watchtower.inactive` | recovery | — |
| `watchtower.instance_exited` | itself | alert | error |
| `watchtower.instance_recovered` | `watchtower.instance_exited` | recovery | — |
| `task.failed`, `task.unknown` | itself | alert | error |
| `approval.expired`, `approval.rejected` | itself | alert | warning |
| `export.failed`, `backup.failed` | itself | alert | error |

A recovery is never filtered by severity: it only sends anything when an episode is active, and
the episode is the authority on whether the operator already knows about the problem. Every route
must have a label in every shipped locale; a startup validation fails otherwise.

## Deduplication and recovery

The episode key is `node + alert type + resource`, with a unit separator between the parts so an
identifier containing the visible delimiter cannot collide with another episode. The resource id
is included in the key and stored on the queue row; it is deliberately **not** interpolated into
the push text (see Redaction).

- The first alert for a key opens an `active` episode and queues one notification.
- A repeat while the episode is active increments `occurrence_count` and updates the highest
  observed severity. It does not queue or send another message while the episode already has a
  pending or delivered one; if every earlier message failed or expired, the repeat re-queues one
  alert instead of aggregating into a delivery nobody received.
- A recovery event closes an `active` episode and queues exactly one recovery notification.
- A recovery with no active episode is ignored: it must not announce a recovery for a problem the
  operator never saw.
- The next alert for a recovered key opens a new episode and queues a new alert.

An evicted (`queue_full`) or expired alert does not close its episode. Repeats therefore stay
aggregated instead of becoming a burst of new messages; the recovery notice is still queued.

## Bounded delivery

Retry defaults:

| Setting | Default |
|---|---|
| `MaxAttempts` | 5 (the first delivery is attempt 1) |
| `BaseDelay` | 30 seconds |
| `MaxDelay` | 30 minutes |
| Delay after attempt n | `min(BaseDelay × 2^(n−1), MaxDelay)` |

A transient failure schedules the next attempt; exhausting the budget marks the row `failed` with
`terminal_reason = retry_exhausted`. A permanent failure (rejected credential, malformed request)
marks it `failed` with `terminal_reason = permanent` immediately. An adapter that cannot classify
its own result is treated as a permanent failure: an unknown outcome is never retried blindly.

Queue bounds:

| Setting | Default |
|---|---|
| `MaxPending` | 1 000 |
| `PendingTTL` | 24 hours |
| `MaxIntakePerRun` | 200 events |
| `MaxDeliveriesPerRun` | 50 |
| `EventLookback` | 24 hours |
| `SeenRetention` | 7 days (must cover the lookback) |

When the pending queue is full, the oldest pending row is marked `expired` with
`terminal_reason = queue_full` before the new row is inserted. When a pending row outlives its TTL,
the sweep marks it `expired` with `terminal_reason = ttl_expired`. Nothing is deleted, so both
outcomes remain queryable as drops, not silent losses.

## Gotify adapter

The adapter posts to `<base>/message` with:

- `X-Gotify-Key: <app token>` read from a Secret **file** on every send, so a rotated mount is
  picked up without a restart. The token is never stored in configuration or a log line.
- `Content-Type: application/json` and `{title, message, priority}`; priority is 2/4/6/9 for
  info/warning/error/critical.
- A bounded timeout (default 10 s), a bounded response drain and a client that refuses redirects
  by default so the key header cannot be forwarded to another host.
- Plain HTTP only through the explicit `AllowInsecureHTTP` test override. A base URL with
  credentials, a query or a fragment is rejected at construction.

Status classification:

| Response | Outcome |
|---|---|
| 2xx | delivered |
| 409 | duplicate — the notifier already holds the message, so it is a safe success |
| 408, 425, 429, 5xx | retryable, one bounded attempt |
| every other status (401/403/404/400/3xx, …) | permanent |
| transport error | retryable |
| token file unreadable | retryable (`credentials_unavailable`) so a briefly unmounted Secret can recover within the budget |

The harness mock (`internal/harness/mock`, Issue #53) accepts the documented `X-Gotify-Key`, the
Authorization bearer form and the query parameter. Issue #15 uses the header, so the token never
appears in a URL. A replayed message answered with 409 is recorded as a duplicate success.

## Localization

Issue #57 owns the locale contract: supported tags, resolution priority and the `en-US` fallback.
This package owns the notification wording, like the CLI owns its terminal wording.

- Catalog keys are stable and explicit; every routed event, severity and template key exists in
  every shipped locale. `New` validates the catalogs before accepting work.
- The notification locale is instance configuration. Empty or `auto` resolves to the fallback,
  because a push has no request to negotiate from. An unsupported explicit locale is a startup
  error, not a silent replacement.
- Timestamps stay ISO-8601 UTC in every locale: they are machine-neutral and there is no
  per-recipient time-zone preference for a push. Labels and punctuation are localized.
- Unknown placeholders stay visible (matching the shared i18n renderer) instead of producing an
  empty push.

## Redaction

A notification is built only from:

- a reviewed event label and severity label from the catalogs;
- the node id, which is a server-side identifier, sanitized to one line and bounded;
- the occurrence instant in UTC.

Event payloads, hostnames, task descriptions, command output, log lines, response bodies and
Agent-supplied resource identifiers are never interpolated. Episodes still aggregate by resource
so the queue row shows which resource an operator should look at.

Adapter errors are token-redacted before they leave the adapter, and the service collapses any
error to one bounded line before storing it. The queue stores the rendered text at enqueue time, so
a retry after the source event has been pruned sends exactly what was reviewed.

## Query and authorization

`NotificationService` exposes `Status`, `ListNotifications` and `DeliveryAttempts` for an
authorized operator. The rule is deny-by-default: a human caller with `notifications.read` and an
instance scope may read the queue; an Agent principal, a node-scoped caller or an empty actor is
refused. The queue is instance-level in v1; it is not widened by a node-group or resource grant.

The frozen OpenAPI defines no notification route, so no HTTP adapter is mounted. #9/#30 mount the
route and authenticate it against this service; they do not reimplement the rules.

The attempt ledger is append-only in the database: triggers reject `UPDATE` and a `DELETE` unless
an explainable retention segment already names the notification. A failure an operator is asked to
investigate cannot be edited by the code that produced it. The hash-chained audit record is #33's
interface; this ledger is the evidence #33 can consume.

Issue #28 adds `notification_retention_segments` (migration 0022). A maintenance sweep that removes
a **terminal** delivery writes one segment naming the notification and its last attempt, then
deletes the attempts and the queue row in the same transaction. Pending deliveries are never
selected: a message still being retried cannot disappear under a retention rule. The segment is
the explanation of the deletion, not a second copy of the message.

## Evidence

The `notifications` job in `.github/workflows/ci.yml` runs with the race detector and repeats the
delivery-state tests five times:

| Acceptance item | Named test |
|---|---|
| Deduplication and aggregation | `TestNotificationPipelineAggregatesDuplicatesByNodeTypeAndResource`, `TestNotificationIntakeIsExactlyOncePerEvent`, `TestNotificationRepeatRequeuesAfterTerminalFailure` |
| Recovery notifications | `TestNotificationRecoveryClosesTheEpisodeAndNotifiesOnce` |
| Bounded retry, safe duplicate delivery | `TestNotificationRetryIsBoundedAndObservable`, `TestGotifyMockTreatsDuplicateDeliveryAsSafe` |
| Expiry and bounded queue | `TestNotificationExpiryAndQueueBoundAreObservable` |
| Redaction and localized text | `TestNotificationTextIsLocalizedAndRedacted` |
| Gotify failure and permanent classification | `TestGotifyAdapterClassifiesTransientAndPermanentFailures`, `TestGotifyAdapterNeverLeaksTheAppToken` |
| Gotify failure does not block ingestion | `TestGotifyOutageDoesNotBlockTelemetryIngestion` |
| Failure state queryable and auditable | `TestNotificationFailuresAreQueryableAndAudited`, `TestNotificationQueriesRequireInstanceScope` |
| Durability across restart | `TestNotificationDeliverySurvivesRestart` |
| Additive migration | `TestNotificationMigrationIsAdditiveAndContiguous` |

## Operational limits

- An event whose commit was received more than `EventLookback` ago is not notified. The default
  24 hours is deliberately listed as a limit, not hidden: notification delivery is near-real-time,
  not a replay of the whole history.
- One Control Plane instance is supported in this release. If two delivery passes overlap, the
  queue row advances once and the ledger records one attempt; the sender may still have been
  called twice (at-least-once), and a notifier that rejects the identical message with 409 is
  treated as a duplicate success. A storage failure after the notifier accepted a message can
  likewise cause a duplicate on the next pass; the 409 path makes that safe against a
  deduplicating notifier, and they are never duplicated silently in the ledger.
- Notification delivery retention is #28's work and is configured by
  `--retention-notification-deliveries`; observation markers keep their own
  `--retention-notification-observations` window because the pipeline needs them longer than the
  event lookback. The attempt ledger is removed only after an explainable retention segment is
  written, so the foreign key and trigger cannot be bypassed by a bare cascade.
- See [MAINTENANCE.md](MAINTENANCE.md) for the batching, status document and backup scheduler.
- A real Gotify server, a real secret and a manual push are never required for a check. The
  adapter tests use `httptest` and the shared harness mock on loopback.
