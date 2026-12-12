# Telemetry (Issue #10)

This page records what the telemetry path guarantees, the defaults it applies, and which
parts another Issue owns. The normative sources remain Issue #1, the frozen contract in
`api/openapi` and `docs/CONTRACTS.md`; this page explains how the implementation satisfies
them.

## Scope

Delivered:

- `internal/agent/collector` — a procfs/sysfs collector for CPU, memory, load, disk
  capacity and inodes, network counters, uptime, OS, kernel, architecture and
  virtualisation.
- `internal/agent/telemetry` — metric batching, the durable outbox integration, the
  at-least-once delivery loop, immediate critical events and the Agent HTTP client for the
  frozen routes.
- `internal/controlplane/telemetry` — application-service ingestion for heartbeats, metric
  batches, events and inventory, plus the missing-heartbeat sweep.
- `internal/persistence/sqlitestore/telemetry.go` and migration `0003` — the Control Plane
  repository and its liveness tables.
- `HeartbeatService` in `internal/app` — the application surface adapters call.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| Agent authentication and signed requests used by the client | #9, #30 |
| Mounting the frozen HTTP routes and their authentication adapter | #9 (the transport client and the application service are tested here) |
| Effective collection-policy sync and category opt-in | Delivered by #11; see [COLLECTION-POLICY.md](COLLECTION-POLICY.md) |
| Adaptive sampling tiers, aggregation and Median/MAD detection | #32 |
| Long-term retention and pruning of metric history | #28 |
| Notification delivery for critical events | #15 |
| Task polling and task results | #20 |

## Defaults

The cadences come from the accepted `AgentConfigSnapshot` and the effective collection
policy. The fallbacks below apply only before the first revision is accepted; they match the
project baseline and the contract.

| Item | Default | Where it lives |
|---|---|---|
| Heartbeat | 5 minutes | `config.DefaultHeartbeatInterval` |
| Normal sampling | 60 seconds | `config.DefaultCollectionInterval` |
| Normal batch upload | 15 minutes | `config.DefaultUploadInterval` |
| Full inventory | 24 hours | `config.DefaultInventoryInterval` |
| Event flush | 30 seconds | `config.DefaultEventInterval` |
| Jitter | ±10% | `config.DefaultJitter` |
| Offline buffer retention | 7 days | `config.DefaultOfflineBufferRetention` |
| Unstable after | 15 minutes | `domain.DefaultUnstableAfter` |
| Offline after | 30 minutes | `domain.DefaultOfflineAfter` |
| Samples per metric batch | 5 000 | contract `MetricBatch.samples.maxItems` |
| Client payload bound | 1 MiB, checked before the wire | `telemetry.DefaultMaxPayloadBytes` |
| Events per report | 500 | contract `EventReport.events.maxItems` |
| Resources per inventory | 5 000 | contract `InventoryReport.resources.maxItems` |

The Control Plane returns `next_heartbeat_after_seconds` in every acknowledgement. The Agent
applies it to the accepted revision through an in-memory hint (clamped to the contract's
15–3600 second range) and wakes the scheduler; a newly accepted configuration revision
clears the hint. The hint is not persisted: it is a scheduling instruction, not a policy
revision.

## Idempotency

Delivery is at-least-once, so every write path is keyed:

| Report | Deduplication key | Duplicate behaviour |
|---|---|---|
| Heartbeat | `(agent_id, sent_at)` in `agent_heartbeats` | acknowledged; no second liveness update, transition or event |
| Metric batch | `batch_id` in `metric_batches` | the stored sample count is acknowledged; no new rows |
| Metric sample | `(agent_id, sample_id)` primary key | ignored and counted in `rejected_samples` |
| Event | `event_id` globally | ignored; every id in the report is acknowledged |
| Inventory | `batch_id` in `inventory_snapshots` | acknowledged as a duplicate; current inventory is not rewritten |

A metric or event batch is one transaction. An acknowledgement is returned only after the
commit, which is what makes it the Agent's licence to delete its local copy. The Agent never
deletes a row on submission: `Outbox.DeleteAcknowledged` records the acknowledgement and
removes the row in one transaction.

An inventory snapshot is stored as history even when it arrives after a newer one. Current
resource values are protected by a per-resource observation-time comparison, so a late
snapshot cannot overwrite a newer observation. A partial (`incomplete = true`) snapshot never
deletes previously known resources; nothing in this Issue deletes resources, because removal
is a Resource Graph decision (#40/#41).

## Liveness

The contract's `NodeStatus` lifecycle is not driven by telemetry. A missed heartbeat is
evidence, and the node/identity work owns the state machine. Telemetry stores its own
classification in `node_connectivity`:

```
online --15m of silence--> unstable --30m of silence--> offline
   ^                                                        |
   +----------------------- heartbeat -----------------------+
```

- The silence is measured from the Control Plane's receive instant, never the Agent's
  `sent_at`. A skewed Agent clock cannot postpone its own offline classification; the
  reported instant is preserved separately in `agent_heartbeats`.
- The thresholds are configurable through `domain.ConnectivityPolicy` and validated so
  `offline` is strictly longer than `unstable`.
- Entering `offline` records one `node.unreachable` event. Returning from `offline` records
  one `node.recovered` event; entering or leaving `unstable` does not, because there is no
  contract event type for an intermediate warning state.
- The transition is a compare-and-set on the stored state, and the event is written in the
  same transaction. Two overlapping sweeps therefore produce at most one event per real
  transition, and a repeated sweep is a no-op.
- A node whose Agent has never reported is skipped: there is no baseline to classify.

## Authorization

- Ingestion requires an Agent principal whose id equals the report's `agent_id`, an active
  identity, and a report `node_id` equal to the stored binding. A mismatch is
  `ErrForbidden`; the error deliberately does not reveal whether the identity exists.
- Event reads require a human principal and are deny-by-default: an `instance` scope sees
  all events, node scopes see their nodes, and every other scope — including no scope — is
  refused until #31 resolves group and resource scopes. A node-filtered request outside the
  caller's scope is refused rather than silently returning an empty page.
- The Agent HTTP client requires a signer at construction. There is no unauthenticated mode
  and no setting that disables TLS verification; plain HTTP is only available through the
  explicit test-only `AllowInsecureHTTP` override.

## Offline behaviour

The seven-day window is enforced by the Agent outbox that #5 built, not by a second buffer:

- Events and task results are enqueued durably when they are produced, so a restart or a
  partition cannot lose them. A critical event attempts immediate delivery after the durable
  enqueue; a failed attempt leaves it buffered.
- Ordinary metric samples are the class the policy allows discarding. They live in a bounded
  in-memory buffer (sample count and bytes) until the upload loop moves them into the durable
  outbox as complete batches. When the buffer is full, the oldest samples are dropped and the
  drop is logged.
- Outbox rows are evicted only when older than `offline_buffer_retention` (default seven
  days) or when the bounded buffer must make room. Eviction never touches a task result
  before less important classes.

## Contract note

`HeartbeatService` was added to `internal/app` because the frozen OpenAPI defines
`POST /api/v1/agent/heartbeat` and its request/response shapes, but no application-service
method existed for it. It is additive and does not redefine any enum or DTO; the adapter maps
the generated `HeartbeatRequest`/`HeartbeatResponse` to the domain types added here. The
internal connectivity states are intentionally not wire enums.

## Evidence

The `telemetry` job in `.github/workflows/ci.yml` runs, with the race detector:

| Acceptance item | Named test |
|---|---|
| Heartbeat and metrics persist after registration | `TestHeartbeatPersistsAndDeduplicates`, `TestMetricBatchReplayIsAcknowledgedWithoutDoubleCounting` |
| Repeated reports do not create duplicate events or batches | `TestRecordHeartbeatIsIdempotent`, `TestMetricBatchDeduplicatesBatchAndSampleIDs`, `TestEventReportDeduplicatesEventIDs` |
| Offline, recovery, delayed, out-of-order and backfill paths | `TestConnectivitySweepTransitionsOnceAndEmitsRecovery`, `TestInventoryDeduplicatesAndRespectsCollectionOrder`, `TestOfflineBufferRetentionBoundary`, `TestRetryReusesTheSameBatchID` |
| Defaults, jitter and payload limits are automatically verifiable | `TestHeartbeatHintIsAuthoritativeAndClamped`, `TestOversizedPayloadIsDroppedBeforeSending`, `TestProcCollectorSamplesMetrics`, `TestTelemetryHeartbeatUsesTheStoredIdentityAndHint` |
| Network faults are handled without losing data | `TestHTTPClientClassifiesFailures`, `TestCriticalEventIsDeliveredImmediately`, `TestCollectBatchesAndDeletesAfterAcknowledgement` |
