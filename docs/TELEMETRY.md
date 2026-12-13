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
  batches, events and inventory, plus the missing-heartbeat sweep and the `Sweeper` that runs
  it on a fixed cadence.
- `internal/persistence/sqlitestore/telemetry.go` and migration `0003` — the Control Plane
  repository and its liveness tables.
- `HeartbeatService` in `internal/app` — the application surface adapters call.

Both binaries enable what exists. `fleetops-agent` builds the procfs collector, and after
`fleetops-agent enroll` it constructs the signed telemetry and configuration transport from
the local identity and 0600 key file. It signs every request with ML-DSA-65 and starts the
telemetry manager; an Agent that has not enrolled stays local and logs `telemetry disabled`.
`fleetops-controlplane` opens its SQLite store, migrates it, mounts the frozen Agent routes,
constructs the telemetry service and runs `Sweeper` at `--liveness-interval` (default one
minute). When a Gotify endpoint is configured it also runs the notification pass at
`--notification-interval`; `Sweeper` owns exactly one goroutine and the process stops it
before closing the store.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| Hardware-backed keys, attestation and mTLS client certificates | #30 follow-up (rotation, key history, signed operation authorization and hybrid TLS policy are delivered; see [IDENTITY.md](IDENTITY.md)) |
| Metrics read endpoint | #3/#32 (the contract has no node-metrics read route yet) |
| Effective collection-policy sync and category opt-in | Delivered by #11; see [COLLECTION-POLICY.md](COLLECTION-POLICY.md) |
| Adaptive sampling tiers, aggregation and Median/MAD detection | #32 |
| Long-term retention and pruning of metric history | #28 |
| Notification delivery for critical events | #15 — see `docs/NOTIFICATIONS.md` |
| Task polling and task results | #20 |
| systemd Service and Timer inventory | Delivered by #18; see [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md) |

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
| systemd inventory | 15 minutes | `config.DefaultSystemdInterval` (see [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md)) |
| configuration fingerprint | 5 minutes | `config.DefaultDriftInterval` (see [CONFIGURATION-DRIFT.md](CONFIGURATION-DRIFT.md)) |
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

The accepted revision's jitter fraction applies to both loop cadences and telemetry delivery
backoff. Without it, a fleet that lost the Control Plane together would retry together; the
exponential backoff is therefore spread by ±10% by default and capped at the revision's
`MaxJitterFraction` (50%).

Every acknowledgement carries the hint, so the Agent wakes the other loops only when the
effective cadence actually changes. Waking on an unchanged value would reset a long upload
wait before it could elapse; the first-hint transition and a real policy change still wake
the scheduler immediately.

## Idempotency

Delivery is at-least-once, so every write path is keyed:

| Report | Deduplication key | Duplicate behaviour |
|---|---|---|
| Heartbeat | `(agent_id, sent_at)` in `agent_heartbeats` | acknowledged; no second liveness update, transition or event |
| Metric batch | `batch_id` in `metric_batches` | the stored sample count is acknowledged; no new rows |
| Metric sample | `(agent_id, sample_id)` primary key | ignored and counted in `rejected_samples` |
| Event | `event_id` globally | ignored; every id in the report is acknowledged |
| Inventory | `batch_id` in `inventory_snapshots` | acknowledged as a duplicate; current inventory is not rewritten |
| systemd unit resource | stable `(node, unit name)` identity in `resources` | the newer observation replaces the row; a late snapshot cannot overwrite it |

A metric or event batch is one transaction. An acknowledgement is returned only after the
commit, which is what makes it the Agent's licence to delete its local copy. The Agent never
deletes a row on submission: `Outbox.DeleteAcknowledged` records the acknowledgement and
removes the row in one transaction.

A report the Control Plane rejects permanently (a 4xx other than 408/425/429, or a 413) is
**not** acknowledged and **not** deleted. `Outbox.MarkRejected` marks the row rejected: it
leaves the ready queue, stays inside the bounded buffer as evidence, is counted by
`OutboxStats.Rejected` and is removed only by the retention window. Recording it as an
acknowledgement would claim a server confirmation that never happened.

An inventory snapshot is stored as history even when it arrives after a newer one. Current
resource values are protected by a per-source-priority and observation-time comparison, so a
late snapshot cannot overwrite a newer observation and an Agent cannot overwrite an
administrator correction. Missing detection is per collector: only a collector that ran and
reported `available` may tombstone its own resource kinds, and an unconfigured, unavailable or
failed collector keeps the previous graph values. Relationship aging additionally requires the
snapshot not be `incomplete`, because the Agent truncates the whole relationship list at the
contract cap. An offline Agent sends no snapshot and changes nothing. Issue #40 owns that
decision and the tombstone. See [RESOURCE-GRAPH.md](RESOURCE-GRAPH.md).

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
  one `node.recovered` event; leaving `unstable` is not a recovery and records nothing,
  because there is no contract event type for an intermediate warning state. The heartbeat
  path and the sweep share `domain.RecordsRecovery`, so they cannot disagree.
- The transition is a compare-and-set on the stored state **and** the heartbeat instant it
  was computed from, and the event is written in the same transaction. Two overlapping
  sweeps therefore produce at most one event per real transition, a repeated sweep is a
  no-op, and a heartbeat that arrives after the sweep read the evidence wins: the stale
  transition matches zero rows instead of marking a reporting node unstable.
- A node whose Agent has never reported is skipped: there is no baseline to classify.

## Authorization

- Ingestion requires an Agent principal whose id equals the report's `agent_id`, an active
  identity, and a report `node_id` equal to the stored binding. A mismatch is
  `ErrForbidden`; the error deliberately does not reveal whether the identity exists.
- Event reads require `events.read` and a human principal. An `instance` scope sees all events;
  node scopes see their nodes; a node-group scope is expanded to its descendants before the query,
  and a `resource` scope grants no node visibility. No scope is refused. A node-filtered request
  outside a node-only scope is refused rather than silently returning an empty page; a group-scoped
  filter is narrowed by the same SQL predicate before the page boundary.
- Metric batches, event reports and inventory snapshots additionally require the matching Agent
  capability. An Agent whose resolved grant lacks that capability is refused even if the owning
  user holds a broad role.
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

The acknowledgement's `config_revision` describes revision state the Control Plane holds.
The Control Plane passes the policy service as the revision source, so a policy edit changes
the token and the heartbeat response sets `config_changed`. Without a policy service the
service returns `0` instead of echoing the Agent's claimed `config_revision`; echoing it
would turn a client input into a server-held fact.

`PlatformInfo.virtualization` is an additive contract field (optional, unbounded value set).
The Agent fills it from the procfs hypervisor detection: the CPU `hypervisor` flag plus the
DMI product name, for example `kvm`. A host without a hypervisor reports the literal `none`.
The Control Plane stores it in `nodes.platform_virtualization` (migration `0004`) and the node
hydrator returns it as `domain.PlatformInfo.Virtualization`, so inventory, persistence and
the node API expose the same reported value.

## Evidence

The `telemetry` job in `.github/workflows/ci.yml` runs, with the race detector:

| Acceptance item | Named test |
|---|---|
| Heartbeat and metrics persist after registration | `TestHeartbeatPersistsAndDeduplicates`, `TestMetricBatchReplayIsAcknowledgedWithoutDoubleCounting` |
| Repeated reports do not create duplicate events or batches | `TestRecordHeartbeatIsIdempotent`, `TestMetricBatchDeduplicatesBatchAndSampleIDs`, `TestEventReportDeduplicatesEventIDs` |
| Offline, recovery, delayed, out-of-order and backfill paths | `TestConnectivitySweepTransitionsOnceAndEmitsRecovery`, `TestConnectivityTransitionRefusesStaleHeartbeatEvidence`, `TestHeartbeatFromUnstableDoesNotRecordRecovery`, `TestHeartbeatFromUnstableEmitsNoRecovery`, `TestInventoryDeduplicatesAndRespectsCollectionOrder`, `TestOfflineBufferRetentionBoundary`, `TestRetryReusesTheSameBatchID` |
| Defaults, jitter and payload limits are automatically verifiable | `TestHeartbeatHintIsAuthoritativeAndClamped`, `TestOversizedPayloadIsDroppedBeforeSending`, `TestProcCollectorSamplesMetrics`, `TestTelemetryHeartbeatUsesTheStoredIdentityAndHint`, `TestRetryDelayUsesTheRevisionJitter` |
| Virtualization is collected, reported, stored and read back | `TestProcCollectorReadsPlatformIdentity`, `TestProcCollectorReportsNoHypervisorAsNone`, `TestInventoryCarriesTheDetectedVirtualization`, `TestInventoryDeduplicatesAndRespectsCollectionOrder`, `TestInventoryVirtualizationPersistsAndReadsBack` |
| Network faults are handled without losing data | `TestHTTPClientClassifiesFailures`, `TestHTTPClientNetworkFailureKeepsTheBatchAndRetries`, `TestCriticalEventIsDeliveredImmediately`, `TestCollectBatchesAndDeletesAfterAcknowledgement` |
| A permanent rejection retains data instead of faking an acknowledgement | `TestPermanentRejectionIsRetainedWithoutAcknowledging` |
| The liveness sweep has an owned, stoppable lifecycle | `TestSweeperRunsOnStartAndStopsCleanly`, `TestSweeperRejectsASecondStart`, `TestSweeperKeepsRunningAfterAFailedSweep` |
