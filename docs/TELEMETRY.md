# Telemetry (Issues #10, #32 and #84)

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
- `internal/agent/telemetry` (Issue #32) — the adaptive sampling tier state machine, severe
  upload backoff, normal-window aggregation, the rolling median + MAD detector, the
  administrator reset token and policy-derived expiry/joint judgment.
- `internal/agent/telemetry` (Issue #84) — dimensional Counter/State aggregation keyed by
  `(series_key, labels)`, the bounded open-window cardinality cap, and optional labels on
  `MetricBatchItem`.
- `internal/controlplane/telemetry` (Issue #32) — the baseline-reset entry and the
  aggregate ingestion store. Per-category retention moved to
  `internal/controlplane/maintenance` in Issue #28; the liveness sweeper no longer deletes data.
- `internal/controlplane/telemetry` and `metric_aggregates` (Issue #84) — aggregate label
  validation with stable `invalid_params` codes, migration 0036's label column/index and the
  authorized `(node, series_key, labels, window_end)` read path.
- `internal/controlplane/telemetry` — application-service ingestion for heartbeats, metric
  batches, events, aggregates and inventory, plus the missing-heartbeat sweep and the
  `Sweeper` that runs it on a fixed cadence.
- `internal/agent/telemetry/packages.go` — Issue #24's read-only package-update event, inventory
  resources and aggregate metrics (see [PACKAGE-UPDATES.md](PACKAGE-UPDATES.md)).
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
| Effective collection-policy sync and category opt-in | Delivered by #11; see [COLLECTION-POLICY.md](COLLECTION-POLICY.md) |
| Cross-metric analytical queries beyond the node metrics read endpoint | #3 contract follow-up (policy-driven joint judgment, the server aggregate store and the #216 server/API node metrics query are delivered; the CLI part of #216 remains open pending the human CLI credential contract in ADR-0012) |
| Notification delivery for critical events | #15 — see `docs/NOTIFICATIONS.md` |
| Task polling and task results | #20 |
| systemd Service and Timer inventory | Delivered by #18; see [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md) |
| Package update detection and upgrade planning | Delivered by #24; see [PACKAGE-UPDATES.md](PACKAGE-UPDATES.md) |

## Defaults

The cadences come from the accepted `AgentConfigSnapshot` and the effective collection
policy. The fallbacks below apply only before the first revision is accepted; they match the
project baseline and the contract.

| Item | Default | Where it lives |
|---|---|---|
| Heartbeat | 5 minutes | `config.DefaultHeartbeatInterval` |
| Normal sampling | 60 seconds | `config.DefaultCollectionInterval` |
| Ordinary-anomaly sampling | 15 seconds | `config.DefaultAnomalySamplingInterval` |
| Severe-anomaly sampling | 5 seconds | `config.DefaultSevereSamplingInterval` |
| Normal batch upload | 15 minutes | `config.DefaultUploadInterval` |
| Ordinary-anomaly upload | 5 minutes | `config.DefaultAnomalyUploadInterval` |
| Severe-anomaly initial upload | 1 minute | `config.DefaultSevereUploadInterval` |
| Full inventory | 24 hours | `config.DefaultInventoryInterval` |
| systemd inventory | 15 minutes | `config.DefaultSystemdInterval` (see [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md)) |
| configuration fingerprint | 5 minutes | `config.DefaultDriftInterval` (see [CONFIGURATION-DRIFT.md](CONFIGURATION-DRIFT.md)) |
| Package update detection | 6 hours | `config.DefaultPackagesInterval` (see [PACKAGE-UPDATES.md](PACKAGE-UPDATES.md)) |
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

## Adaptive sampling and upload

The Agent owns one explicit three-state machine. The accepted revision supplies the cadence of
each tier; the Agent supplies the tier, because it is the only component that sees the samples
while they are still local.

```
normal --warning confirmed--> anomaly --critical--> severe_anomaly
  ^                            |                       |
  +--------- recovery ---------+<------- recovery ----+
```

- Sampling follows the tier: **normal 60s, ordinary anomaly 15s, severe anomaly 5s**.
- Uploading starts at the policy's normal cadence. An ordinary anomaly uses the anomaly cadence
  (5m by default). A severe anomaly starts at the severe initial cadence (1m) and each upload
  cycle backs the counter off: **1m -> 5m -> 15m**, then stays at 15m while the incident
  persists. A repeating critical sample from a series already counted as severe does **not**
  reset the counter; a different series becoming severe, or a series that recovered and became
  severe again, **does** re-arm the 1m cadence.
- Critical events bypass the metric cadence. `upload.critical_events_immediate = false` is the
  server's explicit opt-out; the default and the project baseline keep it true.
- Every transition writes one info record, `adaptive telemetry cadence changed`, with
  `sampling_tier`, `upload_tier`, `sampling_interval`, `upload_interval`, `backoff_step`,
  `reason` and `changed_at`. The stable reason codes are `normal`, `anomaly_confirmed`,
  `severe_anomaly_detected`, `new_severe_anomaly`, `recovered` and `severe_backoff`.
- The runtime asks the Manager for the next cadence before each wait. When the tier or backoff
  changes, the Manager wakes the scheduler, so the first severe upload cannot sit behind a
  15-minute normal timer.

## Anomaly detection

Detection is local, rolling and dimensioned by series plus labels:

- **Median + MAD.** A sample's robust score is
  `0.6745 * |value - median| / MAD`. The warning and critical thresholds are the accepted
  policy's `mad_multiplier_warning` and `mad_multiplier_critical`. A counter is compared by its
  per-sample increment, not its ever-growing absolute value; a detected reset contributes the
  post-reset value.
- **Cold start.** Fewer than 30 observations means the detector learns and never judges. A
  fresh enrollment therefore does not produce an anomaly alert from its first sample.
- **Confirmation and recovery.** An ordinary anomaly needs `consecutive_confirmation_samples`
  warning samples. A severe anomaly is a single critical sample. Recovery uses the independent
  `recovery_threshold_ratio` times the warning multiplier and the same confirmation count; a
  value that merely stops worsening is not recovered.
- **Joint judgment.** The number of independent warning series that escalate the host is
  policy-driven, not a local constant: it is `max(2, consecutive_confirmation_samples)` from
  the accepted `AnomalyPolicy`. The policy's `categories` list defines which metric families
  participate, because only enabled categories produce samples at all. A host with four
  enabled categories and a confirmation count of 4 needs four warning series in one cycle;
  the default confirmation count of 3 needs three.
- **Learning pause.** A confirmed anomaly pauses learning for that series, and the samples that
  triggered it are not folded into the baseline. Learning resumes on recovery. Baseline expiry
  is policy-derived: the accepted `window_samples` multiplied by the normal sampling interval
  (for example 1440 × 60s = 24h). Changing either value through the #11 configuration sync
  changes the freshness bound on the next collection; a local seven-day fallback applies
  before the first revision. The rolling window also learns gradual drift.
- **Administrator reset.** `POST /api/v1/nodes/{nodeId}/telemetry/baselines/reset` uses the
  existing `nodes.write` permission and node scope. It records an opaque token; the Agent
  configuration response carries it in `X-FleetOps-Baseline-Reset` on both `200` and `304`, and
  the Agent clears its detector when the token changes. The reset log records only a
  truncated SHA-256 fingerprint, never the token value; `Manager.ResetBaselines` remains the
  local half for a host administrator. The end-to-end path is covered by
  `TestBaselineResetRequestIsScopedAndDelivered`, `TestSyncerStoresBaselineResetTokenOn304`,
  `TestFetchConfigCapturesBaselineResetOnConditionalResponse` and
  `TestBaselineResetTokenClearsAndRelearns`.
- **Control Plane aggregate view.** The Control Plane stores per-dimension rollups in
  `metric_aggregates`; migration `adaptive/0036` adds the `labels` JSON column to the primary
  key and the `(node_id, series_key, labels, window_end)` read index. `Service.ListMetricAggregates`
  is the authorized human read path keyed by `(node, series_key, labels, window_end)` with
  `nodes.metrics.read` and node scope; the public human REST operation
  `GET /api/v1/nodes/{nodeId}/metrics` (Issue #216) calls `ListNodeMetrics` with opaque
  server-side cursor handles. Within a node the internal read orders by series, canonical
  labels, window end, batch ID and window start. The last key separates windows
  ending together in one batch. Each page applies the current node grant. The
  opaque cursor now encodes all five values as a JSON array. A caller holding
  a legacy four-field cursor receives `ErrEmptyPage` and must restart pagination.
  No stored metric rows change. The read and migration tests include
  `TestMetricAggregateWindowPagination`,
  `TestMetricAggregatesWithLabelsPersistAndReadByDimension`,
  `TestMetricAggregatesReadBackByDimension` and
  `TestMetricAggregatesMigrationPreservesUnlabelledRows`. Cross-metric alerting beyond the
  policy-driven joint judgment requires a contract route and is tracked as a follow-up.
- **State metrics are not scored.** A state transition is expected behaviour, not a numeric
  outlier; the state value and transition count are preserved by aggregation instead.

Each confirmed transition also writes a durable `metric.anomaly.detected` or
`metric.anomaly.recovered` event with fields `series_key`, `level`, `score`, `threshold` and
`sampling_tier`. A critical anomaly therefore uses the normal immediate critical-event path.

## Aggregation

Normal windows are aggregated locally; anomaly and severe windows upload their raw samples so
the incident evidence is not summarized away.

| Metric kind | Rollup |
|---|---|
| Gauge | `min`, `max`, `avg`, `last` |
| Counter | `delta` and `rate_per_second`, with a reset contributing the post-reset value |
| State | `state_value` (last state) and `transitions` |

An aggregate batch is a normal-tier `MetricBatch` carrying the rollups in `aggregates`. It also
carries one representative raw sample per aggregated dimension as `samples`, because the frozen
schema requires at least one sample; that sample is the last observation of the window.

The aggregation key is `(series_key, labels)`, and `MetricBatchItem` now carries the optional
`labels` map additively. Counter and State rollups are bucketed per dimension: two network
interfaces (`interface=eth0` / `interface=eth1`), two mount-labelled counters or two systemd
units (`unit=nginx.service` / `unit=certbot.timer`) each get an independent rollup with
identical label sets merged and different sets separated. Gauge and Histogram behaviour is
unchanged: a label-free Gauge aggregates as before, while a labelled Gauge (the disk capacity
metrics) stays a raw sample. Label-free Counter and State series retain the pre-#84 rollup.

The open-window bound (`MaxAggregateSeries`, default 2000) applies to dimension combinations.
When a new `(series_key, labels)` arrives at the bound, the oldest window is dropped and the
event is logged with its `series_key`, labels and `window_start`
(`TestAggregateCardinalityBoundDropsOldestDimension`). The server additionally bounds each
rollup at 32 labels with keys and values at most 128 characters and each batch at 2000
aggregates. Over-limit reports are rejected with `422 validation_failed` and a stable
`invalid_params` entry (`name: aggregates[<n>].labels` or `aggregates`, `code: out_of_range`;
an empty or control-byte label key uses `invalid_format`), so a client can branch on the
machine code instead of parsing English detail.

The Control Plane stores each rollup in `metric_aggregates` inside the same transaction as its
batch. Migration `adaptive/0036` rebuilds the table with `labels` as canonical JSON defaulting
to `{}` in the primary key `(batch_id, series_key, labels, window_start, window_end)`, copies
every pre-#84 row with `{}` and recreates the indexes plus
`metric_aggregates_dimension_idx (node_id, series_key, labels, window_end)` and refreshes
planner statistics with `ANALYZE metric_aggregates`. Sample and aggregate inserts are chunked
multi-row statements inside the same batch transaction, and empty labels serialize directly to
`{}` without a per-row JSON encoder. A replayed batch is recognised by `batch_id` before any
aggregate row is written, so a retry cannot double-count. `ListMetricAggregates` filters on the node, series key, exact label map (a nil
map means any labels; a non-nil map, including `{}`, matches that exact set) and optionally
an exact `WindowEnd` or a pair of `WindowEndFrom` and `WindowEndTo` instants. The range
includes both endpoints and compares the UTC end of each stored window, even if it
started before the range. It never splits or recomputes a rollup. A range spans at most
24 hours and has a five-second application deadline per page. Pages contain at most
200 rows. Repeat the same filter and order with each cursor. Scope is checked again
on every page. The public human REST route is `GET /api/v1/nodes/{nodeId}/metrics` (below);
it wraps this internal read with ephemeral public cursor handles and rechecks current node
or group membership before each page.

## Per-category retention

Retention is owned by Issue #28's maintenance scheduler, not by the liveness sweep. The
telemetry service records samples, aggregates, heartbeat-ledger rows and events; it does not decide
how long they live. The categories and flags are listed in [MAINTENANCE.md](MAINTENANCE.md).

The liveness sweeper only evaluates connectivity. Retention uses bounded batches, a separate
cutoff per category and a passive WAL checkpoint after the run, so a catch-up sweep cannot hold the
writer for the whole history. `TestRetentionCategoriesExpireIndependently` in
`internal/controlplane/maintenance` proves that one category expiring does not remove another
category's newer rows.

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

HTTP 425 (Too Early) follows the same bounded backoff as 408 and 429. The Agent
keeps the original batch ID until acknowledgement. Upgrading does not resubmit
records already marked rejected by an earlier version. A retryable progress
error stops dispatch at the checkpoint. The previous lease cannot authorize
the next task change. Telemetry batch retries remain independent.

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
  in-memory buffer (sample count, bytes and open aggregation windows) until the upload loop
  moves them into the durable outbox as complete batches. When the buffer is full, the oldest
  raw samples go first, then the oldest aggregation window, and the drop is logged.
- Anomaly and severe raw batches use the outbox's `PriorityAnomalyRaw` class, so they survive
  ordinary normal-window batches when the buffer is full. Critical events use the highest class
  shared with task results, so a metric flood cannot displace them. Recovery backfills in
  priority order: critical event, task result, anomaly raw, ordinary metric batch.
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
| Adaptive sampling cadences and severe-anomaly backoff | `TestAdaptiveSamplingTiersUsePolicyCadence`, `TestUploadBackoffRaisesAndRecovers`, `TestSevereAnomalyRearmsUploadBackoff` |
| Median/MAD cold start, confirmation, recovery and learning pause | `TestMADDetectorColdStartAndConfirmation`, `TestMADDetectorRecoveryThresholdAndLearningPause`, `TestMADDetectorExpiresAndRelearns`, `TestMultiMetricJointWarningEscalates` |
| Gauge, counter and state aggregation mechanics and dimensional keying | `TestAggregateGaugeCounterAndStateWindows`, `TestIngestionAggregatesNormalAndUploadsAnomalyRaw`, `TestAggregateLabelledCounterAndStateByDimension` |
| Bounded dimension cardinality drops the oldest window and logs it | `TestAggregateCardinalityBoundDropsOldestDimension` |
| Aggregate persistence, deduplication and label read-back | `TestMetricAggregatesPersistAndDeduplicate`, `TestMetricBatchValidatesAggregates`, `TestMetricBatchValidatesAggregateLabels`, `TestMetricAggregatesWithLabelsPersistAndReadByDimension`, `TestMetricAggregatesReadBackByDimension` |
| Migration 0036 preserves pre-label rows and old data remains readable | `TestMetricAggregatesMigrationPreservesUnlabelledRows` |
| Aggregate labels cross HTTP and over-limit bounds return a stable invalid_params code | `TestAgentMetricBatchCarriesAggregateLabels`, `TestAgentMetricBatchLabelBoundsReturnStableInvalidParam` |
| Bounded offline priority and critical-event survival | `TestOutboxPreservesAnomalyRawOverNormalMetrics`, `TestOutboxCriticalEventSurvivesMetricFlood` |
| High-frequency writes stay within the transaction budget | `TestHighFrequencyMetricWritesStayWithinLatencyTarget` |
| Administrator baseline reset entry and delivery | `TestBaselineResetRequestIsScopedAndDelivered`, `TestSyncerStoresBaselineResetTokenOn304`, `TestFetchConfigCapturesBaselineResetOnConditionalResponse`, `TestBaselineResetTokenClearsAndRelearns` |
| Policy-derived expiry and joint threshold | `TestBaselineExpiryIsDerivedFromPolicy`, `TestJointWarningThresholdIsPolicyDriven` |
| Per-category Control Plane retention | `TestRetentionCategoriesExpireIndependently` |
| The liveness sweep has an owned, stoppable lifecycle | `TestSweeperRunsOnStartAndStopsCleanly`, `TestSweeperRejectsASecondStart`, `TestSweeperKeepsRunningAfterAFailedSweep` |
| Human node metrics query pagination, cursor binding, bounds and scope recheck | `TestListNodeMetricsPagesAndBindsCursor`, `TestListNodeMetricsWindowDefaultsAndBounds`, `TestListNodeMetricsRestartInvalidatesPublicCursor`, `TestListNodeMetricsGroupScopeAndEmptyVisibility`, `TestMetricCursorStoreIsBoundedAndExpires`, `TestNodeMetricsRouteParsesQueryAndMapsResponse`, `TestNodeMetricsRouteRejectsInvalidQueryWithoutServiceCall`, `TestNodeMetricsRouteMapsServiceErrorsAndEmptyPage`, `TestNodeMetricsRouteMapsEveryRollupShapeAndLabelPresence`, `TestNodeMetricsRouteRedactsSensitiveQueryValues` |

## Node metrics query (#216)

`GET /api/v1/nodes/{nodeId}/metrics` is the human REST read path for stored rollups. It accepts
only the browser session cookie (Agent, MCP and mixed credentials are refused), requires
`nodes.metrics.read` and current node scope on every page, and returns
`{items: [MetricBatchItem], page_info: PageInfo}`. `from`/`to` are UTC Timestamp values matched
as a closed interval on `window_end`, at most 24 hours wide; both omitted use the latest hour,
and one explicit endpoint fills the other by one hour. `series` is an exact match, `labels` is
one URL-encoded JSON object of string values (`{}` matches only unlabelled rows, omitted matches
every dimension), and duplicate query parameters, duplicate label keys, non-string label values
and unknown parameters are rejected with `422 validation_failed`. `limit` is 1–200 (default 50)
and `order` is `asc`/`desc` (default `desc`).

The public cursor is an opaque ephemeral handle (`mc_…`) stored in a bounded in-memory table
(1024 entries, 5-minute TTL) bound to the caller, node, series, exact labels, order and the first
resolved interval. Unknown, expired, tampered, cross-query, cross-user and post-restart handles
return `422 validation_failed` with `recovery: refresh_cursor`; the internal keyset cursor that
contains labels and batch IDs is never returned or logged. A permission or scope revocation is
rechecked on every continuation and fails with `403 permission_denied`. Issue #216 keeps the
CLI part open: ADR-0012 (#142) leaves human CLI credentials unavailable pending a separate
issuance/MFA/storage contract, so `fleetopsctl node metrics` reports `unauthenticated` without
issuing a request and does not yet expose server pagination (`docs/CLI.md` records the gap).
