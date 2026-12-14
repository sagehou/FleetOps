# Watchtower observation (Issue #23)

This page records what FleetOps observes about an existing Watchtower instance, how an update is
correlated with the container's before/after image digest, and which states mean "nothing is
wrong" versus "the observation is unknown". The normative sources remain Issue #1, the frozen
contract in `api/openapi` and [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md); this page explains
the implementation.

## Scope

Watchtower stays responsible for its own image-update workflow. FleetOps observes it and never
takes over that lifecycle:

- no image pull, no container create/recreate/start/stop, no Compose rebuild;
- no Watchtower API call and no change to a Watchtower label, scope or schedule;
- no Docker mutation at all. The observer's Docker port has exactly `Capability` and
  `ListContainers`, and its log port has exactly `Read`. `TestObserverDockerSurfaceCannotMutateAContainer`
  fails if a mutation method is added.

The Agent reads the local Docker socket through the read-only adapter from
[DOCKER-DISCOVERY.md](DOCKER-DISCOVERY.md). An operator who has not granted socket access gets a
reported permission state, not a hidden fallback.

## What is collected

| Field | Source | Notes |
|---|---|---|
| Watchtower container identity, image, status, health | `GET /containers/json` and inspect | The same observation #17 already makes |
| Watchtower version | Image tag and the log banner | The banner describes the running process and wins when both exist |
| Compose project and service | Container labels | A reference only; the Compose file is never opened |
| Last log activity and last completed scan | Bounded log tail | The Engine's per-line timestamp is the source time |
| Update, skip, failure and session summary | Bounded log tail | Parsed into stable machine values; raw log text is never stored in a payload |
| Watched container before/after image digest | Previous local observation and current container list | Described below |

The Docker adapter copies only the `com.centurylinklabs.watchtower` label namespace into
`adapters.ContainerState.Labels`. An arbitrary container label, which may contain a secret or a
host path, has no path into the observation.

## Identification

A container is a Watchtower instance when either condition holds:

- the image repository's last path segment is `watchtower` (`containrrr/watchtower`,
  `ghcr.io/containrrr/watchtower`, a private registry with the same repository name); or
- the container carries the explicit `com.centurylinklabs.watchtower` or
  `com.centurylinklabs.watchtower.scope` label and its image repository starts with `watchtower`
  (a fork or a renamed image). The image-family check is what keeps a watched service, which
  carries the same scope label, from becoming an instance.

The scope and enable labels alone are **not** sufficient. Watchtower writes the scope label on
every container it watches, and it writes `com.centurylinklabs.watchtower.enable=true` on every
watched service. Treating either as an instance marker would report the whole workload as
Watchtower.

## Log formats and versions

Watchtower uses logrus. The parser recognises the two shapes the supported generation emits:

| Format | Shape | Supported when |
|---|---|---|
| `logrus_text_v1` | `time="…" level=info msg="Watchtower 1.7.1"` | Version 1.5.0 or newer, below 2.0.0 |
| `json_v1` | `{"level":"info","msg":"Watchtower 1.7.1","time":"…"}` | The same version range |

The version comes from the banner first and from a concrete image tag second. `latest`, `dev`,
`edge` and an unparseable tag are not a version. An unknown version is not a licence to guess: it
is reported as `log_version_unknown` and no update is correlated from it. A known version outside
the range is `log_version_unsupported`.

A recognisable line that cannot be parsed (for example a `Found new …` line whose fields moved)
is counted as an ignored line and the instance detail becomes `log_format_changed`. Two formats in
one excerpt, or a line that is neither logrus text nor the expected JSON document, is
`log_format_unknown`. In both cases the parser does not fabricate an update, a skip or a failure:
an unreadable format is reported as an unreadable format.

## Availability states

The `watchtower` collector uses the same six-state vocabulary as Docker and systemd. It is
reported in the inventory `collectors` array, so the existing
`GET /api/v1/nodes/{nodeId}/collectors` read shows it without a contract change.

| State | Meaning | Operator action |
|---|---|---|
| `available` | Docker and the log were read and the instance is understood | None |
| `not_installed` | Docker was read and no Watchtower container exists | None; a normal host |
| `permission_denied` | The Agent account may not read the socket or the log | Fix the service account |
| `restricted` | A deployment in front of the daemon refused the call | Confirm the deployment intent |
| `unsupported_version` | A known Watchtower version is outside the supported generation | Upgrade or investigate Watchtower |
| `query_failed` | A readable daemon/log returned an error, or the format produced no trustworthy evidence | Retry; investigate the instance or its log format |

Only `available` permits the conclusion "there is no update". `not_installed` is a completed
observation and is deliberately different from "this node never reported": before the first
observation the collector entry is omitted and the Control Plane status is `not_found`.

A Watchtower observation failure does **not** mark the whole inventory incomplete. This collector
owns no resource kind: the Docker collector still owns every container, and the Watchtower
correlation never tombstones a container or a Compose project.

An unreadable log still publishes the current instance set and the failure state: the container
list is real evidence, so the Control Plane can show which Watchtower containers exist and why the
log could not be understood. The previous instance and before-digest baseline is preserved, while
the availability and alert state is advanced so an exit or a recovery is not lost. A failed log
read contributes no update, skip or failure correlation: those claims require a parsed log.

## Update correlation

An update is never inferred from the container list alone. An operator can pull and restart a
container by hand; that digest change must not be attributed to Watchtower. The attribution comes
from a Watchtower log line (`Found new <image> image for <container>`, or the older
`Stopping`/`Creating` sequence), and the digest pair then comes from evidence:

```
previous local observation (Compose project/service key)      current container list
  previous resource id, previous digest            ──────────► new resource id, new digest
```

- The key is `compose:<project>/<service>` when both labels exist, otherwise `name:<container
  name>`. Docker container IDs change on every rebuild, so keying by ID would lose the "before"
  digest exactly when Watchtower updates something.
- The previous resource ID is the stable Resource Graph identity of the old container; the new
  resource ID is the identity of the container observed now. A rebuild therefore correlates two
  distinct container identities rather than pretending one was updated in place.
- Either digest may be empty when the Agent had no earlier observation or the new container had
  not appeared yet. Empty means unknown; it is never rendered as "no change".
- The event carries the Watchtower instance's container ID and name, so the correlation is
  traceable to the instance that reported it.

A successful correlation emits `watchtower.update_detected` (info). A container that is
unhealthy, or not running, at the moment it is observed after the update emits
`watchtower.update_failed` (error) with a stable reason (`unhealthy_after_update`,
`container_not_running`, or `update_failed` for a log-reported failure). When the container later
becomes healthy and running, `watchtower.update_recovered` closes the episode. The recovery does
not need a second update line: the same line is already deduplicated, and the current health is the
evidence that the condition cleared.

## Events and deduplication

| Event type | Severity | Routed notification |
|---|---|---|
| `watchtower.observed` | info | no (current-state projection) |
| `watchtower.update_detected` | info | no (an update is evidence, not an incident) |
| `watchtower.update_failed` | error | alert |
| `watchtower.update_recovered` | info | recovery for `update_failed` |
| `watchtower.inactive` | warning | alert |
| `watchtower.activity_resumed` | info | recovery for `inactive` |
| `watchtower.instance_exited` | error | alert |
| `watchtower.instance_recovered` | info | recovery for `instance_exited` |

The Agent keeps durable local state and acts on transitions:

- an update key is `instance + container key + scan instant + image`; the last emitted key survives
  a restart, and Docker's `since` is inclusive, so re-reading the same log line cannot become a
  second update;
- an alert is keyed by `kind + instance + resource`; a repeat while the episode is active is not
  published again, and the matching recovery is published once;
- a session-level failure is used only when no failing container could be named, so one failed
  session cannot open both a session and a per-container episode;
- event ids are deterministic for the same correlation. A crash after queueing but before saving
  local state re-publishes the same id, and the Control Plane's event deduplication absorbs it.

The notification pipeline then applies its usual episode rule (node + alert type + resource):
the first alert queues one message, a repeat aggregates, and the recovery closes exactly one
episode. `TestWatchtowerFailureNotifiesOnceAndRecovers` proves this across a duplicate delivery.

## Control Plane projection and read-back

Event ingestion writes the event, its projection and the audit record in one transaction:

- `watchtower_status` — one row per node with the availability, detail, observation instant and
  instance count;
- `watchtower_instances` — the current instance inventory; only a newer observation replaces the
  set (a failed log read still reports the current instance set), and a late observation is
  retained as history without overwriting a newer one;
- `watchtower_updates` — append-only correlation rows keyed by `(node, update_id)`, carrying the
  Watchtower instance, the container key and resource ids, the old/new digest, the outcome and the
  audit sequence.

The read surface is `internal/controlplane/watchtower`:

- `GetStatus`, `ListInstances` and `ListUpdates` require a human principal with
  `resources.read` and a node scope. An Agent, a permissionless account and an out-of-scope node
  are refused; an out-of-scope node is reported as `not_found`, not as an existence oracle.
- The frozen contract publishes no Watchtower route yet. The production binary mounts a
  provisional `GET /api/v1/nodes/{nodeId}/watchtower` adapter (the same practice as #22's drift
  route) so the service is actually served. The adapter maps one query to one authorized service
  call and has no mutation method. When #3 publishes the route, the adapter's shape can change
  without touching the service.

## Migration and upgrade

Migration `0026_watchtower_observation.sql` adds the projection and extends the event and
notification type CHECKs. The two rebuilds are deliberately different:

- `events` has no child table, so it is rebuilt with the same single-table copy/drop/rename shape
  that migration 0021 used for `package.updates_detected`.
- `notifications` is referenced by `notification_attempts` with immediate
  `ON DELETE RESTRICT`. Deferring foreign keys does not relax RESTRICT, so the parent and child are
  rebuilt together: create the new parent and a new child pointing at it, copy every queue row and
  every attempt, drop the old child and parent, rename the parent before the child, then recreate
  the queue indexes and the append-only attempt triggers. Migration 0005 is not edited.

`TestWatchtowerMigrationPreservesDeliveredNotificationsAndAttempts` builds the schema through
version 0025, seeds a delivered notification with its attempt, upgrades through 0026, and asserts
the attempt count is unchanged and `notification_attempts.notification_id` still references
`notifications`.

## Audit

Every stored correlation appends a `watchtower.update.recorded` record through the Issue #33
audit repository, in the same transaction as the event and the projection. The record names the
service actor `watchtower`, the node or container resource target, the outcome and the stable
reason. The row's `audit_sequence` points at the chain record, so an operator can go from a
correlation to its evidence. A duplicate event or a duplicate `update_id` writes neither a second
row nor a second audit record.

## Operational limits

- The log read is bounded by lines and bytes per instance and cycle. An excerpt that contains
  more history than the bound is still read from the last checkpoint; older history is not
  replayed.
- The inactivity threshold is 36 hours. Watchtower's default interval is 24 hours, so one missed
  cycle is not an alert; two are. The baseline is the later of the first observation and the last
  parsed log activity, which stops a freshly installed instance from alerting immediately.
- An exit is detected as a running → not-running transition. The Docker observation does not
  expose an exit code, so an intentional `docker stop` produces the same alert as a crash. The
  alert is deduplicated and recovers when the instance runs again.
- Post-update health is evaluated against the container state in the collection that observed the
  update. A container that becomes unhealthy hours later is a container-health signal owned by
  the metric and health paths, not a retroactive Watchtower update failure; attributing it to
  Watchtower would be a guess.
- An unsupported version or an unrecognised format reports a state and no events. The absence of
  events in that state is not evidence that nothing was updated. A `latest` image whose startup
  banner has scrolled out of the bounded tail is version-unknown for the same reason; pinning a
  concrete tag (or keeping the banner in the tail) makes the version observable.
- Timestamps preserve the Engine's source time. A zero source timestamp falls back to the
  collection instant, and the fallback is explicit in `observed_at`/`scan_at` rather than passed
  off as the host's clock.
- One Control Plane instance is supported in this release. The projection is keyed and
  newer-only, so an overlapping replica cannot overwrite a newer observation, but it is not a
  distributed lock.

## Validation

`make watchtower-verify` and the `watchtower` CI job exercise:

| Acceptance item | Named test |
|---|---|
| Log fixtures for supported versions | `TestParseSupportedLogVersions` |
| Unknown version is not guessed | `TestParseSupportedLogVersions`, `TestObserverReportsAvailabilityDistinctly` |
| Format change is reported, not fabricated | `TestParseChangedFormatDoesNotFabricateUpdates`, `TestParseMixedFormatsIsRefused` |
| Identification by image and label | `TestDetectsWatchtowerByImageAndLabelOnly` |
| Old → new digest correlation | `TestObserverCorrelatesUpdateWithOldAndNewDigest` |
| Manual digest change is not attributed | `TestObserverDoesNotAttributeAManualDigestChange` |
| Availability states stay distinct | `TestObserverReportsAvailabilityDistinctly` |
| Inactivity and recovery | `TestObserverDetectsInactivityAndRecovery` |
| Exit and recovery | `TestObserverDetectsExitAndRecovery` |
| Post-update health and recovery | `TestObserverDetectsUnhealthyAfterUpdateAndRecovery` |
| No container mutation | `TestObserverDockerSurfaceCannotMutateAContainer` |
| Local state survives restart | `TestWatchtowerStoreSurvivesRestart` |
| Correlation is idempotent and audited | `TestWatchtowerProjectionIsIdempotentAndRecordsOldAndNewDigest`, `TestWatchtowerFailureProjectionIsAuditedAsAFailure` |
| Notification deduplication and recovery | `TestWatchtowerFailureNotifiesOnceAndRecovers` |
| Authorized read-back | `TestWatchtowerReadBackReturnsStatusInstancesAndUpdates`, `TestWatchtowerReadBackRequiresHumanScopeAndPermission` |

The tests use recorded log fixtures, an `httptest`-free fake Docker source and a temporary SQLite
database. No test needs a Docker daemon, a Watchtower instance, a registry or a privileged runner.
