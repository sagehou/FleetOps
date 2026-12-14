# Configuration fingerprints, drift and redacted diffs (Issue #22)

This page records what FleetOps fingerprints, how a fingerprint is compared across restarts, what
a drift event may contain, and which parts another Issue owns. The normative sources remain Issue
#1, the frozen contract in `api/openapi` and the documents they point to; this page explains the
implementation.

## Scope

Delivered:

- `internal/drift` — the canonical fingerprint schema (`fleetops.config-fingerprint/v1`),
  structured diff, redaction rules and the debounce engine.
- `internal/agent/files` — the registered-file collector: metadata, SHA-256, bounded content,
  sensitive-path classification, symlink/traversal/oversize handling.
- `internal/agent/telemetry` — Docker/Compose, systemd and Agent-configuration observation, and
  delivery of drift events through the existing event/outbox path.
- `internal/agent/state` migration level 8 — the Agent's durable baseline, pending episodes and
  per-kind "baseline established" marker.
- `internal/persistence/sqlitestore` migration `0019` — the Control Plane's `config_drift`
  projection, written in the same transaction as the drift event.
- `internal/controlplane/drift` — the authorized read-back service: list, get and aggregate by
  resource kind, state and classification.
- `internal/controlplane/httpapi` and `cmd/fleetops-controlplane` — production construction and a
  provisional authorized `GET /api/v1/nodes/{nodeId}/drift` read route, so the service is not
  test-only.

Deliberately **not** delivered:

| Concern | Owner |
|---|---|
| The published REST/MCP contract shape for drift records | #3/#40 (a provisional read route is mounted by the production Control Plane; its shape is not a frozen contract) |
| Approving or rejecting a drift as an operator action | #25/#42/#43 (the engine exposes `Confirm` for a future approval adapter; no protocol surface invents one) |
| Reading Compose or systemd files from disk | #17/#18 deliberately collect references and controlled properties only; a Compose service fingerprint is built from the containers that belong to it. Issue #55 adds a separate controlled Compose-file reader under an adopted project root; it never opens `.env`, secret files or mount contents, and it does not change this projection |
| Collection policy cadence for the drift loop | #3 (the contract has no per-collector cadence; the loop uses a documented local default, like #18's systemd cadence) |
| Resource Graph relationships for a drifted resource | #40/#41 (`config_drift.resource_id` is stored when discovery supplied one) |

## Fingerprint algorithm

Every observation becomes a `drift.Fingerprint` with a schema version, kind, stable key, optional
Resource Graph id, display name, one hash per field and a canonical digest.

The digest is the SHA-256 of a canonical JSON-shaped tuple:

```
{"version":..., "kind":..., "key":..., "sensitive":..., "fields":{<name>:{"hash":...,"sensitive":...}}}
```

- **Field names are sorted.** Map iteration order cannot change the digest.
- **Each field is hashed from its full raw value.** The display value may be truncated to 8 KiB;
  the hash is not, so a change past the display bound is still detected.
- **Observation timestamps are absent.** They are provenance, not configuration. A wall-clock
  value that is genuinely configuration (a file's mtime) is an explicit field, not the
  observation instant.
- **The display name is absent.** Renaming a resource is metadata; it does not rewrite history.
- **The Resource Graph id and content bytes are absent.** The former is identity metadata, the
  latter is covered by the `sha256` field.
- A stored fingerprint with another version is refused rather than compared: two versions were
  computed by different rules, and "different" is not a safe guess.

The version is written into every event payload and every Control Plane row. Changing the field
set or normalisation rules requires a new version and a documented migration; it is never a silent
change.

### Fingerprinted fields

| Kind | Key | Fields (stable, machine values) | Deliberately excluded |
|---|---|---|---|
| `docker_container` | container id | image, image digest, sorted published ports, memory/NanoCPU/CPU-share/PID limit, mount type/name/destination/read-only, Compose project/service/working directory/config-file references | environment variables, mount contents, bind source paths, status, health, start time, display name |
| `compose_service` | project/service | image digest set, port set, limit set, mount set, replica count | container ids, container order, runtime state |
| `systemd_unit` | unit name | unit kind, load state, unit-file (enablement) state | ActiveState, SubState, last/next trigger, description, environment, command line, credentials |
| `agent_config` | `effective` | accepted revision and every local cadence, jitter, offline limits, enabled capabilities and categories | the runtime heartbeat hint, acceptance instant |
| `file` | registered path | path, content SHA-256 (or `hash_skipped`), size, mtime, uid, gid, mode, sensitive/content-diff flags | file bytes for a sensitive, binary or oversized file; symlink target |

A container's Compose fields are references observed from labels. The adapter never opens the
Compose file or its `.env` neighbour; that restriction from #17 is unchanged.

## File registration and limits

Files are opt-in and validated at process start:

```
fleetops-agent \
  -drift-files /etc/nginx/nginx.conf,/etc/hosts \
  -drift-file-content /etc/nginx/nginx.conf \
  -drift-window 5m -drift-threshold 2 \
  -drift-max-diff-lines 200 -drift-max-diff-bytes 16384
```

- A path must be absolute, contain no `..` segment and not be the filesystem root. The path is
  refused at startup, not silently skipped.
- A registered path that is a symlink, a non-regular file or unreadable is reported as a failed
  key: it is **not** a removal. A missing path is a removal candidate.
- Content is opened with `O_NOFOLLOW` and the opened file is compared with the earlier `Lstat`, so
  a path swapped for a symlink between the two calls is refused.
- Files are hashed up to 32 MiB. A larger file is reported with metadata and
  `hash_skipped=true`; the Agent never reads it further and never stores its content.
- Content is kept only when the registration names the path in `-drift-file-content`, the path is
  not sensitive, and the file is regular text no larger than 1 MiB. The content is bounded and
  local to the Agent's 0600 database; it is never uploaded.
- Sensitive paths (`.env`, private keys, databases, binaries and names containing secret/token/
  credential/password markers) are hashed only. This includes Debian backup tables
  (`shadow-`, `passwd-`, `gshadow-`), `password*`, OpenSSH `ssh_host_*_key*`, and the known
  credential tables `/etc/passwd`, `/etc/shadow`, `/etc/gshadow`, `/etc/master.passwd` and
  `/etc/security/opasswd`. A content permission on such a path is ignored: only the hash can
  change in an event, never a content diff.
- A binary file (a NUL byte) gets a hash and no content diff.

## Drift lifecycle

The baseline is the last confirmed configuration. The first complete observation of a kind
establishes it silently: a new Agent does not announce every container, unit and file as drift.

For every later observation:

- **Added** — the key exists now and has no baseline.
- **Removed** — the key has a baseline and is missing from a *complete* observation. An incomplete
  observation, a failed key or an unavailable collector never implies removal.
- **Modified** — field hashes differ.
- **Permission changed** — the only differing fields for a file are `uid`, `gid` or `mode`, so an
  operator can distinguish a chmod from a content edit.

The baseline is not replaced by a drift. That is what keeps the change visible after the alert: it
is still different from what was confirmed. A return to the baseline emits one
`config.drift_cleared` event; a confirmed change (`Confirm`) adopts the new value without an alert
for the future approval flow.

### Debounce

An unplanned change opens a pending episode. It is announced only after both controls pass:

- at least `-drift-threshold` observations (default 2), and
- at least `-drift-window` elapsed since the episode started (default 5 minutes).

A different value restarts the episode, so a resource flapping between two states within the window
does not page an operator. The pending episode and its `alerted` marker are durable: a restart does
not re-announce it and does not reset a window that had almost elapsed. The event id is derived
from node, kind, key, change digest and episode start, so a retried publish is deduplicated by the
Control Plane rather than shown twice.

An **expected** change is adopted immediately and recorded at `info` severity. The Agent marks its
own accepted configuration revision expected, because the Control Plane generated it; the
notification route's warning floor keeps that record out of a page. Every other change is
`unplanned_change` and is debounced.

### Redaction

A diff never carries a secret value. Fields are normalised with a sensitivity flag:

- A sensitive field stores `<redacted>` as its display value and a one-way hash for comparison. The
  field name stays visible so the diff remains explainable.
- A content diff is computed only for an approved, non-sensitive text file. Each line passes a
  redactor that keeps key names and replaces values for secret/token/key/credential/
  authorization assignments, JSON secret properties, URL userinfo, bearer tokens, JWTs and a
  complete `BEGIN … PRIVATE KEY` block.
- Added and removed lines are bounded by line count and bytes; the result is a structured
  `{added:[{number,text}], removed:[…], truncated}` value, never a raw string diff.
- The Control Plane parses and validates the payload shape before storing it. An undeclared
  version, kind, change type or classification is refused with the whole event report, so a
  malformed payload cannot be stored as evidence.

The proof is `TestSensitiveValuesNeverReachADiffOrPayload` and
`TestSensitiveFileIsHashedButItsContentIsNeverKept`: real secret strings are put in fields and file
content, then the encoded change, payload and fingerprint are searched for each secret. The tests
fail if a value appears; the field name and the placeholder must still be present.

## Persistence and read-back

Agent (`agent-state.db`, migration level 8):

| Table | Purpose |
|---|---|
| `agent_drift_baseline` | one confirmed fingerprint per `(kind, resource_key)`, including the per-field hashes |
| `agent_drift_pending` | the current debounced episode, its observation count and whether it was announced |
| `agent_drift_kind` | the "first complete observation established the baseline" marker |

Control Plane (`controlplane.sqlite`, migration `0019`):

`config_drift` is the current-state projection keyed by `(node, resource_kind, resource_key)`. The
event remains the append-only history. The projection is written inside the same ingestion
transaction as the event, so a stored event always has its projection and a replayed event cannot
advance an episode twice. An expected change is stored as `cleared` with its
`expected_change` classification; an unplanned change is `active` until recovery.

`DriftService` provides `ListDrifts`, `GetDrift` and `SummarizeDrifts`:

- a human principal with `resources.read` and a non-empty node scope is required; an Agent
  principal has no read path;
- the scope predicate is applied in SQL before a page is cut, so an inaccessible record cannot
  consume a page slot or expose a cursor boundary;
- a node filter outside a node-only scope is refused, not narrowed;
- aggregation groups by kind, state and classification, so "how much unplanned drift is active"
  is one query;
- undeclared kinds, states, classifications and sort orders are rejected.

The production Control Plane constructs `controldrift.New` and injects it into `app.Services`.
Because the frozen contract has no drift route, the HTTP adapter mounts a provisional read-only
`GET /api/v1/nodes/{nodeId}/drift` with a small, documented response shape; it applies the same
service authorization and paging. The contract owner can replace the provisional shape when
#3/#40 publish the route. The real-binary integration case seeds the projection and reads it back
through that route as the owner.

## Ordering and idempotency

- Fingerprint keys are stable: container id, project/service, unit name, Agent configuration name,
  registered path. A re-collection updates one row, not a duplicate.
- A late or replayed event id is deduplicated by the event table, so it cannot increment the
  projection's occurrence count. A genuinely new event uses the Agent's evidence count.
- A stale observation does not overwrite a newer one: the Agent compares with its confirmed
  baseline, and the Control Plane's `first_detected_at` is preserved while an episode is active.
- A partial Docker/systemd/file observation marks the kind incomplete, which suppresses removal
  inference for the whole kind. A single failed file is named in `FailedKeys`, so the rest of the
  registered set is still compared.

## Evidence

The `drift` job in `.github/workflows/ci.yml` runs with the race detector, repeats the identity,
debounce and restart cases five times, runs the Control Plane projection/read-back suite separately,
and asserts every named acceptance test actually reported `--- PASS`. A skipped test is treated as
missing.

| Acceptance item | Named test |
|---|---|
| Fingerprint stable across field order and observation time | `TestFingerprintIsOrderAndObservationTimestampIndependent` |
| Added, removed, modified and permission changes | `TestDiffClassifiesAddedRemovedAndModified`, `TestPermissionOnlyChangeIsClassified` |
| A secret file produces only a hash change | `TestSensitiveFileIsHashedButItsContentIsNeverKept` |
| A secret value never appears in a diff or payload | `TestSensitiveValuesNeverReachADiffOrPayload` |
| Traversal, symlink and large-file handling | `TestRegistrationRejectsTraversalAndRelativePaths`, `TestRegisteredSymlinkIsRefusedAndDoesNotLookDeleted`, `TestLargeFileIsMetadataOnly` |
| Repeated sampling does not alert indefinitely; a real change survives the window | `TestDebounceWindowAndThresholdSuppressAFlappingChange`, `TestRecoveryClearsAnAnnouncedDriftExactlyOnce` |
| Baseline and pending episode survive a restart; no duplicate announcement | `TestEngineRestartDoesNotReannounceAnEpisode`, `TestDriftStoreSurvivesRestart` |
| Drift enters the unified event/notification pipeline | `TestDriftEventIsDeliveredThroughTheEventPipeline`, `TestDriftEventRoutesToTheNotificationPipeline` |
| Control Plane persistence and authorized read-back | `TestDriftProjectionStoresAndReadsBackTheStructuredDiff`, `TestDriftListAppliesTheNodeScopeBeforePaging`, `TestDriftServiceIsDenyByDefault`; `TestCrossModuleVerticalSlice` exercises the production route |

## Operational limits

| Limit | Default | Where it lives |
|---|---|---|
| Drift loop cadence | 5 minutes | `config.DefaultDriftInterval` (local; the contract has no field) |
| Debounce window | 5 minutes | `-drift-window` / `DefaultDriftWindow` |
| Debounce threshold | 2 observations | `-drift-threshold` / `DefaultDriftThreshold` |
| Content-diff lines | 200 | `-drift-max-diff-lines` |
| Content-diff bytes | 16 KiB | `-drift-max-diff-bytes` |
| Registered files | operator list | `-drift-files` |
| Content-enabled files | subset of the registration | `-drift-file-content` |
| Hashed file size | 32 MiB | `files.DefaultMaxHashBytes` |
| Kept file content | 1 MiB | `files.DefaultMaxContentBytes` |
| Fingerprint fields | 128 | `drift.MaxFields` |

A host without Docker or systemd contributes an incomplete observation for that kind, not an empty
one. No drift loop failure stops the heartbeat, metrics or inventory loops: a change question must
not become a liveness failure.
