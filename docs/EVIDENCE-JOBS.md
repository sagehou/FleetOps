# Evidence Export Jobs, Temporary Storage and Cleanup

Owner: Issue #47. Consumers: #46 (package format), #48 (MCP delivery), #49 (Legal Hold).

The normative sources remain Issue #1, [EVIDENCE-EXPORT.md](EVIDENCE-EXPORT.md),
[SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) and [TASK-ENGINE.md](TASK-ENGINE.md). This page
explains how the implementation turns an accepted export request into a durable job, where the
package lives while it exists, how the queue and disk are bounded, and how expiry and deletion are
carried out.

## Position in the pipeline

```
frozen #44 snapshot + #45 redaction preparation
                    |
                    v
  enqueue (persist before acknowledge, idempotent)
                    |
                    v
  queued --claim/lease--> preparing (#45 export pass) --> packaging (issue-local container; #46 adapter pending) --> ready
     |                         |                              |                       |
     +-- cancel (queued)       +-- cancel at checkpoint -------+                       |
     |                         +-- fail (snapshot/scan/...)    +-- fail (package/storage)|
     v                                                                                v
  cancelled                                                                      expired (TTL)
                                                                                         |
                                                              durable cleanup queue <----+
                                                              (retry, backoff, restart)
                                                                                         |
                                                                              artifact removed,
                                                                              metadata retained
```

The export is one row with the lifecycle the frozen contract already publishes. The operator-facing
job phase is a projection, not a second state machine:

| Published state | Job phase | Meaning |
|---|---|---|
| `requested`, `queued` | `queued` | accepted and waiting for a worker |
| `preparing`, `packaging` | `running` | a worker holds a lease and is generating the package |
| `ready`, `held` | `succeeded` | the package is sealed and available (a hold does not change access) |
| `failed` | `failed` | a stable failure code explains what could not be produced |
| `cancelled` | `cancelled` | stopped at a safe checkpoint; incomplete bytes are removed |
| `expired` | `expired` | the lifetime elapsed; new downloads are blocked, cleanup follows after grace |

Every transition goes through `domain.Export.ApplyTrigger`, so an undeclared edge is impossible from
the worker as well as from an adapter.

## Async-only execution and Task Engine status

This build has one execution path: the durable export worker. It does not return a small package
synchronously, and it does not create a Task Engine (#20) task per export. The queue deliberately
reuses #20's *semantics* — persist before acknowledge, a compare-and-set claim with a lease and
attempt ledger, idempotency, cancellation at a safe checkpoint and restart recovery — without
placing an Agent task.

Why: the Task Engine executes plan-bound work on an Agent (claim by node identity, capability,
approved plan), while an evidence export is generated locally by the Control Plane from a frozen
snapshot and a redaction run. Binding an export to a synthetic plan/Agent task would add an
approval-shaped object that has no operation to execute. A synchronous small-package path would
also need a Web delivery contract (and, for AES, a passphrase shown exactly once) that remains
unwired; #48 owns only the MCP resource path. Both remain a future contract change; this page
states the current behavior rather than claiming the original split.

## Persist before acknowledge

`Enqueue` writes the export row and its audit event in one transaction before it returns. The
request's collection-pass output and attachments are first written to a private staging directory,
and a staging failure refuses the request instead of accepting work that cannot be recovered.

The durable claim is a compare-and-set:

```sql
UPDATE exports
SET attempt = attempt + 1, lease_owner = ?, lease_expires_at = ?, updated_at = ?
WHERE id = ? AND status = 'queued'
  AND (lease_expires_at IS NULL OR lease_expires_at <= ?)
```

The attempt row is inserted in the same transaction as the lease, so an attempt number cannot exist
without the lease that granted it. `UpdateExport` compares status, attempt and lease owner; a worker
whose lease was replaced cannot write a stale result.

### Restart recovery and no resume

- A **queued** claim whose lease lapsed is returned to the queue. Nothing ran, so the next claim
  simply takes the next attempt.
- A **preparing/packaging** job whose lease lapsed is failed with `interrupted`. Packaging is not
  resumed from a partial directory: the incomplete artifact is scheduled for cleanup and the user
  can request a new export with a new Export ID. This is the Issue's explicit "no resume" rule.
- The cleanup queue is durable. Pending and expired-running jobs are eligible after a restart, and
  the exponential backoff is stored (`next_attempt_at`) so a restart resumes the same schedule.
- A cancellation request is durable too: a worker that restarts is not needed for the decision to
  survive, and the sweeper performs the checkpoint if the worker is gone.

## Idempotency

`Idempotency-Key` is required. The unique index is scoped to
`(creator kind, creator id, key)` and applies only to non-empty keys.

- The same key with the same canonical request returns the original Export ID with
  `Replayed: true`; it never creates a second job or a second package.
- The same key with different content is `idempotency_conflict` (409), including a different
  snapshot, format, profile, document digest or attachment set.
- The canonical hash covers the snapshot, format, profile, allow-unscanned decision, document
  names/digests/metadata, and attachment ids/paths/types/digests. It deliberately excludes the
  submitted `SizeBytes` assertion, because the measured content is what the package contains.

## Queue, concurrency and quotas

| Limit | Default | Where it is checked |
|---|---|---|
| per-creator concurrent jobs | 2 | claim (never exceeded) |
| instance concurrent jobs | 4 | claim (never exceeded) |
| per-creator queued jobs | 20 | admission |
| instance queued jobs | 100 | admission |
| per-creator exports per UTC day | 50 | admission and before generation |
| package size | 512 MiB | admission estimate and actual package |
| per-creator reserved+occupied storage | 2 GiB | admission and before generation |
| instance reserved+occupied storage | 20 GiB | admission and before generation |
| free-space headroom | 512 MiB | admission and before generation |

Admission is refused with `rate_limited` (429) for queue/daily limits and `payload_too_large` (413)
for size/storage/free-space limits. A limit lowered while a job waits is re-checked before
generation; the job fails with `quota_exceeded` rather than producing a package the operator no
longer wants. The worker's claim is fair: users with no active job are preferred, then the user
whose most recent start is oldest, then FIFO within that user. A busy creator cannot starve another.

There is no unbounded in-memory queue and no silent drop. Accepted work is a row; a rejected request
has a stable problem code.

## Private temporary storage

At-rest decision (ADR-0009): a private temporary directory, no second application encryption layer
and no KMS.

- The root and its `artifacts/` and `staging/` children are `0700`; the service tightens a
  pre-created directory rather than trusting an operator's umask.
- Every file is `0600`. Names are generated (`<Export ID>.zip`, `d-0001.bin`, `a-0001.bin`,
  `request.json`); no caller-supplied name is ever joined into a path.
- Staging holds the **collection-pass derived copy**, not the raw document. Attachments are staged
  because #45 scans the original bytes; the staging directory is private and is removed on success,
  cancellation and failure.
- A package is written to a temporary file in the same directory, hashed, re-read and verified, then
  renamed into place. A crash leaves either a complete artifact or a temporary file the orphan scan
  can remove, never a partially written package under the final name.
- The whole-package SHA-256 is computed by the service and verified again before any download.
  There are no per-file hashes and no checksum file inside the container.
- `staging/` and `artifacts/` are separate so deleting a staged input can never race a live package.
- Path traversal, absolute paths, backslashes, drive letters, empty segments and reserved envelope
  names are refused before staging. The storage layer independently validates every key it is
  given, so a bug in a caller cannot escape the private root.

## Lifetime, expiry and cleanup

The default artifact lifetime is 24 hours (`--export-ttl`, 1m–7d), measured from sealing. Expiry is
recorded as the published `lifetime_elapsed` transition. It blocks **new** downloads immediately.
An already-open transfer has a bounded grace window (`--export-download-grace`, 0–1h) to finish;
cleanup is scheduled at `expires_at + grace` and is not extended by a later download.

The cleanup queue is a table, not a timer:

- one row per `(export, kind)`, with `artifact` and `staging` kinds;
- `pending/running/done/failed`, an attempt counter, a lease and `next_attempt_at`;
- retryable failures use capped exponential backoff
  (`--export-cleanup-base-delay` … `--export-cleanup-max-delay`);
- after `--export-cleanup-max-attempts` (default 10) the row is `failed`, an
  `evidence.export_cleanup_failed` audit record is written and the optional admin notification port
  is called;
- a held export is never auto-cleaned. The `LegalHoldGuard` port is the #49 seam and the production
  build wires `NewActiveHoldGuard()`; a guard lookup error fails closed.
- the hold check and the artifact unlink happen inside one write transaction, so a concurrent hold
  and deletion serialize. If the hold wins, the cleanup job is deferred without consuming an
  attempt; if deletion wins, a later hold attempt is refused because the artifact is gone.
- a released hold returns the package to the ordinary TTL: either the cleanup queue is rescheduled
  immediately (lifetime already elapsed) or the next expiry sweep moves the released `held` row to
  `expired`. See [LEGAL-HOLD.md](LEGAL-HOLD.md).

The orphan scan removes only unreferenced files older than the orphan grace (default 1h). It is a
safety net for a crash between a filesystem write and a database update; it never removes a file a
live export still references, and a test proves an unexpired artifact survives it.

Cleanup failure does not stop the other maintenance categories. Issue #28 runs the export sweep as
one additional step, records its counts/error in the retention status document under
`retention.exports`, and reports a failed run without aborting the category sweeps that already ran.

## Cancellation and deletion

Cancellation and deletion are different operations.

- **Cancel** stops a queued job immediately and a running job at its next safe checkpoint. It
  deletes incomplete staging/artifact bytes and keeps the export metadata with `cancelled`.
- **Delete** is for a package that exists (or a job that will never produce one). The creating user
  may delete their own export; Owner/Admin may delete within their resource scope; an Agent cannot.
  Deletion sets `deleted_at` immediately, so every read/download refuses it at once, then schedules
  artifact removal. Metadata, the manifest and the digest remain; no package content or secret is
  retained.
- A Legal Hold refuses deletion and automatic cleanup. Hold state does not change access
  permissions; it only pauses deletion.

## Download semantics

`OpenDownload` re-authorizes the frozen snapshot on every call, refuses a deleted/expired/cancelled
export, rejects the AES format for an Agent, verifies the whole-package SHA-256, and then serves the
artifact from the private directory. It returns:

- strong `ETag` = the package SHA-256;
- `Accept-Ranges: bytes` semantics with a single `bytes=` range (multi-range is refused);
- `If-Range` handling: a non-matching validator falls back to the full representation;
- `Content-Range` and a partial length for a range, and the full length otherwise.

No HTTP adapter is mounted for this result; #47 exposes only the service primitive. There is no
static file route and no anonymous sharing link. Permission revocation and active-transfer
termination are enforced by the MCP resource reader; this service already re-checks the snapshot
scope on every open.

## Failure semantics

The stored `failure_code` is stable and separate from the shared problem code an adapter returns.

| `failure_code` | Typical cause | Adapter problem |
|---|---|---|
| `staging_invalid` | staged input missing or damaged | `internal_error` |
| `snapshot_failed` | snapshot integrity/visibility failure | `dependency_unavailable`/`permission_denied` |
| `permission_revoked` | the creator's authorization snapshot no longer permits export | `permission_denied` |
| `redaction_failed` | #45 collection/export pass refused the evidence | `validation_failed` |
| `scanner_unavailable` | ClamAV configured but unreachable | `dependency_unavailable` |
| `attachment_invalid` | attachment decision missing or invalid | `validation_failed` |
| `package_too_large` | actual package over the limit | `payload_too_large` |
| `packaging_failed` | builder failed | `internal_error` |
| `packaging_unavailable` | the builder for this format is not wired (AES Web delivery remains unwired; #48 is MCP-only) | `dependency_unavailable` |
| `storage_write_failed` | filesystem write/rename failed | `internal_error` |
| `storage_full` | no space/quota left | `payload_too_large`/`dependency_unavailable` |
| `artifact_integrity_failed` | SHA-256 disagreement | `internal_error` |
| `quota_exceeded` | a limit was lowered before generation | `rate_limited` |
| `interrupted` | worker lease expired; no resume | `dependency_unavailable` |

Cancellation is `cancelled`, not a failure. An unknown outcome is not invented: a missing worker is
`interrupted`, and the absence of an answer is never reported as a successful package.

## What this Issue does not own

- **#46** owns the normative ZIP directory layout, README/manifest contents, AES-256 writer and its
  cross-platform compatibility. `internal/evidencepkg` is merged, but this branch does not wire it
  into the Control Plane production path: the production wiring still uses
  `NewBundlePackager`, a deterministic issue-local strict container; it now carries derived
  documents, admitted attachment bytes and the Q294 confirmed encrypted-archive exception. #46's
  builder remains the normative layout and is not wired into this production path; AES-256 Web
  delivery and its one-time passphrase display are also not implemented here. The `Packager` port
  is the integration seam. This is a known gap: do not read the #46 documentation as evidence that
  #46's builder is executing in this build.
- **#48** owns MCP preauthorization, the MCP resource threshold and active-transfer termination.
  It carries no AES password and publishes no HTTPS delivery route; this service records one
  authorized download row and re-checks authorization per open.
- **#49** owns Legal Hold placement/release, bulk hold and the 90-day review. This service consults
  the guard before every automatic removal.
- The frozen OpenAPI surface publishes export metadata reads but no create/download route yet (#3
  owns the surface). Following the #18/#22/#44 precedent, the business half is complete and tested;
  no route is invented against an unpublished schema.

## Configuration

| Flag | Default |
|---|---|
| `--export-dir` | `<data-dir>/evidence-exports` |
| `--export-ttl` | `24h` |
| `--export-download-grace` | `5m` |
| `--export-max-bytes` / `--export-max-document-bytes` | `512MiB` / `50MiB` |
| `--export-max-documents` / `--export-max-attachments` | `5000` / `200` |
| `--export-user-concurrency` / `--export-instance-concurrency` | `2` / `4` |
| `--export-user-queue` / `--export-instance-queue` | `20` / `100` |
| `--export-daily-limit` | `50` |
| `--export-user-storage-bytes` / `--export-instance-storage-bytes` | `2GiB` / `20GiB` |
| `--export-min-free-bytes` | `512MiB` |
| `--export-job-lease` / `--export-worker-interval` | `10m` / `2s` |
| `--export-sweep-interval` / `--export-cleanup-batch` | `30s` / `50` |
| `--export-cleanup-base-delay` / `--export-cleanup-max-delay` | `30s` / `1h` |
| `--export-cleanup-max-attempts` | `10` |
| `--export-hold-review-interval` | `2160h` (90 days) |

## Testing and CI

`make exportjobs-verify` runs the state/claim/attempt tests, idempotent replay and conflict, quota
limits at admission and execution, queued and running cancellation, TTL expiry with grace, cleanup
retry/backoff/terminal notification, no-delete-before-expiry, orphan safety, private permissions,
package SHA-256, traversal refusal, Range/ETag/If-Range, delete-before-cleanup, restart recovery,
fair queue, Legal Hold seam, failure-code separation, interrupted `.tmp` cleanup, Agent-delete
`authz.denied` (including the real audit chain), owning-user management of an Agent-created export,
execution-time free-space recheck, staging-key clearing, cleanup backoff/attempt flags changing
behavior, and the maintenance hook that keeps a cleanup failure from blocking other retention
categories. The required check is `exportjobs`; see
[CI-REQUIRED-CHECKS.md](CI-REQUIRED-CHECKS.md).
