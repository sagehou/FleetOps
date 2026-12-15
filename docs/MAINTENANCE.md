# FleetOps Maintenance

Owner: Issue #28. Consumers: the Control Plane scheduler, `fleetopsctl`, and every operator who
needs to know whether retention and backups are actually working.

This page documents the retention policy, the bounded cleanup rules, the SQLite maintenance
commands and the verified backup/restore path. The normative sources remain Issue #1,
`docs/PERSISTENCE.md`, `docs/AUDIT.md` and `docs/SECURITY-INVARIANTS.md`.

## One scheduler, one configuration

`internal/controlplane/maintenance` owns every retention switch and the scheduled backup. The
telemetry, notification, audit and Resource Graph services still own their data; they do not own a
second background retention loop. The Control Plane starts one maintenance scheduler after the
store and audit service are constructed, and stops it before the store is closed.

A zero duration keeps that category forever. Negative durations are rejected at startup. The
batch size and per-run batch count are bounded, so a typo cannot turn a sweep into one unbounded
delete.

| Category | Table / columns | Age column | Flag |
|---|---|---|---|
| Raw metric samples | `metric_samples` | `sampled_at` | `--retention-raw-samples` |
| Aggregated rollups | `metric_aggregates` | `window_end` | `--retention-aggregates` |
| Heartbeat ledger | `agent_heartbeats` | `received_at` | `--retention-heartbeats` |
| Events and drift notices | `events` | `occurred_at` | `--retention-events` |
| Task results and task-time log reference | `tasks` result columns | `finished_at` | `--retention-task-results` |
| Notification deliveries | `notifications` + attempts | `updated_at` | `--retention-notification-deliveries` |
| Relationship history | `resource_relationship_history` | `recorded_at` | `--retention-resource-history` |
| Audit chain | complete checkpointed segments | category policy | `--audit-retention-*` |
| Export metadata (deferred) | `exports`, `export_manifests` | owned by #47/#48 | `--retention-export-metadata` |
| Download records (deferred) | `export_downloads` | owned by #47/#48 | `--retention-download-records` |
| Evidence artifacts | artifact packs and temporary files | #47 TTL/cleanup; #49 hold | `--export-ttl` (a separate policy) |

Audit retention is triggered by the same scheduler but keeps its own category policy and its own
complete-checkpointed-segment rule; see [AUDIT.md](AUDIT.md). It is wired only when at least one
audit retention flag is set, so an empty audit policy does not produce a checkpoint-only run.

Scheduler flags:

| Flag | Default | Meaning |
|---|---|---|
| `--retention-interval` | `5m` | sweep cadence; `0` disables the maintenance sweep (including audit). The notification pipeline still prunes its observation markers on its own interval. |
| `--retention-batch-size` | `500` | rows one delete call may remove (maximum 10,000) |
| `--retention-max-batches` | `100` | calls per category per sweep (maximum 1,000) |
| `--backup-interval` | `24h` | backup cadence; `0` disables scheduled backups |
| `--backup-retain` | `7` | scheduled restore points kept (maximum 100) |
| `--backup-verify-restore` | `true` | restore each snapshot into the isolated workspace |
| `--restic-backend` | empty | optional off-host Restic copy: `local`, `s3` or `ssh`; see [BACKUP.md](BACKUP.md) |
| `--retention-export-metadata` | `0` | export-metadata window intent; row cleanup is deferred to the #47/#48 lifecycle |
| `--retention-download-records` | `0` | download-record window intent; row cleanup is deferred to the #47/#48 lifecycle |
| `--retention-evidence-artifacts` | `0` | evidence-artifact window intent; #47 implements the package TTL/cleanup separately, and #49 owns Legal Hold |

The notification observation markers (`notification_events`) are still pruned by the notification
pipeline at `--retention-notification-observations`. They are an internal scan marker, not a
delivery record, and the pipeline needs the marker longer than the event lookback; the flag is
validated against `EventLookback` at startup. There is no second delivery retention switch.

### Storage change

Two additive migrations belong to this work:

- `0022_notification_retention.sql`: the attempt ledger was append-only, so a terminal delivery
  can now be removed only after an explainable segment names it.
- `0023_retention_indexes.sql`: the retention queries order by `metric_samples.sampled_at`,
  `metric_aggregates.window_end`, `metric_batches.received_at`, `event_batches.received_at`,
  `tasks.finished_at` and `notifications.updated_at`. The existing indexes are composite indexes
  with a node/agent/series leading column, so none could serve a global oldest-first batch; the
  new indexes (partial where the predicate is partial) keep each batch a bounded index range
  rather than a table scan.

The status document and the run history are operational metadata, kept outside the database so
they remain readable while the database is being investigated.

### Evidence export cleanup (Issue #47)

When the export service is wired, `SweepRetention` runs one bounded export pass after the category
and audit sweeps: it recovers expired worker leases, expires ready packages past the artifact TTL,
drains the durable cleanup queue with its stored backoff, and removes only unreferenced orphan
files. The pass is capped by the export service's own batch bound and writes its counts and error
into `retention.exports`.

A failed export cleanup marks the run failed but does not undo or block the category work that
already ran; that ordering is the reason the export pass is last. The artifact TTL is
`--export-ttl` (default 24h) and is deliberately independent of `--retention-evidence-artifacts`.
The cleanup queue, grace window and Legal Hold seam are documented in
[EVIDENCE-JOBS.md](EVIDENCE-JOBS.md).

### Derived cleanup

After old metric samples are removed, an old `metric_batches` row with no samples and no
aggregates is removed in the same category call. After old events are removed, an old
`event_batches` row with no events is removed the same way. This prevents the batch tables from
becoming an unbounded index of deleted payloads without adding a second user-facing switch.

## What is never deleted

| Protected state | Why | Where the rule lives |
|---|---|---|
| Nodes, node groups, collection policies, log sources | current configuration, not history | no retention category names these tables |
| Agent identities, capabilities, credentials and sessions | identity and authorization evidence | no retention category names these tables |
| Unfinished tasks, task rows, steps, attempts and cancellations | accepted work and its audit trail | task-result retention selects `finished_at IS NOT NULL` and only clears result payloads |
| Pending notifications and their attempts | a retry still in progress | notification retention selects only `delivered`, `failed` and `expired` |
| Notification alert episodes (`notification_alerts`) | current deduplication state, bounded by live episode keys | not a retention category |
| Current relationships, conflict candidates and tombstones | current graph state and stable identity | only `resource_relationship_history` is named |
| Current node liveness | `node_connectivity` is current state | only the deduplication ledger `agent_heartbeats` is named |
| Audit rows in a live or uncovered segment | evidence | the audit complete-segment rule and its signed checkpoint |
| Export metadata, download records and evidence artifacts | owned by #46/#47/#48/#49 | the retention switches are policy intent; #47 removes only the package bytes and temporary staging, never the export metadata or manifest |

Drift notices are events, so they expire with the event category. Registered log paths are
configuration, so they never expire. There is no persisted log-content table to clean: a log
excerpt is an interactive, bounded read.

## Bounded, resumable cleanup

Every category is deleted by primary key with `LIMIT`, inside one short write transaction:

```sql
DELETE FROM metric_samples
 WHERE rowid IN (
   SELECT rowid FROM metric_samples
    WHERE sampled_at < :cutoff
    ORDER BY sampled_at
    LIMIT :batch_size
 );
```

A sweep runs at most `--retention-max-batches` calls per category. When the bound is reached while
rows remain, the category report sets `backlog: true` and the next tick continues with the same
policy and a later cutoff. There is no cursor to lose: the cutoff is the cursor, and the operation
is idempotent.

A failed category stops the run and is recorded with a stable error code (`disk_full`, `busy`,
`corrupt`, `closed`, `canceled`, `timeout`, `unknown`). Rows already deleted are not restored;
the next tick starts again from the first category, and categories that are already clean return
without deleting anything. A cancellation leaves the run `interrupted`. A crash leaves it
`running`; the next run moves that stale record to `previous_run` before it starts. A category
report with `backlog: true` hit the per-run batch bound; it is not an error and the next tick
continues with the same policy.

After the last category the scheduler runs a passive WAL checkpoint and records the busy, log and
checkpointed frame counts. This is what keeps a long catch-up sweep from leaving a WAL that grows
between restarts.

## Status document

The scheduler writes `data/maintenance/status.json` atomically with mode `0600`. It is deliberately
outside the database: an operator investigating corruption can still read the last retention run
and the last restore point. It contains no row data and no secret.

```json
{
  "version": 2,
  "updated_at": "2026-12-13T10:00:00Z",
  "retention": {
    "last_run": {"id": "...", "kind": "retention", "status": "succeeded", "deleted_rows": 1200},
    "categories": {"metric_samples": {"status": "succeeded", "deleted_rows": 1000, "batches": 2}},
    "audit": {"deleted_events": 200, "segments": 1},
    "checkpoint": {"mode": "PASSIVE", "log_frames": 1200, "checkpointed_frames": 1200},
    "deferred": {"export_metadata": {"window": "24h0m0s", "owner": "#47", "status": "deferred"}}
  },
  "backup": {
    "last_run": {
      "id": "...",
      "status": "succeeded",
      "sha256": "...",
      "restore_verified": true,
      "restic": {
        "status": "succeeded",
        "backend": "s3",
        "repository": "s3:https://s3.example.test/fleetops-backups/control-plane",
        "snapshot_id": "...",
        "sha256": "...",
        "restored_sha256": "...",
        "verified": true,
        "restore_verified": true,
        "duration_ms": 1500
      }
    },
    "last_successful": {"id": "..."},
    "retained": [{"id": "...", "status": "succeeded"}],
    "backup_directory": "/var/lib/fleetops/backups",
    "retain": 7
  },
  "backup_files": 7
}
```

`backup.retained` is the bounded attempt history; `backup_files` is the number of snapshots
currently on disk, so a pruned attempt remains explainable without being mistaken for a restore
point.

A malformed or newer status document is moved aside with an `.unreadable-<timestamp>` suffix before
a fresh one is written. A downgraded binary must not overwrite a restore record it cannot read.
When the document already says a run was `running`, the next start moves it to `previous_run` and
marks it `interrupted`; the new run then replaces `last_run`.

## Backup

The scheduler runs one retention pass and one backup immediately after start, so a fresh instance
does not wait a full interval for its first restore point.

`Store.Backup` produces a `VACUUM INTO` snapshot and verifies it itself (integrity check, foreign
keys, schema version and table counts); see [PERSISTENCE.md](PERSISTENCE.md). **This is not the
`sqlite3_backup_*` C API.** It is SQLite's `VACUUM INTO` form of an online snapshot: it runs
outside a transaction, takes its own read transaction on the live database, and does not stop
concurrent writers. The consistency argument is that SQLite evaluates `VACUUM INTO` against one
read transaction and writes a self-contained rollback-journal database; the produced file has no
`-wal` sidecar, and the restore proof opens it in isolation. A real `sqlite3_backup` implementation
would use the same read-transaction semantics but a different driver entry point; FleetOps keeps
the `VACUUM INTO` form established and tested in Issue #4 rather than maintaining two snapshot
codepaths. Issue #28 adds the schedule and restore proof around it:

1. Write `backups/fleetops-backup-<UTC timestamp>.sqlite`.
2. Verify the snapshot's schema version equals the live `schema_migrations` ledger and is not newer
   than this build.
3. Unless `--backup-verify-restore=false`, restore it into the isolated `restore/backup/` workspace
   with migrations enabled and require:
   - the restored ledger is at least the snapshot ledger and no newer than this build; a
     forward migration of an older snapshot is reported;
   - the restored schema has tables, indexes and foreign keys;
   - `users`, `nodes`, `audit_events` and `audit_chain_state` are present, and
     `audit_chain_state` has exactly one row.
4. Keep the newest `--backup-retain` snapshots whose names match `fleetops-backup-*.sqlite`. A
   pre-migration snapshot or an operator's copy is never pruned.
5. Report the digest, size, schema version, restore result and prune count in the status document.

The scheduler's verification workspace is `restore/backup/`; `fleetopsctl maintenance
verify-restore` uses `restore/verify/`. The two directories are independent, so verifying a
snapshot first cannot make the next backup fail because the other operation left a
`restored.sqlite` behind. Each cleanup only sees the `restored.sqlite*` files in its own workspace.

A snapshot that passed its own integrity check but failed the isolated restore is removed, because
a file that cannot be restored is not a restore point. Two exceptions keep the new snapshot: a
verification interrupted by shutdown, and a workspace containing entries this tool did not create
(`workspace_not_owned`). In the latter case the cleanup refuses to clear the foreign file, the
run records `failed` with `workspace_not_owned`, and the verified-by-integrity snapshot remains
for a later verification; a prune of older restore points is not performed for that failed run.
A prune failure is reported as a warning: the new snapshot is still valid.

The backup directory is a local directory under the data directory. FleetOps does not become a
backup engine: shipping these snapshots off-host remains the responsibility of the existing
`vps-backup`/restic-gateway tooling. Point that tooling at `backups/` and at the status document;
do not point a second live WAL database at this file.

### Off-host Restic copy

When `--restic-backend` is set, the scheduler also copies the verified SQLite snapshot to Restic
and proves it by restoring it into a private temporary directory and re-running the SQLite and
migration-ledger checks. This is an additive copy of the #28 restore point, not a second backup
of the live WAL database. The repository, credential, fixed-argv, failure-code and restore-drill
contracts are documented in [BACKUP.md](BACKUP.md).

A lock conflict, credential error, network failure or full repository is recorded in
`backup.last_run.restic` with a stable `error_code`; the local snapshot remains on disk and older
restore points are not pruned. A retried snapshot with the same SHA-256 reuses the existing restic
snapshot instead of creating a duplicate. The adapter never runs `forget`, `prune` or `unlock` and
never overwrites production data.

## Operations CLI

`fleetopsctl` exposes the maintenance operations directly against the local database, so they work
when the Control Plane is down and do not add a second administrative HTTP surface.

### Authorization and audit semantics

These commands are deliberately **local operator commands, not an RBAC API**. Authorization is the
filesystem boundary: the data directory is created `0700` and the command must run as the same
non-root service user that owns the database, WAL, backup directory and status document. A user
without access to that directory cannot open the database at all. The commands do not call the
REST or MCP surface, do not read an API credential, and therefore do not inherit RBAC roles,
scopes or account sessions.

Because they run without the Control Plane process and its checkpoint signing key, these commands
do **not** append to the hash-chained audit log. They must be treated as a recovery/maintenance
window: use OS-level operator access control and host audit for who ran them, and use the
server-side audited paths for anything that must be attributable in the FleetOps audit chain. This
is the explicit trade-off of an offline recovery tool; a future server-side maintenance API would
be the RBAC-and-audit path. The status document records what each command did, and the JSON output
is the command's own report.

```sh
fleetopsctl --data-dir /var/lib/fleetops maintenance status
fleetopsctl --data-dir /var/lib/fleetops maintenance checkpoint --mode truncate
fleetopsctl --data-dir /var/lib/fleetops maintenance integrity-check
fleetopsctl --data-dir /var/lib/fleetops maintenance vacuum
fleetopsctl --data-dir /var/lib/fleetops maintenance backup
fleetopsctl --data-dir /var/lib/fleetops maintenance verify-restore --backup /var/lib/fleetops/backups/fleetops-backup-....sqlite
```

All commands print one indented JSON document with stable field names; the output is not localized.
`status` reads the status document and the database footprint. `checkpoint` runs PASSIVE, FULL,
RESTART or TRUNCATE. `integrity-check` runs `integrity_check` and `foreign_key_check`. `vacuum`
rewrites the file and needs free space for a second copy; it is never scheduled. `backup` runs one
backup with the same verification as the scheduler. `verify-restore` proves a chosen snapshot in
the isolated workspace and prints the row counts.

## Operational limits

- The heartbeat ledger is the deduplication key for delayed Agent replays. Keep
  `--retention-heartbeats` at least as long as the Agent offline buffer (default 7 days), or a
  very old replayed heartbeat can be accepted as new; liveness still uses server receive time.
- Event retention should cover the notification event lookback (default 24 hours). Deleting an
  event before the notification pipeline observes it means the push is never produced.
- A metric-batch row is removed only after its samples and aggregates are gone, so keeping raw
  samples longer than aggregates keeps the batch metadata until the last child expires.
- `notification_retention_segments` rows are the explanation of a removed terminal delivery and
  are deliberately retained; they are one small row per removed notification, not a copy of the
  message.
- Shutdown waits for an in-flight retention sweep or backup to return before the store closes, so
  the WAL is not checkpointed underneath a running operation. A very large backup can extend the
  stop time; the next start marks an unfinished attempt `interrupted`.

## Failure behaviour

| Condition | Result |
|---|---|
| Disk full during a batch | transaction rolls back, run `failed` with `disk_full`, next tick retries |
| Database busy | bounded retry inside the store; run `failed` with `busy`, next tick retries |
| Cancellation or shutdown | run `interrupted`; the cutoff resumes next start |
| Unreadable status document | moved aside, a fresh document is written |
| Corruption detected by `integrity_check` | `fleetopsctl maintenance integrity-check` exits non-zero with `corrupt`; live data is not modified |
| Backup verification failure | new snapshot removed, older restore points untouched, run `failed` |
| Off-host Restic copy failure | run `failed` with the restic code; local snapshot and older restore points kept; no prune |
| Snapshot corruption during restore proof | restore verification fails, the bad snapshot is removed, older restore points remain |
| Foreign file in the restore workspace | cleanup refuses with `workspace_not_owned`; the new snapshot is kept, the foreign file is untouched, older restore points remain |
| Prune failure | backup remains successful, warning recorded in `detail` |
| WAL checkpoint failure | cleanup result is kept, run `failed` with the checkpoint error recorded |

## Verification

`make maintenance-verify` and the `maintenance` GitHub Actions job run the retention, protection,
batch-resume, WAL-bound, corruption, status, backup/restore and CLI tests with the race detector.
When the off-host copy is configured, `make restic-verify` and the separate `restic` job prove the
fixed argv, Secret hygiene, backend validation, failure codes, idempotent retry and restore drill;
see [BACKUP.md](BACKUP.md).
The corruption cases inject garbage into the middle of a real snapshot and a real database, the
WAL case disables auto-checkpointing so the explicit maintenance checkpoint is observable, and the
local-operations case proves the commands work without API configuration and do not append audit
records. A dedicated case runs `verify-restore` immediately before `backup`, and another leaves a
foreign file in the backup workspace to prove the cleanup refuses without deleting the new
snapshot.
The job asserts the named acceptance tests by name, fails on any `--- SKIP:` anywhere in its log,
and treats a skipped test as missing. Everything runs on temporary local directories with the real
SQLite driver and the real verification path; no VPS, real credential, physical device or manual
deployment is involved.
