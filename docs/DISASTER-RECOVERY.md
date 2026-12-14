# FleetOps Disaster Recovery

Owner: Issue #51. Consumers: the disaster-recovery service in
`internal/controlplane/disasterrecovery`, the `fleetopsctl disaster-recovery` operator commands and
every operator who has to prove an application-consistent restore point works.

This page documents the unit of backup, the application-state document, the shadow restore drill,
the checkpointed recovery workflow, the failure codes, retention and the operations limits. The
normative sources remain Issue #1, `docs/MAINTENANCE.md`, `docs/BACKUP.md`, `docs/PERSISTENCE.md`
and `docs/SECURITY-INVARIANTS.md`.

## What is backed up

A **batch** is the unit of a complete application state. It is not a database backup with a
sidecar. A batch is available only when **both** required members are present and checksum-verified:

| Member | Kind | Contents |
|---|---|---|
| `database` | `fleetops-backup-<batch-id>.sqlite` | the Issue #28/#50 verified SQLite online snapshot of the Control Plane database |
| `application_state` | `application-state.json` | the per-node application projection: node configuration, public Agent identity references, credential references, configuration fingerprints and effective Resource Graph relationships |

Both members carry the same batch id. The database member is the verified `VACUUM INTO` snapshot
produced by Issue #28 and copied off-host by the Issue #50 Restic adapter; the application-state
member is a single canonical JSON document built from the Control Plane's node, identity,
credential, drift and Resource Graph projections.

A missing member is never reported as success. A batch that cannot produce or verify both halves is
recorded with status `unavailable` and a stable error code:

- `snapshot_unavailable` — the database member is missing or unreadable.
- `state_snapshot_unavailable` — the application-state member is missing or unreadable.
- `verification_failed` — a member's checksum, the state document's per-shard checksums or the
  document's aggregate digest do not match.
- `batch_unavailable` — the batch carries fewer than the two required members.

A batch directory also contains a self-contained `batch.json` manifest with the same batch id,
timestamps, member paths, checksums, sizes and status. The manifest is a convenience copy: the
database is the durable index, and the two member files are the restore inputs.

The application-state document contains **no secret value**. Agent credentials are stored as
hashes; the document carries credential references by id, kind, status and identifier only. It also
carries no private key material and no drift payload. A dedicated test scans a produced document for
a seeded secret hash and for secret-looking field names.

## Batch layout and status

Each batch is a private directory under the batch root:

```
<data-dir>/disaster-recovery/batches/batch-<id>/
  fleetops-backup-<id>.sqlite        verified SQLite snapshot
  fleetops-backup-<id>.sqlite.manifest.json
  application-state.json             per-node application projection
  batch.json                         self-contained manifest
```

Batch statuses are stable machine values:

| Status | Meaning |
|---|---|
| `creating` | an attempt in progress; members are added as each half is produced |
| `available` | both members exist and verify |
| `unavailable` | the attempt stopped without a complete pair, with a stable error code |

A batch that was `available` and later loses a member is downgraded to `unavailable` on the next
read, and the downgrade is persisted. A batch list (`fleetopsctl disaster-recovery list`) reports the
id, creation time, member paths, sizes, checksums, status and the latest drill for each batch.

## Shadow restore drill

A drill restores a batch into a **shadow target**: a temporary directory under the private drill
root, never the live database directory. The drill:

1. loads the batch and verifies both member files and the application-state document;
2. creates a fresh empty target under the drill root;
3. restores the database member into `<target>/database` and verifies it (integrity, foreign keys,
   schema ledger, required tables and audit-chain state);
4. verifies the application-state document and its per-shard checksums;
5. removes the shadow target.

The target guard refuses, without touching the target or production data:

- a target that is not under the configured drill root;
- a filesystem root, a symlink or a non-directory;
- a target that already contains entries (a drill never overwrites);
- a target that overlaps the live database file, the backup directory or the restore workspaces.

A successful drill records `database_verified`, `state_verified` and `cleanup_removed`. A drill that
cannot clean up its target is recorded as failed with `cleanup_failed` rather than being reported as
a verified restore point.

## Recovery workflow

The workflow is a checkpointed sequence with a fixed order and explicit prerequisites:

| Step | Prerequisite | What it proves |
|---|---|---|
| `stop_writes` | a write-freeze hook is configured | a durable freeze marker is created; the Control Plane refuses mutating HTTP requests until it is removed |
| `take_snapshot` | writes are stopped | a complete application-consistent batch exists |
| `backup` | the batch exists | the batch is committed; an off-host copy is attempted when a backup engine is configured |
| `restore_target` | the batch is available | a shadow target is created and the database half is restored |
| `verify` | the restore target exists | both the database and the application-state half verify, and the shadow target is cleaned up |
| `resume_writes` | the workflow reached the end | the freeze marker is removed and writes can resume |

Each step is persisted with a start/finish instant, a status, a stable error code (on failure),
bounded detail and an evidence object. A failed step **stops the workflow immediately**: no later
step runs, and every completed step remains readable from the database. If the failure happened
after writes were frozen, the runner performs a best-effort resume and records the cleanup evidence
in the run's detail. The workflow never performs an automatic rollback of a restore and never
promotes a shadow target into production.

The write-freeze marker is the same file the Control Plane's HTTP adapter reads. While the marker
exists, mutating HTTP requests are refused with `dependency_unavailable`; read-only requests and
health probes stay available.

## Failure codes

Codes are stable machine values, not localized text.

| Code | Meaning | Operator action |
|---|---|---|
| `batch_not_found` | the requested batch does not exist | list batches and choose a real id |
| `batch_unavailable` | the batch does not carry both required members | inspect the member list; recreate the batch |
| `batch_conflict` | a batch directory or member row already exists | resolve the conflicting id and retry |
| `snapshot_unavailable` | the database member is missing or unreadable | restore the database half from the off-host copy |
| `state_snapshot_unavailable` | the application-state member is missing or unreadable | recreate the batch; the database half may still be usable |
| `backup_engine_unavailable` | an off-host copy is not configured or failed | configure a backup engine or run a local-only backup |
| `restore_target_unavailable` | the shadow target is unsafe or not under the drill root | choose a fresh private directory |
| `verification_failed` | a checksum, the state document or the restored ledger does not verify | do not promote the batch; inspect the mismatch |
| `quiesce_unavailable` | no write-freeze hook is configured | configure the freeze marker before running the workflow |
| `freeze_failed` | a freeze marker already exists or could not be written | inspect the marker and remove it deliberately |
| `resume_failed` | writes could not be resumed after a failure | remove the marker manually after confirming consistency |
| `cleanup_failed` | the shadow target could not be removed | remove the target manually |
| `prune_failed` | a batch file or row could not be removed | inspect the file and retry retention |
| `invalid_configuration` | a path, retention or hook argument is rejected at startup | fix the flag and retry |
| `canceled` / `timeout` | the operation was interrupted | the next run retries; no automatic rollback |
| `internal_error` | an unclassified recovery failure | read the bounded detail and the logs |

## Retention

The newest `--retain` batches are kept (default 7, maximum 100). `fleetopsctl disaster-recovery
prune --retain N` removes older batch directories, their member files, their drill history and their
rows. A batch whose latest drill is still running is skipped so retention cannot delete a target
that is being verified.

## Operations CLI

These commands are **local operator commands, not an RBAC API**, exactly like
`fleetopsctl maintenance`. Authorization is the filesystem permission on the data directory and they
work while the Control Plane is down. They do not call the REST or MCP surface and therefore do not
append to the hash-chained audit log; use OS-level operator access control and host audit for who
ran them, and use the server-side audited paths for anything that must be attributable in the
FleetOps audit chain.

```sh
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery status
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery list
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery backup --reason "pre-upgrade"
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery drill --batch <id>
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery drill --batch <id> --target /tmp/empty-dir
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery prune --retain 7
fleetopsctl --data-dir /var/lib/fleetops disaster-recovery workflow --reason "recovery drill"
```

All commands print one indented JSON document with stable field names; the output is not localized.

The Control Plane reads the same write-freeze marker as the workflow:

```sh
fleetops-controlplane --data-dir /var/lib/fleetops --write-freeze-file /var/lib/fleetops/disaster-recovery/write.freeze
```

## What this build does not do

- It does not stop or restart Docker volumes, system configuration or arbitrary files. The
  write-freeze gate is an application HTTP write gate; it is not a host-level freeze hook.
- It does not restore a single file, a directory or a Docker volume directly. The unit of restore is
  a complete batch; a single-file restore is a future Issue.
- It does not switch external DNS or promote a shadow target into production automatically. A verified
  shadow copy is an evidence artifact; promotion is an operator decision.
- It does not perform an automatic rollback of a restore or an automatic switch between replicas.
- It does not run Restic repository management. Off-host copying is the Issue #50 Restic adapter's
  contract; this build records a local-only backup when no engine is configured and reports
  `backup_engine_unavailable` when a configured engine fails.
- It does not prune the off-host repository. Retention here removes local batch directories only.

## Verification

`make drills-verify` and the `drills` GitHub Actions job run the batch-availability, missing-member,
shadow-drill, production-protection, checksum-failure, workflow-failure, batch-list, retention and
application-state-secret tests with the race detector, plus the local operator commands. The job
asserts the named acceptance tests by name, fails on any `--- SKIP:` anywhere in its log, and treats
a skipped test as missing. Everything runs on temporary local directories with the real SQLite
driver; no VPS, real credential, physical device, Restic binary or manual deployment is involved.
