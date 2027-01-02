# FleetOps Persistence

Owner: Issue #4. Consumers: every module that stores Control Plane state.

This page documents the storage contract, the connection policy, the migration convention and the
backup/restore procedure. The normative sources remain Issue #1, `docs/ARCHITECTURE.md` and
`docs/SECURITY-INVARIANTS.md`; this page explains how the implementation satisfies them.

## Layering

```
internal/app                    application services (authorization, business rules)
        |
internal/persistence            storage contract: interfaces, errors, page types. No SQL.
        |
internal/persistence/sqlitestore SQLite implementation: repositories, migrations, mapping
        |
internal/persistence/migrate    forward-only migration runner
internal/storage/sqliteconn     the only package that imports the SQLite driver
internal/storage/sqlitebackup   consistent snapshot and isolated restore verification
```

Two rules are structural rather than conventional:

- **No SQL above the implementation.** `internal/persistence` declares interfaces and error
  sentinels only. An application service cannot open a transaction, write a statement or depend on a
  driver type, because none of those exist in the package it imports.
- **One driver import.** `internal/storage/sqliteconn` is the only file set that imports
  `modernc.org/sqlite`. The driver is pure Go, so the cross-build needs no CGO toolchain and the
  AMD64/ARM64 binaries build from the same source.

## Connection policy

Every database is opened by `sqliteconn.Open` with two pools:

| Pool | Connections | Purpose | Extra pragma |
|---|---|---|---|
| writer | exactly 1 | every write, migrations, backup | `_txlock=immediate` |
| reader | `ReadConnections` (default 4) | every read | `query_only(1)` |

The pragma set is fixed and pinned by `TestPragmaContractIsPinned`:

```sql
PRAGMA journal_mode = WAL
PRAGMA synchronous = FULL
PRAGMA foreign_keys = ON
PRAGMA busy_timeout = 5000
PRAGMA wal_autocheckpoint = 1000
```

`Settings.Fingerprint()` is a SHA-256 over exactly those statements. It exists so the Control Plane
and the Agent database (Issue #5) can assert they are configured identically at runtime instead of
relying on a code review. **Changing any pragma changes the fingerprint and breaks that test
deliberately.**

Why one writer:

- SQLite admits one writer at a time regardless, so a single-connection pool turns self-inflicted
  `SQLITE_BUSY` between our own goroutines into a queue instead of an error.
- `BEGIN IMMEDIATE` takes the write lock at `BEGIN`, so contention fails at a known point instead
  of surfacing as a `COMMIT` error after the work is done.
- A write transaction that must fit in one connection stays short, which is the documented rule.

### Busy handling

`Store.WriteTx` retries a whole transaction function on `SQLITE_BUSY`/`SQLITE_LOCKED` with
exponential backoff and jitter, bounded by `BusyAttempts` (default 5). A retry replays the function,
so a caller must pass an operation whose side effects are the SQL statements themselves.

Every attempt is counted. `Store.Health` reports `BusyRetries` and `BusyFailures`, so contention is
observable without enabling debug logging. A write that exhausts the budget returns `ErrBusy`; it is
never silently dropped.

### Filesystem guard

The guard is on by default. `AllowNetworkFilesystem` is the only way past it, and that polarity is
deliberate: the project baseline forbids a live WAL database on shared NFS, so the unsafe state has
to be requested explicitly rather than forgotten. Both `sqliteconn.Config` and `sqlitestore.Config`
default to refusing, and the store forwards the option rather than deriving it, so a caller cannot
reach NFS by leaving a field at its zero value.

It refuses to open a database on a known network or cluster filesystem
(NFS, CIFS, SMB, Ceph, GlusterFS, Lustre, 9p, virtiofs, common FUSE network mounts). Detection parses
`/proc/self/mountinfo` rather than shelling out, because the runtime image has no `findmnt`, and the
longest matching mount wins so a bind mount is not shadowed by its parent.

This is a hard startup failure, not a warning: a shared NFS WAL database corrupts under concurrent
writers, and the failure mode is silent data loss.

## Migrations

### File convention

```
internal/persistence/sqlitestore/migrations/
  base/          0001_base_schema.sql
  profile/       0002_profile_preferences.sql
  telemetry/     0003_telemetry_ingestion.sql
  telemetry/     0004_platform_virtualization.sql
  notifications/ 0005_notification_delivery.sql
  policy/        0006_collection_policy_sync.sql
  auth/          0007_auth.sql
  bootstrap/     0008_bootstrap_enrollment.sql
  identity/      0009_identity_key_lifecycle.sql
  audit/         0010_audit_integrity.sql
  rbac/          0011_rbac.sql
  discovery/     0012_discovery_lifecycle.sql
  discovery/     0013_discovery_availability.sql
  tasks/         0014_task_engine.sql
  tasks/         0015_plan_approval_workflow.sql
  logs/          0016_log_sources.sql
  credentials/   0017_mcp_credentials.sql
  resourcegraph/ 0018_resource_graph.sql
  drift/         0019_config_drift.sql
  adaptive/      0020_metric_aggregates.sql
  packages/      0021_package_update_state.sql
  maintenance/   0022_notification_retention.sql
  maintenance/   0023_retention_indexes.sql
  packages/      0024_package_upgrade_lock.sql
  healthchecks/  0025_healthchecks.sql
  watchtower/    0026_watchtower_observation.sql
  dryrun/        0027_dryrun_impact_provenance.sql
  evidence/      0028_evidence_snapshot.sql
  systemdadmin/  0029_systemd_admin.sql
  stepup/        0030_task_reconciliation.sql
  redaction/     0031_evidence_redaction.sql
  compose/       0032_compose_config.sql
  disasterrecovery/ 0033_disaster_recovery.sql
  exportjobs/    0034_export_jobs.sql
  legalhold/     0035_export_legal_hold.sql
  adaptive/      0036_metric_aggregate_labels.sql
  mcpclient/     0037_mcp_client_configs.sql
  mcpexport/     0038_export_preauthorizations.sql
  skills/        0039_skills.sql
  sessionmfa/    0040_session_mfa_method.sql
  oidcmfa/       0041_oidc_challenge_identity.sql
  grantrevisions/ 0042_grant_revisions.sql
  tasks/         0043_task_step_confirmations.sql
  tasks/         0044_task_reconciliation_idempotency.sql
  tasks/         0045_unknown_observations.sql
```

- A file is named `NNNN_lower_snake_case.sql`.
- `NNNN` is a **global** version number, zero-padded, starting at 1 and contiguous.
- Each feature Issue owns its own directory and appends the next number. It never edits an existing
  file and never reuses a version.
- `sqlitestore/migrations.go` lists the directories to merge. A feature adds its directory there;
  the loader fails loudly on a duplicate or a gap, so a half-shipped history cannot reach production.

### Compose configuration (Issue #55)

The Control Plane stores only the safe projection of an Agent Compose snapshot. `compose_snapshot`
has `snapshot_json` and no file-body column: `.env`, Compose secret files, environment values,
private keys and mount contents cannot reach the Control Plane through this table. `compose_restore_plan`
is an immutable dry-run plan keyed by its canonical fingerprint; a trigger refuses UPDATE, and an
approval is an audit event rather than a row update.

The Agent keeps its own history in `agent_compose_snapshot` at migration level 11 and the
write-confirmation ledger `agent_task_write` at migration level 12. The ledger records the fixed
write identity before the Control Plane confirmation request, stores the matching permit before a
helper call, and keeps its request identity and terminal decision immutable; a trigger refuses
deletion. The safe projection and the local file bodies are separate columns so a history read
never selects a body. The body is retained only for a non-sensitive file and never leaves the node.

**Issues appending a migration** (current owners):

| Range | Owner | Status |
|---|---|---|
| 0001 | #4 base schema | shipped |
| 0002 | #4 Profile locale/timezone persistence | shipped |
| 0003 | #10 heartbeat ledger and liveness state | shipped |
| 0004 | #10 platform virtualization reported by the Agent | shipped |
| 0005 | #15 notification observation, queue and attempt ledger | shipped |
| 0006 | #11 policy revision audit, configuration token and create idempotency | shipped |
| 0007 | #8 credentials, MFA, sessions, setup state and OIDC bindings | shipped |
| 0008 | #9 bootstrap enrollment, public key metadata, key history and node-create idempotency | shipped |
| 0009 | #30 key rotation overlap deadline, idempotency records and durable signed-authorization nonces | shipped |
| 0010 | #33 audit chain state, signed checkpoints, anchor receipts and retention segments | shipped |
| 0011 | #31 custom roles, account role bindings, Agent permission and scope snapshots | shipped |
| 0012 | #17 discovery lifecycle state | shipped |
| 0013 | #17 discovery availability | shipped |
| 0014 | #20 task attempts, cancellation ledger, step parameter schema and queue indexes | shipped |
| 0015 | #25 plan idempotency, one-pending-approval rule and expiry indexes | shipped |
| 0016 | #19 registered log file allowlist | shipped |
| 0017 | #37 MCP Agent credentials and hash-only static/client/access-token secrets | shipped |
| 0018 | #40 typed relationships, conflict candidates, history and resource tombstones | shipped |
| 0019 | #22 configuration-drift projection | shipped |
| 0020 | #32 aggregated metric rollups and the baseline-reset token | shipped |
| 0021 | #24 package-update current-state projection and additive event type | shipped |
| 0022 | #28 explainable notification-delivery retention segment and trigger exception | shipped |
| 0023 | #28 indexes for the bounded retention queries | shipped |
| 0024 | #26 exclusive package-upgrade lock (renumbered from 0022 after a merge-order collision) | shipped |
| 0025 | #27 Healthchecks.io bindings and the durable check-in queue | shipped |
| 0026 | #23 current Watchtower availability/instance projection and append-only update correlations | shipped |
| 0027 | #42 immutable plan columns, impact provenance and target-version supersession | shipped |
| 0028 | #44 evidence snapshots, items, node index, declared gaps and retained conflicts | shipped |
| 0029 | #54 systemd unit management decisions and immutable drop-in revisions | shipped |
| 0030 | #43 append-only task reconciliation ledger (decision, evidence snapshot, attempt, operator, step-up, corrections) | shipped |
| 0031 | #45 two-stage redaction runs, attachment decisions, quarantine and appended releases | shipped |
| 0032 | #55 safe Compose snapshot projection and immutable dry-run restore plans | shipped |
| 0033 | #51 disaster-recovery batches, members, drills and workflow checkpoints | shipped |
| 0034 | #47 durable export jobs, scope index, attempt ledger, download ledger and cleanup queue | shipped |
| 0035 | #49 Legal Hold reminder marker and due-review index | shipped |
| 0036 | #84 metric aggregate labels, rebuilt primary key/index and `(node, series_key, labels, window_end)` read path | shipped |
| 0037 | #39 MCP client configuration records: one row per (owner, alias) holding the client profile, endpoint, credential reference, permission set and contract revision | shipped |
| 0038 | #48 durable MCP evidence-export preauthorizations, Q294 policy and one-shot expiry reminder marker | shipped |
| 0039 | #38 instance-level Skill identity, immutable revisions and per-target install locks | shipped |
| 0040 | #130 nullable verified local MFA method on server-side sessions | #131 |
| 0041 | #259 binds pending MFA to the originating OIDC identity | #259 |
| 0042 | #290 tracks scope and permission snapshot revisions | #290 |
| 0043 | #291 stores immutable single-use task step write confirmations | #291 |
| 0044 | #162 manual Unknown reconciliation idempotency key and unique per-task retry index | #162 |
| 0045 | #162 W04b bounded read-only Unknown observation requests and immutable terminal results | #162 |
| 0046+ | next feature Issue | append in a new directory |

Issue #47 appended 0034 after #51, #45 and #55 were merged, #49 appended 0035, #84 appended 0036,
#39 appended 0037, #48 appended 0038, #38 appended 0039, #130 appended 0040, #259 appended 0041, #290 appended 0042 and #291 appended 0043, then #162 appended 0044 and 0045. The global sequence is contiguous
from 1 to 0045 with no gap-filler files. A build that skipped a number would fail to load, so the
branch that lands last renumbers, exactly as 0022 -> 0024 and 0027 -> 0028 were renumbered.

### Grant revisions (Issue #290)

Migration 0042 preserves all existing grants. Only identities with scope rows receive the
explicit scope marker on upgrade. A later replacement sets the marker even for an empty set.
The user scope and Agent grant versions change in the authorization writer. Permission pruning
also invalidates the Agent version through a deletion trigger. Compare versions for equality
only. One replacement may advance the token more than once.

### OIDC challenge identity (Issue #259)

Migration 0041 adds a nullable identity reference to MFA challenges. An insert requires an enabled
provider and a binding belonging to the challenged user when that reference is present. Removing
the binding deletes its pending challenges and detaches consumed rows without resetting them. A provider update removes only its outstanding challenges.
Both changes roll back with the administrative transaction.

Older challenges have no reliable source. Upgrade and restore from older backups expire outstanding
login and enrollment challenges by setting their deadline to their creation time. Start those flows
again. Existing sessions, registered factors, setup challenges and audit records remain unchanged.
Use the verified pre-migration backup for rollback.

### Session MFA method (Issue #130)

`0040_session_mfa_method.sql` adds the nullable `sessions.mfa_method` column. SQLite accepts
`totp`, `recovery_code` or NULL. Existing rows stay NULL. Account enrollment and other sessions
cannot identify the factor used in a particular login. Restoring an older snapshot follows the
same rule. Take the usual pre-migration backup and use a verified compatible restore for rollback.

### Metric aggregate labels (Issue #84)

`0036_metric_aggregate_labels.sql` rebuilds `metric_aggregates` in place with the same columns,
foreign keys and kind-specific CHECK constraints plus a `labels` JSON object column defaulting to
`{}`. The primary key becomes `(batch_id, series_key, labels, window_start, window_end)`, so
same-series/same-window rollups for different dimensions coexist and a replay still deduplicates
per batch. Existing pre-#84 rows are copied with `{}` and remain readable through the empty-label
filter. The migration recreates the 0020/0023 indexes and adds
`metric_aggregates_dimension_idx (node_id, series_key, labels, window_end)` for the server read
path keyed by `(node, series_key, labels, window_end)`. The migration then runs `ANALYZE
metric_aggregates` so the rebuilt table's planner statistics are current instead of describing
the dropped pre-rebuild indexes. No `metric_batches` or `metric_samples` row changes, and no
existing label-free reader loses its data.

### Skills (Issue #38)

`0039_skills.sql` adds the instance-level Skill core. `skills` holds the stable name and template
kind; `skill_revisions` stores each verified declaration and its source provenance as an immutable
snapshot; `skill_installs` holds one row per scope/project target with the independent version lock
and pin state. The creation revision is retained when an install is uninstalled so prior provenance remains
explainable while new invocations stop. Tasks do not bind Skill versions in this Issue; uninstall
does not read or write task rows. The tables are additive and reference nothing outside the Skill
aggregate; the audit chain records who installed, updated, uninstalled or invoked a Skill, with the
declaration digest and result.

### Legal Hold (Issue #49)

`0035_export_legal_hold.sql` is additive on the #47 export row. It adds
`hold_last_review_reminded_at` and a partial index on `hold_next_review_at` for active holds. There
is no separate hold table: the Export ID is the hold identity, and `0034` already carries the holder,
reason, placement instant and next review instant. The marker exists so a 30-second sweep reminds a
cycle once instead of on every pass; it is cleared when a review decision resets the cycle.

### MCP evidence-export preauthorizations (Issue #48)

`0038_export_preauthorizations.sql` creates the durable grant that lets one Agent export evidence
without a per-export human confirmation. The row freezes the grantee, owning user, scope, category
whitelist, strict-only format, creator and expiry. It also records `allow_unscanned`, the explicit
Owner/Admin policy confirmation for the Q294 passphrase-protected-archive exception and the one-shot
`expiry_reminded_at` marker for the pre-expiry reminder. The update trigger permits only the one-way
revocation transition and the unreminded-to-reminded transition; DELETE is refused. Package bytes
and job rows stay in #47's tables.

### Evidence export jobs (Issue #47)

`0034_export_jobs.sql` keeps the frozen `exports` identity and rebuilds it with the job columns:
snapshot binding, attempt and lease, two-stage progress, failure code, private storage/staging key,
reserved bytes, the frozen creator authorization, cancellation/deletion timestamps, download grace
and the artifact-deletion marker. The rebuild also relaxes the 0001 CHECK that forced `ready_at`
and `integrity_sha256` to NULL on expiry: #47 must retain the package digest and manifest after the
ZIP is removed, while a ready/held row still must have both. `export_manifests` is rebuilt with the
parent so its foreign key follows the rename; every existing row is copied. The pattern is the same
one migration 0026 used for the notification pair.

Four additive tables make the lifecycle durable without a second export identity:

- `export_scope_nodes` is the list-query visibility index; `scope_instance` on the export row
  covers an instance-scoped package, which no node row can represent.
- `export_attempts` is the claim/lease ledger. A claim and its attempt commit together, and a
  replacement claim increments the attempt so the old worker's compare-and-set fails.
- `export_cleanup_queue` is one durable retry row per `(export, artifact|staging)`, with a lease,
  attempt count, `next_attempt_at` and a terminal `failed` state.
- `export_downloads` is the append-only authorized-delivery ledger. It stores the range bounds and
  the package digest, never package content.

The export row is never deleted: cleanup removes bytes, marks `artifact_deleted_at` and keeps the
Export ID, task binding, redaction record, manifest and SHA-256. The unique
`exports_idempotency_idx` is scoped to `(created_by_kind, created_by_id, idempotency_key)` and is
partial on non-empty keys, so a duplicate request cannot create a second job.

Issue #50 (the Restic off-host adapter) adds no migration: it stores no repository, plan or
snapshot table. The verified restic snapshot ID and checksum live in the mode-`0600` maintenance
status document next to the #28 restore point. See [BACKUP.md](BACKUP.md).

Versions claimed by in-flight branches are **not** reserved at the loader level: a build that skips a
number fails to load, because a history with a hole would apply later DDL on top of a schema no
migration ever described. A branch that lands last therefore renumbers, as 0022 -> 0024 did for the
package upgrade lock and 0027 -> 0028 did here. #54 took 0029, #43 took 0030 and #45 renumbered to
0031; the ordering was reserved before those branches landed. #55 landed last and took the next
free number, 0032. `migrations.go` records it.

`0023_retention_indexes.sql` adds the age-column indexes used by the bounded maintenance
queries: `metric_samples.sampled_at`, `metric_aggregates.window_end`, `metric_batches.received_at`,
`event_batches.received_at`, `tasks.finished_at` (partial) and a partial
`notifications.updated_at` index for terminal deliveries. The existing composite indexes lead with
a node/agent/series column and cannot serve a global oldest-first batch.

`0026_watchtower_observation.sql` extends two event-type CHECK constraints, but the two tables
cannot be rebuilt the same way. `events` has no child table, so it uses the single-table
drop/copy/rename pattern of 0021. `notifications` is referenced by `notification_attempts` with
`ON DELETE RESTRICT`; SQLite enforces RESTRICT immediately and `PRAGMA defer_foreign_keys` cannot
defer it, so a parent-only drop fails on any database with a delivery attempt. The migration
rebuilds the pair in one transaction: create the new parent and the new child pointing at it, copy
both, drop the old child, drop the old parent, rename the parent (which rewrites the new child's
foreign key to `notifications`), rename the child, then recreate the four queue indexes and the two
append-only attempt triggers. Migration 0005 is not edited. The upgrade test seeds a delivered
notification and its attempt at version 0025 and asserts the attempt count is unchanged and the
rebuilt foreign key still targets `notifications`.

`0027_dryrun_impact_provenance.sql` adds `plans.impact_provenance` (the analysis input and content
digest that make a frozen #41 impact snapshot reproducible), `plans.target_key` (the canonical
target-set digest used to version plans) and the write-once `superseded_by`/`superseded_at` marker.
It also adds a complete immutable-column trigger alongside the 0001 content trigger, covering the
approval window, flags, idempotency key, creator metadata and target/version columns, plus
write-once triggers for `approval_id` and the supersession marker. Legacy rows get an empty
provenance object and are refused at execution rather than given a fail-open path. See
[DRY-RUN.md](DRY-RUN.md).

### Runner behaviour

`migrate.Apply`:

1. Creates `schema_migrations` if absent (the only write a read-only start performs).
2. Compares the applied ledger against the embedded set. It fails closed on:
   - a **checksum mismatch** (`ErrChecksumMismatch`): the committed file changed after it was
     applied, which is a history rewrite;
   - an **unknown applied version** (`ErrSchemaTooNew`): the database came from a newer build;
   - a **dirty row** (`ErrDirtyMigration`): a migration started and never finished.
3. Calls `BeforeApply` before the first pending migration. Issue #4 uses it to take a verified
   backup of a **non-empty** database. A brand-new empty file is not snapshotted, because refusing to
   migrate it would block first-run setup.
4. Applies each migration in its own transaction. SQLite supports transactional DDL, so a failure
   leaves the database at the last successful version with a ledger that matches.

Applied migrations are never edited. If a schema change is needed after a release, it is a new
migration.

## Pagination

List operations take `Page{Cursor, Limit, Descending}`. The cursor is an opaque keyset token, so a
page stays stable when rows are inserted before it - `OFFSET` would shift and silently repeat or skip
a row. `Descending` reverses both the sort order and the cursor comparison together; reversing only
the sort would return the first page forever.

`Limit` is clamped by the implementation, not trusted from the caller.

## Schema conventions

- Identifiers are UUID text in canonical lowercase hyphenated form, checked by length and case.
- Every instant is UTC RFC 3339 with a fixed nine-digit fraction and a literal `Z`. Fixed width makes
  lexical order chronological, so index ranges and keyset pagination work. A local offset fails a
  `CHECK`.
- Every enum column is `TEXT` with a `CHECK` against the values in
  `internal/domain/contract/vocabulary.gen.go`. The database refuses an undeclared value.
- JSON columns are `TEXT` containing a JSON object or array, validated with `json_valid`. No query
  depends on key order.
- Booleans are `INTEGER` 0/1 with a `CHECK`; `NULL` cannot stand for false.
- Tables are `STRICT`.
- No PostgreSQL-specific SQL: no `SERIAL`, no `JSONB`, no arrays.

### Invariants enforced by the schema, not only by code

| Invariant | Mechanism |
|---|---|
| Audit is append-only | `BEFORE UPDATE` is refused; `BEFORE DELETE` is refused unless a matching `audit_retention_segments` row covers the sequence. The trigger itself checks only that sequence range. |
| Audit events carry chain linkage | `hash` and `prev_hash` are `NOT NULL` with a 64-hex `CHECK`; `audit_chain_state` serializes the next sequence and head |
| Signed audit checkpoints are immutable | `BEFORE UPDATE`/`BEFORE DELETE` triggers on `audit_checkpoints` raise `ABORT` |
| Notification attempts are append-only | `BEFORE UPDATE` is refused; `BEFORE DELETE` is refused unless a `notification_retention_segments` row explains the removal |
| Retention cannot leave an unexplained gap | the trigger guards the sequence range; the audit verifier additionally requires the segment to match its signed checkpoint id/hash and rejects overlap with retained rows |
| Agent audit records its owning user | `CHECK (actor_kind <> 'agent' OR owning_user_id <> '')` |
| A granted capability keeps its scope and constraints | `agent_capabilities.scopes` / `.constraints` are JSON columns written and read back unchanged; scope types are CHECKed against the contract |
| Plan content is immutable | trigger rejects any change to fingerprint, type, risk, targets, steps, impact or author |
| A plan executes at most once | `plans.task_id` is write-once and uniquely indexed |
| One task per plan | `UNIQUE INDEX tasks_plan_unique` on `plans.id` |
| An incomplete core cannot be described as valid evidence | `CHECK (core_complete = 1)` on `export_manifests` |
| A ready export has a digest | `CHECK ((status IN ('ready','held')) = (integrity_sha256 IS NOT NULL))` |
| A retired node has a retirement time | `CHECK ((status = 'retired') = (retired_at IS NOT NULL))` |
| A finished task has a finish time | `CHECK` over the terminal status set |
| An unknown outcome explains itself | `CHECK (status <> 'unknown' OR unknown_reason <> '')` |
| Policy tiers never get slower during an incident | `CHECK (sampling_severe <= sampling_anomaly <= sampling_normal)` |
| Profile locale and time zone are separate columns | table design in `0002` |
| An unsupported locale is not storable | repository validation plus the schema's canonical-spelling `CHECK` |
| A registered log path is relative and non-traversing | service validation plus `CHECK (kind = 'file')`, `CHECK (target NOT LIKE '/%')` and the repository's target validation |

## Ownership boundaries

Issue #4 owns the **base schema and the persistence interfaces**, not every aggregate's storage.
`docs/PARALLEL-WORK.md` assigns the rest explicitly. The tables exist and are tested here; the owning
Issue adds only its repository:

| Tables | Owning Issue |
|---|---|
| `metric_batches`, `metric_samples`, `event_batches`, `events`, `inventory_snapshots`, `resources` | #10, #40/#41 |
| `resource_relationships`, `resource_relationship_history`, `resource_relationship_conflicts`, `resource_tombstones` (migration 0018) | #40 |
| `collection_policies`, `collection_policy_revisions` (repository in `0006`) | #11 |
| `tasks`, `task_steps` (repository in `0014`, plus `task_attempts`, `task_cancellations`) | #20 |
| `plans`, `approvals` (repository and migration 0015 in #25; impact content in #42) | #25/#42/#43 |
| `audit_events` (append-only triggers live in 0001), `audit_chain_state`, `audit_checkpoints`, `audit_checkpoint_anchors`, `audit_retention_segments` (migration 0010) | #33 |
| `exports`, `export_manifests` | #44–#49 |
| `users` credentials, MFA, sessions, OIDC bindings | #8 |
| `log_sources` (migration 0016) | #19 |
| `mcp_credentials`, `mcp_credential_secrets` (migration 0017) | #37 |
| `package_update_state` (migration 0021) | #24 |
| `notification_retention_segments` and the explained-delete trigger (migration 0022) | #28 |

`users` and `profile_preferences` are owned by #4 because the Profile preference persistence is an
acceptance criterion of this Issue. `users` holds only the account directory row: id, login name,
display name, email and lifecycle state. There is no credential column, so a preference update
statement cannot name one.

## Backup and restore

### Online backup

`Store.Backup` produces a snapshot with `VACUUM INTO`, which SQLite documents as a consistent
snapshot of a live database. **This is the `VACUUM INTO` form of an online snapshot, not the
`sqlite3_backup_*` C API.** It is the single snapshot primitive Issue #4 established and tested;
using one form avoids two codepaths with different failure modes. The consistency argument is the
same one SQLite documents: `VACUUM INTO` evaluates against its own read transaction and writes a
self-contained file, so a concurrent writer's newer commit is simply not included and no torn page
reaches the snapshot.

- It runs outside a transaction (`SQLite` rejects `VACUUM INTO` inside one) and takes its own read
  transaction, so concurrent writers continue and their newer commits are simply not included.
- It writes a rollback-journal (single-file) database with **no `-wal` sidecar**, which
  `normalizeSnapshot` asserts rather than assumes: a snapshot with a WAL next to it would mean part
  of the data is outside the hashed bytes.
- The destination must not exist. Overwriting a snapshot destroys the restore point it represents.

### Verification

Every backup verifies itself before it is reported as successful:

1. `PRAGMA integrity_check` must return `ok`.
2. `PRAGMA foreign_key_check` must report no violation.
3. The schema version is read from `schema_migrations`.
4. Every user table is counted, so a truncated snapshot is visible.

A snapshot that fails any step is deleted and the call returns `ErrBackupFailed`. A corrupt file
never reaches the backup directory with a success status.

### Restore verification

`Store.VerifyRestore` restores into an **isolated workspace** and checks the copy. The live database
is never opened for write and never replaced, so verification can run on a schedule in production.

The workspace is cleared only if it contains nothing but the previous restore. A directory holding
anything else is refused (`ErrWorkspaceNotOwned`): "remove everything here" is the most dangerous
operation in the package, so it is guarded by an allowlist rather than a recursive delete.

`ApplyMigrations` proves forward compatibility: an older snapshot is migrated to the current schema
before checking, which is the property a restore point needs to stay useful after an upgrade.

The scheduled backup, its retention and the isolated restore proof are documented in
[MAINTENANCE.md](MAINTENANCE.md). The primitive here remains the storage contract; #28 owns the
policy and the schedule.

## Failure behaviour

| Condition | Detection | Result |
|---|---|---|
| Write lock contention | `SQLITE_BUSY`/`SQLITE_LOCKED` | bounded retry, then `ErrBusy`; counted in `Health` |
| Disk full | `SQLITE_FULL` | `ErrDiskFull`; the transaction rolls back, the file stays valid |
| Corruption | `SQLITE_CORRUPT`/`SQLITE_NOTADB`, `integrity_check` | `ErrCorrupt` / `ErrIntegrity` |
| Read-only file | `SQLITE_READONLY` | `ErrReadOnly` |
| Constraint violation | `SQLITE_CONSTRAINT` | `ErrConflict` |
| Network filesystem | mount table parse | startup failure, `ErrNonLocalFilesystem` |
| Edited migration | checksum comparison | `ErrMigrationDiverged` |
| Newer schema | unknown applied version | `ErrSchemaTooNew` |

A failed write is never reported as success and never silently dropped.

## Verification in GitHub Actions

The `persistence` job in `.github/workflows/ci.yml` runs:

```sh
make persistence-test          # race detector, coverage, full test log
make persistence-test-repeat   # -count=5 on the concurrency-sensitive tests
```

The repeat run exists because a single green pass does not prove a race is absent.

The job also:

- asserts the runner's workspace is a local filesystem, so a green run cannot be explained by an NFS
  mount;
- asserts that each named acceptance test actually ran, so a future refactor cannot drop the evidence
  while leaving the checklist ticked;
- uploads `dist/persistence/` (build metadata, test log, repeat log, coverage) as an artifact.

Disk-full and corruption are injected deterministically (`PRAGMA max_page_count`, a mid-file
overwrite) rather than by trying to exhaust the runner's disk, so the checks are reproducible and
need no privilege.

## Operational notes

- The database directory is created with mode `0700`; a snapshot inherits the same discipline.
- `Store.Close` runs a `TRUNCATE` checkpoint, which leaves a zero-length WAL and removes the `-shm`
  file. A clean stop is therefore distinguishable from a crash.
- The Docker volume holding the database must be a local persistent volume. The filesystem guard
  enforces this at startup.
- Retention, cleanup and the backup schedule belong to Issue #28; see
  [MAINTENANCE.md](MAINTENANCE.md). This Issue provides the primitive and the verification, not the
  policy.
