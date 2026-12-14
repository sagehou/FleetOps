# Compose configuration snapshots, diff and restore (Issue #55)

This page records what the Agent reads from an adopted Compose project, what it never reads, how a
snapshot is fingerprinted and compared, and how an approved restore reaches the host without the
Agent writing a file itself. The normative sources remain Issue #1, the frozen contract in
`api/openapi` and the documents they point to; this page explains the implementation.

## Authority

The node-local Compose files stay the runtime authority. FleetOps does not become the source of
truth for a project:

- A snapshot is evidence of what the node had at one instant, not a desired state.
- A restore applies one stored snapshot through an approved, typed operation. It never applies a
  Control Plane-authored configuration and never overwrites an unauthorized local edit.
- The Agent records the project working directory and config-file references it observed on its
  containers. The Control Plane receives the safe projection, not the files.
- Git integration is not part of this Issue and cannot become a second authority. A Git failure
  has no path into snapshot collection or restore.

## What is collected

| Field | Source | Notes |
|---|---|---|
| Project name, service names | Compose `services:` map | Validated names; bounded count |
| Image reference | `image:` | The reference, never a pulled layer |
| Image digest | Container observation | A resolved `sha256:…`, when the Engine reported one |
| Ports | `ports:` strings | The controlled string form; an unsupported long-form map makes the snapshot incomplete |
| Environment variable names | `environment:` map/list keys | **Names only**; values are never stored |
| Resource limits | `deploy.resources.limits` / `mem_limit`, `cpus`, `pids_limit` | Rendered as Compose wrote them; no lossy unit conversion |
| Mounts | `volumes:` list | Type, volume name, container target and read-only flag. A bind host path is dropped |
| Working directory | `working_dir:` | Service-level value; the project root is a separate reference |
| Env-file references | `env_file:` | The name/path reference only; the file is never opened |
| Secret names | `secrets:` map/list keys | The secret name only; a `file:` target is never read |
| Network and volume names | Top-level `networks:` / `volumes:` and service references | Names only |

Every other declared service key is recorded in `uncollected`. A declared key with an empty value
is in `declared` while an absent key is in neither list, so "declared but not collected" is
distinguishable from "absent" and from "empty". The value of an uncollected key is never read.

## The sensitive boundary

The following are never read, stored, fingerprinted or logged:

- `.env` files, whether referenced by `env_file:` or named directly;
- Compose secret files (only the secret name is kept);
- the values of container or Compose environment variables (only names are kept);
- private-key material anywhere in a Compose file;
- the contents of any business mount or bind source;
- a bind mount's host path (`source:`).

The Compose file itself is metadata-only when it contains an inline environment value or a
private-key marker: the file is hashed, its controlled structure is parsed, but its bytes are not
retained anywhere and the snapshot is not restorable. A `.env` neighbour is never opened merely
because it sits beside a Compose file.

The proof is `TestSensitiveValuesAndFilesNeverReachASnapshot` and
`TestPrivateKeyFileIsMetadataOnly`: real secret strings, a private-key body, an `.env` sentinel and
a mount-content sentinel are placed in the fixture, then the encoded snapshot and the collector log
are searched for each. The field names (`DB_PASSWORD`, `.env`) remain present; the values do not.
`TestSnapshotJSONHasNoFileBody` proves the local Compose body is excluded from the safe projection
even when the Agent retains it in its own 0600 database.

## Snapshot and fingerprint

A service snapshot is a `drift.Fingerprint` of kind `compose_service`, computed with the Issue #22
canonical rules: sorted field names, full-value hashes, no observation timestamp, no display name.
The field table is:

```
project, service, image, image_digest, ports, env_names, limits, mounts, working_dir,
replicas, declared, uncollected
```

The project envelope adds the reference sets the #22 projection does not carry: the source file
relative paths and SHA-256s, the env-file and secret names, and the network and volume names. The
project digest is a SHA-256 of a canonical JSON document containing the sorted service key/digest
pairs and the sorted file hashes. It is not a second fingerprint scheme; it is the #22 canonical
form applied to the project envelope. `TestSnapshotDigestIsReproducible` proves the digest is
independent of container order and observation time; changing the image changes it.

A snapshot is `complete` only when every declared controlled field was read and every file was
parsed. A sensitive or oversized file, an unsupported construct, an inconsistent working directory
or a protected container makes the snapshot incomplete. An incomplete snapshot is history, never a
restore candidate.

## Diff

`CompareSnapshots` matches services and files by stable key and returns only the changed entries:

- a service is `added`, `removed` or `modified`; the field list is the #22 structured change, so a
  sensitive field is the `<redacted>` placeholder;
- a file is `added`, `removed` or `modified` by SHA-256; a sensitive file changes by hash only;
- the diff digest is a SHA-256 of the sorted change entries and both snapshot digests, with no
  capture instant. `TestDiffIsReproducibleAndRedacted` compares the same pair twice and searches the
  encoded diff for the fixture secrets; `TestDiffIgnoresCaptureTime` proves observation time cannot
  manufacture a change.

The output is bounded by `MaxDiffChanges`. A diff is a structured value, never a raw text diff,
and it is never the input to a write.

## Restore

Restore is a controlled operation, not a file write by the Agent:

1. The Agent builds a **dry-run** plan from a stored snapshot. The plan names the project, service
   set, live container set, named volumes, networks and the exact relative path and SHA-256 of every
   file. Its `plan_id` and `fingerprint` are the same canonical digest.
2. The Control Plane authorizes the plan (`plans.create` plus `resources.read`), stores it and audits
   `compose.restore.planned`. It never executes; the existing #25 plan/approval pipeline binds the
   plan to a task.
3. Approval requires `plans.approve` and a fresh second factor. The Control Plane re-reads the
   snapshot and refuses a plan whose fingerprint no longer matches (`plan_fingerprint_mismatch`) and
   audits the refusal.
4. The Agent re-verifies the stored snapshot (digest, completeness, protected scope, every retained
   body's hash) and rebuilds the plan. A changed snapshot, file hash, service set or container set
   invalidates the approval with `ErrConflict`.
5. The Agent calls the typed `Restorer` adapter. The production adapter is the #52 restricted
   privileged helper: one operation, one concrete target set and the approval binding. There is no
   command, argv, arbitrary path or shell in the request.
6. The adapter applies all files or none. A definite refusal is `ErrNotApplied`; a failure that may
   have landed is `ErrUncertain`; a partial application is never reported as success.
7. The Agent runs its health probe after a successful apply. A failed probe asks the adapter to roll
   back (`ErrRolledBack`) or reports `ErrHealthFailed` when rollback is unavailable; a failed
   rollback is `ErrUncertain`.

`TestRestoreUsesTheTypedAdapterAndRequiresApproval` proves the adapter is called only with an
approved, matching plan and receives the exact file bodies. `TestRestoreFailureDoesNotApplyHalf`
proves a failed adapter is never recorded as applied. `TestRestoreHealthFailureRollsBack` proves the
rollback path and the failed-rollback uncertainty. `TestRestorePlanRejectsAChangedBody` proves a
body that no longer matches its hash never reaches the adapter.

## Protected scope and path guards

- The project must be in the Agent's adopted/managed allowlist. An empty allowlist collects and
  restores nothing.
- `IsProtectedProject` refuses FleetOps' own projects, Kubernetes system projects and the
  `fleetops-`/`kube-`/`systemd-`/`docker-` families by default.
- A project containing a container on the #21 protected list (`domain.IsProtectedContainerName`) is
  observed as protected and never restored. The Agent repeats the check against the live containers
  before it plans an approval and before it calls the adapter.
- The project root must be absolute, outside `/` and traversal-free. Its symlinked form is resolved
  once; every later component is checked against the resolved directory.
- A config file reference must be under that root, a plain regular file, with each path component in
  `[A-Za-z0-9._-]`. A `..` segment, a symlink in any component, a non-regular file and an escaping
  path are refused before the file is opened. The file is opened with `O_NOFOLLOW` and its identity
  is compared with the earlier `Lstat`.
- Restore paths are relative to the recorded root and are checked again against the root and every
  existing component before the plan is approved. `TestPathEscapeAndSymlinkAreRefused` and
  `TestRestorationRejectsAnEscapingSnapshot` cover both collection and restore.

## Storage

Agent (`agent-state.db`, migration level 11):

| Table | Purpose |
|---|---|
| `agent_compose_snapshot` | one row per `(node, project, digest)`: capture instant, complete flag, the safe snapshot JSON and the local file bodies. The body column is separate so a projection read never selects it |

The Agent keeps at most `DefaultMaxComposeSnapshots` (100) snapshots per project. A snapshot is
immutable; the only write is an idempotent insert of the same digest, and the only delete is the
history bound. The history is read back newest first by `ComposeStore.ListSnapshots`.

Control Plane (`controlplane.sqlite`, migration `0031`):

| Table | Purpose |
|---|---|
| `compose_snapshot` | the safe projection, keyed by `(node, project, digest)`; no file-body column |
| `compose_restore_plan` | the immutable dry-run plan, keyed by the plan fingerprint; a schema trigger refuses UPDATE |

The Control Plane has no ingestion route in this Issue: the contract publishes none. The repository
and the authorized read/plan/approval service are complete and tested; the adapter that publishes
the route is a thin mapping over them. The route and the upload path are #3/#55 follow-ups, not a
silent second contract.

## Authorization and audit

`internal/operations/composeconfig` authorizes every method server-side:

- a human principal with a non-empty node scope is required; an Agent principal has no path;
- read requires `resources.read`, plan creation requires `plans.create` and `resources.read`,
  approval requires `plans.approve` plus a second factor no older than five minutes;
- a node outside the caller's direct or resolved group scope is refused with `403` and an
  `authz.denied` record;
- a successful plan writes `compose.restore.planned`; a successful approval writes
  `compose.restore.approved`; a non-restorable snapshot writes `compose.restore.refused` at
  `failure` outcome. The events carry the plan ID, fingerprint, snapshot digest and project, never
  a file body.

`TestComposeServiceDeniesOutOfScopeWithAuthzDenied` asserts the 403 and the denial record;
`TestComposeServiceAuditsPlanAndApproval` asserts both audit actions and their actor;
`TestComposeServiceApprovalNeedsFreshStepUp` asserts the step-up refusal.

## Operational limits

| Limit | Default | Where it lives |
|---|---|---|
| Services per project | 256 | `MaxServices` |
| Source files per project | 32 | `MaxFiles` |
| Compose file size | 1 MiB | `MaxFileBytes` |
| Retained body per file | 1 MiB | `MaxContentBytes` |
| Ports / env names / mounts per service | 256 / 512 / 128 | package constants |
| Snapshot history per project | 100 | `state.DefaultMaxComposeSnapshots` |
| Diff entries | 512 | `MaxDiffChanges` |
| Approval step-up window | 5 minutes | `DefaultStepUpWindow` |

A project with no containers is not collected: it is not currently observed. A container list
failure is returned to the caller and never read as an empty project. A large or sensitive Compose
file contributes metadata and a hash, never a body, and its project is not restorable.

## Validation

`make compose-test` runs the Agent package, the Agent state store, the Control Plane repository and
the operations service under the race detector, with a fixture Compose tree and fakes. The `compose`
CI job repeats the reproducibility and restore-binding cases, asserts every named acceptance test
reported `--- PASS`, and treats a skip as missing.

| Acceptance item | Named test |
|---|---|
| Controlled snapshot content and fingerprint | `TestSnapshotCapturesControlledFieldsAndFingerprint` |
| Reproducible digest | `TestSnapshotDigestIsReproducible`, `TestDiffIgnoresCaptureTime` |
| Secret boundary | `TestSensitiveValuesAndFilesNeverReachASnapshot`, `TestPrivateKeyFileIsMetadataOnly`, `TestSnapshotJSONHasNoFileBody` |
| Declared vs collected vs absent | `TestParserDistinguishesDeclaredFromCollected` |
| Structured, reproducible, redacted diff | `TestDiffClassifiesAddedRemovedAndModified`, `TestDiffIsReproducibleAndRedacted` |
| Restore through the typed adapter | `TestRestoreUsesTheTypedAdapterAndRequiresApproval` |
| Restore failure leaves no half apply | `TestRestoreFailureDoesNotApplyHalf`, `TestRestorePlanRejectsAChangedBody` |
| Health probe and rollback | `TestRestoreHealthFailureRollsBack` |
| Protected project/container refusal | `TestRestoreRefusesProtectedAndSensitiveSnapshots`, `TestRestoreRefusesAProtectedLiveContainer` |
| Path escape and symlink refusal | `TestPathEscapeAndSymlinkAreRefused`, `TestRestorationRejectsAnEscapingSnapshot` |
| Agent history and tamper detection | `TestComposeStorePersistsAndReadsBackSnapshot`, `TestComposeStoreIsIdempotentAndNewestFirst`, `TestComposeStoreHistoryIsBounded`, `TestComposeStoreRefusesATamperedSnapshot` |
| Control Plane scope, authorization and audit | `TestComposeRepositoryReadsSnapshotsUnderScopeAndStoresPlans`, `TestComposeServiceReadsUnderTheCallersScope`, `TestComposeServiceDeniesOutOfScopeWithAuthzDenied`, `TestComposeServiceAuditsPlanAndApproval`, `TestComposeServiceApprovalNeedsFreshStepUp` |

## Deliberately not delivered

| Concern | Owner / status |
|---|---|
| The published REST/MCP route for Compose snapshots and restore plans | #3 (the service and repository are complete; no frozen route exists) |
| Uploading an Agent snapshot to the Control Plane | #3/#55 follow-up; the current slice stores and reads the projection on both sides but publishes no ingestion event |
| Git correlation/sync | optional by the Issue; it never becomes the runtime authority |
| Applying a Compose change outside a stored snapshot | not a supported operation; restore is snapshot-bound |
| Reading `.env`, secret files, environment values, private keys or mount contents | forbidden by this Issue and by `docs/SECURITY-INVARIANTS.md` |
