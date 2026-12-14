# FleetOps Restic Off-Host Backup

Owner: Issue #50. Consumers: the Control Plane maintenance scheduler, `fleetopsctl` operators and
Issue #51. The normative sources remain Issue #1, `docs/MAINTENANCE.md`,
`docs/PERSISTENCE.md` and `docs/SECURITY-INVARIANTS.md`.

This page documents the narrow Restic adapter: which backends it can reach, how credentials are
handled, the exact command surface, the restore drill, the failure codes and what it deliberately
does not do.

## Position in the product

FleetOps does not become a backup repository manager. The existing `vps-backup` /
`restic-gateway` components retain ownership of repository provisioning, account management,
credential distribution and repository-level retention. FleetOps consumes:

- a repository URL;
- a passphrase Secret file provisioned by that tooling;
- for S3, an AWS shared-credentials Secret file; and
- the verified SQLite online snapshot already produced by Issue #28.

The adapter schedules, executes, verifies and reports. It never writes a credential to SQLite,
never puts a secret in argv or the child environment, and never rewrites the existing backup
service's account or repository files. `--restic-init` is available for a dedicated repository
whose lifecycle is explicitly delegated to FleetOps; it does not touch `vps-backup` state.

## Enabling the copy

The off-host copy is disabled unless `--restic-backend` names one of the closed backend kinds.
Setting any backend option without naming a backend is a startup error rather than a silent
local fallback. A missing required backend field, Secret file or restore root also refuses startup.

| Flag | Required | Meaning |
|---|---|---|
| `--restic-backend` | yes | `local`, `s3` or `ssh`; empty disables the off-host copy |
| `--restic-password-file` | yes | Secret file containing the repository passphrase |
| `--restic-binary` | no | `restic` or an absolute path whose base name is `restic` |
| `--restic-cache-dir` | no | default `<data-dir>/cache/restic` |
| `--restic-restore-root` | no | private parent for restore drills; default `<data-dir>/restore/restic` |
| `--restic-init` | no | initialize the repository, print a JSON report and exit |
| `--restic-check` | no | run `restic check`, print a JSON report and exit |

An already-initialized repository makes `--restic-init` report success without proving that the
configured passphrase is correct. Run `--restic-check` after provisioning or rotating a Secret to
prove repository access and integrity.

### Local backend

| Flag | Required |
|---|---|
| `--restic-local-path` | absolute repository directory |

The directory does not have to exist before `--restic-init`. It must be on a local filesystem;
the same rule as the live SQLite database applies, because a local Restic repository is not a
shared-filesystem substitute.

### S3-compatible backend

| Flag | Required |
|---|---|
| `--restic-s3-endpoint` | yes, `https://host[:port]` (scheme and host only) |
| `--restic-s3-bucket` | yes |
| `--restic-s3-region` | yes |
| `--restic-s3-credentials-file` | yes, AWS shared-credentials Secret file |
| `--restic-s3-prefix` | no |
| `--restic-s3-profile` | no, default `default` |
| `--restic-s3-allow-insecure-http` | no; permits `http://` only for a loopback harness |

Restic itself needs create, read, list and lock permissions on the bucket and prefix; the adapter
does not manage bucket policy. The child environment receives `AWS_SHARED_CREDENTIALS_FILE`,
`AWS_PROFILE`, `AWS_SDK_LOAD_CONFIG=1` and `AWS_EC2_METADATA_DISABLED=true`. It never receives
`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` or `AWS_SESSION_TOKEN`. The credentials file is read
once to collect redaction fragments and then remains outside the database and status document.
Static access keys are the only supported credential source in this build; instance-profile
discovery is deliberately disabled so a misconfigured service cannot silently borrow a different
identity.

### SSH backend

| Flag | Required |
|---|---|
| `--restic-ssh-user` | yes |
| `--restic-ssh-host` | yes |
| `--restic-ssh-path` | yes, absolute path on the host |
| `--restic-ssh-port` | no; zero uses the service user's SSH configuration |

The repository URL is `sftp:user@host:/path`. The service user's `~/.ssh/config` and
`known_hosts` are the host-key and authentication policy; the adapter does not accept arbitrary
SSH options or a custom remote command. Schedule the Control Plane under a non-root service user
with a read-only deploy key or agent. Set `BatchMode yes` in that user's SSH configuration so a
missing key fails instead of prompting on a service with no terminal.

## Credential handling

The passphrase is passed to Restic only as `--password-file <path>`. The path is not a secret;
the bytes never appear in argv, the child environment, a log line, a SQLite column or the
maintenance status document. The adapter reads the file once into memory solely to redact known
values from captured Restic output, and discards it with the engine.

Rules:

- `RESTIC_PASSWORD` and `RESTIC_PASSWORD_COMMAND` are never set by FleetOps and are not inherited
  from the Control Plane process. The child environment is a minimal allowlist.
- stdout and stderr are each capped at 1 MiB per command. Captured detail is redacted against the
  passphrase and the S3 access-key ID, secret key and session token, whitespace-collapsed and
  bounded to 512 bytes before it reaches the status document.
- The status document remains mode `0600` outside SQLite; see
  [MAINTENANCE.md](MAINTENANCE.md).
- A Secret file should be mode `0600` where the platform allows it. A mode check is deliberately
  not hard-coded because Kubernetes Secret mounts commonly appear as `0644`; the file path is the
  operator-controlled boundary.

## Fixed command surface

There is no shell and no arbitrary flag list. The adapter builds every argv from constants and
validated backend fields, and starts the binary with `exec.CommandContext`.

| Operation | Command after the fixed global prefix |
|---|---|
| init | `init` |
| snapshots | `snapshots --json` |
| backup | `backup --json --stdin --stdin-filename fleetops.sqlite --host fleetops-controlplane --tag fleetops --tag control-plane --tag fleetops-checksum-<sha256>` |
| restore | `restore <snapshot-id> --target <empty-directory>` |
| check | `check` |

The global prefix is:

```text
--repo <repository> --password-file <secret-path> [-o <backend-option> ...]
```

`s3.region=<region>` and `sftp.port=<port>` are the only generated `-o` values. A snapshot ID is
validated as 8–64 hexadecimal characters before it reaches restore argv. A backup source must be a
regular, non-symlink, non-empty `fleetops-backup-*.sqlite` file whose header is a SQLite database;
the adapter will not upload an arbitrary file.

## Backup flow

1. Issue #28 produces `VACUUM INTO` snapshot, verifies it and restores it in isolation.
2. The adapter hashes that snapshot file.
3. It asks the repository for an existing snapshot carrying
   `fleetops-checksum-<sha256>`. A retried task with the same content reuses that snapshot instead
   of creating a duplicate restore point.
4. Otherwise it uploads the snapshot through stdin with the deterministic filename
   `fleetops.sqlite` and records the restic snapshot ID from the JSON summary.
5. It restores the new snapshot into a private `0600/0700` temporary directory, compares the
   restored SHA-256 with the source digest and runs the SQLite verifier.
6. Only then is the backup attempt recorded as successful. The local Issue #28 snapshot remains
   the restore point of record; the restic copy is the off-host copy.

The SQLite verifier requires a readable restored database, a non-zero table/index/foreign-key
count, the `users`, `nodes`, `audit_events` and `audit_chain_state` tables, exactly one audit-chain
state row and a migration ledger no older than the live ledger and no newer than this build. It
restores into a fresh workspace and never opens the live database for write.

## Status

The `fleetopsctl maintenance backup` command remains the local Issue #28 path and does not load a
restic backend. Off-host copies run in the Control Plane scheduler; `--restic-init` and
`--restic-check` are Control Plane one-shot flags.

The nested `restic` object is part of `backup.last_run` in `data/maintenance/status.json`:

```json
{
  "backup": {
    "last_run": {
      "status": "succeeded",
      "path": "/var/lib/fleetops/backups/fleetops-backup-....sqlite",
      "sha256": "...",
      "restore_verified": true,
      "restic": {
        "status": "succeeded",
        "backend": "s3",
        "repository": "s3:https://s3.example.test/fleetops-backups/control-plane",
        "snapshot_id": "...",
        "sha256": "...",
        "restored_sha256": "...",
        "size_bytes": 4096,
        "reused": false,
        "verified": true,
        "restore_verified": true,
        "schema_version": 28,
        "restore_tables": 20,
        "duration_ms": 1500
      }
    }
  }
}
```

The repository string contains no credential. `reused` reports the idempotent retry path.
`backup.last_successful` is only replaced when both the local snapshot and the off-host copy pass.
A failed off-host copy leaves the local snapshot and the previous last-successful record in place.

The `--restic-init` and `--restic-check` one-shot commands print one machine-readable JSON object
and exit non-zero on failure:

```json
{"operation":"restic-init","status":"succeeded","backend":"s3","repository":"s3:https://...","already_initialized":false,"duration_ms":42}
```

## Failure codes

Codes are stable machine values, not localized text. The same code is recorded in the nested
`restic.error_code` and the containing run's `error_code`.

| Code | Meaning | Operator action |
|---|---|---|
| `repository_locked` | another Restic process holds the repository lock | let the other process finish; the next scheduled run retries |
| `credentials_invalid` | wrong repository passphrase or rejected S3 credentials | repair the Secret file; never paste it into a ticket |
| `network_unavailable` | DNS, TCP, TLS, timeout or remote 5xx | check egress and the endpoint; the next tick retries |
| `disk_full` | ENOSPC or a full repository quota | free local space or expand the target; the local snapshot is kept |
| `permission_denied` | local filesystem or binary permission failure | fix ownership/mode of the repository or Secret file |
| `repository_not_initialized` | the repository has not been initialized | run `--restic-init` once against the intended backend |
| `repository_unavailable` | reachable backend but missing bucket/repository | restore the bucket/prefix; do not silently switch backends |
| `ssh_host_key_failed` | rejected or changed SSH host key | update `known_hosts` out of band and investigate the change |
| `snapshot_missing` | restore asked for an absent or invalid snapshot ID | list snapshots; do not guess an ID |
| `target_not_safe` | restore target is a root, symlink or non-directory | choose a fresh private directory |
| `target_not_empty` | restore target already contains entries | a restore never overwrites; choose an empty target |
| `verification_failed` | restored bytes or the SQLite/migration proof failed | keep the local snapshot; inspect the repository before retrying |
| `verification_unavailable` | no SQLite verifier was configured | fix the wiring; an unverified copy is not a restore point |
| `integrity_failed` | `restic check` found repository errors | do not prune; investigate the repository |
| `binary_missing` | the configured Restic executable could not start | install Restic or correct `--restic-binary` |
| `canceled` / `timeout` | the operation was interrupted | the next run retries; no automatic rollback is attempted |
| `invalid_configuration` | a backend, Secret file or directory field failed validation | fix the flag; startup refuses to continue |
| `command_failed` | an unclassified Restic failure | read the redacted detail and the Restic documentation |

A lock, network or credential failure does **not** delete the local SQLite snapshot and does not
prune older restore points. The next scheduled attempt starts again from a fresh local snapshot;
the checksum tag makes an identical retry idempotent.

If the upload succeeded but the restore/verification failed, the tagged snapshot may remain in the
repository. The next retry sees the same checksum tag, reuses it and fails the drill again until an
operator investigates or removes that snapshot. The adapter deliberately does not run `forget`
automatically: removing repository data is a destructive operator decision.

## Restore drill and manual recovery

Every scheduled off-host backup performs the restore drill automatically in a temporary directory
under `--restic-restore-root`. The temporary tree is removed after verification. A drill never
writes to the live database directory and never replaces the production `fleetops.db`.

For a manual recovery:

1. Stop the Control Plane according to [MAINTENANCE.md](MAINTENANCE.md) and keep the live data
   directory.
2. Restore the chosen snapshot into a new, empty directory (not the live data directory). The
   adapter's restore path refuses a non-empty target; an operator using the Restic CLI must apply
   the same rule.
3. Verify the restored `fleetops.sqlite` with the isolated `fleetopsctl maintenance verify-restore`
   path and compare its SHA-256 with the status document's `sha256`.
4. Only after the verified copy exists, follow the normal Issue #28 recovery procedure to promote
   it. The adapter never promotes, overwrites or rolls back automatically.

## Retention and non-goals

- Restic repository pruning, forget policies and account/repository lifecycle belong to
  `vps-backup` / `restic-gateway`. This adapter does not run `forget`, `prune` or `unlock`.
- It does not implement application stop/freeze hooks, single-file or Docker-volume restore, DNS
  switching or disaster-recovery orchestration; those are Issue #51, documented in
  [DISASTER-RECOVERY.md](DISASTER-RECOVERY.md).
- It does not store a repository, plan or snapshot table in SQLite. The verified snapshot identity
  and checksum live in the mode-`0600` maintenance status document, alongside the local restore
  point. This is why Issue #50 adds **no migration**; there is no new database state, and a
  downgraded binary can still read the status document's existing fields.
- It does not accept arbitrary Restic flags, a shell command, a custom Restic binary name, an
  arbitrary SSH command or an arbitrary snapshot path.
- It does not automatically initialize, unlock, repair or switch a backend. A failure is reported
  with a stable code and left for an operator or the next bounded retry.

## Operational limits

- The scheduler serializes backups. A slow repository delays the next scheduled attempt rather
  than running two Restic processes against the same local snapshot directory.
- The restore drill needs temporary free space for one additional copy of the SQLite snapshot
  under `--restic-restore-root`. It is removed after verification.
- The adapter does not retry inside one command. A lock, network or credential failure is recorded
  and the next scheduled interval starts a fresh attempt; there is no unbounded retry loop.
- Command output is bounded and redacted, but a repository operation can still take a long time.
  Shutdown cancels the context and kills the child; an operator should size the backup window
  accordingly.
- A failed off-host copy keeps the local snapshot. It is not deleted automatically, because that
  would destroy the only evidence needed to diagnose the repository failure.

## Verification

`make restic-verify` and the `restic` GitHub Actions job assert the named acceptance cases:
fixed argv for init/backup/snapshots/restore/check; Secret-file values absent from argv and the
child environment; backend and S3/SSH validation with no local fallback; redaction of a
passphrase echoed by a failing command; lock, credential, network, disk-full, permission,
not-initialized and integrity classification; idempotent init and duplicate-snapshot retry; a real
SQLite snapshot uploaded through a fake executor, restored and verified against a real temporary
SQLite workspace; a non-empty restore target refused without touching its contents; and the
maintenance status retaining a failed off-host copy without losing the local restore point.

One further case keeps this page honest: it reads the flag name declared in
`cmd/fleetops-controlplane/main.go` and the argv element built in `internal/backup/restic/engine.go`
and requires both exact tokens here. A rename on either side fails the gate instead of leaving a
page an operator follows into "flag provided but not defined".

No test installs Restic, reaches a network, uses an SSH host, needs an S3 account or reads a real
credential. The job treats a skipped test as a failure.
