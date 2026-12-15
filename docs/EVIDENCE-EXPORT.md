# Evidence Export Specification

The two-stage redaction, attachment validation, ClamAV scan and quarantine rules in this document
are implemented in [EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md). This page remains the normative
contract; that page records the pipeline that fills it and the fields the frozen contract does not
publish yet. Preparation returns the redacted derived copy to this packaging step as an explicit
result; the Control Plane stores only its digests, and packaging owns the copy's lifetime.

At-rest decision (accepted in ADR-0009): both ZIP formats are stored in a private temporary directory (directory 0700, files 0600). Production deployments should use host/volume encryption. FleetOps does not add a second application-encryption layer or KMS. The ordinary ZIP is strict-redacted but is not application-encrypted at rest; never describe permissions or redaction as encryption. No static file serving; delivery is only through authenticated handlers.

This document is normative for Issues #44–#49. The normative packaging contract is
[EVIDENCE-ZIP.md](EVIDENCE-ZIP.md) (#46); the current #47 production wiring still uses an
issue-local strict container, now with the strict attachment/Q294 rules, and AES-256 Web delivery
is not wired (the gap and its reason are recorded in [EVIDENCE-JOBS.md](EVIDENCE-JOBS.md)). The
durable job, private temporary storage, queue and storage quotas, TTL and cleanup queue are
implemented in EVIDENCE-JOBS.md; #49 owns Legal Hold.

## Evidence model and snapshot

At-rest decision: FleetOps uses private temporary storage (0700/0600) and relies on host/volume encryption in production. It does not add a second application-encryption layer or KMS. Ordinary Strict ZIP is strict-redacted but not application-encrypted at rest. Downloads are available only through authenticated handlers.

- Every export has a unique Export ID and immutable snapshot. Re-export creates a new Export ID and never overwrites an earlier export.
- Freeze evidence scope and cutoff time before packaging. Do not mix later data into an existing snapshot.
- Default related-log window: 15 minutes before task start, all relevant task-time logs, and 15 minutes after task end. Allow adjustment, bounded by source retention.
- Core evidence must be complete: Task ID, Plan ID, plan fingerprint, approval records and required security audit records. Missing core evidence or failed integrity validation blocks export.
- Optional evidence includes Agent logs, command output, related resource snapshots and user attachments. Partial availability is allowed only with explicit missing source, reason, timestamp and status; the user/Agent must acknowledge partial evidence.
- README contains objective facts only: task type, target nodes, execution time, steps, final state, unfinished items, missing evidence and redaction profile. No speculative AI conclusions.
- ZIP contains `README.txt` and `manifest.json`. Manifest has an independent schema version and exporter version. Additive changes remain backward-compatible; breaking structure increments the major schema version.
- Standard directory structure: `metadata/`, `timeline/`, `commands/`, `logs/`, `resources/`, `audit/`. Logs, commands and resource snapshots are grouped by Node UUID.
- Filenames use stable resource ID + UTC timestamp + type. No absolute paths.
- Preserve raw evidence encoding and line endings. README and Manifest are UTF-8.
- Manifest records file size, detected type, source modification time, FleetOps collection time, source node/resource ID, encoding/redaction status, provenance and processing chain.
- Time provenance: UTC ISO 8601, source-local timestamp/timezone where available, event time, Control Plane collection time, node clock-sync state and known clock offset/confidence. Mark uncertain timestamps.

## Redaction and attachments

- Two-stage handling: known credentials must not enter evidence storage in plaintext; export performs a second scan. Preserve sealed originals; redaction creates a separate derived copy and records rules/results.
- Redaction profiles:
  - Standard: hide credentials, retain infrastructure identifiers.
  - Privacy: additionally hide IPs, domains and usernames.
  - Strict: additionally hide hostnames, business identifiers and sensitive paths.
  - Known passwords, tokens and private keys are always hidden.
- Web export shows a preview with profile, sensitive categories/counts, scan failures and unrecognized files. Never display secret plaintext. Manual Web export requires confirmation.
- MCP preauthorized export may skip per-export human confirmation, but runs the same server-side checks and records the scan result.
- Binary attachments are opt-in. Per-file maximum 50 MB; total attachment budget 200 MB.
- Validate Magic Bytes against a type allowlist; check extension/type mismatch; reject path traversal, symlinks and special device files.
- ClamAV is optional and disabled by default. When enabled, update signatures and scan supported files.
- Recursive archive scan defaults: depth 5, expanded size 500 MB, 5,000 files, 60 seconds. Admin may adjust within Control Plane resource limits. Exceeding a limit means Unscanned.
- Malware-positive attachment: quarantine the original; exclude it from both ZIPs; other evidence may continue. Quarantine default retention 7 days; no execution or ordinary download. Owner/Admin can view report and metadata. False-positive release requires updated signatures, clean rescan, Owner MFA, reason and audit.
- Ordinary unscannable binary attachments are excluded from ordinary ZIP and may only enter AES-256 ZIP under explicit confirmation.
- Password-protected archives are a specific exception: do not crack, decrypt or scan their contents; mark Unscanned and allow the original archive in either ZIP format when preauthorization/confirmation permits.

## Packaging and integrity

- Two outputs: AES-256 encrypted ZIP for Web/human delivery; Strict-redacted unencrypted ZIP for MCP.
- MCP never receives AES ZIP passwords.
- Each AES ZIP uses an independent 32-character Base64URL CSPRNG password (~192-bit entropy). Display once in Web with copy action; server does not persist plaintext. Lost password requires a new export.
- ZIP-wide SHA-256 only; no per-file hashes. Web displays/copies the digest and provides an external `.sha256` sidecar. Do not put checksum files inside ZIP.
- MCP returns expected SHA-256 at task creation and on download; provide a separate hash query.
- The MCP adapter returns a package through an MCP Resource blob up to a configurable 5 MiB limit; a larger package is refused with `quota_exceeded`. The #47 download service retains its authenticated Range/ETag primitive, but this Issue publishes no MCP HTTPS route or static URL.
- The MCP adapter re-authorizes at stream chunk boundaries and aborts on revocation or expiry.
- The MCP preauthorization carries an explicit `allow_unscanned` Q294 policy confirmation. An ordinary unscanned binary remains excluded; a confirmed passphrase-protected archive is kept unchanged and marked `Unscanned`.
- No anonymous public sharing links or FleetOps-hosted external sharing service.

## Authorization and preauthorization

- MCP Agent may generate/download Strict-redacted ordinary ZIP within a preauthorized scope; no per-export Web confirmation.
- Owner configures all Agents. Admin configures Agents only within their own management scope.
- Preauthorization defines resource scope, evidence-category allowlist and redaction profile. Core evidence is always included.
- Validity: 30/90/180/365 days or custom; expiry reminder; early revocation. Default scope follows current effective Agent resources and may only be narrowed.
- Permission reduction applies immediately; permission increase does not expand existing preauthorization.
- Viewer cannot export. Operator may export authorized task evidence. Owner/Admin may export within scope. Security audit evidence is exportable only by Owner/Admin.
- Agents of the same FleetOps user share Export packages. Every access checks the requesting Agent's full resource scope; if any resource is unauthorized, deny the entire package.
- Record creator Agent and downloader Agent.
- Current user, Agent, resource and export policy permissions are rechecked on every download.
- Revocation blocks new downloads and terminates active transfers, but does not delete the ZIP.
- Policy tightening cancels non-compliant queued exports and stops running tasks at safe checkpoints; completed ZIP is retained but blocked if no longer authorized. Loosening applies only to new work.

## MCP delivery (Issue #48)

The MCP decision path is normative in [MCP-EXPORT.md](MCP-EXPORT.md): a preauthorization binds the
Agent, the frozen scope and the category whitelist; MCP delivers only the strict-redacted ordinary
ZIP; an accepted package travels through the MCP package resource up to the 5 MiB limit, a larger
package is refused as `quota_exceeded`, and every response carries the complete-file SHA-256 and
sidecar.

## Jobs, storage and lifecycle

- Every export accepted by this build is asynchronous: it is persisted first and executed by the
  Control Plane export worker. There is no synchronous small-package response and no Task Engine
  task per export. The original small-sync / large-async split backed by the shared Task Engine is
  a known gap, not a claim of this build; [EVIDENCE-JOBS.md](EVIDENCE-JOBS.md#async-only-execution-and-task-engine-status)
  records why and what the queue reuses instead.
- Support progress, status query and cancellation. Cancellation stops at a safe checkpoint, deletes incomplete ZIP/temp files and clears password state. No resume.
- Concurrency and queue/storage quotas are instance + user scoped. Scheduling is fair round-robin between users and FIFO within each user.
- Queue capacity is bounded. Reject new requests at capacity; never silently drop accepted tasks.
- Temporary artifact storage defaults to 24 hours. Both ZIP formats use a private temporary directory (0700 directory, 0600 files), no static file serving, and host/volume encryption for production. The ordinary Strict ZIP is not application-encrypted at rest; do not describe redaction or filesystem permissions as encryption. Estimate space before generation, reserve disk headroom, and enforce instance/user quotas.
- Expiry blocks new downloads. Active transfers may finish within a bounded grace period, then cleanup.
- Cleanup queue is durable, uses exponential retry, recovers after Control Plane restart, scans expired/orphan files, notifies admins on persistent failure, and records audit.
- Creator may delete own Export; Owner/Admin may delete within scope; Agents cannot directly delete. Deletion revokes access immediately and stops transfers, then asynchronously removes files.
- Keep Export ID, Task ID, creator, timestamps, format, SHA-256, redaction profile, download history and cleanup result after ZIP deletion. Do not retain ZIP content, password or sensitive file content.
- Export metadata and download logs have independent retention settings; security audit follows global audit retention.
- #28 adds the policy switches `--retention-export-metadata`, `--retention-download-records` and
  `--retention-evidence-artifacts` and records them as `deferred` in the maintenance status. #47 now
  owns the artifact TTL, the durable download ledger and cleanup queue; #48 records MCP delivery
  audit events and #49 owns Legal Hold. The switches remain configurable intent for the metadata and
  download-record windows rather than a promise that this build deletes an export row.

## Legal Hold

- Owner/Admin may place Legal Hold by Export ID with a reason. It pauses automatic cleanup but does not change access permissions.
- Hold is indefinite until explicitly released; send a review reminder every 90 days. Bulk hold is supported; each Export has independent hold state.
- Owner may release any hold. Admin may release only within their management scope. Release requires fresh MFA and a reason.
- Hold preserves the ZIP, Export metadata and related audit only; it does not extend underlying log/monitoring retention.
- The implementation, bulk rules, review decisions and cleanup race are documented in [LEGAL-HOLD.md](LEGAL-HOLD.md).
