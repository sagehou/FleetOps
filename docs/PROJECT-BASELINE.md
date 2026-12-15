# FleetOps Project Baseline

Status: frozen implementation baseline derived from the completed Q1–Q333 design review. This file records confirmed product decisions and supersessions; implementation details not explicitly fixed by the review remain subject to an ADR.

## Product

FleetOps is a self-hosted VPS fleet management Control Plane for multi-user operations and AI-assisted infrastructure management. It manages node identity, inventory, telemetry, resource relationships, controlled operations, approvals, audit, backup orchestration, and MCP access.

FleetOps is independent from:
- RestFleet, which remains the separate backup-focused product.
- vps-backup / restic-gateway, which retain backup execution, repository and credential responsibilities already assigned to them.
- Watchtower, which remains responsible for its own container-image update workflow. FleetOps may observe Watchtower but must not take over its update lifecycle.

## Approved architecture

- Go modular-monolith Control Plane.
- Go native Agent for Linux AMD64 and ARM64.
- React + TypeScript Web Console.
- SQLite for Control Plane and a separate SQLite database for each Agent.
- Docker Compose deployment for the Control Plane.
- Single Control Plane instance; no HA in the initial product.
- Agent runs under systemd and an unprivileged account by default.
- Privileged actions are exposed only through a narrowly scoped helper with fixed typed operations and parameter validation.
- HTTPS for Agent communication, long polling for task delivery, and WebSocket only when needed for interactive log streams.
- One public hostname and one externally managed TLS certificate/reverse proxy are preferred; route Web and Agent API by path with interface-level access control.
- Control Plane database resides on local persistent storage, not a shared network filesystem.

## Multi-user identity and authorization

- Multi-user support with resource-scope isolation.
- Hybrid authorization: role-based permissions plus resource scopes/attributes.
- Built-in role presets plus custom roles.
- Owner/Admin/Operator/Viewer distinctions remain meaningful; Viewer is read-only and cannot export evidence packages.
- Agent identities are separate from human user identities.
- Each Agent has its own role and resource scope; effective Agent permissions cannot exceed its owning user's effective permissions.
- Agent permission changes take effect immediately. Permission reductions apply immediately; permission increases do not silently broaden an existing Agent grant.
- User deactivation revokes sessions and all Agent identities/authorizations. Re-enabling a user requires Admin review and reauthorization.
- Resource graph visibility is strictly filtered: a relationship is exposed only when both endpoints are visible to the requesting Agent. Internal Control Plane graph operations use the complete graph.
- Directly modified/deleted resources require the corresponding write permission. Indirectly affected resources require read permission; if an indirect effect actually modifies a resource, the corresponding write permission is also required. Unknown/unreadable affected resources block the plan.

## Human authentication

- FleetOps native username/email + password authentication is always available.
- All human users must register at least one MFA method: Passkey/WebAuthn or TOTP; recovery codes are provided.
- Passkey, TOTP, and one-time recovery codes are supported.
- Native login remains an emergency path even when OIDC is configured.
- OIDC is optional, supports multiple providers, and is bound by exact `issuer + subject`; email-only auto-linking is prohibited.
- Trusted provider MFA claims may satisfy FleetOps MFA only when the provider-specific trust policy can validate them; otherwise local MFA is required.
- Users may bind multiple external identities. Binding requires re-authentication/MFA.
- Session idle and maximum lifetime are configurable globally and by role.
- Account creation is administrator-led. Initial setup is completed through a Web Setup Wizard; CLI is for emergency password/MFA recovery, not initial default-user creation.
- Owner recovery uses an interactive local CLI recovery workflow that resets password, authenticators/recovery codes, revokes all sessions, and forces MFA re-enrollment.

## Agent identity and cryptography

- Agent identity is device-specific; private keys remain on the Agent.
- ML-DSA-65 is the approved post-quantum signature algorithm for Agent identity and signed authorization.
- TLS 1.3 hybrid key exchange uses X25519 + ML-KEM-768 where the proxy/client path supports it; compatibility fallback/strict mode follows the approved deployment policy.
- Agent enrollment uses one-time bootstrap and key-based identity; credentials are rotated automatically. Static credentials are not stored in plaintext in the Control Plane database.
- Privileged operation authorization is signed and bound to the intended Agent, target, operation, parameters/plan, and validity.
- Cryptographic roles/keys are separated by purpose. FIPS algorithm compliance must not be described as FIPS-validated module certification unless that certification actually exists.
- Use maintained standard-library or reviewed cryptographic implementations; do not implement primitives.

## Agent collection, metrics, and local durability

- Basic metrics are enabled by default. Detailed metrics are enabled by category; keep normal data density modest.
- Resource sampling uses adaptive tiers: normal 60 seconds, ordinary anomaly 15 seconds, severe anomaly 5 seconds.
- Normal batch upload is 15 minutes; ordinary anomaly upload 5 minutes; severe anomaly initially 1 minute, then backs off to 5 minutes and finally 15 minutes as the anomaly persists. Critical events are sent immediately.
- Normal periods use aggregation. Anomaly periods increase sample density and upload raw data.
- Baselines are learned initially and updated with a rolling window. Learning pauses during anomalies; administrators can reset a baseline.
- Baseline method: rolling median + MAD.
- Detection combines consecutive confirmation for ordinary anomalies, single-sample trigger for severe anomalies, multi-metric correlation, and independent recovery thresholds.
- Long-lived anomalies gradually reduce sampling/upload density; a new severe anomaly raises it again.
- Gauge aggregation: min/max/avg/last. Counter aggregation: delta and rate. State metrics: last state and transitions.
- Agent offline buffer is bounded and persistent for 7 days by default. Preserve anomaly raw data, important events, and task results first; batch-report after recovery.
- Delivery is at-least-once with batch/sample IDs, server idempotency, and deletion only after durable acknowledgement.
- Agent local SQLite uses WAL + synchronous FULL. Migrations are forward-compatible, retain at least one prior-version compatibility window, back up before migration, and support safe rollback to old Agent/database where feasible.

## Tasks, approvals, and operations

- Read operations may run concurrently; writes are serialized per protected resource and coordinated by locks.
- Already accepted tasks continue after an access token naturally expires. Permission revocation is different: pending tasks are cancelled and running tasks cooperatively stop at safe checkpoints, with necessary cleanup for non-interruptible operations.
- Short tasks may be synchronous; long tasks are asynchronous with Task ID, state, wait/query, cancellation, progress and logs. Polling remains a compatibility path.
- All write operations pass the same server-side authorization, risk, Dry Run, approval, execution and audit pipeline, regardless of Web, REST, CLI or MCP entry point.
- Dry Run is mandatory for write operations that can reasonably be previewed. It has no side effects.
- Dry Run creates an immutable plan with Plan ID and fingerprint. The approval binds the complete target set, steps and parameters. Material changes invalidate the approval; irrelevant changes do not.
- Approval expiry by risk: Low 24h, Medium 2h, High 30m, Critical 15m.
- A requester who has approval authority may self-approve only after fresh MFA.
- Execution rechecks permissions, node/resource state, and plan fingerprint.
- Steps declare dependencies and failure policy. Default: stop failed steps and their dependents; safe independent steps may continue. No undefined automatic rollback. Resume from checkpoints.
- Plan ID is single-execution and idempotent: duplicate submission returns the original Task ID/state. Re-execution requires a new plan and approval.
- Unknown execution results are reconciled against actual state. Never blindly retry a non-idempotent operation. Human resolution is evidence-backed and audited.
- Critical operations blocked by uncertain resource relationships remain blocked except for the narrowly scoped, one-time Owner override bound to the exact Plan ID/fingerprint. It cannot bypass identity, authorization, approval, or other Critical controls.

## Resource model and graph

- Resource identities use stable IDs: Node UUID, Project UUID, Task ID, Container ID. Display names belong in metadata.
- Deleted/retired resources use tombstone states such as Removed, Archived, Terminated; old URIs do not redirect automatically.
- Resource relationships are typed and directional: contains, runs_on, depends_on, mounts, exposes, managed_by.
- Relationship sources: automatic discovery, explicit operation declarations, and administrator corrections. Source priority: Admin > operation executor > Agent discovery.
- Same-priority conflicts retain the last valid relationship and record candidates for Admin resolution.
- Auto-discovered relationships transition Unverified on first miss, Stale after repeated misses, then leave the active graph after a grace period while history remains. Admin-confirmed relationships are not auto-cleaned.
- Cache invalidation follows typed directional propagation with bounded depth, cycle detection and de-duplication.
- MCP Resources expose direct relationship summaries; read-only Tools provide multi-hop dependency/impact analysis. Default depth 3, hard maximum 10, with filters, result limits, pagination and complete paths.
- Impact snapshots and relationship confidence are part of Dry Run plan fingerprints.
- Impact analysis includes Active, Unverified and Stale relationships with explicit confidence; Removed relationships are historical only.

## MCP and Skills

- Primary MCP protocol revision: 2026-07-28.
- Compatibility target: previous Streamable HTTP revision 2025-11-25. Do not support deprecated HTTP+SSE.
- Every Tool, Resource, Prompt and completion candidate is dynamically filtered by Agent identity and effective permissions; the server rechecks every call.
- MCP exposes Tools + Resources + Prompts; Resource Templates are supported. Resources are read-only.
- Prompts are parameterized and may inject only permission-filtered Resources context; sensitive information is excluded.
- One instance-level Skill core is shared by all Agents. Skills are optional; MCP remains fully usable without a Skill.
- Skill distribution supports direct GitHub installation, Web download, and CLI. Client adapters generate client-specific package metadata/paths without duplicating business logic.
- User-level global installation is default; project-level installation is optional and independently versioned.
- Client detection is automatic, but installation targets are explicitly selected; arbitrary custom paths are supported.
- Updates support global defaults and per-install overrides, manual or optional automatic update, pinning and rollback; user edits must not be silently overwritten.
- Each FleetOps instance has an independent MCP server endpoint, alias, credentials and permissions; one client may connect to several instances.
- Web config generation and CLI auto-configuration support multiple instances and custom paths; back up and merge without overwriting unrelated client configuration.
- Credentials use OS native keystores first; headless environments support encrypted file/environment variables and external Secret Manager integrations.
- MCP Agent auth supports independent client credentials with short-lived opaque access tokens and Static Bearer Tokens. Static token expiry may be 30/90/180/365 days, custom, or permanent; rotation/revocation is supported.
- Access Token lifetime: 30 minutes. Token expiry blocks new requests but does not cancel accepted tasks.
- Rate limiting: instance + Agent, read/write separated, burst support and Retry-After. Owner/Admin bypass ordinary quotas but not system overload protection. Agent quotas have low/medium/high presets and advanced overrides.
- MCP query results use cursor pagination, filtering, sorting, time ranges, bounded response sizes; logs use tail/limit; metrics support downsampling; large results use Tasks or Resources.
- Errors are structured and include stable codes, retryability, retry timing, Task ID, safe recovery guidance.
- External logs/config/output are untrusted content with source/time metadata; they cannot alter system instructions, authorization, or approvals.
- Tool schemas evolve additively; breaking changes use new tool names and migration notes.
- Tool Annotations plus FleetOps risk/approval/dry-run/retry/impact metadata are hints only; server policy remains authoritative.
- MCP Sampling is not implemented in v1.
- MCP Progress Notifications are used for long tasks, with Task polling fallback.
- MCP Completion dynamically queries only resources visible to the Agent.
- MCP Resource freshness modes: cache (default), prefer-live, require-live. Default live query timeouts: ordinary state 5s, detailed assets/services 10s, complex queries 30s.
- Concurrent identical live queries are coalesced; each caller still receives independent authorization filtering. Result cache windows: 5s, 10s, 30s by query class; require-live bypasses completed cache but can join an in-flight identical query.

## Evidence export

- Core audit evidence is mandatory: Task ID, Plan ID/fingerprint, approvals and security audit. Missing/integrity-failed core evidence blocks export.
- Optional attachments include command output, detailed logs, resource snapshots and user attachments. Partial availability is allowed with explicit reasons and timestamps.
- Evidence time uses UTC ISO 8601 while preserving source time/timezone, event time, Control Plane collection time, node clock-sync status, known offset and confidence.
- Export snapshot freezes scope and cutoff time. Re-export creates a new immutable Export ID and snapshot.
- ZIP contains README.txt (objective facts only) and manifest.json (versioned schema), standard directories, per-node UUID grouping, stable IDs/UTC/type filenames. Original text encoding/newlines are preserved.
- Binary attachments are opt-in. Limits: 50 MB per file, 200 MB total. Type detection uses magic bytes and a whitelist; reject traversal, symlinks and special files.
- Optional ClamAV scanning. Recursive archive scanning defaults: depth 5, expanded size 500 MB, 5,000 files, 60 seconds; admin may adjust within Control Plane resource limits.
- Malware is quarantined (not exported); default retention 7 days. Owner may release only after updated signatures and a clean rescan, with MFA and reason.
- Unscannable ordinary binary files are excluded. Password-protected archives are a specific exception: do not crack/decrypt/scan their contents; mark Unscanned and allow the original archive in either ZIP after policy confirmation.
- Two ZIP outputs: AES-256 encrypted ZIP for Web/human delivery and strictly redacted unencrypted ZIP for MCP. MCP never receives ZIP passwords. Each encrypted ZIP uses a unique 32-character Base64URL CSPRNG password, displayed once in Web only; server does not retain plaintext.
- ZIP-wide SHA-256 only; no per-file hashes. Show hash in Web/MCP response and provide an external `.sha256` sidecar. No checksum file inside ZIP.
- Small evidence packages use MCP Resource; a larger MCP package is refused with `quota_exceeded` in this build because no authenticated HTTPS route is mounted (the #47 Range/ETag primitive remains a service seam). The threshold is configurable and capability-aware; any future HTTPS delivery must support Range/If-Range and continuous reauthorization.
- Export jobs: small synchronous, large asynchronous using the shared task engine. Concurrency and queue/storage quotas are instance + user scoped; fair round-robin across users, FIFO within a user.
- Temporary encrypted storage defaults to 24h. Downloads are reauthorized; expiry blocks new downloads, lets active transfers finish within a bounded grace period, then cleans up. Cleanup queue is durable with exponential retry and orphan scans.
- Exporter supports partial evidence with explicit missing reason/source/time; core evidence must be complete.
- MCP export is direct under a pre-authorized scope; no per-export Web confirmation. Export policy is configured by Owner or scoped Admin, with resource and evidence-category allowlists, 30/90/180/365/custom validity. Tightening applies immediately to queued/running work and download access; loosening affects new work only.
- Viewer cannot export. Operator can export permitted task evidence. Owner/Admin may export within scope.
- Agents of the same user share exports, but every access checks the requesting Agent's full resource scope; if any resource is unauthorized, deny the entire package.
- Users can delete their own exports; Owner/Admin can delete within scope; Agents cannot delete. Deletion revokes access immediately and physical cleanup is asynchronous.
- Legal Hold is by Export ID, Owner/Admin can lock, unlock requires MFA and reason; permanent until explicitly released, review reminder every 90 days; bulk lock supported. Hold preserves ZIP, Export metadata and related audit only, not all underlying source logs.

## Backup

- Native backup module is a later phase, not an MVP blocker.
- Back up files, Docker data, databases and system configuration.
- Support application-consistent backup with application stop/consistency hooks.
- Storage targets: local, S3-compatible, SSH.
- Client-side encryption with offline recovery material.
- Pluggable backup engine; Restic is first implementation.
- Existing vps-backup/restic-gateway ownership and credentials must not be duplicated.

## Non-goals for initial release

- Multi-instance Control Plane HA.
- Kubernetes deployment.
- PostgreSQL/Redis/microservice decomposition.
- Arbitrary shell or unrestricted Docker socket access.
- Replacing Watchtower, RestFleet or vps-backup.
- Full log aggregation/SIEM.
- Automatic rollback without an explicitly declared and approved rollback plan.
- FleetOps-hosted model inference or MCP Sampling.
- Anonymous external evidence sharing.
- Full legal case management.


## Compose and systemd configuration management

- Docker Compose discovery begins as read-only; discovered projects are not automatically adopted or modified.
- The VPS-local Compose files remain the runtime source of truth. FleetOps stores versioned snapshots, fingerprints and redacted Diff, and can restore a chosen snapshot only through Dry Run, resource impact analysis, approval and the durable task engine.
- Git association/synchronization is optional; Git does not replace the local files as the active runtime truth.
- Do not read or upload .env, Compose secrets, container environment plaintext, private keys or business mount contents. Sensitive files produce fingerprints/metadata only.
- systemd Services/Timers are discovered read-only first. Admin adoption is required before management.
- Managed systemd operations use fixed typed adapters and the restricted helper. Configuration changes prefer systemd Drop-ins; never overwrite vendor unit files.
- Critical system services are protected from AI autonomous modification. Changes require impact preview, explicit approval and post-change health verification.
- Watchtower remains independent; FleetOps does not change its image-update policy or take over update execution.


## Evidence temporary storage decision (accepted)
- Both ZIP formats use a private temporary directory with directory permissions 0700 and file permissions 0600; no static file serving is allowed.
- Production deployments should use host/volume encryption. FleetOps does not add a second application-level encryption layer or KMS.
- Strict-redacted ordinary ZIP is not application-encrypted at rest. Redaction and filesystem permissions are not encryption; deployment UI/docs must state this clearly when disk encryption cannot be confirmed.
- AES-256 ZIP remains archive-encrypted with a unique per-export password shown once in Web only. Issue ADR-0009 records the accepted decision.


## Evidence temporary storage decision (accepted)
- Both ZIP formats use a private temporary directory with directory permissions 0700 and file permissions 0600; no static file serving is allowed.
- Production deployments should use host/volume encryption. FleetOps does not add a second application-level encryption layer or KMS.
- Strict-redacted ordinary ZIP is not application-encrypted at rest. Redaction and filesystem permissions are not encryption; deployment checks must state disk-encryption status as Enabled/Disabled/Unknown without false claims.
- AES-256 ZIP remains archive-encrypted with a unique per-export password shown once in Web only. The server does not retain plaintext.


## Internationalization and localization

- Internationalization is a product foundation, not a later UI polish task.
- Initial supported locales are Simplified Chinese (`zh-CN`) and English (United States, `en-US`). The architecture must allow additional locale catalogs without changing business logic.
- On first visit, detect the browser/OS language preference. Do not infer language from IP geolocation. Unsupported locales fall back to `en-US`.
- Resolution priority: explicit user selection > saved account profile preference > supported browser preference > `en-US` fallback. Users may choose automatic detection again.
- Before login, persist the selection locally. After login, sync the preference to the user's Profile so it follows the account across devices.
- Locale and timezone are independent preferences. Store timezone as an IANA TZ identifier; use browser detection as the initial default and allow user override.
- All Web user-facing strings must use locale catalogs: navigation, setup/auth/MFA, forms/validation, errors, loading/empty states, dialogs, notifications and evidence-export UI.
- Use standard Intl/ICU formatting for plural rules, dates, times, numbers, percentages and currencies. Never concatenate locale-dependent fragments.
- CLI human-readable output follows explicit language option, then `LANG/LC_ALL`, then `en-US`. JSON output remains language-neutral and schema-stable.
- API fields, database values, enums, status codes, error codes, IDs, MCP identifiers, structured Agent logs, user content, hostnames, tags, filenames and external logs are not translated.
- Backend returns stable error codes and parameters; clients render localized messages. MCP tool names and machine results remain stable; first release does not require localized MCP protocol descriptions.
- Translation keys are stable and grouped by feature. CI validates key parity, placeholders, invalid/missing/unused keys and locale fallback. Missing runtime keys fall back to English and are reported in development/test.
- Implementation and acceptance are tracked in Issue #57; Profile API/persistence are owned by #3/#4.
