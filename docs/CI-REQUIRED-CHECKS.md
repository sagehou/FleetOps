# Required CI checks and repository ruleset

This document records what the `CI` workflow guarantees and the exact repository settings that make those guarantees a merge gate. It is owned by Issue #2.

## Required check names

These job ids in `.github/workflows/ci.yml` are the check names GitHub reports. They contain no branch name, matrix value or timestamp, so they stay valid across every branch and pull request.

| Check name | Purpose | Fails when |
|---|---|---|
| `go` | module tidiness, `gofmt`, `go vet`, `golangci-lint`, unit tests with `-race`, coverage, host build and run | any formatting, lint, vet or test problem; `go.mod` not tidy |
| `mcp` | MCP transport: the stateless 2026-07-28 endpoint (routing metadata, no protocol session), the isolated 2025-11-25 compatibility handshake and DELETE session termination, all three credential mechanisms with mixed-credential rejection, Origin/Host enforcement (including the bound-address rebinding rule), body limits, the listen SSE channel (acknowledgement, keep-alive, lease bounds, revocation, reconnect, buffering proxy), the RBAC authorizer and denial audit, and the `mcp/product-transport` case against the real binaries | a protocol, compatibility, stream, authorization-negative or transport test fails, or a named MCP acceptance test did not run |
| `auth` | setup token single use and concurrent completion, mandatory MFA, session issuance and revocation, TOTP and recovery-code replay, CSRF/origin enforcement, authorization negatives, and OIDC state/nonce/PKCE/issuer/audience/signature/expiry negatives | a setup, MFA, session, replay/revocation, authorization-negative or OIDC-negative test fails |
| `audit` | canonical audit hash chain, signed checkpoints with correct and wrong ML-DSA-65 keys, tamper/deletion/reorder/insertion detection, concurrent append serialization, external-anchor failure isolation, category retention over checkpointed segments, and pre-persistence redaction | a chain, checkpoint signature, anchor, retention or redaction test fails; or a named acceptance test did not run |
| `approval` | Risk classification matrix, canonical plan fingerprints, parameter-binding stability, create idempotency, fresh-MFA and self-approval authority, scope and fingerprint mismatch negatives, rejection, expiry sweep, revocation and the plan/approval audit chain | a risk, fingerprint, idempotency, MFA, scope, expiry, revocation or audit test fails; or a named acceptance test did not run |
| `ops` | Controlled Docker/Compose/systemd lifecycle: closed operation catalogue, parameter schema/value binding, target-kind and protected-target checks, observed-resource and node-scope validation, medium-risk approval, one-plan/one-task binding, duplicate execution, step-outcome reconciliation, missing/stale heartbeat refusal, Docker fixed POST endpoints, systemd fixed argv and registered scope, capability grant route/audit, Agent fingerprint/hash revalidation, executor success/failure/unknown/cancellation/batch-fuse/post-condition verification, and MCP tool visibility/argument/authorization negatives | an operation-catalogue, parameter, target, authorization denial audit, fingerprint, idempotency, execution, verification, adapter, capability or MCP test fails; or a named acceptance test did not run |
| `tasks` | Durable Task Engine: every legal and illegal state-machine transition, claim preconditions (node identity, capability, TTL, task integrity), exactly-one-winner concurrent claims, lease expiry returning work to the queue, Control Plane restart recovery, Agent restart duplicate suppression from the reopened local ledger, lease-driven attempt synchronisation and the previous-attempt `unknown` path for a reissued task, permission-revocation cancellation wired through `RevokeAgent`, cancellation delivery to the executing Agent, idempotent creation and result replay, late-result refusal, cancellation races, the single-use write-confirmation service/route and Agent gate with local durable write state, zero helper calls on refused/expired/mismatched/lost confirmations, manual Unknown reconciliation history/idempotency/step-up HTTP routes, bounded persisted read-only Unknown observation scheduling/claim/result/expiry/backoff/budget with signed Agent routes and immutable terminal results, observation evidence snapshots, and the audit record committing in the same transaction as the state change | a state-machine, claim, lease, restart, revocation, cancellation, idempotency or audit-transaction test fails; or a named acceptance test did not run |
| `mcptasks` | MCP Tasks extension, MRTR, progress and task subscriptions: the per-request extension capability gate, `tasks/get` state mapping (non-terminal, terminal and unknown), cancellation reaching the real Task Engine and audit chain, `tasks/update` acknowledgement, the fallback task tools, signed/expiring MRTR state, the approval/secret boundary, progress pass-through, task filter authorization and post-commit subscription delivery, and the 2025-11-25 refusal | a Tasks mapping, cancellation, MRTR, progress, subscription, authorization-negative or 2025-refusal test fails; or a named acceptance test did not run |
| `mcpsurface` | MCP tools, resources, resource templates, prompts and completion: enforced JSON schemas, authorization-negative calls with an audit record, every template resolving through the scope chain with a stable URI, cache/prefer-live/require-live bounds, stale fallback, explicit timeout and in-flight coalescing, deterministic and escaped prompt context, bounded scope-filtered completion, a per-tool mutating declaration that drives read/write quota classification for every published entry point, stable unit/container resources, and the 2025-11-25 translation | a schema, authorization-negative, template, freshness, prompt, completion, quota or compatibility test fails; or a named acceptance test did not run |
| `mcpexport` | MCP evidence export (#48): durable preauthorizations with core-category normalization, expiry derivation, one-way revocation and the `allow_unscanned` Q294 policy, Owner/Admin and frozen-scope creation rules, AES refusal before job creation, all-or-nothing task scope, asynchronous progress through #47's durable job service, cancellation, revocation blocking downloads and a mid-transfer revocation, narrowed-scope refusal, expiry on query/open and cleaned-artifact refusal, refused downloads recording `authz.denied` with a 403 Problem, all four extra failure codes, inline attachment bytes and log documents reaching the package, the Q294 encrypted-archive exception unchanged and Unscanned, ordinary unscanned binaries excluded, complete-file SHA-256 and sidecar, catalogue mutation/write-quota classification, the 5 MiB MCP-resource limit and oversize refusal, the Tasks fallback for an export ID, the pre-expiry Owner/Admin reminder through #15 with one-shot marker, retry and audit, and migration 0038 | a preauthorization, reminder, scope, format, job, cancellation, revocation, download, denial audit, durable enqueue, attachment/Q294, catalogue, resource-limit, retention, fallback or migration test fails; a named acceptance test did not run **or was skipped** |
| `rbac` | declared permission matrix and documentation, executable negative matrix, custom-role union/no-escalation, nested group scope expansion, scoped pagination, Agent permission ceiling and snapshot, immediate permission reduction, deactivation revocation, unresolved-grant fail-closed, Agent-route denial audit and MCP decision tests | a matrix, scope, ceiling, revocation, pagination, fail-closed or denial-audit test fails; a named acceptance test did not run |
| `credentials` | static-token and OAuth client-credentials lifecycle, issuer binding, hash-only storage, timed and client-authenticated secret rotation with overlap, immediate revocation, owner-disable and permission-reduction re-checks, permission-increase non-widening, expiry reminders, bounded global/Agent quotas with read/write isolation, burst and Retry-After, Owner/Admin system overload, 2025-11-25 compatibility quota enforcement, client refresh/rotation, concurrent quota/revocation/listen limits, the MCP transport bearer branch, and REST/MCP/Agent mixed-credential rejection | a lifecycle, issuer, hash, rotation, revocation, authorization, reminder, quota, compatibility, concurrency, client or bearer test fails; or a named acceptance test did not run |
| `persistence` | SQLite migration from empty and from an older version, migration concurrency, restart, WAL checkpoint, online backup and isolated restore verification, corruption and disk-full injection, plus a repeat run of the concurrency-sensitive tests | a migration, concurrency, restart, backup/restore, corruption or disk-full test fails; the runner workspace is not a local filesystem; or a named acceptance test did not run |
| `maintenance` | Per-category retention with independent cutoffs, protection of current state, unfinished tasks, pending notifications and current graph state, bounded batches that resume after interruption, WAL growth bound, corruption injection, audit-segment retention, the explained notification-attempt deletion, deferred evidence-lifecycle categories, the status document, WAL checkpoint reporting, verified VACUUM INTO snapshots, isolated restore with a matching migration ledger and independent verify/backup workspaces, retained-copy pruning and the local `fleetopsctl maintenance` authorization/audit semantics | a cutoff, protection, batch/resume, WAL, corruption, audit, notification-retention, evidence-deferral, backup/restore, status or CLI test fails; a skipped test appears; or a named acceptance test did not run |
| `restic` | Restic off-host adapter (#50): fixed argv for init/backup/snapshots/restore/check, Secret-file values absent from argv and the child environment, Local/S3/SSH backend validation with no local fallback, redacted command output, stable lock/credential/network/disk-full/permission/not-initialized/integrity codes, idempotent init and duplicate-snapshot retry, a real SQLite snapshot restored and verified through a fake executor, and a non-empty restore target refused without touching its contents | an argv, Secret-hygiene, backend, error-classification, idempotency, restore-drill, target-safety or maintenance-status test fails; a skipped test appears; or a named acceptance test did not run |
| `drills` | Disaster-recovery (#51): an application-consistent batch is available only when the verified database snapshot and the per-node application-state document are both present and checksum-verified, a missing member downgrades the batch to `unavailable`, a shadow drill restores both halves into a temporary target without touching the live database and cleans up, the target guard refuses the live database and a non-empty directory, a checksum failure reports a stable `verification_failed` code, the checkpointed workflow stops on the first failed step while preserving every completed step's evidence and resuming writes, retention keeps the newest N, the state document contains no credential secret, and the local `fleetopsctl disaster-recovery` commands work without a server | a batch-availability, missing-member, shadow-drill, production-protection, checksum, workflow-failure, batch-list, retention, secret-hygiene or CLI test fails; a skipped test appears; or a named acceptance test did not run |
| `telemetry` | Heartbeat, inventory and Docker discovery ingestion, metric batching, duplicate delivery, network-fault classification, the seven-day offline boundary, the 15m/30m liveness sweep and the collector, plus the focused adaptive pass (tier cadences, severe backoff, median/MAD, aggregation, offline priority, baseline reset, policy-derived expiry/joint judgment), dimensional Counter/State aggregation keyed by `(series_key, labels)`, the 2000-dimension bound dropping the oldest window with a log line, bounded label validation with stable `invalid_params` codes, migration 0036 preserving old rows and the `(node, series_key, labels, window_end)` read path, the human-only node metrics query with bounded ephemeral public cursors and strict label/window validation, and a repeated duplicate/fault run | a persistence, idempotency, retry, liveness, adaptive, aggregation, dimensional-label, cardinality, migration or payload-limit test fails; a named acceptance test did not run |
| `docker` | Docker and Compose discovery: recorded Engine parsing, the six availability states, the operator-only discovery lifecycle, sensitive-field exclusion, stable resource identity and idempotent reporting on the inventory path | a parsing, state, lifecycle, sensitive-field, identity or idempotency test fails, a named acceptance test did not run, or a skipped test stood in for a pass |
| `systemd` | The read-only systemd adapter (fixed argv, parser against the real `us+utc` timestamp form, registered-scope boundary, unit limit and output bound), the four availability states, the policy category gate, `systemd_unit` inventory reporting with stable identities and non-empty trigger instants, the incomplete-snapshot rule, the independent loop cadence and the authorized resource read-back, plus a repeated scope/parser/state run | a scope, parser, state-mapping, trigger, gate, reporting, cadence or read-back test fails; a named acceptance test did not run **or was skipped**; or a test constructs the production command runner |
| `resourcegraph` | Typed directed edges, source precedence, same-priority conflict candidates, the Unverified/Stale/Removed presence lifecycle with the grace period, per-collector completeness (unconfigured/unavailable collectors never age or tombstone), the offline non-deletion rule, stable-identity tombstones and the authorized two-endpoint graph read, plus a repeated identity/conflict/aging run | a precedence, conflict, collector-completeness, lifecycle, tombstone, scope or audit test fails; or a named acceptance test did not run |
| `impact` | Typed direction rules (`contains` vs the reversed `runs_on`/`depends_on`/`mounts`/`exposes`/`managed_by` propagation), bounded multi-hop traversal and pagination, deterministic paths and stable ordering, cycle detection and de-duplication, the Active/Unverified/Stale/Removed impact semantics with the conservative confidence and certain/potential split, the frozen #25 snapshot, its content digest and fingerprint stability, scope filtering with no identity/path/error leak and a redacted `authz.denied`, the execution precondition for a hidden impact scope, open-conflict annotation without installing the candidate, tombstone exclusion and the traversal storage primitive, plus a repeated traversal/snapshot run | a direction, depth, bound, cycle, confidence, snapshot, digest, scope, denial-audit, conflict, tombstone or storage-ordering test fails; or a named acceptance test did not run |
| `dryrun` | Immutable Dry Run plan content/provenance/schedule/bindings, #41 snapshot capture and reproducible graph version, target-key version supersession, plan-to-task single-use binding and duplicate replay, expiry refusal, execution precheck for missing provenance/fingerprint/approval/target/impact drift and superseded versions, and the denied `plan.execution_refused` audit record, plus a repeated precheck run | an immutability, provenance, reproducibility, supersession, idempotency, expiry, drift or audit test fails; or a named acceptance test did not run |
| `stepup` | MFA step-up before a deploy/admin execution (fresh factor bound to the exact plan fingerprint, expiry refusal, re-verification audit), the one-time Owner emergency override that clears exactly the Uncertain relationship block of a Critical plan and expires with its approval, and Unknown reconciliation from a frozen #44 evidence snapshot with the role boundary (Admin up to High, Owner for Critical), mandatory per-decision MFA, the four declared edges plus an explicit unresolved result that keeps the task Unknown, the bounded read-only automatic check, the append-only reconciliation ledger and the denied refusal audit, plus a repeated reconciliation run | a step-up, override, reconciliation, role, evidence, expiry, bound or audit test fails; or a named acceptance test did not run |
| `drift` | Configuration fingerprints and drift: order/timestamp-independent canonical digests, structured add/remove/modify/permission diffs, secret redaction against real fixtures including shadow/passwd credential-table rows, known credential-table and backup-path classification (hash-only, never a content diff), the debounce window and threshold, restart idempotency, registered-file traversal/symlink/oversize handling, and the Control Plane projection plus authorized production read-back, with a repeated identity/debounce/restart run | a fingerprint, diff, redaction, debounce, restart or file-safety test fails; a named acceptance test did not run **or was skipped**; or the Control Plane projection/read-back is not authorized |
| `compose` | Compose configuration snapshots: the controlled service, image, port, environment-name, limit, mount and working-directory subset; the `.env`/secret/environment-value/private-key/mount-content boundary; the #22-shaped per-service fingerprint and reproducible project digest; the structured, redacted, reproducible diff; a typed dry-run restore plan bound to the snapshot and file hashes; the all-or-nothing helper adapter, health probe and rollback; protected project/container refusal; path traversal and symlink refusal; the Agent history store and the Control Plane scope-before-limit repository; the 403 plus `authz.denied` and the plan/approval/refusal audit records; plus a repeated reproducibility/restore-binding run | a snapshot, secret-boundary, diff, restore, protected-target, path, history, scope, authorization or audit test fails; a named acceptance test did not run **or was skipped**; or a test needs a real Docker daemon |
| `packages` | The read-only apt/dnf adapter (fixed argv, os-release manager choice, apt/dnf/rpm parsers, metadata-cache-only rule, timeout/output bound, lock/metadata/timeout details), the four availability states, package resource identity, the versioned `package.updates_detected` payload, the inventory/event reporting path, the Control Plane projection and the deterministic #25 plan builder; and, for #26, the upgrade executor (plan-binding recomputation, disk/lock/target preflight refusals, the batch fuse that stops at the first failure, read-back verification that names each applied and not-applied package, an `unknown` outcome for an uncertain side effect, post-upgrade health with an explicit unknown, and cancellation at a checkpoint), the adapter's single fixed upgrade argv per manager with exact-version operands and its refusal of unsafe operands, the submission preflight (live node, current inventory, one live upgrade per node) and the per-node upgrade lock, plus repeated parser/state/plan and fuse/lock/argv runs | a parser, adapter, state, identity, payload, projection, plan, upgrade, lock or submission test fails; a named acceptance test did not run **or was skipped**; a test constructs the production package runner; or a test invokes a real package manager |
| `watchtower` | Read-only Watchtower observation: image/label identification, log fixtures for supported versions, unknown versions and changed formats, the six availability states, old→new digest correlation against the resource graph, an un-attributed manual digest change, inactivity/exit/post-update health alerts and their recoveries, durable local deduplication, the Control Plane projection with a newer-only rule, one audit record per correlation with duplicate-event and duplicate-update idempotency, authorized read-back, the read-only Docker/log interface proof, and the version-0026 upgrade that preserves a delivered notification and its attempt across the `notifications`/`notification_attempts` pair rebuild | an identification, parser, state, correlation, deduplication, audit, projection, authorization, read-only or upgrade test fails; a named acceptance test did not run **or was skipped**; or a test needs a real Watchtower instance, registry or Docker daemon |
| `logs` | Bounded log access: Docker, journal and registered-file sources; path and symlink refusals; line, byte and time-window ceilings; redaction; the in-memory request lease and per-principal stream ceiling; WebSocket keepalive, disconnect and frames; `logs.*` audit records; repeated stream/lease/poller runs under the race detector | a source, path, bound, redaction, lease, frame or audit test fails; a named acceptance test did not run **or was skipped**; or a test requires a real Docker daemon, journald, systemd or VPS |
| `policy` | Three-tier collection policy resolution with nested groups, immutable revisions and stale-writer conflicts, idempotent creation, policy audit, the Agent configuration ETag/conditional GET, durable dynamic apply and every rollback path, plus a repeated revision/sync run | a precedence, conflict, revision, audit, ETag, sync or rollback test fails; a named acceptance test did not run |
| `notifications` | Event routing, episode deduplication/aggregation, recovery notices, bounded retry, queue expiry, localized/redacted text, the attempt ledger, migration 0005 and the Gotify adapter against the shared mock, plus a repeated duplicate/retry run | an aggregation, recovery, retry, expiry, redaction, authorization or adapter test fails; a named acceptance test did not run |
| `healthchecks` | Healthchecks.io adapter classification and secret hygiene, managed-check creation and existing-check binding without remote rewrites, duplicate-binding refusal, pause/unbind, disabled-node reconciliation, task start/terminal check-in timing, deduplication, bounded retry, failure-threshold observability, audit and migration 0025, plus a repeated dedup/retry/transition run | an adapter, binding, secret, timing, dedup, retry, isolation, audit or migration test fails; a named acceptance test did not run |
| `evidence` | Evidence snapshot model and storage: a write-once snapshot that refuses UPDATE and DELETE in the schema, a content digest that detects a changed item and is order-independent, the per-task core set that cannot be missing or partial, declared gaps for auxiliary evidence, provenance (source class, source id, collector, source instant, source time, clock trust) on every item, retained disagreements between sources, the #33 audit interval as a reference, the authorized collection and read, and the 403 plus `authz.denied` for an out-of-scope read, plus a repeated write-once/digest/conflict run | an immutability, digest, core-completeness, provenance, conflict, audit-reference, authorization or migration test fails; or a named acceptance test did not run |
| `redaction` | Two-stage redaction (collection and export) with one pinned rule set version, the three profiles and always-hidden credential categories, readable metadata surviving redaction, the attachment allowlist with magic-byte detection, extension/type mismatch, path traversal, a symlinked parent directory, symlink/device and empty-content refusals, measured sizes with a declared-size mismatch refused, the per-file 50 MB and package 200 MB bounds, the bounded recursive archive walk including gzip-in-gzip, truncated private-key erasure, the explicit scan states (clean/infected/failed/timeout/unavailable/disabled/unscanned) with a timeout kept distinct from an outage, the ClamAV adapter against an in-memory clamd double that reloads its signature database (version cache expiry, a forced refresh on a release, a staleness date on every scan report and a refusal of a hit that cannot name its database), the shared log scrubber's truncated-private-key erasure on the delivered log path, the derived copy returned to packaging, operator-configurable archive bounds with a hard ceiling, quarantine with retention, a release that rescans the presented bytes against a database the operator has actually reloaded, migration 0031, and the 403 plus `authz.denied` for an out-of-scope read, plus a repeated two-pass/decision run | a rule-version, pass, profile, allowlist, magic-byte, size, path, archive-bound, scan-state, quarantine, rescan, authorization or migration test fails; a named acceptance test did not run |
| `exportjobs` | Evidence export jobs (#47): the published lifecycle projection, durable claim/lease/attempt ledger, idempotent replay and conflict, queue/daily/size/storage quotas checked at admission and before generation, fair queue, queued and running cancellation at a checkpoint, TTL expiry with a download grace, cleanup retry/backoff/terminal notification, no-delete-before-expiry, orphan scan safety, private 0700/0600 storage, package SHA-256, path traversal refusal, Range/ETag/If-Range delivery, logical delete before physical cleanup, restart recovery, Legal Hold seam, distinct failure codes, derived documents and admitted attachment bytes in the package, the Q294 confirmed encrypted archive unchanged and Unscanned while ordinary unscanned binaries are excluded, and the maintenance hook that keeps a cleanup failure from blocking other retention categories, plus a repeated state/idempotency/cleanup/digest run | a state, claim, idempotency, quota, cancellation, expiry, cleanup, storage, digest, path, delivery, authorization or migration test fails; a named acceptance test did not run **or was skipped**; or a test needs a real VPS or external storage |
| `zip` | Evidence ZIP packaging (#46): WinZip AES-256 (AE-2) entry encryption with one CSPRNG passphrase per package, a wrong passphrase and a tampered authentication code refused, the passphrase absent from the archive and sidecar, stable-ID/UTC/type entry names with node grouping and a sanitized fallback (never a caller path), the original name reduced by redaction profile, the strict-redacted admission gate (the #45 derived copy only, a changed byte or an unknown document refused, a re-derived attachment decision, quarantine and exclusion recorded as declared absences while the rest of the evidence continues, unscanned content only with explicit confirmation, an empty package refused), the manifest provenance and rule set version with no per-file hashes, the contract's closed missing-evidence reason enum, the additive payload digest (the contract's complete-file field left empty), the complete-file SHA-256 and external `.sha256` sidecar loop, reproducible unencrypted builds, and a real external extractor opening the encrypted archive | an encryption, passphrase, admission, naming, manifest, absence-reason, digest, sidecar, reproducibility or interoperability test fails; a named acceptance test did not run **or was skipped**; or no `7z`/`unzip` is available |
| `skills` | Instance-level Skill core (#38): closed declarative declaration and embedded-script/secret refusal, configured GitHub source verification (hash mismatch, untrusted repository and unavailable source distinct and refused), the independent version lock and update check, permission and Agent-capability non-escalation, atomic replace with rollback, uninstall removing the package without writing task rows, audit completeness (who, skill, version, source digest and result), current-scope dynamic context filtering, and the optional read-only MCP Skill tools, plus repeated atomic/uninstall/version/context runs and migration 0039 | a declaration, source, hash, permission, capability, install, rollback, uninstall, audit, context, MCP or migration test fails; a named acceptance test did not run **or was skipped**; or a test needs a real GitHub repository, network or credential |
| `legalhold` | Export ID Legal Hold, bulk hold and 90-day review (#49): hold placement on a ready or still-present expired package, Owner/Admin role plus resource-scope authorization and fresh MFA on release, idempotent repeated hold/release, per-item bulk authorization and outcome, the due reminder through the #15 notification seam, the review continue/release decisions in the audit chain, the hold-versus-cleanup atomic race and the fail-closed guard lookup, migration 0035 | a hold, authorization, MFA, bulk, reminder, review, cleanup, race, audit or migration test fails; a named acceptance test did not run **or was skipped**; or a test needs a real VPS, notification service or external storage |
| `mcpclient` | MCP client configuration (#39): a paste-ready entry for every supported client, a template that never carries a credential, JSON/TOML merging that preserves foreign servers, backup before every write, rollback, the fail-closed keystore with 0600/0700 files, multi-instance aliases and custom paths, a refused hand edit, freshness by contract revision/scope/endpoint, the server-side record service with the 403 cross-account rule and `authz.denied` audit, Web/CLI generation parity, and migration 0037 | a generator, merge, backup, rollback, keystore, freshness, authorization, adapter, CLI or migration test fails; a named acceptance test did not run **or was skipped**; or a test needs a real OS keychain, secret-manager service or client application |
| `systemdadmin` | Protected systemd administration (#54): adoption state, the administrative verbs, the exact drop-in content binding, path/traversal/symlink refusal, verification-before-write, rollback on daemon-reload or health failure, redacted read-back, the helper envelope with no path field, fixed argv, the full plan/task/Agent chain and migration 0029 | a management, path, verification, rollback, read-back, helper, argv or migration test fails; a named acceptance test did not run or was skipped |
| `helper` | Restricted privileged helper (#52): the closed typed catalogue, the peer-credential and ML-DSA-65 signature gates, nonce replay, validity window, target allowlist and built-in denylist, helper-side re-derivation of the approved Resource identity, the plan binding digest recomputed from the signed plan projection and the published impact digest, immediate pinned-key reload and revocation, the fixed systemd argv and fixed Engine endpoints, the timeout/output/concurrency bounds, the append-only audit journal, protocol version 5 write-confirmation binding, permanent per-confirmation durable consumption across restart/concurrency/journal rotation with correlation fields, the Agent's required/preferred wiring (enforced by the runtime constructor) with a readable helper status, and a structural check that the shipped helper packages reach no execution surface | a protocol, fingerprint, authorization, key-reload, policy, adapter, audit, wiring or structural test fails; or a named acceptance test did not run |
| `bootstrap` | One-time node-bound enrollment: hash-only token storage, atomic consumption, replay, expiry, concurrent redemption, reissue, revocation, re-enrollment, public-key validation, Agent key-store and preflight tests, plus the versioned-artifact checksum path | a token lifecycle, authorization, key-store or checksum test fails; a named acceptance test did not run |
| `web` | ESLint, Prettier, TypeScript typecheck, Vitest with coverage thresholds, the mocked-API end-to-end flow, production build | any lint, format, type or test failure, the mocked flow fails, or coverage below 80% |
| `cross-build` | `linux/amd64` and `linux/arm64` builds, ELF `e_machine` verification, native `amd64` execution, emulated `arm64` execution | a binary is missing, has the wrong architecture, or does not run and report its build information |
| `integration` | harness unit tests, then the disposable topology: real binaries, mock OIDC/Gotify/Healthchecks/MCP, separate databases, fault injection, MCP cross-revision conformance (including the product-binary case) and the threat-model registry | a harness case fails, the case catalogue and the reported cases disagree, or a registered secret reaches an artifact |
| `security` | gitleaks on the working tree and full history, `govulncheck`, `npm audit --audit-level=high`, `go mod verify` | a secret is found, a high/critical advisory affects the module or Web dependencies, or module checksums fail |
| `workflow-lint` | actionlint over `.github/workflows/**` | a workflow has a syntax, expression or shell error |
| `contracts` | OpenAPI 3.1 lint, reproducible bundle, generated Go/TypeScript/JSON drift, Go contract tests with `-race`, TypeScript contract tests, isolated type-check of the generated client | the document is invalid, a committed generated artefact is stale, or any contract test or type check fails |
| `i18n` | locale catalog schema validation (tags, metadata, plural categories), key and placeholder parity across locales, unused/missing/dynamic keys, inline user-visible text, i18n unit and component tests | a catalog is incomplete or inconsistent, a key is unused without an exemption, a component hard-codes user-visible text, or an i18n test fails |
| `cli-integration` | `internal/cli/**` tests with `-race` and coverage, CLI and Control Plane build, version documents, session-cookie credential import, transport-failure exit code, zh-CN/en-US help rendering, byte-identical JSON across locales | a CLI test fails, the CLI cannot be built, an exit code or JSON document is wrong, or human output stops matching the resolved locale |
| `ci-required` | aggregate gate | any check above is not `success` |

`exportjobs` is separate because its evidence is runtime behaviour over a real SQLite queue and a
real private temporary directory: durability across restart, the compare-and-set claim, bounded
retries and a digest that must survive a tampered file. The package builder is the issue-local
container; #46 owns the normative ZIP/AES writer and #48 owns MCP delivery.

`persistence` runs its own job rather than being folded into `go` because its evidence is runtime
behaviour (migrations, locking, restart, backup/restore, injected faults), not a compile result, and
because it uploads a separate artifact set. The SQLite driver is pure Go, so the job needs no
service, container or privilege and stays inside the GitHub-hosted-runner rule.

`maintenance` is separate because its guarantees are runtime properties: a category cutoff is a
row predicate over real SQLite data, a protected row is proved by reading it back, a batch bound is
proved by a resumed sweep, the WAL bound is proved with auto-checkpointing disabled, corruption is
injected into a real file, a foreign workspace entry is proved to refuse cleanup without deleting
the new snapshot, verify-then-backup is run as an ordered case, and a restore point is proved by
opening an isolated copy and comparing the migration ledger. A skipped test is a failure, not a pass. The tests use temporary local directories, the real driver and the real
`fleetopsctl` command tree, so the job needs no VPS, real credential, privileged runner or manual
deployment. See [MAINTENANCE.md](MAINTENANCE.md).


`restic` is separate because the adapter's security boundary is the exact child process it
starts and the values it refuses to expose. Its tests use a fake executor that records argv and
environment, real temporary SQLite snapshots and a real isolated restore workspace. They assert
that the passphrase file is passed by path only, that a passphrase or S3 key echoed by a failing
command is redacted before it reaches status, that a missing backend field cannot silently become
a local directory, and that a failed off-host copy leaves the #28 restore point intact. No restic
binary, repository, SSH host, S3 service or real credential is needed. See [BACKUP.md](BACKUP.md).

`drills` is separate because the #51 acceptance criteria are runtime properties of a complete
application-state unit and a recovery workflow, not of a storage layer: "both members or
unavailable", "the shadow target is never production", "a failed workflow step stops and leaves its
evidence", and "a checksum failure has a stable code" are observed on temporary local SQLite
directories with the real driver and real verification path. The workflow uses a fake operation set
so a failing step can be injected deterministically, and the application-state document is checked
for a seeded credential secret. No VPS, real credential, Restic binary, physical device or manual
deployment is involved. See [DISASTER-RECOVERY.md](DISASTER-RECOVERY.md).

`systemdadmin` is separate because the #54 acceptance criteria are runtime security properties:
"verification failure leaves no file" and "a failed daemon-reload restores the previous version"
are observed on a temporary directory, not inferred from source, and "the helper receives no path"
is asserted over the wire type. Every test injects a fake systemctl/systemd-analyze runner and uses
an in-process SQLite store; no root, live service manager or VPS is involved. See
[SYSTEMD-ADMIN.md](SYSTEMD-ADMIN.md).

`helper` is separate because the privilege boundary is runtime behaviour: a Unix socket in a
temporary directory is opened by a real peer, a real ML-DSA-65 key signs the request, and a fake
host records what was executed. The job needs no root, no live `systemctl`, no Docker daemon and no
privileged runner. See [PRIVILEGED-HELPER.md](PRIVILEGED-HELPER.md).

`mcp` is separate because protocol conformance is runtime behaviour: a header the server
accepts, a session the stateless core must refuse, an Origin the endpoint must reject and a
real binary serving `server/discover` cannot be proved by compilation. Its package tests use
`httptest`, and its acceptance case starts the real `fleetops-controlplane`, enrolls a real
Agent and drives the same wire vocabulary as the shared conformance fixtures. The focused
harness run sets `FLEETOPS_HARNESS_CASE_FILTER`, so it verifies its named cases without
publishing threat-model coverage from a subset; the `integration` job still runs the full
catalogue.

`auth` runs its own job so the Issue #8 evidence is a named check rather than a log line inside
`go`. It runs the same tests `go-test` already executes, with per-test verbose output, and uploads
`dist/auth/`. The aggregate gate derives its expected result count from `needs`, so adding this job
cannot silently weaken `ci-required`.

`audit` is separate because the evidence is runtime verification rather than a compile result:
the verifier recomputes each hash from the stored bytes, a wrong checkpoint key must fail closed,
and retention must leave a retained chain that still verifies against a signed checkpoint. All
tests use temporary SQLite directories, a generated ML-DSA-65 checkpoint key and the no-op or
file anchor, so no external timestamp authority or VPS is required. See [AUDIT.md](AUDIT.md).

`approval` is separate because its evidence is the decision matrix, not a compile result. Every
test runs against the real SQLite store and the real audit chain: a granted approval whose audit
event was not chained fails the job rather than passing on a mock. The job also asserts the named
acceptance list, so a renamed test cannot quietly shrink the gate. See [APPROVALS.md](APPROVALS.md).

`ops` is separate because the first host-mutating capability is a security boundary: the closed
catalogue, the target-to-node scope resolution, the protected-target preflight, the approval
binding, the fixed Docker/systemd adapters and the Agent's post-condition verification are runtime
behaviour, not a compile result. Every test uses a fake Engine/systemd runner or the real SQLite
store in a temporary directory; no test needs Docker, a live systemd, a privileged runner or a VPS.
The integration job's MCP product-transport case additionally grants `systemd_lifecycle` through
the REST route, then drives MCP plan → REST approval → MCP execute → signed Agent claim/result →
task readback; the host mutation itself is simulated because the runner has no service manager.
See [OPERATIONS.md](OPERATIONS.md).

`tasks` is separate because the Task Engine's acceptance criteria are runtime behaviour: a claim
is a compare-and-set against a real SQLite lease, an expired lease has to be rediscovered from
stored rows, and a duplicate result has to be refused by the row's actual state. The Agent-side
restart and cancellation cases use the real local SQLite ledger as well: "a restarted Agent does
not execute twice" is proved by reopening the database and starting a second loop, not by an
in-memory flag. Every test runs against a migrated SQLite database and the real audit chain, so
"the state change and its audit record commit together" is proved by an injected audit failure
rolling the change back rather than by reading the code. The job also asserts the named acceptance
list, so a renamed test cannot quietly shrink the gate. See [TASK-ENGINE.md](TASK-ENGINE.md).

`rbac` is separate because authorization is a runtime security property: the documented matrix,
nested scope expansion, the Agent ceiling, immediate reduction and denial audit cannot be proved by
a compile-only check. Its tests use temporary SQLite directories and in-process actors; no real
VPS, credential or privileged runner is involved. See [RBAC.md](RBAC.md).

`credentials` is separate because credential lifecycle and quota behaviour are runtime security
properties: a hash-only store, an issuer mismatch, a rotation overlap that ends, a revocation that
applies on the next request, a compatibility client held to the same quota and a limiter that
refuses before work cannot be proved by a compile-only check. Its tests use temporary SQLite
directories, virtual clocks, `httptest` and concurrent bursts; no real issuer, production credential
or VPS is involved. See [MCP-CREDENTIALS.md](MCP-CREDENTIALS.md).

`telemetry` is separate for the same reason: duplicate delivery, a retry after a network fault and
the liveness sweep are runtime properties that a compile-only check cannot prove. Its SQLite tests use
temporary directories, its transport tests use `httptest`, and its host is a fake metrics provider, so
the job needs no real VPS, service or privileged runner.

`docker` is separate because discovery correctness is runtime behaviour against a host the
runner does not have. Every test uses a recorded `docker inspect` document and an `httptest`
transport that reaches the real decoding, status-classification and identity code, so the job
needs no Docker daemon, no socket and no privileged runner. The read-only property is proven
twice: reflection over the adapter interfaces rejects a mutating method, and the recorded
requests are asserted to be GETs against non-mutating endpoints. The six availability states are
distinguished in the evidence rather than collapsed into one, because "Docker is absent", "this
account cannot read it" and "a proxy restricted it" call for different operator action.

`systemd` is separate because the collector's guarantees are behavioural, not typed: "no
unbounded scan" is proved by refusing an unregistered pattern before any host access, "nothing
sensitive is collected" is proved on the request argv rather than on a filter after the fact, and
the four availability states are proved per condition. The adapter takes an injectable runner and
every test supplies a fixture, so the job needs no live service manager, no privilege and no real
VPS; it asserts that the runner has no systemd precisely so a future dependency on one is caught.
See [SYSTEMD-INVENTORY.md](SYSTEMD-INVENTORY.md).

`resourcegraph` is separate because the Resource Graph acceptance criteria are runtime
properties: an Agent report must not overwrite an administrator correction, a same-priority
challenger must not become effective before adjudication, a collector failure must not age an edge,
and a rebuilt container must not reuse the old identity. The tests use a temporary SQLite
directory, recorded Docker/systemd fixtures and in-process actors, so the job needs no daemon,
VPS or privileged runner. It also asserts every acceptance-criterion test by name and treats a
skipped test as missing. See [RESOURCE-GRAPH.md](RESOURCE-GRAPH.md).

`impact` is separate because the acceptance criteria are about what a caller is allowed to learn,
not only about what the code computes: a scoped caller must not see a hidden resource in a count, a
path or an error message, a Critical plan must be blockable by the frozen uncertain-relationship
list, and a tombstoned identity must disappear from a live analysis while remaining reachable in
history. Every test uses a temporary SQLite directory, the real audit chain and in-process actors,
so the job needs no VPS, daemon or privileged runner. It asserts every named test by name and treats
a skipped test as missing. See [IMPACT-ANALYSIS.md](IMPACT-ANALYSIS.md).

`dryrun` is separate because the acceptance criteria are about binding an approval to frozen
content, not about compiling the plan service: the same graph must reproduce the same impact
digest, a changed target or graph must refuse, a legacy row without provenance must be refused
rather than skipped, a newer version must invalidate the older one, a duplicate must return the
original task, and a refusal must leave a denied event in the audit chain. Every test uses a temporary SQLite directory,
the real Resource Graph service, the real task service and the real audit chain; no VPS, daemon or
privileged runner is involved. It asserts every named test and treats a skipped test as missing. See
[DRY-RUN.md](DRY-RUN.md).

`packages` is separate because detection safety and plan determinism are runtime properties: the
adapter's fixed argv is asserted on the injected runner, a lock/metadata/timeout/output failure must
stay distinguishable from an empty update list, and the same snapshot must produce the same #25
fingerprint. Every adapter test injects a runner and every service test uses a temporary SQLite
database and the real plan service, so the job needs no live package manager, no privilege and no
VPS. The package event type is additive; migration 0021 records the current-state projection and
rebuilds the `events` CHECK because SQLite cannot alter it in place. See
[PACKAGE-UPDATES.md](PACKAGE-UPDATES.md).

The upgrade half is in the same job because it is the same mutation surface, and the risk is
higher: it is the only path in the product that changes a host's installed software. Three
properties are therefore asserted rather than assumed. The approved operand set is the plan's
targets — the executor re-derives them from a fresh observation, recomputes the step parameter
hash with the same pure function the Control Plane used, and refuses the task when a candidate
version, repository, classification, kind or reboot signal moved. The manager argv is fixed per
manager with exact-version operands, and a package name that could be read as an option is refused
before the runner is called. A failure is bounded and honest: the first failed batch stops the
rest, every approved target is read back so the result names the exact applied/not-applied
partition, an uncertain side effect reports `unknown` rather than `failed`, and no repair,
downgrade or rollback command exists to run. The per-node lock in migration 0024 makes "one live
package upgrade per node" a storage fact, and `unknown` deliberately does not release it. Nothing
in the job upgrades the runner: every adapter test injects a scripted runner and a step fails if a
test constructs the production runner or imports `os/exec`. See
[PACKAGE-UPGRADES.md](PACKAGE-UPGRADES.md).

`policy` is separate for the same reason: inheritance, compare-and-set revisions, a conditional Agent
fetch and the "last accepted configuration survives every failure" rule are runtime behaviour. It uses
temporary SQLite directories, an `httptest` Control Plane and a simulated Agent, so no real VPS or
privileged runner is involved. See [COLLECTION-POLICY.md](COLLECTION-POLICY.md).

`bootstrap` is separate because enrollment is a security boundary rather than a compile result:
single-use consumption, replay, expiry, concurrent redemption and revocation are runtime
properties, and the same composed path is the `e2e/enrollment-bootstrap` harness case. It uses
temporary SQLite directories and `httptest`, so it needs no service or privilege. The
versioned-artifact step checks a real binary against a published `SHA256SUMS.txt` line over a
loopback HTTP server; HTTPS verification is never disabled. See [BOOTSTRAP.md](BOOTSTRAP.md).

`notifications` is separate because its evidence is also runtime behaviour: one push per alert
episode, one recovery per closed episode, a bounded retry schedule, visible expiry reasons and a
token that never reaches a stored error or a message. Its SQLite tests use temporary directories and
its notifier is the Issue #53 in-process Gotify mock on loopback, so it needs no real Gotify server,
secret or VPS. See [NOTIFICATIONS.md](NOTIFICATIONS.md).

`evidence` is separate because its guarantees are runtime properties of a real database: that the
schema itself refuses to rewrite a frozen row, that a digest still matches the rows it covers after a
restart, and that an out-of-scope read is refused with a durable `authz.denied` record. It runs
against a temporary SQLite directory, the real audit chain and the real #22 drift projection, so no
VPS, credential or privileged runner is involved, and it stops at the frozen snapshot: packaging,
redaction and delivery are #45–#49. See [EVIDENCE.md](EVIDENCE.md).

`zip` is separate because its evidence is a file format, not a compile result: the AES entry
layout has to be opened by a tool this repository does not implement, and the digest loop has to
survive a tampered byte. The job installs `p7zip-full` and sets
`FLEETOPS_REQUIRE_EXTERNAL_EXTRACTOR=1`, so the interoperability test cannot skip its way to a
pass.

`redaction` is separate because its evidence spans three boundaries a compile cannot prove: both
passes must actually run under one pinned rule set, the scanner states must stay distinguishable
(a failure or an outage must never read as a clean miss), and a recorded decision must be immutable
while a false-positive release stays append-only. It runs against a temporary SQLite directory, the
real audit chain and a fake scanner; the ClamAV adapter is exercised against an in-process `net.Conn`
double that speaks the fixed `INSTREAM` frame, so no ClamAV daemon, container, credential or network
access is involved. See [EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md).

`healthchecks` is separate because its evidence spans an external protocol, a durable queue and the
Task Engine boundary: the adapter must classify each status, the API key must never reach storage,
a log or a ping URL, a disabled node must pause or unbind without deleting, a replayed task
transition must produce one check-in, and a simulated 500 or timeout must leave a task terminal
state untouched. Adapter tests use `httptest` on loopback; the SQLite tests use temporary
directories; no real Healthchecks account, credential or VPS is involved. See
[HEALTHCHECKS.md](HEALTHCHECKS.md).

`web` runs the mocked API flow inside the same job rather than in a skipped helper workflow. It boots the real session gateway, API client and router against an in-process HTTP double, so a route or payload regression is visible without a live Control Plane.
`ci-required` is the only check that needs to be required. It runs with `if: always()` and expands its `needs` results, so a skipped, cancelled or missing dependency produces a failure rather than a silently absent check.

`integration` is owned by Issue #53. It is part of this workflow on purpose: a
second workflow with its own required check would split the merge gate in two. See
[INTEGRATION-HARNESS.md](INTEGRATION-HARNESS.md) for the topology, the fault
injectors and how a feature Issue adds a case.

### Why there are no path filters

Issue #2 forbids required checks that can be skipped. Every job therefore runs on every pull request and every push to `main`. Cheap jobs buy determinism: a documentation-only pull request still proves that the workflow definition, the toolchain pins and the aggregate gate work.

### Cancellation policy

`concurrency.cancel-in-progress` is enabled for `pull_request` events only, grouped by `github.ref`. A newer commit on the same branch cancels the superseded run, which is never the run for the current commit. Push events to `main` are never cancelled.

### Secrets

The workflow declares `permissions: contents: read` and needs no secrets. Future release signing credentials belong in tag or release workflows, never in pull request validation.

## Configuring the ruleset

A repository administrator must apply this once. Until it is applied, checks run but cannot block a merge.

### Option A — GitHub UI

1. Repository **Settings → Rules → Rulesets → New branch ruleset**.
2. Name: `main-protection`. Enforcement status: **Active**.
3. Target branches: **Add target → Include default branch**.
4. Enable **Require a pull request before merging**.
   - Required approvals: `1`.
   - Dismiss stale pull request approvals when new commits are pushed.
   - Do not enable "Allow specified actors to bypass" unless an explicit, documented emergency path exists.
5. Enable **Require status checks to pass**.
   - Add required checks: `ci-required`.
   - Enable **Require branches to be up to date before merging**.
6. Enable **Block force pushes** and **Restrict deletions**.
7. Save.

### Option B — `gh` CLI

`gh` cannot create a ruleset directly, so apply the equivalent JSON through the REST API. Save as `ruleset.json` outside the repository and run the command below.

```json
{
  "name": "main-protection",
  "target": "branch",
  "enforcement": "active",
  "conditions": {
    "ref_name": {
      "include": ["~DEFAULT_BRANCH"],
      "exclude": []
    }
  },
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_code_owner_review": false,
        "require_last_push_approval": false,
        "required_review_thread_resolution": false
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": true,
        "required_status_checks": [{ "context": "ci-required" }]
      }
    }
  ]
}
```

```sh
gh api --method POST \
  -H "Accept: application/vnd.github+json" \
  repos/sagehou/FleetOps/rulesets \
  --input ruleset.json
```

Verify with `gh api repos/sagehou/FleetOps/rulesets` and confirm `main-protection` is `active` and lists `ci-required`.

### Option C — classic branch protection

If rulesets are unavailable on the plan, configure **Settings → Branches → Branch protection rule** for `main`: require a pull request with one approval, require the `ci-required` status check, require branches to be up to date, and disallow force pushes and deletions.

## Adding a new required check

1. Add the job to `.github/workflows/ci.yml` with a stable id and no path filter.
2. Add the job ID to the block list in `ci-required.needs`. Keep its displayed check name identical to its ID. The aggregate reads every GitHub dependency result without checking out PR code. The workflow-lint job also checks that the dependency list covers all jobs, with matching names and no matrix expansion.
3. Update the table above and the aggregate documentation.
4. If the check must block merges on its own, also add it to the ruleset. Prefer keeping `ci-required` as the single required check so branch protection does not need editing for every new job.

## Verifying the gate locally

```sh
make ci        # the same targets the workflow runs
```

A green local run is useful feedback, not acceptance. Link the Actions run in the pull request.
