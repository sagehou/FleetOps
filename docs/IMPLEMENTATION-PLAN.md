# FleetOps Implementation Plan

GitHub Issues are the execution source of truth. Issue numbers are sequential in this clean repository. The plan is dependency-aware: it is not a serial checklist.

## Gate 0 — clean engineering baseline

- #1 is the canonical project overview and shared Coding Agent contract.
- #2 establishes Go/Web repository structure, CI, PR conventions and cross-builds.
- #3 freezes shared domain models, state machines, OpenAPI, error schema and Application Service interfaces.
- #52 creates the reusable integration-test harness after the initial CI skeleton exists.

#2 and #3 are independent workstreams and may run in parallel. #52 may start its harness foundation after #2. Broad feature implementation waits for #3.

## Gate 1 — first vertical slice

After #3:
- #4 Control Plane SQLite persistence and migrations.
- #5 Go Agent runtime, local SQLite, scheduler and adapter interfaces.
- #6 React/TypeScript Web shell.
These three are independent worktrees and can proceed concurrently.

Then:
- #7 native auth, mandatory MFA, sessions and optional OIDC.
- #8 one-time Agent bootstrap/enrollment and identity lifecycle.
- #9 heartbeat, inventory, metrics and durable reporting.
- #10 dynamic collection policies.
- #11 Dashboard and node/policy views.
- #12 fleetopsctl.
- #13 first read-only MCP endpoint.
- #14 event notifications.
- #15 end-to-end enrollment/telemetry/Web/MCP read chain.

## Gate 2 — security and controlled operations

- #29 post-quantum identity/signatures, hybrid TLS and key lifecycle.
- #30 RBAC, resource scopes, group authorization and Agent permission ceilings.
- #31 adaptive telemetry, aggregation and anomaly detection.
- #32 audit hash chain and signed checkpoints.
- #51 restricted privileged helper and fixed typed operations.
- #16 Docker/Compose discovery.
- #17 systemd inventory.
- #18 bounded log query and live log streaming.
- #19 durable Task Engine.
- #20 controlled Docker/systemd lifecycle operations.
- #21 configuration drift.
- #22 Watchtower observation only.
- #23 package update detection and planning.
- #24 risk classification, Dry Run and approval.
- #25 approved package update execution.
- #26 Healthchecks integration.
- #27 retention, SQLite operations and Control Plane backup.

Observation adapters (#16/#17/#21/#22/#23) can be developed independently after Agent interfaces are frozen. Mutating operations require Task Engine, authorization, plan/approval and helper gates.

## Gate 3 — MCP and AI integration

- #33 MCP 2026-07-28 stateless transport and 2025-11-25 Streamable HTTP compatibility.
- #34 permission-filtered Tools, Resources, Templates, Prompts and Completion.
- #35 MCP Tasks extension, MRTR, progress and subscription leases.
- #36 Agent credentials, opaque/static tokens, rotation and rate limits.
- #37 canonical Skills and client-specific packages.
- #38 Web/CLI client configuration, keystore and update management.

#33 owns transport/version handling. #34–#36 consume its stable interfaces. Skills and client config are optional integration layers and never become MCP runtime dependencies.

## Gate 4 — Resource Graph and safe change plans

- #39 stable Resource identities, relationship discovery and provenance.
- #40 dependency query, impact analysis and permission filtering.
- #41 immutable Dry Run Plan, impact snapshot, fingerprint and idempotent execution binding.
- #42 approval workflow, MFA step-up and Unknown reconciliation.

These issues must share one Resource Graph, Plan and Approval contract. Do not build parallel models.

## Gate 5 — evidence export

- #43 evidence snapshot, core/optional evidence, provenance and time traceability.
- #44 two-stage redaction, attachment validation, recursive scanning, optional ClamAV and quarantine.
- #45 AES-256 ZIP, strict-redacted ordinary ZIP, README/Manifest and ZIP-wide SHA-256.
- #46 export task lifecycle, private temporary storage, queues, quotas, cleanup, deletion and retention.
- #47 MCP preauthorization, strict ZIP delivery, Resource/HTTPS and live policy enforcement.
- #48 Legal Hold by Export ID.

At-rest decision is fixed: private temporary directory (0700/0600), production host/volume encryption, no second application-encryption layer or KMS. Ordinary Strict ZIP is not application-encrypted at rest. MCP never receives the AES ZIP password.

## Gate 6 — backup and release

- #49 Restic adapter and Local/S3/SSH backends.
- #50 application-consistent backup, restore validation and DR.
- #28 V1 release/security gate.

Backup/DR is later-phase and must not block the initial operational release unless explicitly included in that release scope.

## First parallel wave

1. Agent A: #2 engineering skeleton and GitHub Actions.
2. Agent B: #3 domain/API/state contract.
3. Agent C: #52 test harness foundation after #2 creates the workflow skeleton.
4. After #3 merges, Agents D/E/F start #4 persistence, #5 Agent runtime and #6 Web shell in separate worktrees.
5. After those contracts stabilize, split #7 auth, #8 enrollment, #9 telemetry, #10 policy and #29 crypto into separate Agents.
6. Only then fan out operational, MCP, graph, evidence and backup tracks.

## Capacity

The initial fleet size is not fixed. Do not invent a node-count guarantee or block implementation on that number. Keep limits configurable and use synthetic load tests. Before V1, publish measured CPU, memory, disk and SQLite throughput envelopes for declared fleet profiles.

## Pull request and CI rules

- One Issue = one branch = one PR.
- Use `Closes #N` only when all acceptance criteria are complete.
- Every PR includes scope, interfaces, migrations, test commands, GitHub Actions links, security impact and remaining risks.
- No direct push to main; no self-merge without review; no unrelated refactors.
- All required validation runs in GitHub Actions on GitHub-hosted runners using fakes, mocks, containers, QEMU and synthetic data.
- Real VPS, physical ARM hardware, production credentials and manual deployment are non-blocking supplementary checks only.
