# FleetOps Implementation Plan

GitHub Issues are the execution source of truth. Issue numbers are sequential in this clean repository. The plan is dependency-aware: it is not a serial checklist.

## Gate 0 — clean engineering baseline

- #1 is the canonical project overview and shared Coding Agent contract.
- #2 establishes Go/Web repository structure, CI, PR conventions and cross-builds.
- #3 freezes shared domain models, state machines, OpenAPI, error schema, Profile locale/timezone API and Application Service interfaces.
- #57 establishes the shared i18n resolver/catalog contract and initial zh-CN/en-US locale packs after #2/#3; it can proceed alongside #4/#5.
- #53 creates the reusable integration-test harness after the initial CI skeleton exists.

#2 and #3 are independent workstreams and may run in parallel. #57 follows their stable contracts and can run alongside #4/#5. #53 may start its harness foundation after #2. #6 Web shell integrates #57; #8/#12/#13/#14 consume the shared localization contract. Broad feature implementation waits for #3.

## Gate 1 — first vertical slice

After #3:
- #4 Control Plane SQLite persistence and migrations.
- #5 Go Agent runtime, local SQLite, scheduler and adapter interfaces.
- #6 React/TypeScript Web shell (integrates #57).
These three are independent worktrees and can proceed concurrently once #57's locale interface is published.

Then:
- #8 native auth, mandatory MFA, sessions and optional OIDC.
- #9 one-time Agent bootstrap/enrollment and identity lifecycle.
- #10 heartbeat, inventory, metrics and durable reporting.
- #11 dynamic collection policies.
- #12 Dashboard and node/policy views.
- #13 fleetopsctl.
- #14 first read-only MCP endpoint.
- #15 event notifications.
- #16 end-to-end enrollment/telemetry/Web/MCP read chain.

## Gate 2 — security and controlled operations

- #30 post-quantum identity/signatures, hybrid TLS and key lifecycle.
- #31 RBAC, resource scopes, group authorization and Agent permission ceilings.
- #32 adaptive telemetry, aggregation and anomaly detection.
- #33 audit hash chain and signed checkpoints.
- #52 restricted privileged helper and fixed typed operations.
- #17 Docker/Compose discovery.
- #18 systemd inventory.
- #19 bounded log query and live log streaming.
- #20 durable Task Engine.
- #21 controlled Docker/systemd lifecycle operations.
- #22 configuration drift.
- #23 Watchtower observation only.
- #24 package update detection and planning.
- #25 risk classification, Dry Run and approval.
- #26 approved package update execution.
- #27 Healthchecks integration.
- #28 retention, SQLite operations and Control Plane backup.

Observation adapters (#17/#18/#22/#23/#24) can be developed independently after Agent interfaces are frozen. Mutating operations require Task Engine, authorization, plan/approval and helper gates.

## Gate 3 — MCP and AI integration

- #34 MCP 2026-07-28 stateless transport and 2025-11-25 Streamable HTTP compatibility.
- #35 permission-filtered Tools, Resources, Templates, Prompts and Completion.
- #36 MCP Tasks extension, MRTR, progress and subscription leases.
- #37 Agent credentials, opaque/static tokens, rotation and rate limits.
- #38 canonical Skills and client-specific packages.
- #39 Web/CLI client configuration, keystore and update management.

#34 owns transport/version handling. #35–#37 consume its stable interfaces. Skills and client config are optional integration layers and never become MCP runtime dependencies.

## Gate 4 — Resource Graph and safe change plans

- #40 stable Resource identities, relationship discovery and provenance.
- #41 dependency query, impact analysis and permission filtering.
- #42 immutable Dry Run Plan, impact snapshot, fingerprint and idempotent execution binding.
- #43 approval workflow, MFA step-up and Unknown reconciliation.

These issues must share one Resource Graph, Plan and Approval contract. Do not build parallel models.

## Gate 5 — evidence export

- #44 evidence snapshot, core/optional evidence, provenance and time traceability.
- #45 two-stage redaction, attachment validation, recursive scanning, optional ClamAV and quarantine.
- #46 AES-256 ZIP, strict-redacted ordinary ZIP, README/Manifest and ZIP-wide SHA-256.
- #47 export task lifecycle, private temporary storage, queues, quotas, cleanup, deletion and retention.
- #48 MCP preauthorization, strict ZIP delivery, bounded MCP Resource delivery (oversize refused; no MCP HTTPS route in this build) and live policy enforcement.
- #49 Legal Hold by Export ID.

At-rest decision is fixed: private temporary directory (0700/0600), production host/volume encryption, no second application-encryption layer or KMS. Ordinary Strict ZIP is not application-encrypted at rest. MCP never receives the AES ZIP password.

## Gate 6 — backup and release

- #50 Restic adapter and Local/S3/SSH backends.
- #51 application-consistent backup, restore validation and DR.
- #29 V1 release/security gate.

Backup/DR is later-phase and must not block the initial operational release unless explicitly included in that release scope.

## First parallel wave

1. Agent A: #2 engineering skeleton and GitHub Actions.
2. Agent B: #3 domain/API/state contract.
3. Agent C: #53 test harness foundation after #2 creates the workflow skeleton.
4. After #3 merges, Agents D/E/F start #4 persistence, #5 Agent runtime and #6 Web shell in separate worktrees.
5. After those contracts stabilize, split #8 auth, #9 enrollment, #10 telemetry, #11 policy and #30 crypto into separate Agents.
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
