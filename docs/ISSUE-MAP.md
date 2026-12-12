# FleetOps Issue Map

Project overview and common rules: [Issue #1](https://github.com/sagehou/FleetOps/issues/1).
Project progress tracker: [Issue #55](https://github.com/sagehou/FleetOps/issues/55).

| Issue | Work package |
|---:|---|
| #1 | Project overview, frozen requirements, Coding Agent contract |
| #2 | Repository skeleton, GitHub Actions CI, PR conventions and cross-build |
| #3 | Shared domain model, state machines, OpenAPI and Application Services |
| #4 | Control Plane SQLite persistence, migrations and online backup |
| #5 | Go Agent runtime, local state and scheduler |
| #6 | React/TypeScript Web Console shell |
| #7 | Native auth, mandatory MFA, sessions and optional OIDC |
| #8 | Bootstrap, Agent enrollment and identity lifecycle |
| #9 | Heartbeat, inventory, metrics and batch reporting |
| #10 | Global/group/node collection policies |
| #11 | Dashboard, node details and policy UI |
| #12 | fleetopsctl CLI |
| #13 | Initial read-only Remote MCP |
| #14 | Event notification pipeline and Gotify |
| #15 | First vertical end-to-end enrollment slice |
| #16 | Docker Engine and Compose discovery |
| #17 | systemd Service/Timer inventory |
| #18 | Bounded log query and live log streaming |
| #19 | Durable Task Engine, idempotency, cancellation and recovery |
| #20 | Controlled Docker/systemd lifecycle operations |
| #21 | Configuration fingerprints, drift and redacted Diff |
| #22 | Watchtower observation and update-event correlation |
| #23 | Linux package update detection and planning |
| #24 | Risk classification, Dry Run and approval |
| #25 | Approved package update execution and health verification |
| #26 | Healthchecks.io integration |
| #27 | Data retention, SQLite operations and Control Plane backup |
| #28 | V1 security review, CI release gate and multi-architecture artifacts |
| #29 | ML-DSA-65 identity, hybrid TLS and signed operation authorization |
| #30 | Multi-user RBAC, resource scopes and Agent permission ceilings |
| #31 | Adaptive telemetry, aggregation, Median/MAD anomaly detection |
| #32 | Audit hash chain, signed checkpoints and external anchoring |
| #33 | MCP 2026-07-28 transport and 2025-11-25 compatibility |
| #34 | MCP Tools, Resources, Prompts, Templates and Completion |
| #35 | MCP Tasks, MRTR, progress and subscription leases |
| #36 | MCP Agent credentials, opaque/static tokens and rate limits |
| #37 | Canonical Skills and client adapters |
| #38 | MCP client config, keystore and update management |
| #39 | Stable Resource identity, discovery and relationship graph |
| #40 | Dependency query, impact analysis and permission filtering |
| #41 | Immutable Dry Run plan, impact snapshot and idempotent execution |
| #42 | Risk approval, MFA step-up and Unknown reconciliation |
| #43 | Evidence snapshot, core/optional evidence and provenance |
| #44 | Two-stage redaction, attachment validation, ClamAV and quarantine |
| #45 | AES-256 ZIP, strict-redacted ZIP, Manifest/README and SHA-256 |
| #46 | Evidence task lifecycle, temp storage, queues, quotas and cleanup |
| #47 | MCP evidence preauthorization, Strict ZIP and authenticated delivery |
| #48 | Export ID Legal Hold and 90-day review |
| #49 | Restic adapter and Local/S3/SSH storage backends |
| #50 | Application-consistent backup, restore validation and DR |
| #51 | Restricted privileged helper and fixed typed operations |
| #52 | Integration harness, fault injection and threat-model regression |
| #53 | Full systemd management and protected Drop-in workflow |
| #54 | Compose configuration snapshots, Diff, restore and local-secret boundary |
| #55 | Project progress tracker and dependency overview |

All required validation is GitHub Actions-only. Real VPS, physical ARM, production credentials and manual deployment are never merge/release blockers.
