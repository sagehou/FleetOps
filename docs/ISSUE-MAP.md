# FleetOps Issue Map

Project overview and common rules: [Issue #1](https://github.com/sagehou/FleetOps/issues/1).
Project progress tracker: [Issue #56](https://github.com/sagehou/FleetOps/issues/56).

| Issue | Work package |
|---:|---|
| #1 | Project overview, frozen requirements, Coding Agent contract |
| #2 | Repository skeleton, GitHub Actions CI, PR conventions and cross-build |
| #3 | Shared domain model, state machines, OpenAPI and Application Services |
| #4 | Control Plane SQLite persistence, migrations and online backup |
| #5 | Go Agent runtime, local state and scheduler |
| #6 | React/TypeScript Web Console shell |
| #7 | Closed duplicate of #6 created during migration; do not reopen |
| #8 | Native auth, mandatory MFA, sessions and optional OIDC |
| #9 | Bootstrap, Agent enrollment and identity lifecycle |
| #10 | Heartbeat, inventory, metrics and batch reporting |
| #11 | Global/group/node collection policies |
| #12 | Dashboard, node details and policy UI |
| #13 | fleetopsctl CLI |
| #14 | Initial read-only Remote MCP |
| #15 | Event notification pipeline and Gotify |
| #16 | First vertical end-to-end enrollment slice |
| #17 | Docker Engine and Compose discovery |
| #18 | systemd Service/Timer inventory |
| #19 | Bounded log query and live log streaming |
| #20 | Durable Task Engine, idempotency, cancellation and recovery |
| #21 | Controlled Docker/systemd lifecycle operations |
| #22 | [Configuration fingerprints, drift and redacted Diff](CONFIGURATION-DRIFT.md) |
| #23 | [Watchtower observation and update-event correlation](WATCHTOWER.md) |
| #24 | Linux package update detection and planning |
| #25 | Risk classification, Dry Run and approval |
| #26 | Approved package update execution and health verification |
| #27 | Healthchecks.io integration |
| #28 | Data retention, SQLite operations and Control Plane backup |
| #29 | V1 security review, CI release gate and multi-architecture artifacts |
| #30 | ML-DSA-65 identity, hybrid TLS and signed operation authorization |
| #31 | Multi-user RBAC, resource scopes and Agent permission ceilings |
| #32 | Adaptive telemetry, aggregation, Median/MAD anomaly detection |
| #33 | Audit hash chain, signed checkpoints and external anchoring |
| #34 | MCP 2026-07-28 transport and 2025-11-25 compatibility |
| #35 | MCP Tools, Resources, Prompts, Templates and Completion |
| #36 | MCP Tasks, MRTR, progress and subscription leases |
| #37 | MCP Agent credentials, opaque/static tokens and rate limits |
| #38 | Canonical Skills and client adapters |
| #39 | MCP client config, keystore and update management |
| #40 | Stable Resource identity, discovery and relationship graph |
| #41 | Dependency query, impact analysis and permission filtering |
| #42 | Immutable Dry Run plan, impact snapshot and idempotent execution |
| #43 | Risk approval, MFA step-up and Unknown reconciliation |
| #44 | [Evidence snapshot, core/optional evidence and provenance](EVIDENCE.md) |
| #45 | [Two-stage redaction, attachment validation, ClamAV and quarantine](EVIDENCE-REDACTION.md) |
| #46 | [AES-256 ZIP, strict-redacted ZIP, Manifest/README and SHA-256](EVIDENCE-ZIP.md) |
| #47 | [Evidence export jobs, temporary storage, quotas and cleanup](EVIDENCE-JOBS.md) |
| #48 | [MCP evidence preauthorization, strict ZIP and authenticated delivery](MCP-EXPORT.md) |
| #49 | Export ID Legal Hold and 90-day review |
| #50 | [Restic adapter and Local/S3/SSH storage backends](BACKUP.md) |
| #51 | [Application-consistent backup, restore validation and DR](DISASTER-RECOVERY.md) |
| #52 | Restricted privileged helper and fixed typed operations |
| #53 | Integration harness, fault injection and threat-model regression |
| #54 | Full systemd management and protected Drop-in workflow |
| #55 | Compose configuration snapshots, Diff, restore and local-secret boundary |
| #56 | Project progress tracker and dependency overview |
| #57 | Internationalization foundation, locale detection, zh-CN/en-US catalogs and CI validation |

All required validation is GitHub Actions-only. Real VPS, physical ARM, production credentials and manual deployment are never merge/release blockers.
