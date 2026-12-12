# FleetOps

AI-ready, self-hosted VPS fleet management platform.

FleetOps is a self-hosted Control Plane for managing Linux VPS fleets, inventory, health, metrics, resource relationships, controlled operations, audit, and AI-assisted operations through MCP.

## Frozen technical baseline

- Go modular-monolith Control Plane.
- Go native Linux Agent for AMD64 and ARM64.
- React + TypeScript Web Console.
- SQLite for Control Plane and separate local SQLite for each Agent.
- Docker Compose deployment; one Control Plane instance, no initial HA.
- Agent runs as an unprivileged systemd service by default.
- Agent-initiated HTTPS, long polling for tasks, WebSocket only for on-demand log streaming.
- Native human authentication with mandatory MFA; OIDC is optional.
- ML-DSA-65 Agent identity/signatures; TLS 1.3 X25519 + ML-KEM-768 hybrid key exchange where supported.
- MCP 2026-07-28 primary profile; 2025-11-25 Streamable HTTP compatibility; no HTTP+SSE.
- One durable Task Engine, immutable Dry Run plans, risk-based approvals and append-only audit.

## Start here

1. Read GitHub [Issue #1 — Project overview and Coding Agent contract](https://github.com/sagehou/FleetOps/issues/1).
2. Read [AGENTS.md](AGENTS.md).
3. Read [Project baseline](docs/PROJECT-BASELINE.md).
4. Read [Architecture](docs/ARCHITECTURE.md).
5. Read [Security invariants](docs/SECURITY-INVARIANTS.md).
6. Read [MCP protocol profile](docs/MCP-2026-07-28.md) before MCP work.
7. Read [Evidence export specification](docs/EVIDENCE-EXPORT.md) before evidence work.
8. Follow [Implementation plan](docs/IMPLEMENTATION-PLAN.md) and [Parallel work plan](docs/PARALLEL-WORK.md).
9. Track execution in [Issue #56](https://github.com/sagehou/FleetOps/issues/56).

## Shared contracts

`api/openapi/` is the canonical REST contract and `internal/app` is the only business-rule
layer. Generated Go types, TypeScript types and the state-machine manifest are committed and
verified in CI; read [docs/CONTRACTS.md](docs/CONTRACTS.md) before adding a field, an enum value
or a lifecycle transition. `make contracts-neat` reproduces every contract check locally.

## Product boundaries

- FleetOps owns identity, authorization, policy, task orchestration, inventory, telemetry, events, audit, MCP and Web Console.
- RestFleet and vps-backup/restic-gateway retain existing backup execution, repository and credential ownership. FleetOps integrates rather than replacing them.
- Watchtower remains independent; FleetOps may observe it but does not take over image-update lifecycle.
- No arbitrary shell execution, unrestricted Docker socket, arbitrary filesystem reads, or MCP/Skill permission bypass.

## Build and verification policy

**All compilation, testing, linting, static analysis, security checks, cross-architecture builds, integration tests and release verification must run in GitHub Actions.**

No development task, PR, merge or release may require:
- A real VPS or production server.
- Physical ARM hardware.
- Production credentials or external customer accounts.
- Manual deployment or human-only test execution.
- A manually maintained test environment.

Use GitHub-hosted runners, Linux containers, QEMU where needed, fake executables, disposable Docker daemons, mock OIDC/MCP services, synthetic data and deterministic fault injection. Real-world deployment tests are optional, non-blocking supplementary checks only.

## Repository status

This repository is the clean implementation repository. The previous repository was renamed to `fleetops-old` and is retained as a historical reference. This repository starts with a fresh canonical issue sequence and normative documents. Issue #7 is a closed duplicate from the interrupted migration; do not assign it. Open task titles use matching [NNN] prefixes. Do not copy old repository issue numbers into new dependencies.


## Languages

FleetOps is internationalized from the foundation. The first release supports Simplified Chinese (`zh-CN`) and English (`en-US`), detects the browser language on first visit, allows a saved per-user language preference, and keeps timezone settings separate. All required locale validation runs in GitHub Actions. See [Issue #57](https://github.com/sagehou/FleetOps/issues/57) and [Project Baseline](docs/PROJECT-BASELINE.md).
