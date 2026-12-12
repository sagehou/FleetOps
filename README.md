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
6. Read [MCP protocol profile](docs/MCP-2026-07-28.md) before MCP work, then the
   [read-only MCP surface](docs/MCP-READONLY.md) for what is implemented.
7. Read [Evidence export specification](docs/EVIDENCE-EXPORT.md) before evidence work.
8. Follow [Implementation plan](docs/IMPLEMENTATION-PLAN.md) and [Parallel work plan](docs/PARALLEL-WORK.md).
9. Track execution in [Issue #56](https://github.com/sagehou/FleetOps/issues/56).

## Shared contracts

`api/openapi/` is the canonical REST contract and `internal/app` is the only business-rule
layer. Generated Go types, TypeScript types and the state-machine manifest are committed and
verified in CI; read [docs/CONTRACTS.md](docs/CONTRACTS.md) before adding a field, an enum value
or a lifecycle transition. `make contracts-neat` reproduces every contract check locally.

## Telemetry

`internal/agent/telemetry` batches metric samples into the durable outbox and delivers heartbeat,
event and inventory reports; `internal/controlplane/telemetry` applies the server-side rules and
deduplicates replays. Read [docs/TELEMETRY.md](docs/TELEMETRY.md) for the defaults, the idempotency
keys, the liveness thresholds and what another Issue owns.

## Command line

`cmd/fleetopsctl` is a thin adapter over the REST contract: it consumes the generated Go types,
never re-declares an error code and never bypasses server-side authorization. Read
[docs/CLI.md](docs/CLI.md) for the command list, the JSON and exit-code contract, credential
storage and the `node metrics` contract gap.

## Persistence

`internal/persistence` is the storage contract and `internal/persistence/sqlitestore` is the SQLite
implementation. Read [docs/PERSISTENCE.md](docs/PERSISTENCE.md) before adding a table, a migration or
a repository: it documents the connection pragmas, the forward-only migration convention (one
directory per feature, globally unique version numbers) and the backup/restore procedure.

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

## Repository layout

```
cmd/fleetops-controlplane/   Control Plane entrypoint (Go)
cmd/fleetops-agent/          Linux Agent entrypoint (Go)
cmd/fleetopsctl/             fleetopsctl CLI entrypoint (Go)
internal/cli/                CLI: API client, credentials, output, commands
internal/                    Shared and module packages (Go modular monolith)
internal/harness/            Integration harness, mocks, fault injection and fixtures (#53)
internal/persistence/        Storage contract and SQLite implementation (#4)
internal/i18n/               CLI locale resolver, catalogs and human-readable renderers (#57)
internal/app/                Application services: the only business-rule layer
internal/domain/             Domain model, invariants and generated contract vocabulary
api/openapi/                 Canonical OpenAPI 3.1 contract (owned by Issue #3)
contracts/generated/         Resolved bundle and contract manifest (generated)
tools/contract-gen/          Deterministic contract generator
web/                         React + TypeScript Web Console workspace
web/src/api/                 Generated API client types and locale negotiation
docs/                        Normative specifications and ADR index
docs/CLI.md                  fleetopsctl commands, output contract and exit codes (#13)
docs/INTEGRATION-HARNESS.md  Integration harness contract (#53)
.github/workflows/ci.yml     Required checks (the only merge gate)
.github/pull_request_template.md
Makefile                     Unified task entry point
```

Later Issues add modules under `internal/`, the Agent runtime under `internal/agent` and Web features under `web/src/**`. The shared contract under `api/openapi/` and `internal/app/` is owned by Issue #3: adapters call application services, and DTOs come from the generated types rather than being redeclared. Read [docs/CONTRACTS.md](docs/CONTRACTS.md) before adding a field, an enum value or a lifecycle transition.

## Local development setup

A fresh clone needs only the toolchains the repository pins. No other packages, services, containers or credentials are required.

| Tool | Version | Source of truth |
|---|---|---|
| Go | 1.27.5 | `go.mod` |
| Node.js | 24.24.0 (LTS) | `.github/workflows/ci.yml` (`NODE_VERSION`) |
| golangci-lint | v2.16.0 | `.github/workflows/ci.yml` (`GOLANGCI_LINT_VERSION`) |
| gitleaks | 8.30.1 | `.github/workflows/ci.yml` (`GITLEAKS_VERSION`) |
| govulncheck | v1.11.0 | `.github/workflows/ci.yml` (`GOVULNCHECK_VERSION`) |

`make` orchestrates every task; `make help` lists the targets.

```sh
git clone https://github.com/sagehou/FleetOps.git
cd FleetOps

# Go: no external module dependencies yet, nothing to download
go version                 # must report go1.27.5
make go-verify             # go.mod tidy, gofmt, vet, golangci-lint, race tests

# Web: dependencies come from the committed lockfile
make web-install           # npm ci in web/
make web-verify            # eslint, prettier, typecheck, vitest coverage, build

# Contracts: OpenAPI lint, generation drift, contract tests, type checks
make contracts-lint        # Redocly lint of api/openapi/fleetops.v1.yaml
make contracts-generate    # regenerate Go/TypeScript/JSON artefacts
make contracts-verify      # fail if a committed generated artefact is stale
make contracts-test        # Go contract tests + TypeScript contract tests

# Cross-architecture build (no physical ARM device needed)
make cross-build           # dist/linux-amd64 + dist/linux-arm64
```

Optional convenience targets for the full local run:

```sh
make ci                    # every check the pull request workflow runs
make clean                 # remove bin/, dist/, web/dist/ and web/coverage/
```

Local runs are a convenience only. **Acceptance of any Issue requires the GitHub Actions run**, linked in the pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) for the branch, commit and pull request protocol, and [docs/CI-REQUIRED-CHECKS.md](docs/CI-REQUIRED-CHECKS.md) for the required checks and the repository ruleset they must be pinned to.

Nothing in this repository may require a real VPS, physical ARM hardware, production credentials, manual deployment or an environment maintained by hand in order to merge.

## Languages

FleetOps is internationalized from the foundation. The first release supports Simplified Chinese (`zh-CN`) and English (`en-US`), detects the browser language on first visit, allows a saved per-user language preference, and keeps timezone settings separate. All required locale validation runs in GitHub Actions as the `i18n` job. Read [docs/I18N.md](docs/I18N.md) before adding a string or a language. See [Issue #57](https://github.com/sagehou/FleetOps/issues/57) and [Project Baseline](docs/PROJECT-BASELINE.md).

