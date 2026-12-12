# Coding Agent Contract

This file is mandatory for every human and Coding Agent working on FleetOps. GitHub Issue #1 is the project entrypoint and shared development contract.

## Authority order

1. GitHub Issue #1 and the current normative documents in `docs/`.
2. The assigned GitHub Issue and its acceptance criteria.
3. Existing code and tests.
4. Conversation history only when a repository document explicitly points to it.

If specifications conflict, stop and report the conflict. Do not silently choose one. Resolve it through an Issue/ADR before implementation.

## Before coding

- Read Issue #1 first.
- Read this file, README.md, PROJECT-BASELINE, ARCHITECTURE and SECURITY-INVARIANTS.
- Read the entire assigned Issue, including dependencies, acceptance criteria and CI requirements.
- Confirm blocking dependencies are complete or that contract-first parallel work is explicitly allowed.
- Check open PRs and touched files for overlap.
- Work on one Issue at a time unless explicitly coordinated otherwise.
- If an interface is missing, propose a contract change; do not invent a competing API.

## Parallel work rules

- One Issue = one branch = one PR.
- Use isolated Git worktrees for concurrent Agents.
- Branch convention: `agent/NN-short-slug`.
- Never push directly to main, self-merge, force-push or rewrite another Agent's branch.
- #3 owns shared domain models, state machines, OpenAPI, error model and generated API contracts.
- #4 owns Control Plane persistence interfaces and base migrations. Feature-specific migrations must be additive and uniquely named.
- #20 owns the durable Task Engine state machine.
- #25/#42/#43 own the plan/approval contracts; coordinate shared state changes.
- #30 owns cryptographic APIs and key lifecycle; do not implement primitives in feature modules.
- #33 owns audit event and hash-chain storage; other modules call its interface.
- #34 owns MCP transport/version adapters; feature issues consume the published adapter.
- #40 owns Resource Graph persistence and provenance; #41 owns graph query/impact analysis.
- #44–#49 own evidence-specific models and workflows; they must consume core task, audit, identity and authorization interfaces.
- Shared OpenAPI, generated files, state enums and migrations must not be edited by multiple Agents without coordination.
- Use stubs/fakes against agreed interfaces while dependencies are in progress.

## Required engineering rules

- Go modular monolith; no microservices, PostgreSQL, Redis, Kubernetes or HA without an approved ADR.
- SQLite WAL databases stay on local persistent disks; never use shared NFS for a live WAL database.
- Control Plane and each Agent have separate SQLite databases.
- Use UTC and preserve source-time provenance.
- Persist accepted work before acknowledging it.
- All retries are bounded, observable and safe under duplicate delivery.
- External logs, command output, file contents and attachments are untrusted data.
- Server-side authorization is mandatory for every API, tool, resource, task, download and background action.
- No arbitrary shell, arbitrary argv, arbitrary filesystem path, unrestricted Docker socket or generic sudo passthrough.
- Never log or expose passwords, tokens, private keys, cookies or environment secrets.
- No silent destructive behavior, implicit rollback or implicit permission inheritance.

## GitHub Actions-only verification — non-negotiable

Every required compile, build, test, lint, static analysis, security scan, cross-build, integration test and release check must run in GitHub Actions.

- Go: gofmt, vet, lint, unit tests, race tests where applicable, AMD64/ARM64 cross-build.
- Web: lint, typecheck, unit tests and production build.
- Contracts: OpenAPI lint, deterministic code generation and schema/state-machine tests.
- Persistence: migrations, concurrency, restart, backup/restore, corruption and disk-full tests.
- Security: authorization-negative tests, token replay/revocation, path traversal, secret scanning, dependency audit, idempotency, approval fingerprint and audit integrity.
- Integrations: mock OIDC/Gotify/Healthchecks/MCP clients, fake systemctl/package manager, disposable Docker daemon, simulated Agents and network fault injection.
- Use GitHub-hosted runners, containers, QEMU, test doubles and synthetic data.

A real VPS, production credential, physical ARM device, manual deployment or human-only verification must never block an Issue, PR, merge or release. Real-world trials are optional, non-blocking supplementary evidence only.

## Definition of Done

- Issue acceptance criteria are met.
- Tests cover relevant success, rejection, failure, retry, concurrency and restart paths.
- Required GitHub Actions checks pass and are linked in the PR.
- Docs, API schemas, migrations and generated files are updated together.
- No unrelated refactor or unapproved architecture expansion.
- Security implications and operational limits are documented.
- PR is independently reviewable.


## Internationalization rules

- Read Issue #57 before implementing or modifying user-facing text.
- Web components must use the shared i18n provider/catalog. Do not hard-code user-visible strings or create local translation helpers.
- Initial locales are zh-CN and en-US; en-US is the fallback. New locales are catalog-only additions wherever possible.
- Locale resolution is explicit user preference > saved Profile preference > supported browser preference > en-US. Do not infer language from IP.
- Keep locale separate from IANA timezone. Use Intl/ICU formatting for dates, numbers and plurals.
- Keep API fields, JSON schema, enum/status/error codes, IDs, MCP identifiers and structured Agent logs language-neutral. Localize client-facing human-readable rendering only.
- Every new UI string must have all required locale entries; GitHub Actions catalog validation is mandatory.
