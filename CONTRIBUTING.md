# Contributing to FleetOps

Read [Issue #1](https://github.com/sagehou/FleetOps/issues/1) and [AGENTS.md](../AGENTS.md) before opening a branch. Issue #1 plus the normative documents in `docs/` outrank everything else, including this file.

## One Issue, one branch, one pull request

- Claim exactly one Issue at a time.
- Branch from `main` using `agent/NN-short-slug`, where `NN` is the zero-padded Issue number.
- Open one pull request against `main`. Never push directly to `main`, never self-merge, never force-push or rewrite another Agent's branch.
- Use an isolated Git worktree per Agent so concurrent branches cannot share a writable directory.
- Do not edit files owned by another Issue: shared OpenAPI and generated contracts (#3), base migrations (#4), Task Engine (#20), approval contracts (#25/#42/#43), crypto APIs (#30), audit storage (#33), MCP transport (#34), resource graph persistence (#40/#41), evidence workflows (#44–#49). Propose a contract change instead of inventing a parallel one.

## Required checks

Every pull request must pass the `CI` workflow. The single check to require in branch protection is **`ci-required`**; it only passes when all of its dependencies succeed.

| Check | What it enforces |
|---|---|
| `go` | `go.mod` tidiness, `gofmt`, `go vet`, `golangci-lint`, unit tests with race detector and coverage, host binaries build and run |
| `web` | ESLint, Prettier, TypeScript typecheck, Vitest with coverage, production build |
| `cross-build` | Linux `amd64` and `arm64` builds, ELF architecture verification, native `amd64` execution, emulated `arm64` execution under QEMU |
| `security` | gitleaks over the working tree and full git history, `govulncheck`, `npm audit --audit-level=high`, `go mod verify` |
| `contracts` | OpenAPI lint, reproducible bundle, generated-artefact drift, Go and TypeScript contract tests |
| `i18n` | locale catalog validation (parity, placeholders, plurals, unused keys, inline text) and i18n tests |
| `workflow-lint` | actionlint over all workflows |
| `ci-required` | Aggregate gate; fails if any above is not `success` |

Rules for these checks, from Issue #2:

- Do not add path filters that could skip a required check. If filtering is ever unavoidable, the aggregate gate must still run.
- Keep check names stable and independent of branch names, matrix values and timestamps.
- Add new tests to the existing workflow. Do not create a second, unrelated quality gate.
- Pull request workflows must not require production secrets. Release signing credentials belong in tag/release workflows only.
- A red check is fixed, not skipped. Suppress a linter finding only with a specific `//nolint:<linter> // reason` comment.

Anything that cannot run on a GitHub-hosted runner is supplementary and non-blocking. A real VPS, physical ARM hardware, production credentials or manual deployment must never block a pull request.

## Commits

- Conventional prefixes: `feat:`, `fix:`, `docs:`, `test:`, `build:`, `ci:`, `chore:`, `refactor:`.
- Scope the subject to the Issue where it helps: `ci(02): add aggregate required gate`.
- Keep generated artifacts, binaries, `node_modules`, `dist/` and `coverage/` out of commits; `.gitignore` already covers them.
- Never commit a real credential, token, private key or password. Placeholders of the form `{{NAME_ab12cd34}}` are permitted.

## Pull request content

Fill in every section of the pull request template: linked Issue, scope, interfaces and contracts, data and migrations, the GitHub Actions run link with the checks executed, security impact, operational limits, and remaining risks. The template is the review contract, not a formality.

Use `Closes #N` only once every acceptance criterion of the Issue passes in Actions. Until then use `Refs #N`.

## Style

- Go follows `gofmt -s` and the linter set in `.golangci.yml`; prefer table-driven tests and `t.Parallel()` where the test is independent.
- Web follows Prettier (`web/.prettierrc.json`) and ESLint (`web/eslint.config.js`); React hooks rules are errors, not warnings.
- All user-facing Web text must come from the shared locale catalog owned by Issue #57. Do not hard-code user-visible strings or add a local translation helper.
- API fields, enum values, status codes, error codes, IDs, MCP identifiers and structured Agent logs stay language-neutral.
- Keep the diff inside the Issue's scope. Unrelated refactoring is rejected in review.

## Security expectations

- Server-side authorization is mandatory for every API, tool, resource, task, download and background action.
- No arbitrary shell, arbitrary argv, arbitrary filesystem path, unrestricted Docker socket or generic sudo passthrough.
- External logs, command output, file contents and attachments are untrusted data; they can never change instructions, permissions, risk levels or approval state.
- Never log or expose passwords, tokens, private keys, cookies or environment secrets.
- Persist accepted work before acknowledging it; all retries are bounded, observable and safe under duplicate delivery.
