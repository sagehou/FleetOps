<!--
FleetOps pull request.
Keep the section headings; reviewers and branch protection rely on this shape.
Use `Closes #N` only when every acceptance criterion of the Issue is complete.
-->

## Linked Issue

Refs #

## Scope

<!-- What changes, and explicitly what does not. -->

## Interfaces and contracts

<!-- REST/OpenAPI, generated types, shared enums, Application Service interfaces. "None" is a valid answer. -->

## Data and migrations

<!-- Schema changes, migration files, forward-only compatibility. "None" is a valid answer. -->

## Verification (GitHub Actions)

<!--
All required verification runs in GitHub Actions. Paste the run link, not local output.
Local-only results are supplementary and cannot satisfy acceptance.
-->

- Workflow run:
- Required check `ci-required`:
- Artifacts reviewed (test reports, coverage, build metadata, SARIF):

### Checks executed by this change

<!-- Copy the exact commands the required workflow runs. -->

```sh
make go-verify            # gofmt, vet, golangci-lint, unit tests with race+coverage
make web-verify           # eslint, prettier, typecheck, vitest coverage, production build
make cross-build          # linux/amd64 + linux/arm64, executed natively and under QEMU
gitleaks dir . --config .gitleaks.toml   # secret scan
govulncheck ./...         # Go vulnerability audit
npm audit --audit-level=high             # Web dependency audit
```

## Security impact

<!--
Authorization checks, privilege boundaries, secret handling, untrusted-input handling,
new external calls. State "No security-relevant behavior change" when true.
-->

## Operational impact and limits

<!-- Deployment, rollback, performance envelopes, compatibility windows. -->

## Remaining risks and follow-ups

<!-- Known gaps, deferred work, and the Issue that owns each one. -->

## Reviewer checklist

- [ ] One Issue = one branch = one PR; branch follows `agent/NN-short-slug`.
- [ ] No direct push to `main`, no self-merge, no unrelated refactor.
- [ ] `Closes #N` used only if every acceptance criterion passed.
- [ ] Docs, API schemas, migrations and generated files updated together.
- [ ] Required checks green in GitHub Actions and linked above.
