# FleetOps Release Gate

Owner: Issue #29. This page is the operational contract for producing a release. It does not grant
release authority: creating a tag and publishing the draft are **owner actions**.

## What a release proves

A release tag is accepted only when all of the following are true:

1. The tag looks like `vMAJOR.MINOR.PATCH` (an optional pre-release suffix is allowed).
2. The tagged commit is reachable from `origin/main`.
3. A successful `push` run of `.github/workflows/ci.yml` exists for that exact commit on `main`.
4. Each required job, including `ci-required`, has exactly one completed, successful
   entry in the selected run's paginated `filter=latest` jobs. Each entry must identify
   the selected run and tagged commit. A partial rerun can retain successful jobs
   from earlier attempts of that same run. Missing pages and duplicate required names
   fail preflight.
5. The same run's `integration-harness` artifact passes the enrollment, task and MCP evidence checks.

The required-check list is parsed from `ci-required.needs` by
[`tools/release/required_checks.py`](../tools/release/required_checks.py); the release workflow
does not keep a second hand-maintained list. If a job is added to the aggregate gate, the next
release requires it automatically (for example `mcpexport` after #48 and `skills` after #38
merged).

A green local run or a manually re-run job is not a substitute. The release gate names the Actions
run it accepted in the summary and in the release manifest.

## Integration evidence

The `integration` job runs the [checker](../tools/release/integration_evidence.py) against
`summary.json`, `junit.xml` and `acceptance/report.json`. It records their digests, the tested
commit and the Actions run ID in `integration-evidence.json`. CI requires the artifact ID returned
by this upload. If the first download fails, the job logs a warning, waits ten seconds
and retries the same ID once in a separate directory. A missing ID or a failed retry
blocks the job. Only the successful download enters verification. Verification runs
once per successful download and any error blocks the gate.

After the gate passes, CI exercises the same action in isolated temporary directories.
A file occupying the initial extraction path forces a real download failure. The
retry must restore and verify the uploaded reports. Blocking both paths or omitting
the upload ID must fail the action. The job checks both negative outcomes.
Pull requests exercise this path
with the tested merge commit. Release preflight accepts evidence only from the selected
push to main, using the tag's resolved commit and that push's run ID.

Both case reports must agree on unique case IDs and outcomes. These cases must pass in every CI run.

| Area | Required case IDs |
|---|---|
| Enrollment | `e2e/cross-module-vertical-slice`, `e2e/enrollment-bootstrap` |
| MCP transport | `mcp/product-transport`, `mcp/cross-revision-conformance` |
| Compatibility | `mcp/legacy-transport-is-refused`, `mcp/compatibility-session-handshake` |

The acceptance report must record success and steps, with steps and assertions for scoped
accounts, MCP 2026 transport, signed authorization and the audit chain. The checker verifies
the presence of this evidence. Review the underlying tests to assess what they prove.

For V1, release preflight runs `integration_evidence.py verify-release` on the selected
main push. It first revalidates the same binding as CI, then requires a passing result
for every additional case below in both reports.

| Area | Additional release case ID |
|---|---|
| S01 | `e2e/duplicate-plan-submission-returns-original-task` |
| S06 | `e2e/fingerprint-change-invalidates-approval` |
| W04 | `e2e/unknown-result-reconciled` |
| S07 | `mcp/recheck-on-call` |

A missing, skipped or failed case blocks release even if another case covers the same
invariant. Daily CI can still record missing coverage while branches are under review.
A successful daily replay alone cannot authorize a tag. Other skips remain visible
for review against the declared release scope, including database isolation.

Inspect `integration-check.txt` in `release-preflight` for the verified result. Missing,
expired or inconsistent evidence blocks preflight. CI requests 14 days of artifact retention.
For a transient download error, retry preflight while the original artifact is available.
If evidence has expired, obtain fresh evidence from a qualifying main push and use a new
tag for the verified candidate. Never transplant reports, substitute PR artifacts or move
an existing tag.

## Trigger

The workflow is `.github/workflows/release.yml` and runs on a tag push only:

```sh
git tag -a v1.0.0 -m "FleetOps v1.0.0"
git push origin v1.0.0
```

An annotated tag is recommended because it records who tagged the commit and why. Force-moving a
tag after a release has started is not supported; use a new patch version.

The workflow has no `workflow_dispatch` input. A failed run is retried from the Actions UI or with
`gh run rerun`, which keeps the same tag and commit. It never falls back to an untagged branch.

## Gate jobs

| Job | What it proves |
|---|---|
| `release-preflight` | tag format, `main` ancestry, required jobs and integration evidence for the same commit and run |
| `release-web` | the Web bundle is produced by the same toolchain and lockfile as CI |
| `release-binaries-<arch>` | all four binaries are cross-built with the version and commit embedded, then ELF-checked |
| `release-package` | deterministic tarballs for Control Plane and Agent on each architecture |
| `release-image-scan-<component>-<arch>` | a single-architecture image builds and has no HIGH/CRITICAL vulnerability |
| `release-images` | multi-architecture `linux/amd64` + `linux/arm64` manifests are pushed to GHCR under the version tag |
| `release-sbom` | SPDX SBOMs for both architecture binary sets and both image digests |
| `release-vulnerability` | `govulncheck` JSON and a Trivy filesystem report; a HIGH/CRITICAL finding fails the gate |
| `release-validation` | empty install, schema-0034 migration to the current schema (0039 at this baseline), verified backup and isolated restore, safe SIGTERM, integrity check, Agent local-state check |
| `release-draft` | manifest, release notes and `SHA256SUMS.txt`; build-provenance attestations; a **draft** GitHub Release |

The image is not pushed until both architecture scans have passed. If any later job fails, no
draft release is created; the already-pushed versioned image tags are the only partial artifact and
must be deleted or superseded by a new patch version before retrying.

## Artifacts

| Artifact | Contents |
|---|---|
| `fleetops-controlplane_<version>_linux_<arch>.tar.gz` | `fleetops-controlplane`, `fleetopsctl`, built `web/`, Compose example, README, docs |
| `fleetops-agent_<version>_linux_<arch>.tar.gz` | `fleetops-agent`, `fleetops-helper`, systemd units, install helper, README, docs |
| `image-digests.json` | image repository, immutable version tag, manifest digest and both platforms |
| `sbom/*.spdx.json` | binary and image SBOMs (SPDX JSON) |
| `vulnerability/*.json` | `govulncheck`, Trivy filesystem and per-image Trivy reports |
| `validation/validation-report.json` | the runtime checks above, with schema versions and outcomes |
| `preflight/` | the parsed required-check list, the accepted CI run and every job result |
| `manifest.json` | version, commit, source link, accepted CI run, image digests and every artifact digest |
| `SHA256SUMS.txt` | SHA-256 for every release file except itself, named exactly as the flat Release asset (`sbom/x.spdx.json` is uploaded and listed as `x.spdx.json`) |
| `RELEASE-NOTES.md` | [RELEASE-NOTES.md](RELEASE-NOTES.md) plus tag/commit/run metadata |

Every row above is a GitHub Release asset, including `SHA256SUMS.txt`. The draft job uploads all
assembled files as assets with `gh release create`; nothing is excluded to avoid a duplicate,
because there is no duplicate to exclude. Release assets are flat, so a nested file such as
`sbom/agent.spdx.json` is uploaded — and listed in the checksum file — as `agent.spdx.json`; the
assembly refuses to proceed if two files would collide on one asset name.
`gh release download v1.0.0 --pattern 'SHA256SUMS.txt'` downloads it, and once the assets are in
one directory, `sha256sum -c SHA256SUMS.txt` verifies them by those flat names.

The GitHub Release is created with `--draft`. **Publishing the draft is the owner's action.** The
workflow deliberately has no `gh release edit --draft=false` step.

## After the workflow

The release owner should:

1. Open the draft release and confirm the tag, commit and required-check run match the intended
   change.
2. Read [RELEASE-NOTES.md](RELEASE-NOTES.md), especially the scope declaration and known
   limitations, and remove any claim that overstates what this tag contains.
3. Verify the checksums and attestations:

   ```sh
   gh release download v1.0.0 -D fleetops-release
   cd fleetops-release && sha256sum -c SHA256SUMS.txt
   gh attestation verify fleetops-controlplane_v1.0.0_linux_amd64.tar.gz \
     --repo sagehou/FleetOps
   docker buildx imagetools inspect ghcr.io/sagehou/fleetops-controlplane:v1.0.0
   ```

4. Confirm the GHCR packages are visible to the intended audience. Version tags never include
   `latest`; tag immutability should also be enabled on the package.
5. Publish the draft, or leave it as a draft and start a new patch release.

## Retry and failure rules

- A failed required-check lookup is not a transient permission problem to bypass. Fix the CI run or
  tag a newer commit.
- If a release job fails before `release-draft`, re-run that job. The preflight is re-evaluated on
  every run and must still pass.
- If `release-draft` fails after images were pushed, the image tag already exists. Do not edit it;
  fix the cause and release a new patch version (or delete the package version explicitly).
- If the draft already exists, the workflow replaces it only when it is still a draft. It refuses
  to touch a published release.

## Local reproduction

The same commands are available through the Makefile, but local output is not acceptance evidence:

```sh
make cross-build VERSION=v1.0.0 COMMIT=$(git rev-parse HEAD)
make web-install web-build
make release-package RELEASE_ARCH=amd64 VERSION=v1.0.0 COMMIT=$(git rev-parse HEAD)
make release-verify VERSION=v1.0.0
make release-required-checks
```

`release-verify` compiles `tools/release/olddb`, starts the Control Plane on disposable data
directories, and never opens a real database.

## Deliberate limits

- The release gate does not contact a real VPS, physical ARM device, production OIDC provider,
  Gotify/Healthchecks account, S3/SSH backend or restic repository. Those are non-blocking
  post-release observations, per the project baseline.
- The release gate does not prove the browser matrix or a human setup flow; the `web` and
  `integration` jobs cover those with doubles and emulation.
- The release gate is not an external penetration test. It is an evidence-backed review of the
  invariants in [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md); see
  [RELEASE-SECURITY-REVIEW.md](RELEASE-SECURITY-REVIEW.md).