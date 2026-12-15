# FleetOps V1 release notes (release-owner draft)

This document is shipped inside the draft release. The release workflow prepends the tag, source
commit and accepted CI run. Publishing the draft is an owner action; do not advertise a feature
that is not present in the tag.

## Release scope declaration

Issue #29 requires the release owner to declare the V1 scope before tagging. Tick the features this
tag actually contains and delete everything else. A feature that is not ticked must not be
advertised in the release announcement.

- [ ] Core Control Plane, Web Console, CLI and Agent for `linux/amd64` and `linux/arm64`
- [ ] Human authentication: native username/password, mandatory MFA, sessions, optional OIDC
- [ ] Bootstrap, Agent enrollment, Agent identity, ML-DSA-65 signatures and hybrid TLS policy
- [ ] RBAC, resource scopes, Agent permission ceiling and immediate revocation
- [ ] Heartbeat, inventory, metrics, adaptive telemetry and anomaly detection
- [ ] Docker/Compose/systemd discovery and read-only inventory
- [ ] Durable Task Engine, immutable Dry Run plans, risk approval and MFA step-up
- [ ] Controlled Docker/systemd lifecycle, package upgrades and protected systemd Drop-ins
- [ ] Compose configuration snapshots, redacted Diff and approved restore
- [ ] Resource Graph, dependency query and permission-filtered impact analysis
- [ ] Audit hash chain, signed checkpoints and external anchoring
- [ ] MCP 2026-07-28 primary profile and 2025-11-25 Streamable HTTP compatibility
- [ ] MCP tools/resources/prompts/completion, Tasks extension, MRTR and subscriptions
- [ ] MCP Agent credentials, quotas and client configuration generation
- [ ] Notifications (Gotify) and Healthchecks.io integration
- [ ] Evidence snapshot, redaction, scanner/quarantine, ZIP and export jobs (#44–#49)
- [ ] MCP evidence export preauthorization, authenticated delivery and revocation (#48)
- [ ] Canonical Skills, GitHub distribution and client adapters (#38)
- [ ] Export ID Legal Hold and 90-day review (#49)
- [ ] Application-consistent backup, shadow restore drills and DR workflow (#51)
- [ ] Restic off-host adapter with Local/S3/SSH backends (#50)
- [ ] Internationalization: `zh-CN` and `en-US`

If a work package merged after the schema this template was written against is present in the tag,
add it here before publishing. Canonical Skills (#38) and client adapters merged at schema 0039;
keep that box ticked when the tag contains them, because the declaration must describe the tag,
not an earlier draft.

**V1 boundary:** advanced evidence export (#44–#49) and backup/DR (#50/#51) are only part of the
release if the boxes above are ticked. Do not describe them as V1 features otherwise. A V1 that
exposes mutating MCP operations must include #20, #21, #25, #30, #31, #33, #34, #36, #42, #43 and
#52; a V1 that advertises evidence export must include #44–#49.

## Highlights

- One Go modular-monolith Control Plane, one SQLite database, no PostgreSQL, Redis, Kubernetes or
  HA dependency.
- A native Agent that runs unprivileged under systemd and keeps its own SQLite state.
- Immutable plans, risk-based approvals, one-plan/one-task binding and a durable task ledger.
- A signed, append-only audit chain with checkpoint verification and retention boundaries.
- MCP as a first-class management surface, with the older 2025-11-25 transport kept as a
  compatibility profile.
- Evidence export with two-stage redaction, scanner states, AES-256 ZIP, strict-redacted ZIP and
  Legal Hold.

## Compatibility matrix

| Component | Supported | Notes |
|---|---|---|
| Control Plane OS | Linux, `amd64` and `arm64` | OCI image and tarball |
| Agent OS | Linux, `amd64` and `arm64` | systemd unit is the supported deployment |
| Web Console | current evergreen Chromium, Firefox and Safari | CI exercises lint, typecheck, unit tests, a mocked-API flow and a jsdom run against a real binary; no browser lab |
| Go build | 1.27.5 | `go.mod` and CI pin it |
| Database | SQLite WAL on a local filesystem | Network filesystems are refused at startup |
| Control Plane upgrade source | schema 0034 and later | The release gate migrates a real 0034 fixture to the tag's schema (currently 0039); earlier schemas migrate sequentially but are not separately re-proven |
| MCP primary | 2026-07-28 | Stateless endpoint and Tasks extension |
| MCP compatibility | 2025-11-25 Streamable HTTP | HTTP+SSE is intentionally unsupported |
| Docker Engine | compatible with the fixed discovery/lifecycle endpoints | No Docker socket is mounted into the Control Plane |
| Restic (if #50 is in scope) | an operator-installed `restic` binary | Local, S3 and SSH backends; the release gate uses a fake executor, not a real repository |
| TLS policy | `strict`: TLS 1.3 + X25519MLKEM768; `fallback`: hybrid preferred, classical fallback | The Agent never disables certificate verification |

## Upgrade instructions

Control Plane:

1. Take a backup and a verified restore point before changing the image or binary:
   `fleetopsctl --data-dir <data> maintenance backup`.
2. Stop the Control Plane only after the backup reports `verified` and `restore_verified`.
3. Start the new version against the same local data directory. A non-empty database is
   snapshotted to `backups/pre-migration-v<from>-*.sqlite` before the first migration runs; a
   failed backup refuses the migration.
4. Check `fleetopsctl --data-dir <data> maintenance status`: `schema_version` must equal
   `latest_version` and `health_state` must be `ok`.
5. Keep the pre-migration snapshot until the new version has served traffic successfully.

Agent:

1. Upgrade the Control Plane first; the Agent protocol and configuration revisions are
   backward-compatible within the declared window.
2. Replace the Agent and helper binaries from the architecture-matched tarball, reload the systemd
   units and confirm `fleetops-agent -check` reports `ok`.
3. The Agent keeps its local SQLite ledger across restart; a restarted Agent must not execute a
   task twice. The release gate checks that the shipped binary opens a fresh state cleanly, and CI
   covers restart duplicate suppression.

Rollback:

- Migrations are forward-only. Rolling back to an older binary requires restoring the
  pre-migration snapshot; an older binary refuses a newer schema rather than damaging it.
- Restore verification is isolated and never replaces the live database:
  `fleetopsctl --data-dir <data> maintenance verify-restore --backup <snapshot>`.
- There is no automatic rollback of a host operation. A failed or uncertain operation is reported
  as `unknown` and requires an explicit operator decision.

## Known limitations

- No multi-instance Control Plane HA, Kubernetes, PostgreSQL, Redis or microservice split.
- No arbitrary shell, unrestricted Docker socket, arbitrary file path or generic sudo passthrough.
- HTTP+SSE MCP transport is intentionally unsupported; use the 2026-07-28 endpoint or the
  2025-11-25 Streamable HTTP compatibility profile.
- The CLI login flow stores a bearer token, but the Control Plane issues browser session cookies
  rather than CLI tokens; a CLI token exchange remains a later change. Use the Web console or the
  REST API for reads until it lands.
- Real OIDC providers, Gotify, Healthchecks, S3/SSH storage, a real restic repository, a real VPS
  and physical ARM hardware are not part of the release gate. They are optional post-release
  observations; mocks, fakes and QEMU cover the protocol and architecture behaviour.
- The Agent image is an inspectable OCI artifact, not the supported runtime. Use the systemd unit
  and tarball on a real host.
- Strict-redacted ordinary ZIPs are not application-encrypted at rest. Redaction and file
  permissions are not encryption; deploy on encrypted storage and report disk-encryption status
  honestly.
- Malware scanning depends on an operator-provided ClamAV-compatible scanner and an updated
  signature database. A configured-but-unreachable scanner blocks export; an unconfigured scanner
  is reported as `disabled`, never as clean.
- No automatic rollback, no FleetOps-hosted model inference, no MCP Sampling, no anonymous
  evidence sharing and no full legal case management.
- The release gate is not an external penetration test. It is an evidence-backed review against
  the security invariants in [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md); see
  [RELEASE-SECURITY-REVIEW.md](RELEASE-SECURITY-REVIEW.md).
- Any feature merged after this template was written is outside the declaration until the
  release owner adds it; code presence alone is not an announcement.

## Security review

The per-topic review is [RELEASE-SECURITY-REVIEW.md](RELEASE-SECURITY-REVIEW.md). It records
evidence for credential leakage, arbitrary command execution, path traversal, authorization,
task replay, approval bypass, Docker privilege, Agent revocation and audit integrity. Unresolved
items are listed there as known limitations; no unresolved critical issue is known for this tag.

## Verification evidence

- Required-check run and source commit: prepended by the release workflow.
- Runtime validation: `validation/validation-report.json` in the release assets.
- Supply chain: `sbom/*.spdx.json`, `vulnerability/*.json`, `manifest.json`, `SHA256SUMS.txt` and
  the build-provenance attestations for every archive.

## Artifacts

Download only the architecture you need. Verify `SHA256SUMS.txt` and the attestation before
extracting. Image tags are immutable version strings; `latest` is never published.