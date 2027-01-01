# V1 Release Security Review

Owner: Issue #29. Scope: the release gate, the release artifacts and the security invariants that
the shipped features claim. Baseline: `origin/main` at the commit named in the draft release
manifest (this review was updated after #48 merged as `6f09ce5` and #38 Skills merged as
`9fd24db`, schema 0039).

This is a code-and-evidence review, not an external penetration test. Every conclusion below names
the required-check job and the test or document that carries the evidence. A test name is the
acceptance evidence only because the corresponding job also asserts that the named test ran; see
[CI-REQUIRED-CHECKS.md](CI-REQUIRED-CHECKS.md).

## Verdict summary

| Topic | Verdict | Primary evidence |
|---|---|---|
| Credential leakage | Pass | `security`, `credentials`, `audit`, `redaction`, `logs`, `notifications`, `mcpclient`, `restic` |
| Arbitrary command execution | Pass | `ops`, `packages`, `systemd`, `systemdadmin`, `compose`, `helper`, `docker` |
| Path traversal / unsafe filesystem access | Pass | `credentials`, `evidence`, `redaction`, `zip`, `exportjobs`, `logs`, `compose`, `systemdadmin`, `drift`, `restic` |
| Authorization / privilege escalation | Pass | `rbac`, `auth`, `mcp`, `mcpsurface`, `impact`, `evidence`, `legalhold`, `compose` |
| Task replay / duplicate delivery | Pass | `tasks`, `approval`, `mcptasks`, `healthchecks`, `telemetry`, `bootstrap` |
| Approval bypass | Pass | `approval`, `stepup`, `dryrun`, `ops`, `helper` |
| Docker privilege | Pass with documented host boundary | `ops`, `docker`, `watchtower`, `compose` |
| Agent revocation | Pass with safe-checkpoint limit | `rbac`, `tasks`, `credentials`, `identity`, `auth` |
| Audit integrity | Pass | `audit`, `evidence`, `maintenance`, `approval` |
| Release/supply chain | Pass with two operator limits | `release-preflight`, `release-image-scan-*`, `release-sbom`, `release-vulnerability`, `release-draft` |

No unresolved critical or high-severity issue was identified in the reviewed commit. The
limitations that remain are listed at the end and are also in [RELEASE-NOTES.md](RELEASE-NOTES.md).

## Credential leakage

**Control.** Credentials are hashed or stored as file references; secrets are redacted before an
audit row or a log line is persisted; MCP client configuration templates never carry a secret;
restic secrets are passed by file path and absent from argv and the child environment; Gotify and
Healthchecks tokens are file-backed and never echoed.

**Evidence.**

- `security` runs gitleaks over the working tree and full history, `govulncheck`, `npm audit
  --audit-level=high` and `go mod verify`.
- `credentials`: `TestStaticTokenLifecycleAndHashOnlyStorage`,
  `TestBearerFailureAndAuditDoNotContainThePresentedValue`,
  `TestClientCredentialsKeepsTheSecretOutOfTheURL`, `TestFileStoreProtectsSecrets`,
  `TestFileStoreRejectsTraversalAndSymlinks`, `TestPasswordFileNeverAppearsInArgvOrEnvironment`.
- `audit`: `TestAuditRedactionRemovesSecretsBeforePersistence`,
  `TestAuditRedactionRecordsPathsNotValues`.
- `notifications`: `TestGotifyAdapterNeverLeaksTheAppToken`; `healthchecks` keeps the API key out
  of storage and ping URLs; `logs` redacts delivered output.
- `mcpclient`: `TestGeneratedEntryNeverCarriesASecretValue`,
  `TestMCPClientConfigListReturnsASecretFreeTemplate`,
  `TestMCPInstallWritesProtectedFilesAndKeepsTheSecretOutOfTheConfiguration`.
- `restic`: `TestPasswordFileNeverAppearsInArgvOrEnvironment`,
  `TestStateFileAndSecretsAreProtected`.
- Normative detail: [MCP-CREDENTIALS.md](MCP-CREDENTIALS.md), [LOGS.md](LOGS.md),
  [BACKUP.md](BACKUP.md), [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) data rules 3–4.

**Residual risk.** A secret that an operator places in a non-registered file or passes on a
command line is outside the product's control. The CLI rejects session cookies on the command line; the remaining risk is operator behaviour and is documented. Skills source verification refuses a
hash mismatch and an untrusted source (`TestSkillSourceVerificationRefusesMismatchAndUntrustedSource`),
and every install records who, which version, which source digest and the result
(`TestSkillAuditRecordsWhoSkillVersionSourceHashResult`).

## Arbitrary command execution

**Control.** There is no generic shell, argv or path primitive. Host mutations go through a closed
catalogue of typed operations with fixed argv, validated parameters and a protected-target floor.
The privileged helper exposes the same closed catalogue over a peer-credential- and
ML-DSA-65-verified socket, and its shipped packages are structurally checked to reach no execution
surface. Package upgrades use one fixed manager argv per manager with exact-version operands and
refuse option-shaped package names.

**Evidence.**

- `ops`: `TestControlledOperationCatalogueIsClosed`, `TestFixedArgvForEveryOperation`,
  `TestPlanActionRefusesProtectedAndUnmanagedTargets`,
  `TestExecutorRefusesProtectedTargetsBeforeAnyMutation`,
  `TestLifecycleUsesOnlyFixedPostEndpoints`.
- `systemd` / `systemdadmin`: `TestLifecycleUsesAFixedArgvAndRegisteredScope`,
  `TestNodeRunsOneFixedArgvPerUnitVerb`, `TestLifecycleAdministrativeVerbsUseFixedArgv`,
  `TestDropinRefusesPathAndScopeEscapes`.
- `packages`: `TestDetectUpdatesAptUsesOnlyFixedArgv`,
  `TestUpgradeAptUsesOneFixedArgvWithExactVersions`,
  `TestUpgradeDNFUsesOneFixedArgvWithNEVRAOperands`,
  `TestPackageRunnerRejectsAProgramOutsideTheAllowlist`.
- `helper`: `TestHelperCatalogueIsTheSingleObjectSliceOfThePlanCatalogue`,
  `TestHelperRejectsAnOperationOutsideTheCatalogue`, `TestHelperRejectsAnUnknownFieldBeforeItReachesTheCatalogue`,
  `TestCapabilityInterfacesHaveNoExecSurface`, `TestAgentPackagesImportNoExecutionPackage`,
  `TestAgentRequiresThePrivilegedHelperWhenConfiguredRequired`.
- Normative detail: [OPERATIONS.md](OPERATIONS.md), [PRIVILEGED-HELPER.md](PRIVILEGED-HELPER.md),
  [PACKAGE-UPGRADES.md](PACKAGE-UPGRADES.md).

**Residual risk.** The Agent still executes the fixed host tools (`systemctl`, package managers,
the Docker Engine API) on the host it manages. The boundary is the fixed argv and endpoint set, not
the absence of a host adapter.

## Path traversal and unsafe filesystem access

**Control.** Registered files, attachments, evidence packages, export storage, log sources,
Compose snapshots, systemd Drop-ins, drift registrations and restic restore targets all reject
absolute paths, `..`, symlinked parents and special files where the contract requires it. Restore
targets refuse the live database and non-empty directories.

**Evidence.**

- `credentials`: `TestFileStoreRejectsTraversalAndSymlinks`.
- `redaction`: `TestAttachmentPathRefusesTraversalAndSpecialShapes`,
  `TestAttachmentInspectRefusesSymlinkAndDeviceOnDisk`.
- `exportjobs`: `TestExportRefusesPathTraversalAndAbsolutePaths`, `TestExportStorageRefusesPathEscape`.
- `zip`: sanitized entry names and the external-extractor round trip; `TestAES256EntryAuthenticationDetectsTampering`.
- `logs`: `TestLogSourceRejectsAPathShapeThatCouldEscape`.
- `compose` and `systemdadmin`: `TestComposeStoreRefusesATamperedSnapshot`,
  `TestDropinRefusesPathAndScopeEscapes`.
- `drift`: `TestFileSourceRejectsTraversalAndSymlink`.
- `restic` / `drills`: `TestResticRestoreRefusesNonEmptyTarget`,
  `TestRestoreRefusesAProtectedLiveContainer`, `TestChecksumFailureHasStableCode`.
- `skills`: custom client install paths must be absolute and client detection is limited to
  user-level directories (`TestSkillCustomInstallPath`, `TestSkillClientDetectionAndCustomPath`);
  declarations refuse embedded scripts and secrets
  (`TestSkillDeclarationValidationRejectsEmbeddedScripts`). See [SKILLS.md](SKILLS.md).
- Normative detail: [EVIDENCE-REDACTION.md](EVIDENCE-REDACTION.md),
  [EVIDENCE-ZIP.md](EVIDENCE-ZIP.md), [EVIDENCE-JOBS.md](EVIDENCE-JOBS.md),
  [COMPOSE-CONFIG.md](COMPOSE-CONFIG.md), [SYSTEMD-ADMIN.md](SYSTEMD-ADMIN.md).

**Residual risk.** A path that is legitimate at registration time can be replaced on disk later;
the read paths re-check symlinks and snapshots are content-verified, so the window is a normal
filesystem race rather than an accepted trust.

## Authorization and privilege escalation

**Control.** Every REST, MCP, resource, task, download and background action is authorized
server-side. The declared role matrix, custom-role union, nested scope expansion, Agent permission
ceiling and immediate reduction are executable tests. A denied Agent route writes an
`authz.denied` audit event. Evidence export excludes Viewer. Impact analysis hides a resource when
either endpoint is out of scope and redacts paths and errors.

**Evidence.**

- `rbac`: `TestPermissionCatalogueMatchesDocumentedMatrix`, `TestPresetRoleMatrix`,
  `TestCustomRoleNoEscalation`, `TestAgentPermissionCeiling`, `TestScopeProjectsNestedGroups`,
  `TestViewerCannotExportEvidence`, `TestAuthorizationMatrixDecisions`,
  `TestAgentRouteDenialWritesAuditEvent`, `TestUnresolvedAgentCapabilityFailsClosed`.
- `auth`: setup-token single use, MFA replay, session revocation and authorization negatives.
- `mcp` / `mcpsurface` / `mcptasks`: `TestMCPPermissionAuthorizerEnforcesMatrix`,
  `TestListResourcesAndTemplatesFollowPermissions`, tool-schema enforcement and authorization
  negatives.
- `impact`: `TestImpactScopeFilteringHidesResourcesAndPaths`.
- `evidence` / `legalhold`: `TestEvidenceRedactionReadIsForbiddenAndAudited`,
  `TestLegalHoldAuthorizationMFAAndAudit`.
- `mcpexport`: the #48 preauthorization job covers durable preauthorizations, one-way revocation,
  revocation blocking a download and a mid-transfer revocation, narrowed-scope refusal, the
  refused-download `authz.denied` record with a 403 Problem, the Owner/Admin creation rule,
  catalogue write-quota classification and migration 0038. See [EVIDENCE-EXPORT.md](EVIDENCE-EXPORT.md).
- `skills`: `TestSkillPermissionNonEscalationAndAgentCeiling`,
  `TestSkillUnauthorizedReturns403AndAuthzDenied`, `TestSkillMCPToolsFollowPermissionsAndRateClass`
  and `TestSkillDynamicContextFiltersByCurrentPermissions` cover #38 permission and Agent-ceiling
  non-escalation; migration 0039 and [SKILLS.md](SKILLS.md) are the schema evidence.
- `compose`: `TestComposeServiceDeniesOutOfScopeWithAuthzDenied`.
- Normative detail: [RBAC.md](RBAC.md), [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) identity
  rules 1–9.

**Residual risk.** A permission increase does not silently widen an existing Agent snapshot; the
next authorized refresh is required. This is deliberate and documented, not a bypass.

## Task replay and duplicate delivery

**Control.** Task creation is idempotent, claims are compare-and-set against a real SQLite lease,
only one claimant wins, an expired lease returns work to the queue, a late result cannot overwrite
a terminal state, and a restarted Agent suppresses a duplicate from its reopened local ledger.
Batch, sample, event and healthcheck transitions are deduplicated by stable IDs. Nonces are
single-use.

**Evidence.**

- `tasks`: `TestDuplicateTaskSubmissionReturnsOriginal`,
  `TestClaimTreatsAConflictAsAlreadyHoldingWork`,
  `TestClaimRefusesAnUnauthorizedAgentIdentity`, `TestClaimValidatesNodeCapabilityAndTTL`,
  `TestLateResultCannotOverwriteTerminalState`, `TestLateResultAfterARestartIsRefused`,
  `TestLateResultFromSupersededAttemptIsRefused`,
  `TestLeaseExpiryRecoversWorkAfterAControlPlaneRestart`,
  `TestExpiredLeaseReturnsTaskToTheQueue`, `TestCancellationRacesAWithClaim`.
- `approval`: `TestDryRunExecutionBindsOnePlanOnce`, `TestSubmitBindsTheApprovedPlanExactlyOnce`.
- `telemetry`: `TestMetricBatchDeduplicatesBatchAndSampleIDs`, `TestDuplicateDeliveryIsDeduplicated`.
- `mcpexport`: durable export preauthorizations are one-way revocable, a revoked preauthorization
  blocks a new download and an in-flight transfer, and the export job keeps #47's idempotent job
  boundary; migration 0038 is the schema evidence.
- `healthchecks`: `TestHealthchecksPingDeduplicatesAReplayedTransition`.
- `bootstrap` / `credentials`: concurrent redemption, rotation idempotency and nonce replay.
- Normative detail: [TASK-ENGINE.md](TASK-ENGINE.md), [TELEMETRY.md](TELEMETRY.md).

**Residual risk.** At-least-once delivery remains the transport contract. A non-idempotent host
operation that reached an uncertain state becomes `unknown`; it is not retried blindly.

## Approval bypass

**Control.** A plan is immutable and fingerprinted over targets, steps, parameters and the impact
snapshot. Approval is bound to the plan fingerprint, role, resource scope and fresh MFA. A changed
parameter, target, graph or plan invalidates the approval. One Plan ID creates at most one task;
duplicate submission returns the original task. The Owner emergency override is one-time,
MFA-protected, reasoned and clears only the declared uncertain relationship block.

**Evidence.**

- `approval`: `TestApprovalFingerprintChangeInvalidatesApproval`,
  `TestApprovalRejectsFingerprintMismatch`, `TestApprovalRequiresAuthorityScopeAndFreshMFA`,
  `TestApprovalGrantsOnceAndIsAudited`, `TestApprovalExpiresByRisk`.
- `stepup`: `TestApprovalRequiresFreshStepUp`, `TestEmergencyOverrideIsBoundToPlan`,
  `TestEmergencyOverrideExpiresWithTheApproval`, `TestEmergencyOverrideRefusalsAreAudited`.
- `dryrun`: `TestDryRunExecutionRefusesFingerprintDrift`,
  `TestDryRunExecutionRefusesImpactDrift`, `TestDryRunTaskCreationRequiresAnApprovedUnboundPlan`.
- `ops` / `helper`: `TestExecuteRequiresApprovalAndBindsOnce`,
  `TestOperationParameterChangeInvalidatesTheApproval`,
  `TestHelperClientRefusesACallWithoutAnApprovedBinding`.
- Normative detail: [APPROVALS.md](APPROVALS.md), [DRY-RUN.md](DRY-RUN.md),
  [OPERATIONS.md](OPERATIONS.md).

**Residual risk.** An approval can expire while an operator is acting; the task then refuses.
This is a denial, not a bypass.

## Docker privilege

**Control.** Discovery is read-only and proven against recorded Engine responses. Lifecycle
operations use fixed `POST /containers/{id}/start|stop|restart` endpoints, a protected-target
denylist and the Agent's own identity revalidation. The Control Plane never receives a Docker
socket. The shipped Compose example drops all capabilities, sets `no-new-privileges`, runs as
UID/GID 65532, uses a read-only root filesystem and a private writable volume, and mounts no
socket.

**Evidence.**

- `docker`: recorded-engine parsing and the six availability states; the read-only adapter is
  asserted over its interface and its request set.
- `ops`: `TestLifecycleUsesOnlyFixedPostEndpoints`,
  `TestExecutorRefusesProtectedTargetsBeforeAnyMutation`,
  `TestProtectedTargetDenylistIsAFloor`, `TestRestoreRefusesAProtectedLiveContainer`.
- `watchtower`: read-only observation, no update lifecycle.
- `compose`: protected project/container refusal and the all-or-nothing restore adapter.
- `deploy/compose/compose.yaml` and `docs/OPERATIONS.md`.

**Residual risk.** An Agent host that grants its unprivileged account Docker access widens what
that account can do outside FleetOps. FleetOps does not mount the socket into the Control Plane,
and the fixed endpoints and denylist are enforced in the Agent.

## Agent revocation

**Control.** Permission reductions and revocations apply on the next request. Revoking an Agent
cancels its pending and claimed tasks, invalidates its signatures and plans, ends active MCP
listening streams, and leaves it able to re-enroll only through the documented lifecycle. A user
disable revokes sessions and every owned Agent identity.

**Evidence.**

- `rbac`: `TestPermissionReductionAppliesImmediately`, `TestUserDisableRevokesAgentsAndScopes`,
  `TestRBACAgentGrantsAndOwnerRevocation`.
- `tasks`: `TestRevokingAnAgentCancelsItsApprovedTask`,
  `TestRevokingAnAgentCancelsItsClaimedTask`, `TestPermissionRevocationStopsHeldWork`,
  `TestRevocationCancelsPendingTasks`.
- `identity`: `TestRevocationRejectsSignaturesImmediately`,
  `TestRevocationIsImmediateAndAllowsReenrollment`.
- `credentials`: `TestRevocationAndPermissionReductionApplyOnTheNextRequest`,
  `TestConcurrentRevocationAndAuthentication`.
- `mcp`: `TestListenRevocationEndsStream`; `mcptasks`:
  `TestSubscriptionLeaseRevokedByPermissionReduction`.
- `auth`: `TestChangePasswordRevokesOtherSessions`, `TestDisabledAccountCannotAuthenticate`.
- Normative detail: [RBAC.md](RBAC.md), [TASK-ENGINE.md](TASK-ENGINE.md),
  [IDENTITY.md](IDENTITY.md).

**Residual risk.** Revocation stops a running task cooperatively at a safe checkpoint. A host
side effect that already completed cannot be undone; the operation result remains the record.

## Audit integrity

**Control.** Audit rows are append-only and hash-chained. The state change and its audit row commit
in one transaction; an injected audit failure rolls the state change back. Checkpoints are signed
with a purpose-separated ML-DSA-65 key and fail closed on a wrong key or altered row. Retention
deletes only complete checkpointed prefixes. An external anchor failure never loses the local
record.

**Evidence.**

- `audit`: `TestAuditChainVerifierDetectsInsertDeleteReorderAndTamper`,
  `TestAuditCheckpointSignatureVerifiesOfflineAndRejectsWrongKey`,
  `TestAuditCheckpointRowTamperIsDetected`, `TestAuditConcurrentAppendsDoNotForkChain`,
  `TestAuditFailureRollsBackTheStateChange`, `TestAuditTableIsAppendOnly`,
  `TestAuditRetentionDeletesOnlyWholeCheckpointedSegments`,
  `TestAuditAnchorFailureNeverLosesLocalAudit`.
- `approval` / `tasks` / `ops`: every state change is audited; a missing audit record fails the
  job.
- `evidence`: the snapshot references the #33 audit interval and must remain coherent.
- `maintenance`: audit-segment retention and the verified restore proof.
- Normative detail: [AUDIT.md](AUDIT.md), [SECURITY-INVARIANTS.md](SECURITY-INVARIANTS.md) data
  rules 7–10.

**Residual risk.** External anchoring is optional. Without a configured anchor, an attacker with
full host control can truncate the newest local tail; the signed checkpoints make older truncation
detectable once anchored.

## Release and supply chain

**Controls introduced by this Issue.**

1. **Tag-to-main proof.** `release-preflight` rejects a tag whose commit is not reachable from
   `origin/main`, or whose successful push-to-main CI run cannot be found.
2. **No duplicated required-check list.** `tools/release/required_checks.py` parses
   `ci-required.needs`; a job added to the merge gate becomes a release precondition automatically.
3. **Scan before push.** `release-image-scan-*` builds each architecture locally and runs Trivy at
   HIGH/CRITICAL before `release-images` is allowed to push a manifest.
4. **Draft only.** The final job creates `--draft`; publishing is an owner action. A published
   release is never overwritten.
5. **Evidence retention.** SBOMs, vulnerability reports, image digests, runtime validation,
   manifest, checksums and build-provenance attestations are release assets.
6. **Least privilege and pinned actions.** Jobs request only the permissions they use; new Actions
   are pinned by commit SHA.
7. **Container hardening.** The example Compose service is non-root, read-only, capability-free,
   `no-new-privileges`, and has no Docker socket.

**Residual risks (owner actions).**

- The GHCR version tag is a normal mutable container tag until package tag immutability is enabled
  in the registry settings. The workflow never publishes `latest`, but the owner must enable
  immutability for a hard guarantee.
- The image base is `gcr.io/distroless/static-debian12:nonroot`, referenced by tag rather than
  digest. Each release scans the built image and records its digest; pinning the base by digest is
  a follow-up hardening step.
- GitHub-hosted runners and the GitHub Actions control plane are trusted infrastructure. The gate
  proves repository and artifact properties, not the runner supply chain.
- The release gate is not an external penetration test and does not contact real OIDC, Gotify,
  Healthchecks, S3, SSH, restic or VPS targets.

## Known limitations carried into the release notes

- Single Control Plane instance, no HA, no Kubernetes/PostgreSQL/Redis.
- HTTP+SSE MCP transport unsupported.
- Human CLI reads import an existing browser session cookie through `fleetopsctl login`; there is no separate CLI token exchange.
- Real external services and physical ARM/VPS observation are non-blocking supplementary checks.
- Strict-redacted ZIPs are not encrypted at rest; deployment must provide disk encryption.
- ClamAV is optional and operator-supplied; an unreachable configured scanner blocks export.
- No automatic rollback of host operations.
- Any feature merged after the release-notes template was written must be added to the scope
  declaration before it is announced.

## How to reproduce the evidence

The required checks are the release gate. A reviewer can inspect the accepted run named in the
draft release, or run the same local entry points:

```sh
make rbac-verify
make tasks-verify
make approval-verify
make stepup-verify
make ops-verify
make helper-verify
make audit-verify
make credentials-verify
make persistence-verify
make audit
make release-required-checks
```

Local output is feedback only; the Actions run is the acceptance evidence.