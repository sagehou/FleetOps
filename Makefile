# FleetOps unified task entry point.
#
# GitHub Actions calls these targets (see .github/workflows/ci.yml) so a local
# run and a required check execute the same commands. Nothing here installs
# dependencies: every target assumes the toolchain named in README.md exists.
#
# Override the Go toolchain with GO=... and the npm executable with NPM=... .
#
# Issue #3 owns the contract targets (contracts-*); Issue #53 owns the integration harness
# targets (integration, harness-verify); Issue #57 owns the i18n targets (i18n-*); Issue #15
# owns the notification targets (notifications-*). Everything else is repository-wide.
# Issue #4 owns the persistence targets (persistence-*); Issue #8 owns go-auth-conformance;
# Issue #31 owns the RBAC targets (rbac-*).

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.DEFAULT_GOAL := help
.ONESHELL:

GO ?= go
NPM ?= npm
GOBIN_DIR ?= $(CURDIR)/bin
DIST_DIR ?= $(CURDIR)/dist
WEB_DIR := web

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
BUILD_TIME ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)

GO_PACKAGES := ./...
GO_BINARIES := fleetops-controlplane fleetops-agent fleetopsctl fleetops-helper
TARGET_OS := linux
TARGET_ARCHES := amd64 arm64

LDFLAGS := -s -w \
	-X github.com/sagehou/FleetOps/internal/buildinfo.Version=$(VERSION) \
	-X github.com/sagehou/FleetOps/internal/buildinfo.Commit=$(COMMIT) \
	-X github.com/sagehou/FleetOps/internal/buildinfo.BuildTime=$(BUILD_TIME)

.PHONY: help
help: ## Show available targets
	@awk 'BEGIN {FS = ":.*##"; print "FleetOps targets:"} /^[a-zA-Z0-9_.-]+:.*##/ {printf "  %-24s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

## --- aggregate gates -------------------------------------------------------

.PHONY: verify
verify: go-verify web-verify i18n-validate contracts-verify contracts-test contracts-typecheck-ts persistence-verify maintenance-verify restic-verify drills-verify telemetry-verify adaptive-verify metriclabels-verify mcpclient-verify docker-verify systemd-verify systemdadmin-verify resourcegraph-verify impact-verify drift-verify evidence-verify redaction-verify zip-verify packages-verify watchtower-verify logs-verify notifications-verify healthchecks-verify bootstrap-verify identity-verify audit-verify rbac-verify mcp-verify tasks-verify mcptasks-verify mcpsurface-verify legalhold-verify mcpexport-verify ops-verify approval-verify dryrun-verify stepup-verify credentials-verify skills-verify ## Run every Go, Web, i18n, contract, persistence, maintenance, restic, disaster-recovery drill, systemd administration, telemetry, adaptive, metric label aggregation, MCP client configuration, Docker discovery, systemd, Resource Graph, dependency/impact, configuration drift, evidence snapshot, two-stage redaction, evidence ZIP packaging, package update, watchtower, logs, notification, Healthchecks, identity, audit, RBAC, MCP, Task Engine, MCP Tasks, MCP surface, legal hold, MCP export, controlled-operation, approval, Dry Run, step-up/override/reconciliation, credential gate and Skill core gate
.PHONY: ci
ci: verify cross-build contracts-lint integration ## Run everything the pull request workflow runs

## --- Go --------------------------------------------------------------------

.PHONY: go-verify
go-verify: go-tidy-check go-format go-vet go-lint go-test ## Run every Go gate

.PHONY: go-tidy-check
go-tidy-check: ## Fail if go.mod/go.sum are not tidy
	$(GO) mod tidy
	if [ -f go.sum ]; then
		git diff --exit-code -- go.mod go.sum || { echo "go.mod/go.sum are not tidy"; exit 1; }
	else
		git diff --exit-code -- go.mod || { echo "go.mod is not tidy"; exit 1; }
	fi

.PHONY: go-format
go-format: ## Fail if any Go file is not gofmt-clean
	unformatted="$$(gofmt -l -s .)"
	if [ -n "$$unformatted" ]; then
		echo "gofmt found unformatted files:"
		echo "$$unformatted"
		gofmt -d -s .
		exit 1
	fi
	echo "gofmt: clean"

.PHONY: go-vet
go-vet: ## Run go vet
	$(GO) vet $(GO_PACKAGES)

.PHONY: go-lint
go-lint: ## Run golangci-lint with .golangci.yml
	golangci-lint run --config .golangci.yml $(GO_PACKAGES)

.PHONY: go-test
go-test: ## Run Go unit tests with the race detector and coverage
	mkdir -p $(DIST_DIR)/go
	$(GO) test -race -timeout 15m -covermode=atomic -coverprofile=$(DIST_DIR)/go/coverage.out $(GO_PACKAGES)

## --- bootstrap and enrollment (Issue #9) -----------------------------------
#
# The evidence is runtime behaviour: one-time token consumption, expiry, replay,
# concurrent redemption and revocation, the public-key validation, and the Agent-side
# key store. All SQLite and HTTP tests use temporary directories and httptest, so the
# gate needs no service, privilege or real VPS.

BOOTSTRAP_DIR ?= $(DIST_DIR)/bootstrap
BOOTSTRAP_PACKAGES := ./internal/controlplane/agents/... ./internal/controlplane/nodes/... ./internal/identity/... ./internal/agent/enroll/...

.PHONY: go-bootstrap-conformance
go-bootstrap-conformance: ## Run Bootstrap, enrollment and identity lifecycle tests
	mkdir -p $(BOOTSTRAP_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(BOOTSTRAP_DIR)/coverage.out \
		-coverpkg=./internal/controlplane/agents/...,./internal/controlplane/nodes/...,./internal/identity/... \
		$(BOOTSTRAP_PACKAGES) 2>&1 | tee $(BOOTSTRAP_DIR)/test.log

.PHONY: bootstrap-verify
bootstrap-verify: go-bootstrap-conformance ## Run the Bootstrap gate
	# Named evidence: a test that silently stopped running must not look green.
	@for test in TestEnrollmentIsOneTimeAndActivatesTheNode TestEnrollmentExpiresAndRevokes TestConcurrentConsumptionHasExactlyOneWinner TestRevocationIsImmediateAndAllowsReenrollment; do \
		grep -q -- "--- PASS: $$test" $(BOOTSTRAP_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
	done

## --- post-quantum identity and signed authorization (Issue #30) -------------
#
# The evidence is runtime behaviour: local key rotation with a crash-safe pending key, the
# dual-key overlap window, immediate revocation, durable nonce replay rejection, signed-
# authorization binding failures, audit events without private material, and strict/fallback
# hybrid TLS handshakes. TLS tests use httptest certificates on loopback; no real VPS, proxy
# or production key is involved.

IDENTITY_DIR ?= $(DIST_DIR)/identity
IDENTITY_PACKAGES := ./internal/identity/... ./internal/controlplane/agents/... ./internal/agent/...

.PHONY: go-identity-conformance
go-identity-conformance: ## Run identity, rotation, signed-authorization and TLS-policy tests
	mkdir -p $(IDENTITY_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(IDENTITY_DIR)/coverage.out \
		-coverpkg=./internal/identity/...,./internal/controlplane/agents/...,./internal/agent/... \
		$(IDENTITY_PACKAGES) 2>&1 | tee $(IDENTITY_DIR)/test.log

.PHONY: identity-verify
identity-verify: go-identity-conformance ## Run the Issue #30 gate
	# Named evidence: a test that silently stopped running must not look green.
	@for test in TestMLDSA65SignVerifyAndFingerprint TestFileStoreIsExclusiveAndModeRestricted TestKeyRotationKeepsOldKeyOnlyInsideOverlap TestKeyRotationOverlapAcceptsOldKeyThenRejectsAfterWindow TestRotationIdempotencyReplaysAndRejectsADifferentKey TestAuthorizationNonceReplayIsRejected TestSignedAuthorizationRejectsExpiredAndTamperedBindings TestRevocationRejectsSignaturesImmediately TestPrivateKeyMaterialIsNotSerializable TestRotationProofBindsNewKeyAndRejectsTampering TestTLSStrictRequiresHybridAndFallbackReportsClassical TestTLSFallbackAcceptsTLS12ButStrictDoesNot TestTLSVerificationCannotBeDisabled TestKeyEventsAreAuditedWithoutPrivateMaterial; do \
		grep -q -- "--- PASS: $$test" $(IDENTITY_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
	done

## --- audit integrity (Issue #33) -------------------------------------------
#
# The evidence is runtime behaviour: canonical hash recomputation, tamper/deletion/reorder
# detection, concurrent append serialization, signed-checkpoint verification with an
# explicitly wrong key, anchor failure isolation, category retention over checkpointed
# segments, and redaction before persistence. Every test uses a temporary SQLite directory,
# a temporary signing key and no external service.

AUDIT_DIR ?= $(DIST_DIR)/audit
AUDIT_PACKAGES := ./internal/audit/... ./internal/controlplane/audit/... ./internal/identity/...

.PHONY: go-audit-conformance
go-audit-conformance: ## Run audit-chain, checkpoint, anchor and retention tests
	mkdir -p $(AUDIT_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(AUDIT_DIR)/coverage.out \
		-coverpkg=./internal/audit/...,./internal/controlplane/audit/...,./internal/identity/... \
		$(AUDIT_PACKAGES) 2>&1 | tee $(AUDIT_DIR)/test.log

.PHONY: audit-verify
audit-verify: go-audit-conformance ## Run the audit integrity gate
	# Named evidence: a test that silently stopped running must not look green.
	@for test in \
		TestAuditVerifierDetectsTamperedRecord \
		TestAuditVerifierDetectsDeletedRecord \
		TestAuditVerifierDetectsInsertedRecord \
		TestAuditVerifierDetectsReorderedRecords \
		TestAuditConcurrentAppendsDoNotForkChain \
		TestAuditCheckpointPolicyTriggers \
		TestAuditVerificationReportsTruncation \
		TestAuditCheckpointSignatureVerifiesOfflineAndRejectsWrongKey \
		TestAuditCheckpointRowTamperIsDetected \
		TestAuditRetentionDeletesOnlyWholeCheckpointedSegments \
		TestAuditAnchorFailureNeverLosesLocalAudit \
		TestAuditFileAnchorWritesAndOfflineVerify \
		TestAuditRedactionRemovesSecretsBeforePersistence \
		TestAuditChainVerifierDetectsInsertDeleteReorderAndTamper \
		TestAuditCheckpointChainRejectsReorderedCheckpoint \
		TestAuditRedactionRecordsPathsNotValues \
		TestPurposeSignatureIsDomainSeparated; do \
		grep -q -- "--- PASS: $$test" $(AUDIT_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
	done


## --- task engine (Issue #20) -----------------------------------------------
#
# The Task Engine's acceptance criteria are runtime properties: legal and illegal state
# transitions, exactly-one-winner claims under concurrency, lease expiry recovery, Control
# Plane restart recovery, idempotent replay, late-result refusal, cancellation races and the
# audit record committing with the state change it describes. Every test uses a temporary
# SQLite directory and the real audit chain; no service, container or privilege is needed.

TASKS_DIR ?= $(DIST_DIR)/tasks
TASKS_PACKAGES := ./internal/controlplane/tasks/... ./internal/domain/ ./internal/persistence/sqlitestore/ ./internal/controlplane/httpapi/ ./internal/agent/...

# The named acceptance list, kept as a single grep-able value so the list is reviewable in one
# place. `tasks-verify` asserts each name appears as a PASS line, and the CI job asserts the count,
# so a renamed or removed test fails the gate instead of quietly shrinking it.
TASKS_TEST_PATTERN := TestTaskStoreTemplateIsolation|TestExpiredLeaseOfARunningTaskBecomesUnknown|TestExpireBatchContinuesPastAFailingRow|TestExpireBatchTreatsAlreadyMovedRowsAsSkipped|TestLeaseExpiryTransitionMatchesTheDeclaredTable|TestProgressRenewsTheLeaseSoASlowStepSurvives|TestLeaseRenewalIsCappedByTheAttemptCeiling|TestTaskLoopCancelsTheExecutorWhenTheLeaseIsLost|TestTaskLoopAbandonsAnExecutorThatIgnoresCancellation|TestTaskLoopRejectsOverlappingPolls|TestTaskLoopWaitsForDetachedExecutor|TestTaskLoopStopDeadline|TestTaskLoopLeaseLossOverridesStop|TestValidateSchemaEnforcesARegisteredOperationSchema|TestSubmittedTaskCarriesItsDeadline|TestClaimRefusesATaskWhoseParametersViolateTheSchema|TestClaimRefusesAnAgentWhoseGrantNoLongerCoversItsNode|TestClaimRulesRefuseAParameterSchemaViolation|TestClaimRulesRefuseAnAgentWhoseGrantExcludesItsNode|TestTaskReportClassifiesTheStableProblemCode|TestTaskReportUnknownCodeDegradesToTheDeliveryTaxonomy|TestClaimTreatsAConflictAsAlreadyHoldingWork|TestIllegalTransitionsAreRefused|TestSweeperLifecycleIsBounded|TestSweeperConfigIsValidated|TestSubmitBindsTheApprovedPlanExactlyOnce|TestClaimValidatesNodeCapabilityAndTTL|TestClaimRefusesAnUnauthorizedAgentIdentity|TestClaimRefusesATaskWithBrokenStepIntegrity|TestCancellationRacesAWithClaim|TestCancellationBeforeAClaimIsImmediate|TestCancelRequiresAReasonAndPermission|TestLeaseExpiryRecoversWorkAfterAControlPlaneRestart|TestLateResultAfterARestartIsRefused|TestTTLExpiryEndsAnAbandonedTask|TestUnknownOutcomeIsNotAFailure|TestExecutionCheckpointRollbackAndRetry|TestExecutionCheckpointFencesStaleWork|TestTaskWriterRechecksSubmitter|TestSubmitAndReplayRequireExactHostWritePermission|TestClaimReclaimAndProgressRequireExactStepPermissions|TestClaimRejectsPartialTargetCoverage|TestGrantChangeRevokesOnlyLastExecutorAcrossPages|TestRevocationPreservesAlternateExecutor|TestRevocationStopOutcomeAfterRestart|TestSharedRoleTaskRevocation|TestFrozenImpactScopeEnforcement|TestIndirectScopeRevokesLease|TestUserScopeRevocationAcrossPages|TestGrantReplayRollbackAndRestart|TestScopeClearRevokesAcrossPagesAndSurvivesRestart|TestGrantChangeStopsRunningAndCancelsClaimed|TestRoleChangeRevokesHostTasksInWriter|TestProgressStartsTheTaskAndPersistsSteps|TestEveryStateChangeIsAudited|TestAuditFailureRollsBackTheStateChange|TestScopeIsEnforcedOnRead|TestPermissionRevocationStopsHeldWork|TestSweeperAppliesExpiries|TestTaskCreationIsPersistedBeforeAcknowledgment|TestTaskClaimIsCompareAndSet|TestExpiredLeaseReturnsTaskToTheQueue|TestLateResultFromSupersededAttemptIsRefused|TestDuplicateResultIsIdempotent|TestUnknownOutcomeCannotBeOverwrittenByAResult|TestTaskListScopeIsAppliedBeforePaging|TestTaskCancellationLedgerIsAppendOnly|TestTaskStateSurvivesReopen|TestClaimRulesAcceptAWellFormedTask|TestClaimRulesRefuseEachPrecondition|TestCapabilityForTaskTypeIsDeclaredForEveryOperationFamily|TestTaskCancellationEdgesAreDeclaredForEveryLiveState|TestTriggerForOutcomeMatchesTheDeclaredTable|TestTaskLoopExecutesAndReportsOnce|TestTaskLoopReportsUnknownWhenTheExecutorReturnsNothing|TestTaskLoopConvertsAPanicIntoUnknown|TestTaskLoopStopsWhenTheLeaseIsLost|TestTaskLoopTracksAttemptsAcrossReclaims|TestTaskRoutesAreMountedAndReachTheEngine|TestPreviousAttemptUnknownClosesAReissuedTask|TestRevokingAnAgentCancelsItsApprovedTask|TestRevokingAnAgentCancelsItsClaimedTask|TestRevokingAnAgentStopsItsRunningTask|TestTaskLoopReportsUnknownForASupersededAttempt|TestTaskLoopDoesNotReExecuteAfterARestart|TestTaskLoopStopsWhenTheControlPlaneRequestsCancellation|TestTaskLoopConfirmsACancellationItNeverStarted|TestTaskAttemptPersistsAcrossRestartAndLeaseChange|TestSubmitRequiresCurrentPermissionAndAllTargets|TestConcurrentSubmissionsBindOneTask|TestClaimReplayRechecksNodeScope|TestClaimReplayDenialIsAudited|TestClaimReachesWorkBehindOtherNodes|TestClaimCandidatesPrioritizeMatchingTargets|TestSignedClaimCapabilityValidationMatrix|TestSignedClaimCapabilityAuthorizationMatrix|TestClaimWaitDoesNotWaitForEmptyDeclaration|TestClaimRechecksGrantsInWriter|TestClaimIntersectsServerAndDeclaredCapabilities|TestClaimHeldLeaseLocalCapabilityLossReturnsEmpty|TestClaimHeldLeaseLocalCapabilityRestoreKeepsAttemptAcrossReopen|TestClaimHeldLeaseServerCapabilityRemovalIsDenied|TestClaimReachesWorkBehindUnsupportedLocalCapabilities|TestClaimSkipsUnsupportedBacklog|TestClaimCandidatesPreferSupportedTargets|TestSupportedTaskPrefixesFollowCapabilityMapping|TestTaskPollingDisabledAtStartup|TestTaskPollingRequiresStoredKey|TestTaskPollingEnabledAndIdle|TestClaimTransportTimeoutIsolation|TestClaimResponseDeadline|TestClaimDeadlineBeforeLease|TestClaimWaitBoundsAndCancellation|TestClaimWaitRechecksGrants|TestClaimWaitRefreshDeadline|TestClaimWaitFindsSubmittedWork|TestClaimWaitGrantRevocationDeniesWithoutLease|TestClaimWaitPermissionRemovalDeniesWithoutLease|TestClaimWaitUnitWriteRemovalDeniesWithoutLease|TestClaimWaitDisabledIdentityDeniesWithoutLease|TestClaimWaitCapabilityRemovalDeniesWithoutLease|TestTaskLoopSeparatesClaimAndExecutionTimeouts|TestTaskStartConfirmation|TestRunningLeaseConfirmation|TestSignedProgressStopsOnUnknown|TestProgressStopsOnAccessRefusal|TestPackageUpgradeRechecksStopAfterBatchProgress|TestSignedHelperCheckpoint|TestSignedHelperAuditFailure|TestSignedClaimRefreshesCapabilities|TestClaimTaskWireSupportedCapabilities|TestClaimTaskForbiddenReturnsNoTasks|TestStoredTaskStartupGuards|TestStoredTaskCapabilityAdvertisement|TestStoredTaskClientSignsClaims|TestStoredTaskTransportPreservesExplicitClient|TestSignedProgressStopsOnInvalidReply|TestSignedProgressRetryBudget|TestSignedCheckpointConfirmation|TestWriteConfirmationIssuesReplaysAndSurvivesRestart|TestWriteConfirmationRefusesUnprovableEffectSet|TestWriteConfirmationRefusesExpiredLeaseRevokedAndCancelling|TestWriteConfirmationRefusesTargetMismatchAndGraphDrift|TestWriteConfirmationMapsMultiStepTargetsInPlanOrder|TestWriteConfirmationRejectsUnverifiableImpact|TestConfirmTaskStepRouteIssuesSingleUsePermit|TestWriteConfirmationConcurrentRequestsShareOnePermit|TestWriteConfirmationVerifiesGraphImpactWithRealService|TestWriteConfirmationRefusesKeyReuseWithDifferentContent|TestWriteConfirmationPersistsCanonicalResourceSet|TestWriteConfirmationSessionPersistsAndRejectsReplay|TestWriteConfirmationSessionRefusesLeaseLossExpiryAndMismatch|TestWriteConfirmationSessionFailsClosedOnPersistenceFailure|TestSignedHelperConfirmationRefusalZeroCalls|TestExecutorRefusesHostWriteWithoutConfirmation|TestPackageExecutorRefusesHostWriteWithoutConfirmation|TestTaskWriteLedgerPersistsAndIsImmutable|TestWriteConfirmationSessionRefusesExpiryDuringPersistence|TestExecutorRefusesExpiredPermitBeforeHostCall

.PHONY: tasks-test
tasks-test: ## Run the Task Engine state-machine, lease, idempotency and audit tests
	mkdir -p $(TASKS_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(TASKS_DIR)/coverage.out \
		-coverpkg=./internal/controlplane/tasks/...,./internal/domain/...,./internal/persistence/sqlitestore/... \
		$(TASKS_PACKAGES) 2>&1 | tee $(TASKS_DIR)/test.log

.PHONY: tasks-coverage
tasks-coverage: ## Report Task Engine coverage from the last run
	@if [ -s $(TASKS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(TASKS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make tasks-test first"; exit 1; \
	fi

.PHONY: tasks-verify
tasks-verify: tasks-test tasks-coverage ## Run the Task Engine gate and assert named evidence
	@count=0; for test in \
		TestTaskStoreTemplateIsolation \
		TestSubmittedTaskCarriesItsDeadline \
		TestClaimRefusesATaskWhoseParametersViolateTheSchema \
		TestClaimRefusesAnAgentWhoseGrantNoLongerCoversItsNode \
		TestClaimRulesRefuseAParameterSchemaViolation \
		TestClaimRulesRefuseAnAgentWhoseGrantExcludesItsNode \
		TestSignedProgressStopsOnUnknown \
		TestSignedProgressStopsOnInvalidReply \
		TestSignedProgressRetryBudget \
		TestSignedCheckpointConfirmation \
		TestRunningLeaseConfirmation \
		TestTaskStartConfirmation \
		TestProgressStopsOnAccessRefusal \
		TestPackageUpgradeRechecksStopAfterBatchProgress \
		TestTaskReportClassifiesTheStableProblemCode \
		TestTaskReportUnknownCodeDegradesToTheDeliveryTaxonomy \
		TestClaimTreatsAConflictAsAlreadyHoldingWork \
		TestExpiredLeaseOfARunningTaskBecomesUnknown \
		TestExpireBatchContinuesPastAFailingRow \
		TestExpireBatchTreatsAlreadyMovedRowsAsSkipped \
		TestLeaseExpiryTransitionMatchesTheDeclaredTable \
		TestProgressRenewsTheLeaseSoASlowStepSurvives \
		TestLeaseRenewalIsCappedByTheAttemptCeiling \
		TestTaskLoopCancelsTheExecutorWhenTheLeaseIsLost \
		TestTaskLoopAbandonsAnExecutorThatIgnoresCancellation \
		TestTaskLoopRejectsOverlappingPolls \
		TestTaskLoopWaitsForDetachedExecutor \
		TestTaskLoopStopDeadline \
		TestTaskLoopLeaseLossOverridesStop \
		TestValidateSchemaEnforcesARegisteredOperationSchema \
		TestIllegalTransitionsAreRefused \
		TestSweeperLifecycleIsBounded \
		TestSweeperConfigIsValidated \
		TestSubmitBindsTheApprovedPlanExactlyOnce \
		TestSubmitRequiresCurrentPermissionAndAllTargets \
		TestConcurrentSubmissionsBindOneTask \
		TestClaimValidatesNodeCapabilityAndTTL \
		TestClaimReachesWorkBehindOtherNodes \
		TestClaimCandidatesPrioritizeMatchingTargets \
		TestSignedClaimCapabilityValidationMatrix \
		TestSignedClaimCapabilityAuthorizationMatrix \
		TestClaimWaitDoesNotWaitForEmptyDeclaration \
		TestClaimRechecksGrantsInWriter \
		TestClaimIntersectsServerAndDeclaredCapabilities \
		TestClaimHeldLeaseLocalCapabilityLossReturnsEmpty \
		TestClaimHeldLeaseLocalCapabilityRestoreKeepsAttemptAcrossReopen \
		TestClaimHeldLeaseServerCapabilityRemovalIsDenied \
		TestClaimReachesWorkBehindUnsupportedLocalCapabilities \
		TestClaimSkipsUnsupportedBacklog \
		TestClaimCandidatesPreferSupportedTargets \
		TestSupportedTaskPrefixesFollowCapabilityMapping \
		TestClaimRefusesAnUnauthorizedAgentIdentity \
		TestClaimRefusesATaskWithBrokenStepIntegrity \
		TestCancellationRacesAWithClaim \
		TestCancellationBeforeAClaimIsImmediate \
		TestCancelRequiresAReasonAndPermission \
		TestLeaseExpiryRecoversWorkAfterAControlPlaneRestart \
		TestLateResultAfterARestartIsRefused \
		TestTTLExpiryEndsAnAbandonedTask \
		TestUnknownOutcomeIsNotAFailure \
		TestExecutionCheckpointRollbackAndRetry \
		TestExecutionCheckpointFencesStaleWork \
		TestTaskWriterRechecksSubmitter \
		TestSubmitAndReplayRequireExactHostWritePermission \
		TestClaimReclaimAndProgressRequireExactStepPermissions \
		TestClaimRejectsPartialTargetCoverage \
		TestGrantChangeRevokesOnlyLastExecutorAcrossPages \
		TestRevocationPreservesAlternateExecutor \
		TestRevocationStopOutcomeAfterRestart \
		TestSharedRoleTaskRevocation \
		TestFrozenImpactScopeEnforcement \
		TestIndirectScopeRevokesLease \
		TestUserScopeRevocationAcrossPages \
		TestGrantReplayRollbackAndRestart \
		TestScopeClearRevokesAcrossPagesAndSurvivesRestart \
		TestGrantChangeStopsRunningAndCancelsClaimed \
		TestRoleChangeRevokesHostTasksInWriter \
		TestProgressStartsTheTaskAndPersistsSteps \
		TestEveryStateChangeIsAudited \
		TestAuditFailureRollsBackTheStateChange \
		TestScopeIsEnforcedOnRead \
		TestPermissionRevocationStopsHeldWork \
		TestSweeperAppliesExpiries \
		TestTaskCreationIsPersistedBeforeAcknowledgment \
		TestTaskClaimIsCompareAndSet \
		TestExpiredLeaseReturnsTaskToTheQueue \
		TestLateResultFromSupersededAttemptIsRefused \
		TestDuplicateResultIsIdempotent \
		TestUnknownOutcomeCannotBeOverwrittenByAResult \
		TestTaskReadScopeMatchesEveryTarget \
		TestAgentTaskReadsRequireLiveOwnedLeaseAndScope \
		TestTaskPaginationAcrossTiedTimes \
		TestTaskCursorRetryAndExpiry \
		TestTaskCursorCapacity \
		TestTaskListScopeIsAppliedBeforePaging \
		TestTaskCancellationLedgerIsAppendOnly \
		TestTaskStateSurvivesReopen \
		TestClaimRulesAcceptAWellFormedTask \
		TestClaimRulesRefuseEachPrecondition \
		TestCapabilityForTaskTypeIsDeclaredForEveryOperationFamily \
		TestTaskCancellationEdgesAreDeclaredForEveryLiveState \
		TestTriggerForOutcomeMatchesTheDeclaredTable \
		TestTaskLoopExecutesAndReportsOnce \
		TestTaskPollingDisabledAtStartup \
		TestTaskPollingRequiresStoredKey \
		TestTaskPollingEnabledAndIdle \
		TestClaimTransportTimeoutIsolation \
		TestClaimResponseDeadline \
		TestClaimDeadlineBeforeLease \
		TestClaimWaitBoundsAndCancellation \
		TestClaimWaitRechecksGrants \
		TestClaimWaitRefreshDeadline \
		TestClaimWaitFindsSubmittedWork \
		TestClaimWaitPermissionRemovalDeniesWithoutLease \
		TestClaimWaitUnitWriteRemovalDeniesWithoutLease \
		TestClaimWaitGrantRevocationDeniesWithoutLease \
		TestClaimWaitDisabledIdentityDeniesWithoutLease \
		TestClaimWaitCapabilityRemovalDeniesWithoutLease \
		TestTaskLoopSeparatesClaimAndExecutionTimeouts \
		TestSignedClaimRefreshesCapabilities \
		TestSignedHelperAuditFailure \
		TestSignedHelperCheckpoint \
		TestClaimTaskWireSupportedCapabilities \
		TestClaimTaskForbiddenReturnsNoTasks \
		TestStoredTaskStartupGuards \
		TestStoredTaskCapabilityAdvertisement \
		TestStoredTaskClientSignsClaims \
		TestStoredTaskTransportPreservesExplicitClient \
		TestTaskLoopReportsUnknownWhenTheExecutorReturnsNothing \
		TestTaskLoopConvertsAPanicIntoUnknown \
		TestTaskLoopStopsWhenTheLeaseIsLost \
		TestTaskLoopTracksAttemptsAcrossReclaims \
		TestTaskLoopReportsUnknownForASupersededAttempt \
		TestTaskLoopDoesNotReExecuteAfterARestart \
		TestTaskLoopStopsWhenTheControlPlaneRequestsCancellation \
		TestTaskLoopConfirmsACancellationItNeverStarted \
		TestTaskAttemptPersistsAcrossRestartAndLeaseChange \
		TestPreviousAttemptUnknownClosesAReissuedTask \
		TestRevokingAnAgentCancelsItsApprovedTask \
		TestRevokingAnAgentCancelsItsClaimedTask \
		TestUserDisableRollsBackAndRetriesAllPages \
		TestMissingTaskSubmitterIsDenied \
		TestUserDisableWinsStaleTaskWrites \
		TestAgentRevocationDrainsEveryApprovedPage \
		TestAgentRevocationDrainsLeasesAcrossPages \
		TestAgentRevocationRollsBackAndReplaysAfterRestart \
		TestRevokingAnAgentStopsItsRunningTask \
		TestClaimReplayRechecksNodeScope \
		TestClaimReplayDenialIsAudited \
		TestTaskRoutesAreMountedAndReachTheEngine \
		TestAcceptedTaskSurvivesCredentialExpiry \
		TestWriteConfirmationIssuesReplaysAndSurvivesRestart \
		TestWriteConfirmationRefusesUnprovableEffectSet \
		TestWriteConfirmationRefusesExpiredLeaseRevokedAndCancelling \
		TestWriteConfirmationRefusesTargetMismatchAndGraphDrift \
		TestWriteConfirmationMapsMultiStepTargetsInPlanOrder \
		TestWriteConfirmationRejectsUnverifiableImpact \
		TestConfirmTaskStepRouteIssuesSingleUsePermit \
		TestWriteConfirmationConcurrentRequestsShareOnePermit \
		TestWriteConfirmationVerifiesGraphImpactWithRealService \
		TestWriteConfirmationRefusesKeyReuseWithDifferentContent \
		TestWriteConfirmationPersistsCanonicalResourceSet \
		TestWriteConfirmationSessionPersistsAndRejectsReplay \
		TestWriteConfirmationSessionRefusesLeaseLossExpiryAndMismatch \
		TestWriteConfirmationSessionFailsClosedOnPersistenceFailure \
		TestSignedHelperConfirmationRefusalZeroCalls \
		TestExecutorRefusesHostWriteWithoutConfirmation \
		TestPackageExecutorRefusesHostWriteWithoutConfirmation \
		TestTaskWriteLedgerPersistsAndIsImmutable \
		TestWriteConfirmationSessionRefusesExpiryDuringPersistence \
		TestExecutorRefusesExpiredPermitBeforeHostCall; do \
		grep -q -- "--- PASS: $$test" $(TASKS_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "tasks: $$count named acceptance tests ran and passed"


## --- approval (Issue #25) --------------------------------------------------
#
# The approval gate is separate from `tasks` because its evidence is the decision matrix, not the
# queue: risk grading, fingerprint binding, fresh MFA, self-approval authority, expiry, rejection,
# revocation and the audit chain. Every test runs against the real SQLite store and the real audit
# service, so a granted approval that was not chained fails the job rather than passing on a mock.
#
# The named list below is asserted exactly as the other feature gates do: a renamed or removed test
# fails `approval-verify` instead of quietly shrinking the evidence.

APPROVAL_DIR ?= $(DIST_DIR)/approval
APPROVAL_PACKAGES := ./internal/controlplane/tasks/... ./internal/domain/... ./internal/persistence/sqlitestore/... ./internal/controlplane/httpapi/...
APPROVAL_TEST_PATTERN := TestAssessRiskMatrix|TestAssessRiskImpactEscalation|TestAssessRiskRefusesUnknownOperations|TestPlanFingerprintBindsMaterialContent|TestHashParametersIsCanonical|TestFreshMFAWindow|TestApprovalRequiresFreshStepUp|TestApprovalRejectsFingerprintMismatch|TestApprovalExpiresByRisk|TestAgentCannotApprove|TestPlanRiskGradingAndApprovalRequirement|TestPlanRiskEscalationUsesTargetScope|TestPlanCreateIsIdempotentAndFingerprintBound|TestApprovalRequiresAuthorityScopeAndFreshMFA|TestApprovalGrantsOnceAndIsAudited|TestSelfApprovalWithoutAuthorityIsRefused|TestSelfApprovalIsRecorded|TestParameterChangeInvalidatesTheDecision|TestRejectionEndsThePlan|TestApprovalExpiryAndSweep|TestRevocationInvalidatesThePlan|TestPlanScopeAndUnknownOperationAreRefused|TestPlanAndApprovalArePersisted|TestStepUpApprovalSession|TestPlanRoutesCreateApproveAndSubmit

.PHONY: approval-test
approval-test: ## Run the risk, plan, approval and audit tests
	mkdir -p $(APPROVAL_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(APPROVAL_DIR)/coverage.out \
		-coverpkg=./internal/controlplane/tasks/...,./internal/domain/...,./internal/persistence/sqlitestore/... \
		-run '$(APPROVAL_TEST_PATTERN)' $(APPROVAL_PACKAGES) 2>&1 | tee $(APPROVAL_DIR)/test.log

.PHONY: approval-coverage
approval-coverage: ## Report approval coverage from the last run
	@if [ -s $(APPROVAL_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(APPROVAL_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make approval-test first"; exit 1; \
	fi

.PHONY: approval-verify
approval-verify: approval-test approval-coverage ## Run the approval gate and assert named evidence
	@count=0; for test in \
		TestAssessRiskMatrix \
		TestAssessRiskImpactEscalation \
		TestAssessRiskRefusesUnknownOperations \
		TestPlanFingerprintBindsMaterialContent \
		TestHashParametersIsCanonical \
		TestFreshMFAWindow \
		TestApprovalRequiresFreshStepUp \
		TestApprovalRejectsFingerprintMismatch \
		TestApprovalExpiresByRisk \
		TestAgentCannotApprove \
		TestPlanRiskGradingAndApprovalRequirement \
		TestPlanRiskEscalationUsesTargetScope \
		TestPlanCreateIsIdempotentAndFingerprintBound \
		TestApprovalRequiresAuthorityScopeAndFreshMFA \
		TestApprovalGrantsOnceAndIsAudited \
		TestSelfApprovalWithoutAuthorityIsRefused \
		TestSelfApprovalIsRecorded \
		TestParameterChangeInvalidatesTheDecision \
		TestRejectionEndsThePlan \
		TestApprovalExpiryAndSweep \
		TestRevocationInvalidatesThePlan \
		TestPlanScopeAndUnknownOperationAreRefused \
		TestPlanAndApprovalArePersisted \
		TestStepUpApprovalSession \
		TestPlanRoutesCreateApproveAndSubmit; do \
		grep -q -- "--- PASS: $$test" $(APPROVAL_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "approval: $$count named acceptance tests ran and passed"



## --- Dry Run plan, frozen impact and execution binding (Issue #42) ----------
#
# This gate covers the properties that make an approval safe to execute: plan content is
# immutable and a material change becomes a new plan, the #41 impact snapshot is frozen with a
# reproducible graph version, one plan binds exactly one task, duplicate submission returns the
# original task, an expired plan is refused, and submission re-derives the fingerprint, approval,
# targets and impact snapshot. Every test uses temporary SQLite directories, the real Resource
# Graph service, the real Task Engine and the real audit chain; no VPS or privileged runner is
# involved.
#
# The named list below is asserted exactly as the other gates do: a renamed or removed test fails
# `dryrun-verify` instead of quietly shrinking the evidence.

DRYRUN_DIR ?= $(DIST_DIR)/dryrun
DRYRUN_PACKAGES := ./internal/controlplane/tasks/... ./internal/persistence/sqlitestore/... ./internal/domain/...
DRYRUN_TEST_RUN ?= TestDryRun

.PHONY: dryrun-test
dryrun-test: ## Run the immutable-plan, impact-provenance and execution-precheck tests
	mkdir -p $(DRYRUN_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(DRYRUN_DIR)/coverage.out \
		-coverpkg=./internal/controlplane/tasks/...,./internal/domain/...,./internal/persistence/sqlitestore/... \
		-run '$(DRYRUN_TEST_RUN)' $(DRYRUN_PACKAGES) 2>&1 | tee $(DRYRUN_DIR)/test.log

.PHONY: dryrun-test-repeat
dryrun-test-repeat: ## Re-run the precheck and idempotency-sensitive tests with the race detector
	mkdir -p $(DRYRUN_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(DRYRUN_TEST_RUN)' $(DRYRUN_PACKAGES) 2>&1 | tee $(DRYRUN_DIR)/repeat.log

.PHONY: dryrun-coverage
dryrun-coverage: ## Report Dry Run coverage from the last run
	@if [ -s $(DRYRUN_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(DRYRUN_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make dryrun-test first"; exit 1; \
	fi

.PHONY: dryrun-verify
dryrun-verify: dryrun-test dryrun-test-repeat dryrun-coverage ## Run the Dry Run gate and assert named evidence
	@count=0; for test in \
		TestDryRunPlanIsImmutableAndVersioned \
		TestDryRunImpactSnapshotIsCapturedAndReproducible \
		TestDryRunExecutionBindsOnePlanOnce \
		TestDryRunExpiredPlanIsRefused \
		TestDryRunExecutionRefusesImpactDrift \
		TestDryRunDriftRollbackAndRestart \
		TestDryRunSupersessionRevokesGrantAtomically \
		TestDryRunInconclusiveChecksPreserveApproval \
		TestDryRunConcurrentOverrideAndDrift \
		TestDryRunExecutionRefusesFingerprintDrift \
		TestDryRunExecutionRefusesTargetDrift \
		TestDryRunExecutionChecksAreAudited \
		TestDryRunTaskCreationRequiresAnApprovedUnboundPlan \
		TestDryRunExecutionRefusesMissingProvenance \
		TestDryRunPlanImmutabilityCoversEveryColumn \
		TestDryRunNewVersionSupersedesOlderPlan; do \
		grep -q -- "--- PASS: $$test" $(DRYRUN_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "dryrun: $$count named acceptance tests ran and passed"

## --- step-up, override and Unknown reconciliation (Issue #43) ----------------
#
# The step-up gate, the one-time Owner override and the Unknown reconciliation ledger. The tests use
# the real Task Engine, the real audit chain, the real SQLite schema and the real #44 evidence
# service; only the clock and the MFA factor are fixtures, because a service never sees the secret.
#
# The named list is asserted exactly like every other feature gate: a renamed or removed acceptance
# test fails `stepup-verify` instead of quietly shrinking the evidence.

STEPUP_DIR ?= $(DIST_DIR)/stepup
STEPUP_PACKAGES := ./internal/controlplane/tasks/... ./internal/domain/... ./internal/persistence/sqlitestore/... ./internal/controlplane/httpapi/...
STEPUP_TEST_RUN ?= TestStepUp|TestEmergencyOverride|TestUnknownReconciliation|TestUnknownObservation|TestObservationRemote|TestAutomaticUnknownCheck|TestAutomaticUnknownQueue|TestReconciliation

.PHONY: stepup-test
stepup-test: ## Run the step-up, override and Unknown reconciliation tests
	mkdir -p $(STEPUP_DIR)
	$(GO) test -race -count=1 -v -timeout 20m -covermode=atomic \
		-coverprofile=$(STEPUP_DIR)/coverage.out \
		-coverpkg=./internal/controlplane/tasks/...,./internal/domain/...,./internal/persistence/sqlitestore/...,./internal/controlplane/httpapi/... \
		-run '$(STEPUP_TEST_RUN)' $(STEPUP_PACKAGES) 2>&1 | tee $(STEPUP_DIR)/test.log

.PHONY: stepup-test-repeat
stepup-test-repeat: ## Re-run the reconciliation and override tests with the race detector
	mkdir -p $(STEPUP_DIR)
	$(GO) test -race -v -count=3 -timeout 20m \
		-run '$(STEPUP_TEST_RUN)' $(STEPUP_PACKAGES) 2>&1 | tee $(STEPUP_DIR)/repeat.log

.PHONY: stepup-coverage
stepup-coverage: ## Report step-up/override/reconciliation coverage from the last run
	@if [ -s $(STEPUP_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(STEPUP_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make stepup-test first"; exit 1; \
	fi

.PHONY: stepup-verify
stepup-verify: stepup-test stepup-test-repeat stepup-coverage ## Run the step-up gate and assert named evidence
	@count=0; for test in \
		TestStepUpIsRequiredBeforeHighRiskExecution \
		TestStepUpRenewalUsesVerifiedTimeOnce \
		TestStepUpRejectionUsesVerifiedTime \
		TestStepUpIsBoundToThePlanFingerprint \
		TestStepUpRelationshipIDIsDeterministic \
		TestStepUpReconciliationRoleBoundary \
		TestStepUpMigrationIsAdditiveAndContiguous \
		TestEmergencyOverrideIsRequiredForBlockedCriticalPlan \
		TestEmergencyOverrideExpiresWithTheApproval \
		TestEmergencyOverrideRejectsANonBlockedPlan \
		TestEmergencyOverrideRefusalsAreAudited \
		TestUnknownReconciliationConfirmsApplied \
		TestUnknownReconciliationConfirmsNotApplied \
		TestUnknownReconciliationPartiallyAppliedAndCancelled \
		TestUnknownReconciliationKeepsUnknownWhenUnresolved \
		TestUnknownReconciliationRequiresRoleEvidenceAndStepUp \
		TestUnknownReconciliationRequiresTheSnapshotAttempt \
		TestUnknownReconciliationRefusesARunningTaskSnapshot \
		TestUnknownReconciliationCorrectionIsAppended \
		TestUnknownObservationRequestClaimReportAndDuplicate \
		TestUnknownObservationExpiryBackoffBudgetAndLateResult \
		TestObservationRemoteBudgetSurvivesLocalCheckExhaustion \
		TestAutomaticUnknownQueueSkipsExhausted \
		TestAutomaticUnknownCheckRollbackAndContention \
		TestAutomaticUnknownCheckIsBoundedAndReadOnly \
		TestAutomaticUnknownCheckReadsTheFrozenEvidence \
		TestReconciliationRefusalIsForbiddenAndAudited \
		TestStepUpApprovalSession \
		TestStepUpRefusalIsForbiddenAndAudited \
		TestStepUpAndReconciliationAuditIsComplete; do \
		grep -q -- "--- PASS: $$test" $(STEPUP_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "stepup: $$count named acceptance tests ran and passed"

## --- controlled operations (Issue #21) -------------------------------------
#
# The operation gate is separate from `approval` and `tasks` because its evidence is the first
# host-mutating path: the closed catalogue, target-to-node scope resolution, the protected-target
# preflight, the fixed Docker POST endpoints, the fixed systemd argv inside the registered scope,
# the Agent's post-condition verification and the MCP tools that must never approve. Every test
# uses a fake Engine/systemd runner or the real SQLite store in a temporary directory, so no test
# needs Docker, a live systemd, a privileged runner or a VPS.
#
# The named list below is asserted exactly as the other feature gates do: a renamed or removed test
# fails `ops-verify` instead of quietly shrinking the evidence.

OPS_DIR ?= $(DIST_DIR)/ops
OPS_PACKAGES := ./internal/domain/... ./internal/resourceid/... ./internal/controlplane/operations/... ./internal/controlplane/tasks/... ./internal/controlplane/agents/... ./internal/controlplane/httpapi/... ./internal/agent/... ./internal/host/systemd/... ./internal/mcp/... ./cmd/fleetops-agent ./cmd/fleetops-controlplane
OPS_TEST_RUN ?= TestControlledOperation|TestControlledPlanValidation|TestControlledPlanShape|TestControlledPlanRejectsAParameter|TestApprovedPlanReaches|TestOperationParameterChange|TestValidateOperationParameters|TestProtectedTarget|TestResourceIDsMatchTheCollectors|TestPlanAction|TestExecuteRequiresApproval|TestExecuteRejectsFingerprint|TestExecuteRefusesAnUnknownHeartbeat|TestOperationPlanAndExecutionAreAudited|TestExecutor|TestTaskLoopRefusesAChangedPlanFingerprint|TestLifecycle|TestCapabilityInterfacesHaveNoExecSurface|TestObservationInterfacesAreReadOnly|TestSetCapabilitiesGrantsLifecycleAndAudits|TestMCPWriteTools|TestMCPPlanAction|TestMCPRestartService|TestMCPExecute|TestMCPOperationTools|TestMCPPermissionAuthorizer|TestResultReconcilesAPendingStep|TestPermissionDenialsAreAudited|TestAgentCapabilityGrantRoute

.PHONY: ops-test
ops-test: ## Run the controlled-operation catalogue, execution and MCP tests
	mkdir -p $(OPS_DIR)
	$(GO) test -race -count=1 -v -timeout 20m -covermode=atomic \
		-coverprofile=$(OPS_DIR)/coverage.out \
		-run '$(OPS_TEST_RUN)' $(OPS_PACKAGES) 2>&1 | tee $(OPS_DIR)/test.log

.PHONY: ops-coverage
ops-coverage: ## Report controlled-operation coverage from the last run
	@if [ -s $(OPS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(OPS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make ops-test first"; exit 1; \
	fi

.PHONY: ops-verify
ops-verify: ops-test ops-coverage ## Run the controlled-operation gate and assert named evidence
	@count=0; for test in \
		TestControlledOperationCatalogueIsClosed \
		TestControlledOperationTargetKinds \
		TestProtectedTargetDenylistIsAFloor \
		TestResourceIDsMatchTheCollectors \
		TestPlanActionBuildsTheApprovalPipeline \
		TestPlanActionRefusesUnknownOperation \
		TestPlanActionRefusesUnobservedTarget \
		TestPlanActionEnforcesNodeScope \
		TestPlanActionRefusesProtectedAndUnmanagedTargets \
		TestPlanActionAcceptsAManagedComposeService \
		TestControlledPlanRejectsAParameterValueThatDoesNotMatchTheTarget \
		TestValidateOperationParameters \
		TestPlanActionBatchesAreChained \
		TestExecuteRequiresApprovalAndBindsOnce \
		TestExecuteRejectsFingerprintMismatch \
		TestExecuteRefusesAnUnknownHeartbeat \
		TestControlledPlanValidationAlsoAppliesToTheGenericPlanRoute \
		TestControlledPlanShape \
		TestApprovedPlanReachesTheAgentExecutorAndAudit \
		TestOperationParameterChangeInvalidatesTheApproval \
		TestPermissionDenialsAreAudited \
		TestOperationPlanAndExecutionAreAudited \
		TestExecutorRestartsAContainerAndVerifiesState \
		TestExecutorStopsAContainerAndVerifiesState \
		TestExecutorFailsFastAndSkipsDependents \
		TestExecutorReportsUnknownOnAnUncertainFailure \
		TestExecutorRefusesProtectedTargetsBeforeAnyMutation \
		TestExecutorReportsAStateVerificationFailure \
		TestExecutorStopsBeforeExecutingWhenAlreadyCancelled \
		TestExecutorRestartsASystemdUnit \
		TestExecutorResolvesAComposeService \
		TestExecutorRefusesAnUnknownTaskType \
		TestExecutorRefusesATargetThatIsNoLongerObserved \
		TestExecutorRefusesAStepThatDoesNotMatchTheTaskType \
		TestExecutorRefusesAStepWithAMismatchedParameterHash \
		TestTaskLoopRefusesAChangedPlanFingerprint \
		TestLifecycleUsesOnlyFixedPostEndpoints \
		TestLifecycleRejectsAnInvalidContainerID \
		TestLifecycleClassifiesEngineOutcomes \
		TestLifecycleUsesAFixedArgvAndRegisteredScope \
		TestLifecycleRefusesUnitsOutsideTheRegistration \
		TestLifecycleRefusesUnsafeUnitNames \
		TestLifecycleClassifiesRunnerFailures \
		TestLifecycleInterfacesAreFixedAndTyped \
		TestCapabilityInterfacesHaveNoExecSurface \
		TestObservationInterfacesAreReadOnly \
		TestSetCapabilitiesGrantsLifecycleAndAudits \
		TestResultReconcilesAPendingStepThroughRunning \
		TestMCPWriteToolsAreVisibleOnlyWithWriteGrants \
		TestMCPPlanActionUsesTheSharedOperationService \
		TestMCPRestartServiceOnlyPlans \
		TestMCPExecuteRequiresFingerprintAndBindsThePlan \
		TestMCPOperationToolsRejectUnknownArguments \
		TestMCPOperationToolsFailClosedWithoutTheService \
		TestMCPExecuteReportsAnUnapprovedPlan \
		TestMCPPermissionAuthorizerEnforcesMatrix \
		TestAgentCapabilityGrantRouteGrantsAndAudits \
		TestAgentCapabilityGrantRouteRefusesAViewer; do \
		grep -q -- "--- PASS: $$test" $(OPS_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "ops: $$count named acceptance tests ran and passed"



## --- systemd administration (Issue #54) -------------------------------------
#
# The protected drop-in workflow and the administrative verbs are runtime security behaviour:
# content is bound by a digest, the path is derived and checked for symlink escapes, verification
# failure must leave no file, and a failed daemon-reload/health probe must restore the previous
# version. Every test uses a temporary directory, a fake systemctl/systemd-analyze runner and an
# in-process SQLite store, so the job needs no live service manager, root or VPS.

SYSTEMDADMIN_DIR ?= $(DIST_DIR)/systemdadmin
SYSTEMDADMIN_PACKAGES := ./internal/domain/... ./internal/resourceid/... ./internal/controlplane/operations/... ./internal/controlplane/tasks/... ./internal/operations/systemd/... ./internal/agent/... ./internal/host/systemd/... ./internal/privileged/protocol/... ./internal/privileged/client/... ./internal/privileged/helper/... ./internal/privileged/node/... ./internal/persistence/sqlitestore/...
SYSTEMDADMIN_TEST_RUN ?= TestAdministrativeSystemd|TestDropin|TestAdoption|TestIgnored|TestPermissionDenial|TestHelperApplies|TestHelperClientRefuses|TestHelperDropin|TestLifecycleAdministrative|TestLifecycleDaemonReload|TestExecutorApplies|TestExecutorRefusesTampered|TestExecutorDropin|TestAnalyzeVerifier|TestSystemdAdminMigration

.PHONY: systemdadmin-test
systemdadmin-test: ## Run the protected systemd administration tests
	mkdir -p $(SYSTEMDADMIN_DIR)
	$(GO) test -race -count=1 -v -timeout 25m -covermode=atomic \
		-coverprofile=$(SYSTEMDADMIN_DIR)/coverage.out \
		-run '$(SYSTEMDADMIN_TEST_RUN)' $(SYSTEMDADMIN_PACKAGES) 2>&1 | tee $(SYSTEMDADMIN_DIR)/test.log

.PHONY: systemdadmin-coverage
systemdadmin-coverage: ## Report systemd administration coverage from the last run
	@if [ -s $(SYSTEMDADMIN_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(SYSTEMDADMIN_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make systemdadmin-test first"; exit 1; \
	fi

.PHONY: systemdadmin-verify
systemdadmin-verify: systemdadmin-test systemdadmin-coverage ## Run the systemd administration gate and assert named evidence
	@count=0; for test in \
		TestAdministrativeSystemdVerbRequiresAdoption \
		TestAdministrativeSystemdVerbReachesTheAgentExecutor \
		TestDropinPlanningRequiresAdoption \
		TestAdoptionRecordsTheDecisionAndAudit \
		TestIgnoredAndProtectedUnitsCannotBePlanned \
		TestDropinPlanBindsTheExactContentToTheTask \
		TestDropinExecutionClosesTheRevisionAndAuditsTheHashes \
		TestDropinReadbackRedactsEnvironment \
		TestPermissionDenialIsAudited \
		TestDropinApplyWritesAtomicallyAndKeepsABackup \
		TestDropinVerificationFailureLeavesNoFile \
		TestDropinDaemonReloadFailureRestoresThePreviousVersion \
		TestDropinRefusesPathAndScopeEscapes \
		TestDropinRefusesProtectedUnits \
		TestDropinReadBackReturnsTheExactBody \
		TestAnalyzeVerifierUsesAFixedArgv \
		TestLifecycleAdministrativeVerbsUseFixedArgv \
		TestLifecycleDaemonReloadRefusesAnUnregisteredUnit \
		TestHelperAppliesAnApprovedDropinThroughTheFixedSurface \
		TestHelperClientRefusesAPathShapedDropinName \
		TestHelperDropinRollbackAndUncertainKeepTheAgentVocabulary \
		TestDropinEnvelopeIsClosedAndPathFree \
		TestExecutorAppliesAnApprovedDropin \
		TestExecutorRefusesTamperedDropinContent \
		TestExecutorDropinRollbackAndUncertainKeepTheTaskOutcome \
		TestSystemdAdminMigrationIsAdditiveAndContiguous; do \
		grep -q -- "--- PASS: $$test" $(SYSTEMDADMIN_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "systemdadmin: $$count named acceptance tests ran and passed"


## --- persistence (Issue #4) ------------------------------------------------
#
# Persistence has its own verifiable gate because its acceptance criteria are runtime properties,
# not compile-time ones: migration from empty and from an older version, concurrency, restart,
# WAL lifecycle, backup/restore, corruption and disk-full. The CI workflow runs every target below
# on a GitHub-hosted runner with a temporary local disk, and uploads the reports as artifacts, so
# the evidence is inspectable rather than asserted.
#
# SQLite itself is the only moving part: the driver is pure Go, so a plain `go test` is the whole
# environment. No service, container or privilege is required, which is what keeps this check
# inside the "GitHub-hosted runner only" rule.

PERSISTENCE_DIR ?= $(DIST_DIR)/persistence
PERSISTENCE_PACKAGES := ./internal/storage/... ./internal/persistence/...
PERSISTENCE_TEST_PACKAGES := ./internal/storage/... ./internal/persistence/...

.PHONY: persistence-test
persistence-test: ## Run persistence, migration and backup tests with the race detector
	mkdir -p $(PERSISTENCE_DIR)
	# -v is required, not cosmetic: the CI step after this one asserts that every named
	# acceptance test actually ran, and go test only prints per-test results in verbose mode.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(PERSISTENCE_DIR)/coverage.out \
		-coverpkg=./internal/storage/...,./internal/persistence/... \
		$(PERSISTENCE_TEST_PACKAGES) 2>&1 | tee $(PERSISTENCE_DIR)/test.log
	grep -Fq -- '--- PASS: TestSessionMFAMigrationAndRestore (' $(PERSISTENCE_DIR)/test.log

.PHONY: persistence-test-repeat
persistence-test-repeat: ## Re-run the concurrency-sensitive tests to catch flakiness
	mkdir -p $(PERSISTENCE_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestBusy|TestConcurrent|TestMigrationConcurrency|TestRestart|TestCheckpoint|TestBackup|TestRestore|TestDiskFull' \
		$(PERSISTENCE_TEST_PACKAGES) 2>&1 | tee $(PERSISTENCE_DIR)/repeat.log

.PHONY: persistence-coverage
persistence-coverage: ## Report persistence package coverage from the last run
	@if [ -s $(PERSISTENCE_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(PERSISTENCE_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make persistence-test first"; exit 1; \
	fi

.PHONY: persistence-verify
persistence-verify: persistence-test persistence-coverage ## Run the persistence gate

## --- maintenance, retention and backup (Issue #28) ------------------------
#
# The maintenance gate is runtime behaviour: a category cutoff, a protected current-state row, a
# bounded batch, a resumed sweep, an isolated restore of a snapshot and the local operator
# commands. Everything runs against temporary local SQLite directories; no VPS, real credential,
# physical device or manual step is involved. The persistence job still owns the full migration,
# concurrency and corruption suite; this job runs its own focused evidence set.

MAINTENANCE_DIR ?= $(DIST_DIR)/maintenance
MAINTENANCE_PACKAGES := ./internal/controlplane/maintenance/... ./internal/persistence/sqlitestore/... ./cmd/fleetopsctl/...
MAINTENANCE_TEST_PATTERN := TestRetention|TestDeferred|TestStaleRunning|TestBackupAfterVerifyRestore|TestBackupKeepsSnapshotWhenWorkspaceNotOwned|TestBackupProducesVerifiedRestorePoint|TestBackupFailureKeepsPreviousRestorePoint|TestInspectReportsEmptyState|TestAuditRetentionIsPartOfTheRun|TestCLIMaintenance|TestLocalCommand|TestNotificationRetentionSegment|TestSizeIntegrityAndVacuum|TestVerifyRestoreRefusesForeignWorkspace

.PHONY: maintenance-test
maintenance-test: ## Run retention, protection, resume, backup/restore and CLI maintenance tests
	mkdir -p $(MAINTENANCE_DIR)
	# -v is required: the CI step after this one asserts every named acceptance test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(MAINTENANCE_DIR)/coverage.out \
		-run '$(MAINTENANCE_TEST_PATTERN)' \
		$(MAINTENANCE_PACKAGES) 2>&1 | tee $(MAINTENANCE_DIR)/test.log

.PHONY: maintenance-test-repeat
maintenance-test-repeat: ## Re-run the bounded-batch, protection and backup-failure tests
	mkdir -p $(MAINTENANCE_DIR)
	$(GO) test -race -v -count=5 -timeout 20m \
		-run 'TestRetentionBatchLimitAndResume|TestRetentionFailureIsRecordedAndRecovered|TestRetentionCategoriesExpireIndependently|TestBackupFailureKeepsPreviousRestorePoint|TestNotificationRetentionSegmentExplainsDeletion' \
		$(MAINTENANCE_PACKAGES) 2>&1 | tee $(MAINTENANCE_DIR)/repeat.log

.PHONY: maintenance-coverage
maintenance-coverage: ## Report maintenance coverage from the last run
	@if [ -s $(MAINTENANCE_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(MAINTENANCE_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make maintenance-test first"; exit 1; \
	fi

.PHONY: maintenance-verify
maintenance-verify: maintenance-test maintenance-test-repeat maintenance-coverage ## Run the maintenance gate

## --- restic off-host backup (Issue #50) -----------------------------------
#
# The restic adapter is tested with a fake executor and real SQLite snapshots: the exact argv,
# the child environment, the passphrase redaction, backend validation, stable failure codes, the
# idempotent retry, and the backup -> restore -> verify closure. No restic binary, network,
# repository, SSH host or S3 service is needed; the restore target is a temporary directory.

RESTIC_DIR ?= $(DIST_DIR)/restic
RESTIC_PACKAGES := ./internal/backup/... ./internal/controlplane/maintenance/... ./cmd/fleetops-controlplane/...
RESTIC_TEST_PATTERN := TestRestic|TestBackend|TestFixedArgv|TestPasswordFile|TestMaintenanceRestic|TestRunRejectsRestic|TestDocumentedFlags

.PHONY: restic-test
restic-test: ## Run the fixed-argv, secret-hygiene, backend and restore-drill tests
	mkdir -p $(RESTIC_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(RESTIC_DIR)/coverage.out \
		-run '$(RESTIC_TEST_PATTERN)' \
		$(RESTIC_PACKAGES) 2>&1 | tee $(RESTIC_DIR)/test.log

.PHONY: restic-test-repeat
restic-test-repeat: ## Re-run the idempotency, classification and status-failure tests
	mkdir -p $(RESTIC_DIR)
	$(GO) test -race -v -count=5 -timeout 20m \
		-run 'TestResticBackupIsIdempotentForSameSnapshot|TestResticErrorClassification|TestMaintenanceResticFailureCodes' \
		$(RESTIC_PACKAGES) 2>&1 | tee $(RESTIC_DIR)/repeat.log

.PHONY: restic-coverage
restic-coverage: ## Report restic coverage from the last run
	@if [ -s $(RESTIC_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(RESTIC_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make restic-test first"; exit 1; \
	fi

.PHONY: restic-verify
restic-verify: restic-test restic-test-repeat restic-coverage ## Run the restic adapter gate

## --- disaster-recovery drills (Issue #51) ------------------------------
#
# The disaster-recovery gate is runtime behaviour: a batch is only available when both its verified
# SQLite snapshot and its application-state document are present and checksum-verified, a shadow
# drill restores and verifies both into a temporary target without touching production, and the
# checkpointed workflow stops on the first failure while preserving the evidence of every completed
# step. Every test uses temporary local SQLite directories; no VPS, real credential, physical
# device, Restic binary or manual deployment is involved.

DRILLS_DIR ?= $(DIST_DIR)/drills
DRILLS_PACKAGES := ./internal/controlplane/disasterrecovery/... ./cmd/fleetopsctl/... ./internal/persistence/sqlitestore/...
DRILLS_TEST_PATTERN := TestBatchMissingMemberIsUnavailable|TestShadowDrillClosedLoop|TestRestoreDoesNotOverwriteProduction|TestChecksumFailureHasStableCode|TestWorkflowStopsOnStepFailureAndKeepsEvidence|TestWorkflowBackupEngineUnavailableIsDistinct|TestBatchListIsReadable|TestPruneKeepsLastN|TestApplicationStateContainsNoCredentialSecrets|TestCLIDisasterRecovery|TestMigrationHistoryIsContiguousThrough0038

.PHONY: drills-test
drills-test: ## Run batch availability, shadow drill, workflow and retention tests
	mkdir -p $(DRILLS_DIR)
	# -v is required: the CI step after this one asserts every named acceptance test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(DRILLS_DIR)/coverage.out \
		-run '$(DRILLS_TEST_PATTERN)' \
		$(DRILLS_PACKAGES) 2>&1 | tee $(DRILLS_DIR)/test.log

.PHONY: drills-test-repeat
drills-test-repeat: ## Re-run the failure-semantics and retention tests
	mkdir -p $(DRILLS_DIR)
	$(GO) test -race -v -count=5 -timeout 20m \
		-run 'TestBatchMissingMemberIsUnavailable|TestChecksumFailureHasStableCode|TestWorkflowStopsOnStepFailureAndKeepsEvidence|TestPruneKeepsLastN' \
		$(DRILLS_PACKAGES) 2>&1 | tee $(DRILLS_DIR)/repeat.log

.PHONY: drills-coverage
drills-coverage: ## Report disaster-recovery coverage from the last run
	@if [ -s $(DRILLS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(DRILLS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make drills-test first"; exit 1; \
	fi

.PHONY: drills-verify
drills-verify: drills-test drills-test-repeat drills-coverage ## Run the disaster-recovery gate

## --- telemetry (Issue #10) ------------------------------------------------
#
# The telemetry gate runs the Agent collectors and batching, the Control Plane ingestion
# service and its SQLite repository, and the transport. Its evidence is runtime behaviour:
# duplicate delivery, a restart between sampling and upload, a network fault, the 7-day
# offline window and the configured liveness thresholds. The SQLite tests use t.TempDir(),
# and the transport tests use httptest, so the gate needs no service or real host.

TELEMETRY_DIR ?= $(DIST_DIR)/telemetry
TELEMETRY_PACKAGES := ./internal/agent/... ./internal/controlplane/... ./internal/persistence/... ./internal/idgen/...

.PHONY: telemetry-test
telemetry-test: ## Run telemetry unit, idempotency and fault-injection tests
	mkdir -p $(TELEMETRY_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -timeout 15m -count=1 -v -covermode=atomic \
		-coverprofile=$(TELEMETRY_DIR)/coverage.out \
		$(TELEMETRY_PACKAGES) 2>&1 | tee $(TELEMETRY_DIR)/test.log

.PHONY: telemetry-test-repeat
telemetry-test-repeat: ## Re-run the duplicate-delivery and network-fault tests
	mkdir -p $(TELEMETRY_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestCollectBatches|TestRetryReuses|TestMetricBatchReplay|TestRecordHeartbeatIsIdempotent|TestEventReportDeduplicates|TestConnectivitySweep|TestCriticalEvent|TestHTTPClientClassifiesFailures|TestOfflineBufferRetentionBoundary' \
		$(TELEMETRY_PACKAGES) 2>&1 | tee $(TELEMETRY_DIR)/repeat.log

.PHONY: telemetry-coverage
telemetry-coverage: ## Report telemetry coverage from the last run
	@if [ -s $(TELEMETRY_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(TELEMETRY_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make telemetry-test first"; exit 1; \
	fi

.PHONY: telemetry-verify
telemetry-verify: telemetry-test telemetry-coverage ## Run the telemetry gate

## --- adaptive telemetry (Issue #32) ---------------------------------------
#
# The adaptive gate proves the tier state machine, the severe-anomaly backoff, median/MAD
# detection, the three aggregation shapes, the offline priority ordering and the Control Plane
# aggregate store. Every test uses a fake clock and a temporary SQLite database; no real host,
# network or systemd is involved. The full telemetry gate still runs these packages, so this
# target is the focused evidence set the CI step asserts by name.

ADAPTIVE_DIR ?= $(DIST_DIR)/telemetry
ADAPTIVE_PACKAGES := ./internal/agent/telemetry/... ./internal/agent/config/... ./internal/agent/state/... ./internal/agent/scheduler/... ./internal/controlplane/telemetry/... ./internal/persistence/sqlitestore/... ./internal/domain/...

.PHONY: adaptive-test
adaptive-test: ## Run the adaptive sampling, aggregation and anomaly tests
	mkdir -p $(ADAPTIVE_DIR)
	$(GO) test -race -count=1 -v -timeout 10m \
		-run 'TestAdaptive|TestUploadBackoff|TestSevereAnomaly|TestMultiMetric|TestMAD|TestAggregate|TestIngestion|TestMetricAggregates|TestHighFrequency|TestOutboxPreserves|TestOutboxCritical|TestBaseline|TestRetention|TestJoint|TestSyncerStoresBaseline|TestFetchConfigCapturesBaseline|TestPolicyRevisionUpdatesBaselinePolicy|TestBaselineResetRouteDrivesAgentRelearn|TestBaselineResetLogOmitsTheToken' \
		$(ADAPTIVE_PACKAGES) 2>&1 | tee $(ADAPTIVE_DIR)/adaptive.log

.PHONY: adaptive-verify
adaptive-verify: adaptive-test ## Run the adaptive telemetry gate

## --- metric label aggregation (Issue #84) ---------------------------------
#
# Focused evidence for optional MetricBatchItem labels: Counter/State rollups keyed by
# (series_key, labels), the 2000-dimension bound dropping the oldest window with a log line,
# bounded label validation with a stable invalid_params code, migration 0036 preserving
# pre-label rows, and the server read path filtered by (node, series_key, labels, window_end).

METRICLABELS_DIR ?= $(DIST_DIR)/telemetry
METRICLABELS_PACKAGES := ./internal/agent/telemetry/... ./internal/controlplane/telemetry/... ./internal/controlplane/httpapi/... ./internal/persistence/sqlitestore/... ./internal/domain/...
METRICLABELS_TEST_RUN ?= TestAggregateLabelled|TestAggregateCardinalityBoundDropsOldestDimension|TestMetricBatchItemLabelsMatchMetricSampleAndStayOptional|TestMetricAggregateValidatesLabelBounds|TestMetricBatchAggregateIdentityIncludesLabels|TestMetricBatchValidatesAggregateLabels|TestMetricAggregatesReadBackByDimension|TestAgentMetricBatchLabelBoundsReturnStableInvalidParam|TestAgentMetricBatchCarriesAggregateLabels|TestMetricAggregateWindowPagination|TestMetricAggregateRange|TestMetricAggregatesWithLabelsPersistAndReadByDimension|TestMetricAggregatesMigrationPreservesUnlabelledRows|TestMigrationHistoryIsContiguousThrough0038|TestListNodeMetrics|TestMetricCursorStore|TestListNodeMetricsGroupScopeAndEmptyVisibility|TestNodeMetricsRoute

.PHONY: metriclabels-test
metriclabels-test: ## Run dimensional metric label aggregation, storage and validation tests
	mkdir -p $(METRICLABELS_DIR)
	$(GO) test -race -count=1 -v -timeout 10m \
		-run '$(METRICLABELS_TEST_RUN)' \
		$(METRICLABELS_PACKAGES) 2>&1 | tee $(METRICLABELS_DIR)/metriclabels.log

.PHONY: metriclabels-verify
metriclabels-verify: metriclabels-test ## Run the metric label aggregation gate

## --- Docker and Compose discovery (Issue #17) -----------------------------
#
# The discovery gate covers parsing of recorded Engine documents, the six availability
# states, the discovery lifecycle and its operator-only transitions, the decision delivery path
# that makes a confirmation observable on the node, idempotent reporting on the existing
# inventory path and the sensitive-field exclusions. Everything runs against
# fixtures and an httptest transport, so the gate needs no Docker daemon, no socket and no
# privileged runner.

DOCKER_DIR ?= $(DIST_DIR)/docker
# The store package is included for the discovery decision, but the whole SQLite suite has its
# own `persistence` job. Here the repeat run is narrowed to the discovery and inventory tests so
# this gate does not duplicate a five-minute concurrency suite under -race.
# The domain package is included because the discovery lifecycle lives there: both the Agent
# and the Control Plane resolve the same state machine, and the "managed only by confirmation"
# guarantee is asserted on it directly.
DOCKER_PACKAGES := ./internal/domain/... ./internal/agent/docker/... ./internal/agent/discovery/... ./internal/agent/telemetry/... ./internal/controlplane/discovery/... ./internal/persistence/sqlitestore/... ./cmd/fleetops-agent/...

.PHONY: docker-test
docker-test: ## Run Docker discovery, lifecycle and sensitive-field tests
	mkdir -p $(DOCKER_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(DOCKER_DIR)/coverage.out \
		$(DOCKER_PACKAGES) 2>&1 | tee $(DOCKER_DIR)/test.log

.PHONY: docker-test-repeat
docker-test-repeat: ## Re-run the report-idempotency and stale-snapshot tests
	mkdir -p $(DOCKER_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestDiscoveryIsIdempotentAcrossCollections|TestResourceIDsAreStableAcrossCollections' \
		$(DOCKER_PACKAGES) 2>&1 | tee $(DOCKER_DIR)/repeat.log

.PHONY: docker-coverage
docker-coverage: ## Report discovery coverage from the last run
	@if [ -s $(DOCKER_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(DOCKER_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make docker-test first"; exit 1; \
	fi

.PHONY: docker-verify
docker-verify: docker-test docker-test-repeat docker-coverage ## Run the discovery gate
	@count=0; for test in \
		TestListContainersParsesRealInspectShape \
		TestSensitiveFieldsAreNeverCollected \
		TestUnavailableStatesAreDistinct \
		TestNotInstalledIsDistinguishableFromPermissionDenied \
		TestMalformedResponsesFailClosed \
		TestRequestsAreReadOnly \
		TestDeriveBuildsContainersProjectsAndServices \
		TestResourceIDsAreStableAcrossCollections \
		TestRenameKeepsIdentity \
		TestDiscoveryStatesFollowTheStateMachine \
		TestIllegalTransitionsAreRefused \
		TestAgentCannotPromoteAProject \
		TestDiscoveryLifecycleReachesManagedOnlyByConfirmation \
		TestDiscoveryStateVocabularyMatchesContract \
		TestInventoryIncludesDiscoveredResources \
		TestInventoryCarriesNoSensitiveContainerData \
		TestDiscoveryFailureMarksSnapshotIncomplete \
		TestEveryUnavailableStateReachesTheSnapshot \
		TestInventoryAckCarriesDecidedProjects \
		TestDecisionSurvivesARestart \
		TestUndeclaredDecisionIsNotStored \
		TestSystemHostReportsDockerWhenNoSocketExists \
		TestCollectorAvailabilityRoundTripsThroughTheControlPlane \
		TestUnavailableCollectorStatesStayDistinct \
		TestUndeclaredCollectorStateIsRefused \
		TestCollectorVersionIsRefusedWhenUnavailable \
		TestEveryDiscoveryStateIsReported \
		TestUnmanagedProjectIsNotReportedAsManaged \
		TestDiscoveryStateIsPersistedOnTheResource \
		TestDecisionsReportTheAgentReportedState \
		TestDiscoveryIsIdempotentAcrossCollections \
		TestAgentCannotDecideADiscoveryState \
		TestViewerCannotDecideButCanRead \
		TestDecisionSurvivesARepeatedObservation \
		TestMissingPermissionIsRefused; do \
		grep -q -- "--- PASS: $$test" $(DOCKER_DIR)/test.log || \
			{ echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "docker: $$count named acceptance tests ran and passed"


## --- systemd inventory (Issue #18) ----------------------------------------
#
# The systemd gate exercises the read-only adapter, the parser, the registered scope boundary,
# the four availability states, the policy category gate, the inventory reporting path and the
# authorized read-back. Nothing here needs a privileged runner or a live systemd: the adapter
# takes an injectable runner, so every case is a fixture. The package list is deliberately
# narrow so this gate does not duplicate the whole telemetry or persistence suite.

SYSTEMD_DIR ?= $(DIST_DIR)/systemd
SYSTEMD_PACKAGES := ./internal/host/... ./internal/agent/collector/... ./internal/agent/telemetry/... ./internal/agent/adapters/... ./internal/agent ./cmd/fleetops-agent

.PHONY: systemd-test
systemd-test: ## Run the systemd adapter, scope, state and reporting tests
	mkdir -p $(SYSTEMD_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(SYSTEMD_DIR)/coverage.out \
		$(SYSTEMD_PACKAGES) 2>&1 | tee $(SYSTEMD_DIR)/test.log

.PHONY: systemd-test-repeat
systemd-test-repeat: ## Re-run the scope, parser and state tests with the race detector
	mkdir -p $(SYSTEMD_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestListUnits|TestNewRejectsAnUnboundedRegistration|TestParseShowOutput|TestParseUnitList|TestSystemdCollector|TestSystemdCollection|TestSystemdSamples|TestSystemdInventory|TestSystemdState|TestCapabilityStatesAreDistinct|TestSystemdAdapterStaysReadOnly' \
		$(SYSTEMD_PACKAGES) 2>&1 | tee $(SYSTEMD_DIR)/repeat.log

# The read-back tests live next to the code they exercise: the storage query in
# internal/persistence/sqlitestore and the authorized service in internal/controlplane/telemetry.
# Only the resource tests run here, not those whole suites: the persistence and telemetry jobs
# own them, and running a full suite twice contends for the same locked databases.
SYSTEMD_READBACK_PACKAGES := ./internal/controlplane/telemetry ./internal/persistence/sqlitestore
SYSTEMD_READBACK_RUN ?= TestListResources|TestInventoryDeduplicatesAndRespectsCollectionOrder

.PHONY: systemd-readback-test
systemd-readback-test: ## Run the authorized resource read-back tests
	mkdir -p $(SYSTEMD_DIR)
	$(GO) test -race -count=1 -v -timeout 10m \
		-run '$(SYSTEMD_READBACK_RUN)' \
		$(SYSTEMD_READBACK_PACKAGES) 2>&1 | tee $(SYSTEMD_DIR)/readback.log

.PHONY: systemd-coverage
systemd-coverage: ## Report systemd coverage from the last run
	@if [ -s $(SYSTEMD_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(SYSTEMD_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make systemd-test first"; exit 1; \
	fi

.PHONY: systemd-verify
systemd-verify: systemd-test systemd-readback-test systemd-coverage ## Run the systemd gate



## --- Resource Graph (Issue #40) ------------------------------------------
#
# The graph gate covers the pure precedence/conflict/lifecycle rules, the typed edges derived by
# Docker and systemd discovery, the inventory-path reconciliation against a real SQLite store and
# the authorized read/adjudication service. Nothing here needs a Docker daemon, a live systemd, a
# VPS or a privileged runner: the store uses a temporary directory and the collectors use
# fixtures.

RESOURCEGRAPH_DIR ?= $(DIST_DIR)/resourcegraph
RESOURCEGRAPH_PACKAGES := ./internal/domain/... ./internal/agent/discovery/... ./internal/agent/collector/... ./internal/agent/telemetry/... ./internal/controlplane/resourcegraph/... ./internal/controlplane/telemetry/... ./internal/persistence/sqlitestore/...
# The store package is included for the graph repository, but the whole persistence suite has
# its own `persistence` job. The filter keeps this gate focused on the Issue #40 evidence and
# avoids turning an unrelated migration-concurrency test into a second required run.
RESOURCEGRAPH_TEST_RUN ?= TestRelationship|TestGraph|TestConflict|TestContainerRebuild|TestCompleteSnapshots|TestLateSnapshot|TestTombstone|TestAdmin|TestFullGraph|TestResolveConflict|TestHigherPriority|TestSamePriority|TestDeriveReports|TestInventoryApplies|TestInventoryReports|TestRediscovered|TestRemovedRelationship|TestFunctionalTarget|TestCollector|TestOffline|TestUnavailableCollector

.PHONY: resourcegraph-test
resourcegraph-test: ## Run Resource Graph precedence, conflict, lifecycle and tombstone tests
	mkdir -p $(RESOURCEGRAPH_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(RESOURCEGRAPH_DIR)/coverage.out \
		-run '$(RESOURCEGRAPH_TEST_RUN)' \
		$(RESOURCEGRAPH_PACKAGES) 2>&1 | tee $(RESOURCEGRAPH_DIR)/test.log

.PHONY: resourcegraph-test-repeat
resourcegraph-test-repeat: ## Re-run the identity, conflict, aging and tombstone tests
	mkdir -p $(RESOURCEGRAPH_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(RESOURCEGRAPH_TEST_RUN)' \
		$(RESOURCEGRAPH_PACKAGES) 2>&1 | tee $(RESOURCEGRAPH_DIR)/repeat.log

.PHONY: resourcegraph-coverage
resourcegraph-coverage: ## Report Resource Graph coverage from the last run
	@if [ -s $(RESOURCEGRAPH_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(RESOURCEGRAPH_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make resourcegraph-test first"; exit 1; \
	fi

.PHONY: resourcegraph-verify
resourcegraph-verify: resourcegraph-test resourcegraph-test-repeat resourcegraph-coverage ## Run the Resource Graph gate

## --- Dependency query and impact analysis (Issue #41) ---------------------
#
# This gate covers the typed direction rules, bounded traversal, deterministic paths and ordering,
# the frozen snapshot and its digest, Active/Unverified/Stale/Removed semantics, scope filtering
# and denial audit, conflict annotation, tombstone exclusion and the traversal storage primitive.
# Every test uses a temporary SQLite directory and in-process actors; no VPS, daemon or privileged
# runner is involved.

IMPACT_DIR ?= $(DIST_DIR)/impact
IMPACT_PACKAGES := ./internal/domain/... ./internal/controlplane/resourcegraph/... ./internal/persistence/sqlitestore/...
IMPACT_TEST_RUN ?= TestImpact|TestDependency|TestIncidentRelationships|TestVerifyImpactComplete

.PHONY: impact-test
impact-test: ## Run the dependency-query and impact-analysis tests
	mkdir -p $(IMPACT_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(IMPACT_DIR)/coverage.out \
		-run '$(IMPACT_TEST_RUN)' \
		$(IMPACT_PACKAGES) 2>&1 | tee $(IMPACT_DIR)/test.log

.PHONY: impact-test-repeat
impact-test-repeat: ## Re-run the deterministic traversal, snapshot and scope tests
	mkdir -p $(IMPACT_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(IMPACT_TEST_RUN)' \
		$(IMPACT_PACKAGES) 2>&1 | tee $(IMPACT_DIR)/repeat.log

.PHONY: impact-coverage
impact-coverage: ## Report dependency and impact coverage from the last run
	@if [ -s $(IMPACT_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(IMPACT_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make impact-test first"; exit 1; \
	fi

.PHONY: impact-verify
impact-verify: impact-test impact-test-repeat impact-coverage ## Run the dependency-query and impact-analysis gate

## --- Evidence snapshot, core evidence and provenance (Issue #44) ----------
#
# The evidence gate covers the frozen-snapshot model and its storage: a write-once snapshot that
# refuses UPDATE and DELETE at the schema, a content digest that detects a changed item, a core set
# that cannot be missing or partial, provenance on every item, retained disagreements between
# sources, and the audit-chain interval as a reference rather than a copy. The service half adds
# the authorized collection, the 403 plus authz.denied for an out-of-scope read, and the integrity
# re-check on read.
#
# Every test uses a temporary SQLite directory, the real audit chain and the real #22 drift
# projection. No packaging, redaction pass, ZIP writer or delivery path is involved: those are
# #45-#49 and add their own gate.

EVIDENCE_DIR ?= $(DIST_DIR)/evidence
EVIDENCE_PACKAGES := ./internal/domain/... ./internal/controlplane/evidence/... ./internal/persistence/sqlitestore/...
# The persistence suite owns the migration and concurrency cases; this filter keeps the evidence
# gate on the Issue #44 evidence and avoids a second full run of the storage suite.
EVIDENCE_TEST_RUN ?= TestEvidence

.PHONY: evidence-test
evidence-test: ## Run evidence snapshot, provenance, integrity and authorization tests
	mkdir -p $(EVIDENCE_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(EVIDENCE_DIR)/coverage.out \
		-run '$(EVIDENCE_TEST_RUN)' \
		$(EVIDENCE_PACKAGES) 2>&1 | tee $(EVIDENCE_DIR)/test.log

.PHONY: evidence-test-repeat
evidence-test-repeat: ## Re-run the write-once, digest and conflict tests to catch flakiness
	mkdir -p $(EVIDENCE_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(EVIDENCE_TEST_RUN)' \
		$(EVIDENCE_PACKAGES) 2>&1 | tee $(EVIDENCE_DIR)/repeat.log

.PHONY: evidence-coverage
evidence-coverage: ## Report evidence coverage from the last run
	@if [ -s $(EVIDENCE_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(EVIDENCE_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make evidence-test first"; exit 1; \
	fi

.PHONY: evidence-verify
evidence-verify: evidence-test evidence-test-repeat evidence-coverage ## Run the evidence snapshot gate

## --- Two-stage redaction, attachment validation, ClamAV and quarantine (Issue #45) -----
#
# The redaction gate covers the shared rule catalogue and its version, the two mandatory passes
# (collection and export) and the rule-set mismatch refusal, the attachment allowlist with
# magic-byte detection and the path/symlink/device refusals, the bounded recursive archive walk,
# the explicit scan states (clean, infected, failed, timeout, unavailable, disabled, unscanned),
# the ClamAV adapter against an in-process clamd double, the quarantine record and its
# false-positive release, migration 0031, and the Control Plane service's authorization negatives.
#
# No real ClamAV daemon, network access or privileged runner is involved: adapter tests use an
# in-memory net.Conn double, and the storage and service tests use temporary SQLite directories.

REDACTION_DIR ?= $(DIST_DIR)/redaction
REDACTION_PACKAGES := ./internal/domain/... ./internal/redaction/... ./internal/controlplane/evidence/... ./internal/persistence/sqlitestore/... ./internal/agent/logs/... ./internal/controlplane/logs/... ./internal/harness/redact/... ./internal/redactlog/... ./cmd/fleetops-controlplane
REDACTION_TEST_RUN ?= TestRedaction|TestEvidenceRedaction|TestEvidenceQuarantine|TestEvidenceService|TestQuarantine|TestAttachment|TestArchive|TestDisabledScanner|TestScanner|TestScanOutcomes|TestScanStatusOf|TestClamAV|TestCollector|TestUnscannedPolicy|TestUnavailableScanner|TestBuildArchiveLimits|TestTruncatedPrivateKey|TestEraseTruncatedPrivateKey|TestScrubErasesATruncatedPrivateKey
# The repeat run targets the concurrency- and digest-sensitive cases only: the full set above is
# the gate, while a three-times repeat of every setup-heavy case would spend the job's budget for no
# extra evidence.
REDACTION_REPEAT_RUN ?= TestRedactionRunDigest|TestRedactionRunIsWriteOnce|TestRedactionRunSurvives|TestQuarantineRelease|TestEvidenceRedactionRunsBothStages|TestEvidenceQuarantineRelease|TestClamAVAdapterSpeaksTheInstreamFrame|TestRedactionAlwaysRunsBothPasses|TestRedactionExportPassCatchesWhatCollectionMissed

.PHONY: redaction-test
redaction-test: ## Run two-stage redaction, attachment, scanner and quarantine tests
	mkdir -p $(REDACTION_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(REDACTION_DIR)/coverage.out \
		-run '$(REDACTION_TEST_RUN)' \
		$(REDACTION_PACKAGES) 2>&1 | tee $(REDACTION_DIR)/test.log

.PHONY: redaction-test-repeat
redaction-test-repeat: ## Re-run the two-pass, digest and decision tests to catch flakiness
	mkdir -p $(REDACTION_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(REDACTION_REPEAT_RUN)' \
		$(REDACTION_PACKAGES) 2>&1 | tee $(REDACTION_DIR)/repeat.log

.PHONY: redaction-coverage
redaction-coverage: ## Report redaction coverage from the last run
	@if [ -s $(REDACTION_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(REDACTION_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make redaction-test first"; exit 1; \
	fi

.PHONY: redaction-verify
redaction-verify: redaction-test redaction-test-repeat redaction-coverage ## Run the redaction gate and assert named evidence
	@count=0; for test in \
		TestRedactionRequiresBothPasses \
		TestRedactionPreviewCarriesNoPlaintext \
		TestRedactionRejectsAMixedRuleSetVersion \
		TestRedactionCategoriesAreProfileDependent \
		TestAttachmentInfectedIsAlwaysQuarantined \
		TestAttachmentSizeComesFromTheBytes \
		TestScanOutcomesAreExplicitStates \
		TestUnscannedPolicyFollowsTheFormat \
		TestUnavailableScannerRefusesTheExport \
		TestAttachmentPathRefusesTraversalAndSpecialShapes \
		TestRedactionRunRefusesAnUnquarantinedInfectedAttachment \
		TestRedactionRunDigestIsOrderIndependent \
		TestQuarantineReleaseRequiresEveryCondition \
		TestArchiveScanStatsRejectAnUndeclaredLimit \
		TestRedactionAlwaysRunsBothPasses \
		TestRedactionExportPassCatchesWhatCollectionMissed \
		TestRedactionRuleSetVersionChangeIsDetected \
		TestRedactionProfilesHideDifferentCategories \
		TestRedactionKeepsReadableMetadata \
		TestRedactionRulesCoverKnownCredentialShapes \
		TestRedactionErasesATruncatedPrivateKey \
		TestRedactionPassRejectsAnotherProfile \
		TestAttachmentAllowlistAcceptsDeclaredTypes \
		TestAttachmentUnknownTypeIsRefusedByDefault \
		TestAttachmentBudgetIsEnforcedBeforeScanning \
		TestAttachmentInspectRefusesSymlinkAndDeviceOnDisk \
		TestArchiveInspectionIsBounded \
		TestArchiveInspectionDetectsNestedDepthLimit \
		TestArchiveInspectionRecursesIntoGzip \
		TestArchiveInspectionExpandedBoundStopsABomb \
		TestArchiveInspectionMarksEncryptedMembers \
		TestArchiveInspectionGzipAndTar \
		TestArchiveLimitsRejectUnsafeConfiguration \
		TestArchiveDetectionMatchesDeclaredType \
		TestDisabledScannerReportsExplicitly \
		TestScannerUnavailableRefusesExport \
		TestScannerFailureAndTimeoutAreNotClean \
		TestScannerInfectedIsQuarantined \
		TestClamAVAdapterSpeaksTheInstreamFrame \
		TestClamAVAdapterRefusesAHitWithoutASignatureVersion \
		TestClamAVAdapterRefreshVersionDetectsAnUpdatedDatabase \
		TestClamAVScanRecordsTheSignatureDate \
		TestClamAVTimeoutIsReportedAsTimeout \
		TestScanStatusOfDistinguishesTimeout \
		TestClamAVAdapterReportsProtocolFailure \
		TestClamAVAdapterUnreachableIsUnavailable \
		TestClamAVAdapterRequiresAnExplicitRemoteAddress \
		TestClamAVSignatureStaleness \
		TestCollectorRunsTheCollectionStage \
		TestTruncatedPrivateKeyIsErasedFromDeliveredLogs \
		TestEvidenceRedactionRunsBothStagesAndAudits \
		TestEvidenceRedactionPreviewShowsCountsNotPlaintext \
		TestEvidenceRedactionReturnsTheDerivedCopy \
		TestEvidenceRedactionRefusesAMisreportedAttachmentSize \
		TestEvidenceRedactionTreatsATimeoutAsAnExcludedFile \
		TestEvidenceRedactionConfirmsAnEncryptedArchiveWithoutAScanner \
		TestEvidenceServiceRefusesOutOfRangeArchiveLimits \
		TestEvidenceRedactionScannerUnavailableRefusesExport \
		TestEvidenceRedactionQuarantinesAnInfectedAttachment \
		TestEvidenceRedactionExcludesUnscannedFromTheOrdinaryZip \
		TestEvidenceRedactionMarksAnEncryptedArchiveUnscanned \
		TestEvidenceRedactionRefusesANonWhitelistedAttachment \
		TestEvidenceRedactionRefusesASuppliedRuleSetMismatch \
		TestEvidenceRedactionReadIsForbiddenAndAudited \
		TestEvidenceQuarantineReportIsOwnerOnlyAndScoped \
		TestEvidenceQuarantineReleaseRescansTheQuarantinedBytes \
		TestEvidenceQuarantineReleaseSeesAnUpdatedSignatureDatabase \
		TestEvidenceQuarantineRefusesAHitWithoutADatabaseVersion \
		TestEvidenceQuarantineReleaseRequiresAScanner \
		TestEvidenceRedactionRecordsTheSignatureDatabaseAge \
		TestEvidenceRedactionRunIsWriteOnce \
		TestRedactionMigrationIsAdditiveAndContiguous \
		TestRedactionStoreRejectsAnUnstorableRun \
		TestRedactionRunSurvivesRestartWithItsDigest \
		TestRedactionRunIsWriteOnce \
		TestRedactionRunStoresEveryScanField \
		TestRedactionRunReadRefusesTamperedRows \
		TestQuarantineListIsScopeFilteredAndAllOrNothing \
		TestQuarantineReleaseIsAppendedAndConditioned \
		TestRedactionMigrationIsRegisteredInTheStore \
		TestBuildArchiveLimitsUsesTheDefaults \
		TestBuildArchiveLimitsAcceptsAnAdjustedConfiguration \
		TestBuildArchiveLimitsRefusesABoundAboveTheCeiling \
		TestEraseTruncatedPrivateKey \
		TestEraseTruncatedPrivateKeyLeavesCertificatesAlone \
		TestScrubErasesATruncatedPrivateKey; do \
		grep -q -- "--- PASS: $$test" $(REDACTION_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "redaction: $$count named acceptance tests ran and passed"

## --- Evidence export jobs, temporary storage, quotas and cleanup (Issue #47) ---
#
# The export gate covers the published lifecycle projection, the durable claim and attempt ledger,
# idempotent replay and conflict, queue/daily/size/storage quotas (at admission and before
# generation), cancellation at a safe checkpoint, TTL expiry with a grace window, the retryable
# cleanup queue and its backoff, orphan scan safety, private 0700/0600 storage, package SHA-256,
# path traversal refusals, Range/ETag delivery, delete-before-cleanup and the authz.denied record.
#
# The package builder here is the issue-local container; #46 owns the normative ZIP manifest
# layout and AES-256 writer. No test needs a real VPS, external storage or a privileged runner.

EXPORTJOBS_DIR ?= $(DIST_DIR)/exportjobs
EXPORTJOBS_PACKAGES := ./internal/controlplane/evidence/export/... ./internal/controlplane/maintenance/... ./internal/persistence/sqlitestore/... ./internal/domain/... ./cmd/fleetops-controlplane
EXPORTJOBS_TEST_RUN ?= TestExport|TestBundlePackager|TestMigrationHistoryIsContiguousThrough0038
EXPORTJOBS_REPEAT_RUN ?= TestExportDuplicateIdempotencyKey|TestExportJobStateMachine|TestExportTTL|TestExportCleanupRetries|TestExportArtifactSHA256|TestExportConcurrency|TestExportFairQueue|TestExportOrphanScanRemovesInterruptedTemporaryFile|TestExportStagingKeyIsClearedAfterCleanup

.PHONY: exportjobs-test
exportjobs-test: ## Run export job, storage, quota, delivery and cleanup tests
	mkdir -p $(EXPORTJOBS_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(EXPORTJOBS_DIR)/coverage.out \
		-run '$(EXPORTJOBS_TEST_RUN)' \
		$(EXPORTJOBS_PACKAGES) 2>&1 | tee $(EXPORTJOBS_DIR)/test.log

.PHONY: exportjobs-test-repeat
exportjobs-test-repeat: ## Re-run the state, idempotency, cleanup and digest cases to catch flakiness
	mkdir -p $(EXPORTJOBS_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(EXPORTJOBS_REPEAT_RUN)' \
		$(EXPORTJOBS_PACKAGES) 2>&1 | tee $(EXPORTJOBS_DIR)/repeat.log

.PHONY: exportjobs-coverage
exportjobs-coverage: ## Report export-job coverage from the last run
	@if [ -s $(EXPORTJOBS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(EXPORTJOBS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make exportjobs-test first"; exit 1; \
	fi

.PHONY: exportjobs-verify
exportjobs-verify: exportjobs-test exportjobs-test-repeat exportjobs-coverage ## Run the export-job gate and assert named evidence
	@count=0; for test in \
		TestExportJobStateMachineAndCancellation \
		TestExportDuplicateIdempotencyKeyReturnsOriginal \
		TestExportIdempotencyKeyConflictWithDifferentRequest \
		TestExportQuotaLimits \
		TestExportConcurrencyLimitIsEnforced \
		TestExportExecutionQuotaIsRechecked \
		TestExportCancelRunningAtCheckpoint \
		TestExportTTLExpiresAndCleanupDeletesArtifact \
		TestExportCleanupDoesNotDeleteUnexpiredArtifact \
		TestExportArtifactSHA256IsVerified \
		TestExportDownloadRangeAndETag \
		TestExportRefusesPathTraversalAndAbsolutePaths \
		TestExportAuthorizationDeniedIsAudited \
		TestExportFailureCodesAreDistinct \
		TestExportStoragePermissionsArePrivate \
		TestExportDeleteRevokesAccessAndRetainsMetadata \
		TestExportRestartRecoversQueuedJob \
		TestExportInterruptedLeaseFailsAndSchedulesCleanup \
		TestExportLegalHoldSeamSkipsExpiry \
		TestExportExpiryBlocksNewDownloads \
		TestExportCleanupRetriesAndDoesNotBlockOtherArtifacts \
		TestExportCleanupFailureBecomesTerminalAndNotifies \
		TestExportFairQueueRoundRobinsUsers \
		TestExportStorageCreatesPrivateDirectories \
		TestExportStagingVerifiesDigestsAndPermissions \
		TestExportStorageRefusesPathEscape \
		TestBundlePackagerIsDeterministicAndRejectsAES \
		TestBundlePackagerCarriesDocumentsAttachmentsAndQ294Archive \
		TestExportCleanupFailureDoesNotBlockRetentionCategories \
		TestExportOrphanScanRemovesInterruptedTemporaryFile \
		TestExportAgentDeleteIsDeniedAndAudited \
		TestExportAgentDeleteWritesAuthzDenied \
		TestExportOwningUserCanManageAgentExport \
		TestExportExecutionFreeSpaceIsRechecked \
		TestExportStagingKeyIsClearedAfterCleanup \
		TestExportCleanupFlagsChangeBackoffAndAttempts \
		TestMigrationHistoryIsContiguousThrough0038; do \
		grep -q -- "--- PASS: $$test" $(EXPORTJOBS_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "exportjobs: $$count named acceptance tests ran and passed"

## --- Export ID Legal Hold, bulk hold and the 90-day review (Issue #49) ------
#
# The hold gate covers the lifecycle rule on an existing Export ID, the Owner/Admin role and
# resource-scope checks, fresh MFA on release, bulk idempotency and per-item refusal, the 90-day
# reminder through the #15 notification seam, the audit chain entries, the hold-versus-deletion
# race and the fail-closed guard. It runs against a real SQLite store and a private temporary
# directory; no VPS, external storage or notification service is involved.

LEGALHOLD_DIR ?= $(DIST_DIR)/legalhold
LEGALHOLD_PACKAGES := ./internal/controlplane/evidence/export/... ./internal/domain/... ./internal/controlplane/notify/... ./internal/persistence/sqlitestore/... ./cmd/fleetops-controlplane
LEGALHOLD_TEST_RUN ?= TestLegalHold|TestExportLegalHoldSeam|TestMigrationHistoryIsContiguousThrough0038
LEGALHOLD_REPEAT_RUN ?= TestLegalHoldDeletionRaceIsAtomic|TestLegalHoldBatchIsIdempotentAndScoped|TestLegalHoldReviewReminderAndResultsAreAudited|TestLegalHoldReleaseRestoresTTLCleanup

.PHONY: legalhold-test
legalhold-test: ## Run Legal Hold, bulk hold, review reminder and race tests
	mkdir -p $(LEGALHOLD_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(LEGALHOLD_DIR)/coverage.out \
		-run '$(LEGALHOLD_TEST_RUN)' \
		$(LEGALHOLD_PACKAGES) 2>&1 | tee $(LEGALHOLD_DIR)/test.log

.PHONY: legalhold-test-repeat
legalhold-test-repeat: ## Re-run the hold/delete race, bulk and review cases to catch flakiness
	mkdir -p $(LEGALHOLD_DIR)
	$(GO) test -race -v -count=3 -timeout 20m \
		-run '$(LEGALHOLD_REPEAT_RUN)' \
		$(LEGALHOLD_PACKAGES) 2>&1 | tee $(LEGALHOLD_DIR)/repeat.log

.PHONY: legalhold-coverage
legalhold-coverage: ## Report Legal Hold coverage from the last run
	@if [ -s $(LEGALHOLD_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(LEGALHOLD_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make legalhold-test first"; exit 1; \
	fi

.PHONY: legalhold-verify
legalhold-verify: legalhold-test legalhold-test-repeat legalhold-coverage ## Run the Legal Hold gate and assert named evidence
	@count=0; for test in \
		TestLegalHoldLifecycle \
		TestLegalHoldReleaseIsGuarded \
		TestLegalHoldReleaseBeforeLifetimeStaysHeld \
		TestLegalHoldReviewContinueResetsClock \
		TestLegalHoldCanProtectAnExpiredPackage \
		TestLegalHoldBlocksCleanupQueueAndPreservesArtifact \
		TestLegalHoldReleaseRestoresTTLCleanup \
		TestLegalHoldBatchIsIdempotentAndScoped \
		TestLegalHoldReviewReminderAndResultsAreAudited \
		TestLegalHoldDeletionRaceIsAtomic \
		TestLegalHoldAuthorizationMFAAndAudit \
		TestLegalHoldGuardFailureFailsClosed \
		TestExportLegalHoldSeamSkipsExpiry \
		TestMigrationHistoryIsContiguousThrough0038; do \
		grep -q -- "--- PASS: $$test" $(LEGALHOLD_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "legalhold: $$count named acceptance tests ran and passed"

## --- Instance-level Skills (Issue #38) --------------------------------------
#
# The Skill gate covers the declarative declaration schema and embedded-script/secret refusal,
# configured GitHub source verification (hash mismatch, untrusted repository and unavailable
# source are distinct refusals), the independent version lock and update check, permission and
# Agent-capability non-escalation, atomic replace with rollback, uninstall without task writes,
# audit completeness, current-scope dynamic context filtering and the MCP tools.
# GitHub is injected with httptest and a loopback client; no real network, VPS or credential is
# involved.

SKILLS_DIR ?= $(DIST_DIR)/skills
SKILLS_PACKAGES := ./internal/domain/... ./internal/app/... ./internal/skills/... ./internal/mcp/... ./internal/controlplane/mcpapi/... ./internal/controlplane/httpapi/... ./internal/persistence/sqlitestore/... ./cmd/fleetops-controlplane ./cmd/fleetopsctl
SKILLS_TEST_RUN ?= TestSkill|TestMCPRemainsUsableWithoutSkillInstalled|TestMigrationHistoryIsContiguousThrough0039
SKILLS_REPEAT_RUN ?= TestSkillAtomicInstallRollsBackOnFailure|TestSkillUninstallDoesNotAffectRunningTask|TestSkillGitHubInstallVersionLockAndUpdateCheck|TestSkillDynamicContextFiltersByCurrentPermissions|TestSkillStoredLocationBoundary|TestSkillManagedDirectoryLinks

.PHONY: skills-test
skills-test: ## Run Skill declaration, source, install, update, uninstall and MCP tests
	mkdir -p $(SKILLS_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(SKILLS_DIR)/coverage.out \
		-run '$(SKILLS_TEST_RUN)' \
		$(SKILLS_PACKAGES) 2>&1 | tee $(SKILLS_DIR)/test.log

.PHONY: skills-test-repeat
skills-test-repeat: ## Re-run the atomic, uninstall, version-lock and context cases to catch flakiness
	mkdir -p $(SKILLS_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(SKILLS_REPEAT_RUN)' \
		$(SKILLS_PACKAGES) 2>&1 | tee $(SKILLS_DIR)/repeat.log

.PHONY: skills-coverage
skills-coverage: ## Report Skill core coverage from the last run
	@if [ -s $(SKILLS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(SKILLS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make skills-test first"; exit 1; \
	fi

.PHONY: skills-verify
skills-verify: skills-test skills-test-repeat skills-coverage ## Run the Skill core gate and assert named evidence
	@count=0; for test in \
		TestSkillDeclarationValidationRejectsEmbeddedScripts \
		TestSkillSourceVerificationRefusesMismatchAndUntrustedSource \
		TestSkillGitHubInstallVersionLockAndUpdateCheck \
		TestSkillPermissionNonEscalationAndAgentCeiling \
		TestSkillAtomicInstallRollsBackOnFailure \
		TestSkillUninstallDoesNotAffectRunningTask \
		TestSkillAuditRecordsWhoSkillVersionSourceHashResult \
		TestSkillDynamicContextFiltersByCurrentPermissions \
		TestSkillStoredLocationBoundary \
		TestSkillManagedDirectoryLinks \
		TestSkillCustomInstallPath \
		TestSkillDownloadAndReinstallBundle \
		TestSkillHTTPRoutesAreMounted \
		TestSkillHTTPInstallFromBundle \
		TestSkillHTTPClientPackage \
		TestSkillHTTPPermissionDenied \
		TestSkillCLIInstallFromBundleWritesClientPackage \
		TestSkillCLIGitHubCheckUpdate \
		TestSkillUnauthorizedReturns403AndAuthzDenied \
		TestSkillClientPackagesStayConsistentAcrossClients \
		TestSkillClientDetectionAndCustomPath \
		TestSkillMCPToolsFollowPermissionsAndRateClass \
		TestMCPRemainsUsableWithoutSkillInstalled \
		TestMigrationHistoryIsContiguousThrough0039; do \
		grep -q -- "--- PASS: $$test" $(SKILLS_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "skills: $$count named acceptance tests ran and passed"

## --- MCP client configuration (Issue #39) -----------------------------------
#
# The gate covers the client-side generator, merger, keystore, state file and freshness
# comparison, the server-side record service and its provisional REST adapter, and the CLI
# commands. Everything runs against temporary directories and a throwaway SQLite database: no
# client application, OS keychain, secret-manager service, network or VPS is involved.
#
# The named list below is the acceptance evidence. It asserts that a template never contains a
# credential, that merging preserves every foreign MCP server, that a backup precedes every write,
# that a keystore failure fails closed, that another account's record is refused with 403, and that
# the Web and CLI render the same entry.

MCPCLIENT_DIR ?= $(DIST_DIR)/mcpclient
MCPCLIENT_PACKAGES := ./internal/mcpclient/... ./internal/controlplane/mcpclientcfg/... ./internal/persistence/sqlitestore/... ./internal/controlplane/httpapi/... ./internal/cli/command/...
MCPCLIENT_TEST_RUN ?= TestProfileCatalogue|TestGeneratedEntry|TestGenerateRejects|TestGenerateValidates|TestMergePreserves|TestMergeIsIdempotent|TestUnparseableConfig|TestInstallBacksUp|TestKeyStoreFailure|TestStateFileAndSecrets|TestUpdateRefuses|TestUpdateRegenerates|TestRollbackRestores|TestRemoveDeletes|TestMultipleAliases|TestForeignEntry|TestRotationAndRevocation|TestFreshnessReports|TestUpsertRenders|TestListIsOwnerScoped|TestCrossUserAccess|TestUnauthorizedPrincipals|TestUpdateReportsStaleness|TestUpsertRejects|TestGetMissingRecord|TestProfilesMatches|TestWebAndCLI|TestEndpointDefaults|TestDeleteIsOwnerScoped|TestRecordIsStored|TestMCPClientConfig|TestMCPGenerate|TestMCPInstall|TestMCPStatus|TestMCPUpdate|TestMCPRemove|TestMigrationHistoryIsContiguous
MCPCLIENT_REPEAT_RUN ?= TestMergeIsIdempotent|TestKeyStoreFailureFailsClosed|TestUpdateRefusesToOverwriteAUserEdit|TestCrossUserAccessIsForbiddenAndAudited|TestMultipleAliasesAndCustomPathsAreIndependent|TestMCPInstallWritesProtectedFiles

.PHONY: mcpclient-test
mcpclient-test: ## Run MCP client configuration generator, merge, keystore and authorization tests
	mkdir -p $(MCPCLIENT_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(MCPCLIENT_DIR)/coverage.out \
		-run '$(MCPCLIENT_TEST_RUN)' \
		$(MCPCLIENT_PACKAGES) 2>&1 | tee $(MCPCLIENT_DIR)/test.log

.PHONY: mcpclient-test-repeat
mcpclient-test-repeat: ## Re-run the idempotence, fail-closed and authorization cases to catch flakiness
	mkdir -p $(MCPCLIENT_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(MCPCLIENT_REPEAT_RUN)' \
		$(MCPCLIENT_PACKAGES) 2>&1 | tee $(MCPCLIENT_DIR)/repeat.log

.PHONY: mcpclient-coverage
mcpclient-coverage: ## Report MCP client configuration coverage from the last run
	@if [ -s $(MCPCLIENT_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(MCPCLIENT_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make mcpclient-test first"; exit 1; \
	fi

.PHONY: mcpclient-verify
mcpclient-verify: mcpclient-test mcpclient-test-repeat mcpclient-coverage ## Run the MCP client configuration gate and assert named evidence
	@count=0; for test in \
		TestProfileCatalogueRendersEverySupportedClient \
		TestGeneratedEntryNeverCarriesASecretValue \
		TestGenerateRejectsSecretLookingReferences \
		TestMergePreservesExistingUserMCPServers \
		TestMergeIsIdempotent \
		TestUnparseableConfigIsRefused \
		TestInstallBacksUpAndPreservesForeignServers \
		TestKeyStoreFailureFailsClosed \
		TestStateFileAndSecretsAreProtected \
		TestUpdateRefusesToOverwriteAUserEdit \
		TestUpdateRegeneratesAgainstNewContract \
		TestRollbackRestoresThePreviousConfiguration \
		TestRemoveDeletesOnlyTheFleetOpsEntry \
		TestMultipleAliasesAndCustomPathsAreIndependent \
		TestForeignEntryRequiresForce \
		TestRotationAndRevocationKeepTheConfigurationStable \
		TestFreshnessReportsTheReasonAnInstallationIsStale \
		TestUpsertRendersEverySupportedProfileWithoutSecrets \
		TestListIsOwnerScoped \
		TestCrossUserAccessIsForbiddenAndAudited \
		TestUnauthorizedPrincipalsAreRefused \
		TestUpdateReportsStalenessAndReupsertBecomesCurrent \
		TestWebAndCLIShareOneGeneration \
		TestMCPClientConfigListReturnsASecretFreeTemplate \
		TestMCPClientConfigHandlerWritesPermissionDenied \
		TestMCPGeneratePrintsAPasteReadyEntry \
		TestMCPInstallWritesProtectedFilesAndKeepsTheSecretOutOfTheConfiguration \
		TestMCPInstallRefusesASecretOnTheCommandLine \
		TestMCPStatusReportsStaleContract \
		TestMCPUpdateAndRollbackRestoreThePreviousFile \
		TestMCPRemoveDeletesTheEntryAndTheCredential \
		TestMigrationHistoryIsContiguousThrough0036; do \
		grep -q -- "--- PASS: $$test" $(MCPCLIENT_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "mcpclient: $$count named acceptance tests ran and passed"

## --- Evidence ZIP packaging (Issue #46) -------------------------------------
#
# The packaging gate covers both delivery formats and their shared layout: the WinZip AES-256
# archive (round-trip, a wrong passphrase refused, a tampered entry refused by its authentication
# code, and a real external extractor opening the result), the strict-redacted admission rules
# (the #45 derived copy only, a clean or explicitly confirmed attachment, quarantine never
# packaged), the manifest (provenance and rule set version, no per-file hashes, the package
# payload digest) and the ZIP-wide SHA-256 and external sidecar loop. Nothing here needs a
# network, a database, a VPS or a real ClamAV daemon.
#
# The CI job installs p7zip-full and sets FLEETOPS_REQUIRE_EXTERNAL_EXTRACTOR=1, so the
# interoperability test cannot skip its way to a pass.

ZIP_DIR ?= $(DIST_DIR)/zip
ZIP_PACKAGES := ./internal/evidencepkg/...
ZIP_TEST_RUN ?= TestAES|TestPassword|TestWinZip|TestEntryNames|TestManifest|TestStrict|TestUnscanned|TestEncryptedArchive|TestAttachment|TestPackage|TestBothFormats|TestExternalExtractor|TestRandomSource|TestQuarantined|TestMissingEvidence
ZIP_REPEAT_RUN ?= TestPackageIsReproducibleWithoutEncryption|TestAES256PackageOpensWithItsPassword|TestManifestVerificationRejectsATamperedDigest|TestWinZipAESRoundTrip

.PHONY: zip-test
zip-test: ## Run evidence ZIP packaging, AES-256, manifest and digest tests
	mkdir -p $(ZIP_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(ZIP_DIR)/coverage.out \
		-run '$(ZIP_TEST_RUN)' \
		$(ZIP_PACKAGES) 2>&1 | tee $(ZIP_DIR)/test.log

.PHONY: zip-test-repeat
zip-test-repeat: ## Re-run the reproducible-package and AES round-trip tests
	mkdir -p $(ZIP_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run '$(ZIP_REPEAT_RUN)' \
		$(ZIP_PACKAGES) 2>&1 | tee $(ZIP_DIR)/repeat.log

.PHONY: zip-coverage
zip-coverage: ## Report evidence ZIP coverage from the last run
	@if [ -s $(ZIP_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(ZIP_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make zip-test first"; exit 1; \
	fi

.PHONY: zip-verify
zip-verify: zip-test zip-test-repeat zip-coverage ## Run the evidence ZIP gate and assert named evidence
	@count=0; for test in \
		TestAES256PackageOpensWithItsPassword \
		TestAES256PackageNeverCarriesThePassword \
		TestAES256PackageRefusesAWrongPassword \
		TestAES256EntryAuthenticationDetectsTampering \
		TestPasswordHasTheDeclaredShape \
		TestWinZipAESRoundTrip \
		TestEntryNamesUseStableIDsUTCAndType \
		TestManifestRejectsAnIncompleteCore \
		TestStrictPackageRefusesRawContentNotInTheRun \
		TestStrictPackageRefusesADocumentDigestMismatch \
		TestStrictPackageRefusesAnUnscannedAttachment \
		TestQuarantinedAttachmentIsExcludedAndThePackageContinues \
		TestPackageWithNothingDeliverableIsRefused \
		TestMissingEvidenceReasonMustBeDeclared \
		TestManifestRecordsTheOriginalFileNamePerProfile \
		TestManifestPackageDigestUsesTheAdditivePayloadField \
		TestStrictPackageRequiresTheStrictProfile \
		TestStrictPackageRefusesAPassword \
		TestAESPackageRequiresAValidPassword \
		TestUnscannedAttachmentNeedsExplicitConfirmation \
		TestEncryptedArchiveMayEnterTheStrictPackage \
		TestAttachmentDigestMismatchIsRefused \
		TestAttachmentBytesMustBeSupplied \
		TestPackageDigestSidecarAndVerifyRoundTrip \
		TestManifestVerificationRejectsATamperedDigest \
		TestManifestRecordsSourceAndRuleVersionWithoutPerFileHashes \
		TestBothFormatsShareTheSameLayout \
		TestPackageIsReproducibleWithoutEncryption \
		TestExternalExtractorOpensTheAES256Package; do \
		grep -q -- "--- PASS: $$test" $(ZIP_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "zip: $$count named acceptance tests ran and passed"

## --- MCP evidence export (Issue #48) ---------------------------------------
#
# The export gate covers the durable preauthorization model and its SQLite repository, the
# Owner/Admin and scope rules, the AES refusal, the all-or-nothing task scope, the asynchronous job
# lifecycle through #47's durable service, cancellation, revocation blocking downloads and a
# mid-transfer revocation, the narrowed-scope refusal, expiry on query/open/cleaned artifacts,
# refused downloads recording authz.denied with a 403 Problem, the four named failure codes,
# documents and inline attachment bytes at the durable enqueue seam, the Q294 policy and
# encrypted-archive exception, the pre-expiry Owner/Admin reminder (window, one-shot, audit),
# complete-file SHA-256 and sidecar, the catalogue mutation/rate classification, the MCP resource
# blob/oversize refusal and the Tasks fallback. Every test uses
# temporary directories, in-memory fakes and the real SQLite driver; no VPS, credential, real
# ClamAV daemon or manual step is involved.

MCPEXPORT_DIR ?= $(DIST_DIR)/mcpexport
MCPEXPORT_PACKAGES := ./internal/domain/... ./internal/app/... ./internal/mcp/... ./internal/controlplane/mcpexport/... ./internal/persistence/sqlitestore/...
MCPEXPORT_TEST_RUN ?= TestExport|TestStartExport|TestGetExport|TestExpiredExport|TestOpenExport|TestDownload|TestDeletedExport|TestRevocationBlocks|TestCancelExport|TestSameUserAgent|TestMigrationHistoryIsContiguousThrough0038
.PHONY: mcpexport-test
mcpexport-test: ## Run MCP evidence-export preauthorization, durable job and delivery tests
	mkdir -p $(MCPEXPORT_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(MCPEXPORT_DIR)/coverage.out \
		-run '$(MCPEXPORT_TEST_RUN)' \
		$(MCPEXPORT_PACKAGES) 2>&1 | tee $(MCPEXPORT_DIR)/test.log

.PHONY: mcpexport-test-repeat
mcpexport-test-repeat: ## Re-run the cancellation, revocation and delivery tests under the race detector
	mkdir -p $(MCPEXPORT_DIR)
	$(GO) test -race -v -count=3 -timeout 15m \
		-run 'TestExportGrantAuditTransaction|TestCancelExportMapsDurableState|TestRevocationBlocksDownloadButKeepsProgressRead|TestDownloadRequiresEveryResourcePermission|TestDownloadRevocationMidTransferStopsTheStream|TestDownloadRefusalRecordsAuthzDeniedAndForbidden|TestDownloadExpiryMidTransferStopsTheStream|TestStartExportEnqueuesDurableJobWithDocumentsAndAttachments|TestStartExportEnqueuesInlineAttachmentsWithPolicyConfirmation' \
		$(MCPEXPORT_PACKAGES) 2>&1 | tee $(MCPEXPORT_DIR)/repeat.log

.PHONY: mcpexport-coverage
mcpexport-coverage: ## Report MCP export coverage from the last run
	@if [ -s $(MCPEXPORT_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(MCPEXPORT_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make mcpexport-test first"; exit 1; \
	fi

.PHONY: mcpexport-verify
mcpexport-verify: mcpexport-test mcpexport-test-repeat mcpexport-coverage ## Run the MCP export gate and assert named evidence
	@count=0; for test in \
		TestExportPreauthorizationAddsCoreCategoriesAndDerivesStatus \
		TestExportPreauthorizationRefusesAESAndMissingOwner \
		TestExportPreauthorizationRevokeIsTerminal \
		TestExportPreauthorizationRejectsAnUnknownCategory \
		TestExportGrantRequiresTransactionalWiring \
		TestExportGrantAuditTransaction \
		TestExportAuthorizationPersistsAndRevokes \
		TestExportAuthorizationExpiryIsDerived \
		TestExportAuthorizationExpiryReminderIsOnce \
		TestExportPreauthorizationExpiryReminderSendsOnceBeforeExpiry \
		TestStartExportRequiresAnActivePreauthorization \
		TestStartExportRejectsAESBeforeCreatingAJob \
		TestStartExportRejectsTaskOutsideTheGrant \
		TestStartExportMapsCategoryNotAllowed \
		TestStartExportMapsScannerUnavailable \
		TestStartExportMapsRedactionIncomplete \
		TestStartExportEnqueuesInlineAttachmentsWithPolicyConfirmation \
		TestStartExportEnqueuesDurableJobWithDocumentsAndAttachments \
		TestStartExportMapsQuotaExceeded \
		TestGetExportMapsDurableJob \
		TestGetExportMapsStableFailureCodes \
		TestExpiredExportIsRefusedOnGetAndOpen \
		TestOpenExportRefusesOversizePackage \
		TestOpenExportDeliversStrictZipWithDigest \
		TestDownloadRequiresEveryResourcePermission \
		TestRevocationBlocksDownloadButKeepsProgressRead \
		TestDownloadRevocationMidTransferStopsTheStream \
		TestCancelExportMapsDurableState \
		TestSameUserAgentSharesThePackage \
		TestGetExportRefusesAMissingPreauthorization \
		TestOpenExportRefusesExpiredHeldExport \
		TestOpenExportRefusesCleanedArtifact \
		TestDeletedExportHidesDigestAndRefusesDownload \
		TestDownloadRefusalRecordsAuthzDeniedAndForbidden \
		TestDownloadExpiryMidTransferStopsTheStream \
		TestExportToolsDeclareMutationAndWriteQuota \
		TestExportStartPassesInlineAttachments \
		TestExportPreauthorizationPassesUnscannedPolicy \
		TestExportDownloadRefusalSurfacesForbiddenProblem \
		TestExportStartSurfacesStableFormatReason \
		TestExportDownloadReturnsDigestSidecarAndResourceLink \
		TestExportPackageResourceReturnsBlobAndRefusesOversize \
		TestExportTaskFallsBackToTheExportJob \
		TestExportCatalogueIsHiddenFromAnUnderprivilegedCaller \
		TestMigrationHistoryIsContiguousThrough0038; do \
		grep -q -- "--- PASS: $$test" $(MCPEXPORT_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "mcpexport: $$count named acceptance tests ran and passed"

## --- Package update detection and planning (Issue #24) --------------------
#
# The package gate covers the fixed-argv adapter, the os-release manager choice, every parser,
# the four availability states plus the lock/metadata/timeout/output details, the collector's
# stable package resources, the versioned event payload, the inventory/reporting path, the
# Control Plane projection and the package-upgrade plan builder. Every adapter test injects a
# runner; no test constructs the production runner or calls apt/dnf/rpm.
#
# The upgrade-execution half (Issue #26) is the same gate because it is the same mutation surface:
# the executor's batch fuse, preflight refusals, read-back verification and post-upgrade health,
# the adapter's one fixed argv per manager and its refusal of unsafe operands, the submission
# preflight, and the per-node upgrade lock. Fakes and a scripted runner stand in for the host, so
# nothing here upgrades the runner.

PACKAGES_DIR ?= $(DIST_DIR)/packages
PACKAGES_PACKAGES := ./internal/packages/... ./internal/host/packages/... ./internal/host/execrun/... ./internal/agent/adapters/... ./internal/agent/collector/... ./internal/agent/telemetry/... ./internal/agent/... ./cmd/fleetops-agent/...
PACKAGES_SERVICE_PACKAGES := ./internal/controlplane/packages/... ./internal/controlplane/telemetry/... ./internal/persistence/sqlitestore/... ./internal/controlplane/tasks/...
PACKAGES_SERVICE_RUN ?= TestGetPackageUpdates|TestCreateUpgradePlan|TestValidateEventReport|TestPackageProjection|TestPackageUpdateState|TestPackageMigration|TestPackageProjectionIsIdempotent|TestPackageProjectionRefuses|TestPackageUpgradeSubmission|TestPackageUpgradeFuse
# Package upgrade execution (Issue #26). The executor and adapter are driven through fakes and a
# scripted runner, so the gate never invokes apt, dnf or dpkg and never upgrades the runner host.
PACKAGE_UPGRADE_RUN ?= TestPackageUpgrade|TestUpgrade|TestInstalledVersions|TestPackageUpgradeLock

.PHONY: packages-test
packages-test: ## Run the package adapter, parser, collector, event and plan-builder tests
	mkdir -p $(PACKAGES_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic 		-coverprofile=$(PACKAGES_DIR)/coverage.out 		$(PACKAGES_PACKAGES) 2>&1 | tee $(PACKAGES_DIR)/test.log

.PHONY: packages-test-repeat
packages-test-repeat: ## Re-run the parser, state and plan tests with the race detector
	mkdir -p $(PACKAGES_DIR)
	$(GO) test -race -v -count=5 -timeout 15m 		-run 'TestDetectUpdates|TestParse|TestPackageCollector|TestPackageCollection|TestPackageInventory|TestPackageMetrics|TestPackageState|TestBuildUpgradePlan|TestBatchDigest|TestClassifyPackage' 		$(PACKAGES_PACKAGES) 2>&1 | tee $(PACKAGES_DIR)/repeat.log

.PHONY: packages-service-test
packages-service-test: ## Run the projection, event-validation and package-plan service tests
	mkdir -p $(PACKAGES_DIR)
	$(GO) test -race -count=1 -v -timeout 15m 		-run '$(PACKAGES_SERVICE_RUN)' 		$(PACKAGES_SERVICE_PACKAGES) 2>&1 | tee $(PACKAGES_DIR)/service.log

.PHONY: packages-coverage
packages-coverage: ## Report package-update coverage from the last run
	@if [ -s $(PACKAGES_DIR)/coverage.out ]; then 		$(GO) tool cover -func=$(PACKAGES_DIR)/coverage.out | tail -n 1; 	else 		echo "no coverage profile; run make packages-test first"; exit 1; 	fi

.PHONY: packages-upgrade-test
packages-upgrade-test: ## Run the package upgrade execution, adapter and lock tests
	mkdir -p $(PACKAGES_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -timeout 15m \
		-run '$(PACKAGE_UPGRADE_RUN)' \
		$(PACKAGES_PACKAGES) $(PACKAGES_SERVICE_PACKAGES) 2>&1 | tee $(PACKAGES_DIR)/upgrade.log

.PHONY: packages-upgrade-repeat
packages-upgrade-repeat: ## Re-run the executor fuse, lock and adapter tests under the race detector
	mkdir -p $(PACKAGES_DIR)
	$(GO) test -race -v -count=3 -timeout 20m \
		-run 'TestPackageUpgradeStopsAtTheFirstFailedBatch|TestPackageUpgradeLock|TestUpgradeAptUsesOneFixedArgv' \
		$(PACKAGES_PACKAGES) $(PACKAGES_SERVICE_PACKAGES) 2>&1 | tee $(PACKAGES_DIR)/upgrade-repeat.log

.PHONY: packages-verify
packages-verify: packages-test packages-test-repeat packages-service-test packages-upgrade-test packages-upgrade-repeat packages-coverage ## Run the package-update and upgrade-execution gate

## --- Watchtower observation (Issue #23) -----------------------------------
#
# The gate covers image/label identification, the versioned log parser, the six availability
# states, the old/new digest correlation, the alert and recovery transitions, the durable local
# deduplication, the Control Plane projection with its audit and the authorized read-back.
# Every fixture is a recorded log excerpt, a fake Docker/log source or a temporary SQLite
# database; nothing here needs a Watchtower instance, a registry or a Docker daemon.

WATCHTOWER_DIR ?= $(DIST_DIR)/watchtower
WATCHTOWER_PACKAGES := ./internal/watchtower/... ./internal/agent/watchtower/... ./internal/agent/state/... ./internal/agent/telemetry/... ./internal/agent/docker/... ./internal/agent/adapters/...
WATCHTOWER_READBACK_PACKAGES := ./internal/persistence/sqlitestore ./internal/controlplane/watchtower ./internal/controlplane/telemetry ./internal/controlplane/notify ./internal/controlplane/httpapi ./cmd/fleetops-controlplane
WATCHTOWER_READBACK_RUN ?= TestWatchtower|TestWatchtowerProjection|TestWatchtowerFailureProjection

.PHONY: watchtower-test
watchtower-test: ## Run the Watchtower parser, observer, state and telemetry tests
	mkdir -p $(WATCHTOWER_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(WATCHTOWER_DIR)/coverage.out \
		$(WATCHTOWER_PACKAGES) 2>&1 | tee $(WATCHTOWER_DIR)/test.log

.PHONY: watchtower-test-repeat
watchtower-test-repeat: ## Re-run the parser, correlation, restart and deduplication tests
	mkdir -p $(WATCHTOWER_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestParse|TestDetect|TestImageVersion|TestNormalize|TestObserver|TestWatchtowerStore' \
		$(WATCHTOWER_PACKAGES) 2>&1 | tee $(WATCHTOWER_DIR)/repeat.log

.PHONY: watchtower-readback-test
watchtower-readback-test: ## Run the Control Plane projection, audit and authorized read-back tests
	mkdir -p $(WATCHTOWER_DIR)
	$(GO) test -race -count=1 -v -timeout 10m \
		-run '$(WATCHTOWER_READBACK_RUN)' \
		$(WATCHTOWER_READBACK_PACKAGES) 2>&1 | tee $(WATCHTOWER_DIR)/readback.log

.PHONY: watchtower-coverage
watchtower-coverage: ## Report Watchtower observation coverage from the last run
	@if [ -s $(WATCHTOWER_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(WATCHTOWER_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make watchtower-test first"; exit 1; \
	fi

.PHONY: watchtower-verify
watchtower-verify: watchtower-test watchtower-test-repeat watchtower-readback-test watchtower-coverage ## Run the Issue #23 gate
	@count=0; for test in \
		TestParseSupportedLogVersions \
		TestParseChangedFormatDoesNotFabricateUpdates \
		TestParseMixedFormatsIsRefused \
		TestDetectsWatchtowerByImageAndLabelOnly \
		TestObserverCorrelatesUpdateWithOldAndNewDigest \
		TestObserverDoesNotAttributeAManualDigestChange \
		TestObserverReportsAvailabilityDistinctly \
		TestObserverDetectsInactivityAndRecovery \
		TestObserverDetectsExitAndRecovery \
		TestObserverDetectsUnhealthyAfterUpdateAndRecovery \
		TestObserverDockerSurfaceCannotMutateAContainer \
		TestWatchtowerStoreSurvivesRestart \
		TestWatchtowerProjectionIsIdempotentAndRecordsOldAndNewDigest \
		TestWatchtowerFailureProjectionIsAuditedAsAFailure \
		TestWatchtowerFailureNotifiesOnceAndRecovers \
		TestWatchtowerReadBackReturnsStatusInstancesAndUpdates \
		TestWatchtowerReadBackRequiresHumanScopeAndPermission \
		TestWatchtowerMigrationPreservesDeliveredNotificationsAndAttempts; do \
		grep -q -- "--- PASS: $$test" $(WATCHTOWER_DIR)/test.log $(WATCHTOWER_DIR)/repeat.log $(WATCHTOWER_DIR)/readback.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "watchtower: $$count named acceptance tests ran and passed"

## --- Bounded logs (Issue #19) ---------------------------------------------
#
# The log gate covers the three sources (Docker, journal, registered file), the path and
# symlink refusals, the line/byte/window ceilings, redaction, the in-memory relay lease, the
# WebSocket frames and the audit record. Every host adapter is driven through a fake runner
# or an httptest transport, so the gate needs no Docker socket, no journald and no systemd.

LOGS_DIR ?= $(DIST_DIR)/logs
LOGS_PACKAGES := ./internal/domain/... ./internal/redactlog/... ./internal/agent/... ./internal/host/journal/... ./internal/controlplane/logs/... ./internal/controlplane/httpapi/... ./internal/persistence/sqlitestore/... ./cmd/fleetops-agent/... ./cmd/fleetops-controlplane/...
# The filter keeps this job from becoming a second copy of the persistence and HTTP auth
# suites. Every acceptance name is present in the run, and the verify target asserts each one.
LOGS_TEST_RUN ?= TestNormalizeLogQuery|TestValidateLogTarget|TestIsKnownLogSourceKind|TestScrub|TestTruncate|TestLogSourceRegistration|TestLogSourceRejects|TestQueryReturns|TestQueryRejects|TestQueryRefuses|TestQueryTimesOut|TestAuditFailure|TestStreamLimit|TestClaimRefuses|TestSourceRegistration|TestSubmitChunk|TestStreamLease|TestHTTPLog|TestDockerLog|TestJournalRead|TestFileSource|TestMultiSource|TestPoller

.PHONY: logs-test
logs-test: ## Run the bounded log source, relay, HTTP and redaction tests
	mkdir -p $(LOGS_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(LOGS_DIR)/coverage.out \
		-run '$(LOGS_TEST_RUN)' \
		$(LOGS_PACKAGES) 2>&1 | tee $(LOGS_DIR)/test.log

.PHONY: logs-test-repeat
logs-test-repeat: ## Re-run the stream, lease and poller tests to catch flakiness
	mkdir -p $(LOGS_DIR)
	$(GO) test -race -v -count=3 -timeout 10m \
		-run 'TestStreamLease|TestStreamLimit|TestSubmitChunk|TestPoller|TestHTTPLogStream' \
		$(LOGS_PACKAGES) 2>&1 | tee $(LOGS_DIR)/repeat.log

.PHONY: logs-coverage
logs-coverage: ## Report bounded-log coverage from the last run
	@if [ -s $(LOGS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(LOGS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make logs-test first"; exit 1; \
	fi

.PHONY: logs-verify
logs-verify: logs-test logs-test-repeat logs-coverage ## Run the bounded log gate
	@count=0; for test in \
		TestNormalizeLogQueryAppliesTheDocumentedDefaults \
		TestNormalizeLogQueryRefusesEveryUnboundedShape \
		TestValidateLogTargetRejectsTraversalAndUnsafeShapes \
		TestIsKnownLogSourceKindIsTotal \
		TestScrubRemovesCredentialShapes \
		TestScrubLeavesOrdinaryText \
		TestTruncateKeepsUTF8 \
		TestLogSourceRegistrationIsScopedAndIdempotent \
		TestLogSourceRejectsAPathShapeThatCouldEscape \
		TestQueryReturnsABoundedRedactedExcerpt \
		TestQueryRejectsANodeOutsideTheCallersScope \
		TestQueryRefusesARequestAboveTheCeiling \
		TestQueryTimesOutWithoutAnAgent \
		TestAuditFailureFailsAQueryClosed \
		TestStreamLimitReturnsRateLimitedAndCloseReleases \
		TestClaimRefusesAnAgentWithoutTheLogCapability \
		TestSourceRegistrationIsIdempotentAndResolvesThePath \
		TestSubmitChunkIsIdempotent \
		TestStreamLeaseIsRenewedByAnEmptyChunk \
		TestHTTPLogQueryReturnsTheRedactedResult \
		TestHTTPLogStreamDeliversKeepAliveLineAndEnd \
		TestHTTPLogStreamDenialIsAudited \
		TestHTTPLogStreamRequiresAnUpgrade \
		TestDockerLogReadDemultiplexesStdoutAndStderr \
		TestDockerLogReadRejectsANonIdentifierTarget \
		TestDockerLogReadMapsAnEngineRefusal \
		TestDockerLogReadStopsWhenTheEmitterDoes \
		TestDockerLogReadHandlesAQuietFollowUntilTheContextEnds \
		TestJournalReadParsesJSONLines \
		TestJournalReadFollowUsesACursor \
		TestJournalReadRejectsANonUnitTarget \
		TestJournalReadMapsARunnerFailure \
		TestFileSourceReadsTheRegisteredTail \
		TestFileSourceRejectsTraversalAndSymlink \
		TestFileSourceFollowStopsOnCancellation \
		TestMultiSourceRoutesAndRefusesAnAbsentAdapter \
		TestPollerRedactsAndCompletesARequest \
		TestPollerReportsASourceFailure \
		TestPollerStopsWhenTheControlPlaneCancels; do \
		grep -q -- "--- PASS: $$test" $(LOGS_DIR)/test.log $(LOGS_DIR)/repeat.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "logs: $$count named acceptance tests ran and passed"


## --- configuration drift (Issue #22) --------------------------------------
#
# The drift gate exercises fingerprint stability, structured add/remove/modify/permission
# changes, sensitive-value redaction, the debounce window, restart consistency and the
# Control Plane's projection/read-back. Everything uses package-level fixtures and temporary
# files; no Docker daemon, systemd host or privileged runner is involved.

DRIFT_DIR ?= $(DIST_DIR)/drift
DRIFT_PACKAGES := ./internal/drift/... ./internal/agent/files/... ./internal/agent/state/... ./internal/agent/telemetry/... ./internal/agent ./cmd/fleetops-agent/...
DRIFT_READBACK_PACKAGES := ./internal/persistence/sqlitestore ./internal/controlplane/drift ./internal/controlplane/telemetry
DRIFT_READBACK_RUN ?= TestDriftProjection|TestDriftList|TestDriftService|TestDriftEventRoutes

.PHONY: drift-test
drift-test: ## Run fingerprint, diff, redaction, debounce and Agent persistence tests
	mkdir -p $(DRIFT_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(DRIFT_DIR)/coverage.out \
		$(DRIFT_PACKAGES) 2>&1 | tee $(DRIFT_DIR)/test.log

.PHONY: drift-test-repeat
drift-test-repeat: ## Re-run the identity, debounce and restart tests with the race detector
	mkdir -p $(DRIFT_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestFingerprint|TestDiff|TestDebounce|TestEngine|TestRecovery|TestExpected|TestFirstObservation|TestContentDiff|TestSensitive|TestRegistered|TestFileFingerprint|TestDriftStore|TestDriftProjection|TestDriftList' \
		$(DRIFT_PACKAGES) $(DRIFT_READBACK_PACKAGES) 2>&1 | tee $(DRIFT_DIR)/repeat.log

.PHONY: drift-readback-test
drift-readback-test: ## Run the Control Plane projection and authorized read-back tests
	mkdir -p $(DRIFT_DIR)
	$(GO) test -race -count=1 -v -timeout 10m \
		-run '$(DRIFT_READBACK_RUN)' \
		$(DRIFT_READBACK_PACKAGES) 2>&1 | tee $(DRIFT_DIR)/readback.log

.PHONY: drift-coverage
drift-coverage: ## Report configuration-drift coverage from the last run
	@if [ -s $(DRIFT_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(DRIFT_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make drift-test first"; exit 1; \
	fi

.PHONY: drift-verify
drift-verify: drift-test drift-readback-test drift-coverage ## Run the Issue #22 gate
	@count=0; for test in \
		TestFingerprintIsOrderAndObservationTimestampIndependent \
		TestDebounceWindowAndThresholdSuppressAFlappingChange \
		TestRecoveryClearsAnAnnouncedDriftExactlyOnce \
		TestEngineRestartDoesNotReannounceAnEpisode \
		TestSensitiveValuesNeverReachADiffOrPayload \
		TestSensitiveFileIsHashedButItsContentIsNeverKept \
		TestRegisteredSymlinkIsRefusedAndDoesNotLookDeleted \
		TestLargeFileIsMetadataOnly \
		TestDriftStoreSurvivesRestart \
		TestDriftEventIsDeliveredThroughTheEventPipeline \
		TestDriftProjectionStoresAndReadsBackTheStructuredDiff \
		TestDriftServiceNodeVisibilityBeforePaging \
		TestDriftServiceIsDenyByDefault; do \
		grep -qh -- "--- PASS: $$test" $(DRIFT_DIR)/*.log || \
			{ echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "drift: $$count named acceptance tests ran and passed"



## --- Compose configuration snapshots (Issue #55) ---------------------------

COMPOSE_DIR ?= $(DIST_DIR)/compose
COMPOSE_PACKAGES := ./internal/agent/composeconfig/... ./internal/operations/composeconfig/... ./internal/agent/state/... ./internal/persistence/sqlitestore
COMPOSE_RUN := 'Compose|Snapshot|Diff|Restore|Restoration|Sensitive|Path|Parser|Protected|PrivateKey'
COMPOSE_REPEAT_RUN := 'TestSnapshotDigestIsReproducible|TestDiffIsReproducibleAndRedacted|TestDiffIgnoresCaptureTime|TestRestoreUsesTheTypedAdapterAndRequiresApproval|TestComposeStoreIsIdempotentAndNewestFirst|TestComposeServiceDiffIsReproducible'

.PHONY: compose-test
compose-test: ## Run Compose snapshot, diff, restore, secret-boundary and path tests
	mkdir -p $(COMPOSE_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(COMPOSE_DIR)/coverage.out \
		-run $(COMPOSE_RUN) \
		$(COMPOSE_PACKAGES) 2>&1 | tee $(COMPOSE_DIR)/test.log

.PHONY: compose-test-repeat
compose-test-repeat: ## Re-run the reproducibility and restore-binding tests
	mkdir -p $(COMPOSE_DIR)
	$(GO) test -race -count=3 -v -timeout 15m \
		-run $(COMPOSE_REPEAT_RUN) \
		$(COMPOSE_PACKAGES) 2>&1 | tee $(COMPOSE_DIR)/repeat.log

.PHONY: compose-coverage
compose-coverage: ## Report Compose configuration coverage from the last run
	@if [ -s $(COMPOSE_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(COMPOSE_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make compose-test first"; exit 1; \
	fi

.PHONY: compose-verify
compose-verify: compose-test compose-test-repeat compose-coverage ## Run the Issue #55 gate
	@count=0; for test in \
		TestSnapshotCapturesControlledFieldsAndFingerprint \
		TestSnapshotDigestIsReproducible \
		TestSensitiveValuesAndFilesNeverReachASnapshot \
		TestPrivateKeyFileIsMetadataOnly \
		TestSnapshotJSONHasNoFileBody \
		TestParserDistinguishesDeclaredFromCollected \
		TestDiffClassifiesAddedRemovedAndModified \
		TestDiffIsReproducibleAndRedacted \
		TestDiffIgnoresCaptureTime \
		TestRestoreUsesTheTypedAdapterAndRequiresApproval \
		TestRestoreFailureDoesNotApplyHalf \
		TestRestoreHealthFailureRollsBack \
		TestRestoreRefusesProtectedAndSensitiveSnapshots \
		TestRestoreRefusesAProtectedLiveContainer \
		TestRestoreRefusesAnUnadoptedProject \
		TestRestorePlanRejectsAChangedBody \
		TestPathEscapeAndSymlinkAreRefused \
		TestRestorationRejectsAnEscapingSnapshot \
		TestComposeStorePersistsAndReadsBackSnapshot \
		TestComposeStoreIsIdempotentAndNewestFirst \
		TestComposeStoreHistoryIsBounded \
		TestComposeStoreRefusesATamperedSnapshot \
		TestComposeStoreRejectsAnInvalidSnapshot \
		TestComposeServiceReadsUnderTheCallersScope \
		TestComposeServiceDeniesOutOfScopeWithAuthzDenied \
		TestComposeServiceRequiresPlanPermission \
		TestComposeServiceAuditsPlanAndApproval \
		TestComposeServiceApprovalNeedsFreshStepUp \
		TestComposeServiceRefusesAnIncompleteSnapshot \
		TestComposeServiceDiffIsReproducible \
		TestComposeServiceApprovalRefusesAChangedPlan \
		TestComposeRepositoryReadsSnapshotsUnderScopeAndStoresPlans; do \
		grep -qh -- "--- PASS: $$test" $(COMPOSE_DIR)/*.log || \
			{ echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "compose: $$count named acceptance tests ran and passed"

## --- collection policy (Issue #11) ---------------------------------------
#
# The policy gate exercises runtime behaviour, not just types: three-tier resolution with
# nested groups, immutable revisions, idempotent creation, the Agent configuration ETag and
# conditional GET, durable dynamic apply, and every failure path that must keep the last
# accepted configuration. It reuses the SQLite and httptest doubles from the telemetry gate,
# so it needs no service, real VPS or privileged runner.

POLICY_DIR ?= $(DIST_DIR)/policy
POLICY_PACKAGES := ./internal/controlplane/policy/... ./internal/controlplane/telemetry ./internal/agent ./internal/agent/config/... ./internal/agent/telemetry/... ./internal/persistence/...
# The policy gate runs the policy-specific tests, not a second copy of the whole persistence
# suite. The full suite has its own `persistence` job; duplicating it here made the
# lock-contention tests contend with two concurrent jobs on the same runner.
POLICY_TEST_RUN ?= TestCollectionPolicy|TestEffectivePolicyForNode|TestAgentConfig|TestSyncer|TestHeartbeatCarriesConfigRevisionHint|TestHeartbeatConfigRevisionFailure|TestHTTPClientFetchesConfig|TestMetricSamplesHonourEnabledCategories|TestPolicy|TestRuntimeAppliesFetchedConfiguration|TestFromSnapshotCopiesCategoryGate|TestValidateRejectsAnIncoherentCategoryGate

.PHONY: policy-test
policy-test: ## Run collection-policy inheritance, sync and conflict tests
	mkdir -p $(POLICY_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(POLICY_DIR)/coverage.out \
		-run '$(POLICY_TEST_RUN)' \
		$(POLICY_PACKAGES) 2>&1 | tee $(POLICY_DIR)/test.log

.PHONY: policy-test-repeat
policy-test-repeat: ## Re-run the revision, sync and conflict tests to catch flakiness
	mkdir -p $(POLICY_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestCollectionPolicy|TestEffectivePolicyForNode|TestAgentConfig|TestSyncer|TestHeartbeatCarriesConfigRevisionHint|TestHeartbeatConfigRevisionFailure|TestHTTPClientFetchesConfig|TestMetricSamplesHonourEnabledCategories|TestPolicyRepository|TestPolicyIdempotent|TestRuntimeAppliesFetchedConfiguration' \
		$(POLICY_PACKAGES) 2>&1 | tee $(POLICY_DIR)/repeat.log

.PHONY: policy-coverage
policy-coverage: ## Report policy and Agent-sync coverage from the last run
	@if [ -s $(POLICY_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(POLICY_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make policy-test first"; exit 1; \
	fi

.PHONY: policy-verify
policy-verify: policy-test policy-coverage ## Run the collection policy gate

## --- notifications (Issue #15) ---------------------------------------------
#
# The notification gate proves runtime behaviour, not a compile result: episode aggregation,
# recovery, the bounded retry budget, queue expiry, locale completeness, redaction and the
# Gotify adapter against the shared harness mock. Everything runs in a temporary directory
# and on loopback, so no real notifier, secret or VPS is involved.

NOTIFY_DIR ?= $(DIST_DIR)/notifications
NOTIFY_PACKAGES := ./internal/controlplane/notify/...

.PHONY: notifications-test
notifications-test: ## Run notification routing, deduplication, retry, expiry and Gotify tests
	mkdir -p $(NOTIFY_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(NOTIFY_DIR)/coverage.out \
		$(NOTIFY_PACKAGES) 2>&1 | tee $(NOTIFY_DIR)/test.log

.PHONY: notifications-test-repeat
notifications-test-repeat: ## Re-run duplicate-delivery, retry, expiry and mock-Gotify tests
	mkdir -p $(NOTIFY_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestNotificationPipelineAggregates|TestNotificationRecovery|TestNotificationRetryIsBounded|TestNotificationExpiryAndQueueBound|TestNotificationIntakeIsExactlyOnce|TestGotifyMockTreatsDuplicate|TestGotifyOutageDoesNotBlock' \
		$(NOTIFY_PACKAGES) 2>&1 | tee $(NOTIFY_DIR)/repeat.log

.PHONY: notifications-coverage
notifications-coverage: ## Report notification coverage from the last run
	@if [ -s $(NOTIFY_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(NOTIFY_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make notifications-test first"; exit 1; \
	fi

.PHONY: notifications-verify
notifications-verify: notifications-test notifications-coverage ## Run the notification gate

## --- healthchecks (Issue #27) ----------------------------------------------
#
# The gate proves the external edge: the API key is read from a Secret file and never stored or
# logged, create/bind/pause never rewrite an existing check by default, disabled nodes pause
# managed checks and unbind linked ones, task transitions enqueue the right check-in, delivery is
# bounded and deduplicated, an outage never changes a task, and the failure threshold is
# observable. Everything runs on loopback with httptest; no real Healthchecks account is needed.

HEALTHCHECK_DIR ?= $(DIST_DIR)/healthchecks
HEALTHCHECK_PACKAGES := ./internal/controlplane/healthchecks/...

.PHONY: healthchecks-test
healthchecks-test: ## Run Healthchecks binding, ping, retry, isolation and secret-hygiene tests
	mkdir -p $(HEALTHCHECK_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(HEALTHCHECK_DIR)/coverage.out \
		$(HEALTHCHECK_PACKAGES) 2>&1 | tee $(HEALTHCHECK_DIR)/test.log

	for name in TestHealthchecksInsertAuditRollback TestHealthchecksStopAuditRollback \
		TestHealthchecksThresholdAuditRollback TestHealthchecksLateWorkAfterUnbind \
		TestHealthchecksLateBindingConflict TestHealthchecksDisabledNodeCannotEvictPendingWork \
		TestHealthchecksOverlappingDelivery TestHealthchecksAutomaticPauseFailure \
		TestHealthchecksOrphanRequiresConfirmedAbsence; do
		grep -Fq -- "--- PASS: $$name (" $(HEALTHCHECK_DIR)/test.log || { echo "Missing pass: $$name"; exit 1; }
	done

.PHONY: healthchecks-test-repeat
healthchecks-test-repeat: ## Re-run the deduplication, retry and transition-timing tests
	mkdir -p $(HEALTHCHECK_DIR)
	$(GO) test -race -v -count=5 -timeout 15m \
		-run 'TestHealthcheck' \
		$(HEALTHCHECK_PACKAGES) 2>&1 | tee $(HEALTHCHECK_DIR)/repeat.log

.PHONY: healthchecks-coverage
healthchecks-coverage: ## Report Healthchecks coverage from the last run
	@if [ -s $(HEALTHCHECK_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(HEALTHCHECK_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make healthchecks-test first"; exit 1; \
	fi

.PHONY: healthchecks-verify
healthchecks-verify: healthchecks-test healthchecks-coverage ## Run the Healthchecks gate

## --- restricted privileged helper (Issue #52) -------------------------------
#
# The gate proves the privilege boundary rather than a happy path. The request type cannot
# express a command, argv, path or environment; an unauthorized peer account and an unpinned
# key are refused; a target outside the helper's own allowlist or on the built-in denylist is
# refused before any host call; a replayed nonce, an expired window and a plan or parameter
# binding mismatch are refused; the helper re-derives the approved Resource identity from the
# concrete target; a timeout is reported as an uncertain outcome; the audit journal is
# append-only and bounded; and the Agent requires or falls back by configuration instead of
# silently gaining privilege.
#
# Every test uses a private Unix socket in a temporary directory, a real ML-DSA-65 key and a
# fake host, so the gate needs no root, no systemctl, no Docker daemon and no privileged
# runner.

HELPER_DIR ?= $(DIST_DIR)/helper
HELPER_PACKAGES := ./internal/privileged/... ./internal/agent/adapters ./internal/agent ./cmd/fleetops-helper

.PHONY: helper-test
helper-test: ## Run the restricted-helper protocol, authorization, policy, client and wiring tests
	mkdir -p $(HELPER_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -timeout 15m -covermode=atomic \
		-coverprofile=$(HELPER_DIR)/coverage.out \
		$(HELPER_PACKAGES) 2>&1 | tee $(HELPER_DIR)/test.log

.PHONY: helper-coverage
helper-coverage: ## Report restricted-helper coverage from the last run
	@if [ -s $(HELPER_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(HELPER_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make helper-test first"; exit 1; \
	fi

.PHONY: helper-verify
helper-verify: helper-test helper-coverage ## Run the restricted-helper gate and assert named evidence
	@count=0; for test in \
		TestHelperCatalogueIsTheSingleObjectSliceOfThePlanCatalogue \
		TestHelperRequestHasNoCommandSurface \
		TestHelperRequestValidationRejectsAnUnauthorizedDocument \
		TestHelperRequestCanonicalBytesCoverEveryField \
		TestHelperFramingBoundsTheRequestAndResponse \
		TestHelperDecodeRejectsUnknownFields \
		TestHelperHandshakeDescribesTheCatalogue \
		TestHelperExecutesEachCataloguedVerbThroughTheTypedAdapter \
		TestHelperRejectsAnOperationOutsideTheCatalogue \
		TestHelperRejectsAnUpgradeOperationOutsideTheCatalogue \
		TestHelperVerifiesThePlanBinding \
		TestHelperRejectsAPlanProjectionThatDoesNotDescribeTheRequest \
		TestHelperPlanFingerprintMatchesThePlanService \
		TestHelperPlanProjectionRefusesMissingFields \
		TestHelperReloadsThePinnedKeysWithoutRestart \
		TestHelperRejectsAnUnknownFieldBeforeItReachesTheCatalogue \
		TestHelperRejectsAnUnauthorizedCallerAndAuditsIt \
		TestHelperRejectsABadSignature \
		TestHelperRejectsAnExpiredAuthorization \
		TestHelperRejectsAReplayedNonce \
		TestHelperRejectsAConcurrentNonceReplay \
		TestHelperDurableReplayBoundary \
		TestHelperDurableConfirmationBoundary \
		TestHelperRejectsReplayAfterRestart \
		TestHelperDeniesUnavailableReplayStore \
		TestHelperConsumesEachWriteConfirmationOnce \
		TestHelperRefusesMalformedExpiredAndMismatchedConfirmation \
		TestHelperRejectsConfirmationReplayAfterRestart \
		TestHelperDeniesUnavailableConfirmationStore \
		TestHelperJournalCarriesConfirmationFields \
		TestHelperRechecksExpiryAfterAcceptance \
		TestHelperRejectsATargetOutsideTheAllowlist \
		TestHelperRejectsAProtectedTarget \
		TestHelperDerivesTheResourceIdentityItself \
		TestHelperRejectsAParameterDigestThatCoversOtherParameters \
		TestHelperRejectsAMissingPlanFingerprint \
		TestHelperRejectsAnUnsupportedProtocolVersion \
		TestHelperReportsATimeoutAsUncertain \
		TestHelperBoundsAHostFailureDetail \
		TestHelperAuditsEveryAttempt \
		TestHelperRefusesToExecuteWhenTheAuditCannotBeWritten \
		TestHelperBoundsConcurrentOperations \
		TestHelperCreatesAPrivateSocketAndReplacesAStaleOne \
		TestHelperRefusesAnUnsafeConfiguration \
		TestJournalIsAppendOnlyBoundedAndPrivate \
		TestJournalRefusesAGroupAccessibleFile \
		TestHelperClientRefusesACallWithoutAnApprovedBinding \
		TestHelperClientRefusesAMismatchedApprovedIdentity \
		TestHelperClientReportsAnUnreachableHelper \
		TestHelperClientReportsADroppedAnswerAsUncertain \
		TestHelperClientMapsRefusalsOntoAdapterSentinels \
		TestHelperClientSignsTheBoundRequest \
		TestHelperClientRequiresAValidWriteConfirmation \
		TestHelperClientDescribeCarriesNoPlanBinding \
		TestHelperClientRejectsAnAnswerForAnotherRequest \
		TestHelperClientRefusesAMalformedAnswer \
		TestNodeRunsOneFixedArgvPerUnitVerb \
		TestNodeRefusesAnUnregisteredUnitBeforeAnyArgv \
		TestNodeObservesAContainerThroughTheEngine \
		TestNodeMapsAdapterFailuresOntoTheHelperVocabulary \
		TestNodeUsesOnlyFixedEngineEndpoints \
		TestAgentRequiresThePrivilegedHelperWhenConfiguredRequired \
		TestAgentKeepsItsOwnAdaptersWhenTheHelperIsUnavailableAndPreferred \
		TestAgentUsesTheHelperAdaptersWhenItAnswers \
		TestAgentHelperWiringRejectsAnUnknownMode \
		TestAgentRefusesRequiredModeWithLocalAdapters \
		TestAgentNewRefusesRequiredModeWithLocalAdapters \
		TestAgentExposesTheHelperStatus \
		TestAgentReportsAConfiguredHelperBeforeItIsReady \
		TestExecutorCarriesTheApprovedBindingToAPrivilegedAdapter \
		TestHelperCommandPrintsBuildInformation \
		TestHelperCommandRefusesAnUnsafeConfiguration \
		TestHelperCommandCheckReportsTheServedCatalogue \
		TestHelperCommandReloadsThePinnedKeyFile; do \
		grep -q -- "--- PASS: $$test" $(HELPER_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "helper: $$count named acceptance tests ran and passed"

.PHONY: go-mcp-conformance
go-mcp-conformance: ## Run the MCP protocol and authorization-negative tests
	# Named separately so the PR for #14 can link a step that states exactly what it proves.
	# It runs the same tests `go-test` already covers; this only makes the evidence legible.
	# The whole package, not a `-run` filter: a renamed test must not silently drop out of
	# the evidence, and this suite is small enough that verbosity costs nothing.
	$(GO) test -race -count=1 -v ./internal/mcp/

## --- MCP transport (Issue #34) ---------------------------------------------
#
# The transport is proved twice: package tests exercise the 2026 stateless endpoint, the
# isolated 2025-11-25 adapter and the RBAC authorizer with httptest, and the named acceptance
# case drives the real binaries over real HTTP. Both run in the `mcp` job.

MCP_DIR ?= $(DIST_DIR)/mcp
MCP_PACKAGES := \
	./internal/mcp/... \
	./internal/controlplane/mcpapi/... \
	./internal/controlplane/mcpcompat/... \
	./internal/controlplane/mcphttp/...
# The exact tests the `mcp` job asserts. Anchored so a renamed test cannot be
# matched by a prefix of another one.
MCP_TESTS := ^(TestMCPProductTransport|TestMCPAuthorizationRecheckedOnCall|TestMCPCrossRevisionConformance|TestMCPClientRefusesDeprecatedTransports|TestMCP2025CompatibilitySession)$$
MCP_CASES := mcp/product-transport,mcp/recheck-on-call,mcp/cross-revision-conformance,mcp/legacy-transport-is-refused,mcp/compatibility-session-handshake

.PHONY: mcp-test
mcp-test: mcp-listen-repeat ## Run MCP protocol, transport, compatibility and assembly tests
	mkdir -p $(MCP_DIR)
	# -v is part of the contract with the CI step that asserts every named test ran.
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(MCP_DIR)/coverage.out \
		$(MCP_PACKAGES) 2>&1 | tee $(MCP_DIR)/test.log

.PHONY: mcp-coverage
mcp-coverage: ## Report MCP coverage from the last run
	@if [ -s $(MCP_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(MCP_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make mcp-test first"; exit 1; \
	fi

.PHONY: mcp-conformance
mcp-conformance: go-build ## Run the named MCP acceptance cases against the real binaries
	mkdir -p $(MCP_DIR)
	# A focused harness run: the filter names exactly the cases this target runs and
	# the suite refuses to publish threat-model coverage from a subset.
	FLEETOPS_HARNESS_CASE_FILTER='$(MCP_CASES)' \
	FLEETOPS_HARNESS_BINARIES=$(GOBIN_DIR) \
	FLEETOPS_HARNESS_ARTIFACTS=$(abspath $(MCP_DIR)/harness) \
		$(GO) test -count=1 -timeout 20m -v -run '$(MCP_TESTS)' \
		./internal/harness/integration/... 2>&1 | tee $(MCP_DIR)/conformance.log

MCP_LISTEN_REPEAT := 20

.PHONY: mcp-listen-repeat
mcp-listen-repeat: ## Repeat the buffered listen stream path under the race detector
	mkdir -p $(MCP_DIR)
	# Issue #147: a small, bounded repetition of the reverse-proxy listen path so an
	# intermittent early close is reproducible with race evidence in mcp-reports.
	$(GO) test -race -count=$(MCP_LISTEN_REPEAT) -v \
		-run '^(TestListenStreamThroughBufferingProxy|TestBufferingProxyBuffersOrdinaryResponse)$$' \
		./internal/controlplane/mcphttp/ 2>&1 | tee $(MCP_DIR)/listen-repeat.log
	for test in TestListenStreamThroughBufferingProxy TestBufferingProxyBuffersOrdinaryResponse; do \
		count=$$(grep -c -- "--- PASS: $$test (" $(MCP_DIR)/listen-repeat.log || true); \
		if [ "$$count" -ne $(MCP_LISTEN_REPEAT) ]; then \
			echo "$$test passed $$count times, want $(MCP_LISTEN_REPEAT)"; \
			exit 1; \
		fi; \
	done

.PHONY: mcp-verify
mcp-verify: mcp-test mcp-coverage mcp-conformance ## Run the MCP gate

.PHONY: go-auth-conformance
go-auth-conformance: ## Run authentication, replay/revocation and authorization-negative tests
	mkdir -p $(DIST_DIR)/auth
	# Named evidence for Issue #8: the same tests `go-test` runs, kept verbose so the
	# setup, MFA, session-revocation, token-replay, OIDC-negative and authorization cases
	# are individually visible in the Actions log.
	$(GO) test -race -count=1 -v \
		./internal/auth/... ./internal/domain/... \
		./internal/controlplane/authsvc/... ./internal/controlplane/httpapi/... \
		./cmd/fleetopsctl/... 2>&1 | tee $(DIST_DIR)/auth/test.log
	for test in TestSetupLifecycleAndSession TestPasswordRotationPreservesSessionMFA \
		TestOIDCLoginDoesNotRefreshMFA TestSessionMFATimeJSON \
		TestPasswordRotationRejectsInvalidSession TestConcurrentPasswordRotationCommitsOnce \
		TestOIDCChallengeRevocation TestOIDCEnrollmentChallengeRevocation \
		TestOIDCLinkLoginAndNegatives TestOIDCNeverLinksByEmailAndProvisionsOnlyFromAllowlist; do \
		grep -Fq -- "--- PASS: $$test (" $(DIST_DIR)/auth/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
	done

## --- MCP Tasks, MRTR and task subscriptions (Issue #36) ---------------------
#
# The evidence is protocol and engine behaviour, not a compile check: the Tasks extension maps
# every durable state, cancellation reaches the Task Engine and its audit chain, MRTR asks for
# one non-sensitive input and resumes, progress survives polling, the listen source delivers
# post-commit task changes, and the 2025 compatibility adapter refuses the 2026-only methods.

MCPTASKS_DIR ?= $(DIST_DIR)/mcptasks
MCPTASKS_PACKAGES := ./internal/mcp/... ./internal/controlplane/tasks/... ./internal/controlplane/mcpapi/... ./internal/controlplane/mcpcompat/... ./internal/controlplane/mcphttp/...

.PHONY: mcptasks-test
mcptasks-test: ## Run the MCP Tasks, MRTR, progress and subscription tests
	mkdir -p $(MCPTASKS_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(MCPTASKS_DIR)/coverage.out \
		$(MCPTASKS_PACKAGES) 2>&1 | tee $(MCPTASKS_DIR)/test.log

.PHONY: mcptasks-coverage
mcptasks-coverage: ## Report MCP Tasks coverage from the last run
	@if [ -s $(MCPTASKS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(MCPTASKS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make mcptasks-test first"; exit 1; \
	fi

.PHONY: mcptasks-verify
mcptasks-verify: mcptasks-test mcptasks-coverage ## Run the MCP Tasks gate and assert named evidence
	@count=0; for test in \
		TestTasksGetMapsEveryEngineState \
		TestTasksGetMapsEveryEngineStateOverTheWire \
		TestUnknownTaskIsNotReportedAsFailed \
		TestAwaitingApprovalIsNotMRTR \
		TestMRTRApprovalBoundary \
		TestMRTRInputRequestCannotNameASecret \
		TestMRTRStateIsSignedAndBound \
		TestTasksExtensionRequiresClientCapability \
		TestTasksExtensionIsAdvertised \
		TestTasksGetRefusesCallerWithoutTaskPermission \
		TestTasksGetRecordsAServiceScopeDenial \
		TestTasksGetRequiresNameHeaderAgreement \
		TestTasksCancelReachesTheTaskService \
		TestTasksCancelIsIdempotentForTerminalTask \
		TestTasksUpdateOnlyAcknowledges \
		TestFallbackTaskToolsUseTheSameEngine \
		TestTaskMethodsSpendTheRightRateClass \
		TestEncodedCancelToolSpendsWriteQuota \
		TestCompatibilityCancelToolSpendsWriteQuota \
		TestTaskViewCarriesProgress \
		TestMRTRReturnsInputRequiredThenCompletes \
		TestMRTRRequiresElicitationCapability \
		TestMRTRDeclineDoesNotExecute \
		TestMRTRRejectsTamperedState \
		TestMRTRRejectsAnotherActor \
		TestMRTRRejectsExpiredState \
		TestMRTRStateIsBoundToTheOriginalArguments \
		TestSubscriptionsListenAcceptsTaskSubscription \
		TestSubscriptionsListenRejectsUnreadableTask \
		TestSubscriptionsListenRequiresTheTasksCapability \
		TestListenTaskEventFilter \
		TestTaskEventBrokerDeliversLifecycleAndProgress \
		TestTaskEventBrokerPublishesCancellation \
		TestTaskEventBrokerDoesNotBlockTheEngine \
		TestTaskEventBrokerDropsWhenTheSubscriberIsSlow \
		TestTaskEventBrokerClosesWithTheStream \
		TestTaskListenSourceDeliversThePollableView \
		TestTaskListenSourceDropsUnsubscribedAndInvisible \
		TestTaskListenSourceCoalescesTheLatestState \
		TestTaskListenSourceUsesTheRefreshedActor \
		TestTaskListenSourceClosesWithTheStream \
		TestRevalidateListenActorUsesCurrentPermissions \
		TestTaskMethodsRecordAuthzDenied \
		TestTasksCancelReachesTheTaskEngineAndAudits \
		TestTasksGetReadsThePersistedProgress \
		TestTasksUnknownOutcomeSurvivesPolling \
		TestTasksMethodsAreRefusedOnThe2025Profile; do \
		grep -q -- "--- PASS: $$test" $(MCPTASKS_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "mcptasks: $$count named acceptance tests ran and passed"

## --- MCP tools, resources, prompts and completion (Issue #35) ----------------
#
# The evidence is surface behaviour: every advertised tool schema is enforced, an unauthorized
# entry point is refused and audited without touching the data layer, every resource template
# resolves through the scope chain, the cache/prefer-live/require-live modes and concurrent
# coalescing are bounded, prompts are deterministic and escaped, completion is scope-filtered
# and bounded, the new read/write methods spend the right quota class, and the 2025 adapter
# translates the same methods.

MCPSURFACE_DIR ?= $(DIST_DIR)/mcpsurface
MCPSURFACE_PACKAGES := ./internal/mcp/... ./internal/controlplane/mcpcompat/... ./internal/controlplane/mcpapi/... ./internal/controlplane/mcphttp/...

.PHONY: mcpsurface-test
mcpsurface-test: ## Run the MCP tools, resources, prompts and completion tests
	mkdir -p $(MCPSURFACE_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(MCPSURFACE_DIR)/coverage.out \
		$(MCPSURFACE_PACKAGES) 2>&1 | tee $(MCPSURFACE_DIR)/test.log

.PHONY: mcpsurface-coverage
mcpsurface-coverage: ## Report MCP surface coverage from the last run
	@if [ -s $(MCPSURFACE_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(MCPSURFACE_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make mcpsurface-test first"; exit 1; \
	fi

.PHONY: mcpsurface-verify
mcpsurface-verify: mcpsurface-test mcpsurface-coverage ## Run the MCP surface gate and assert named evidence
	@count=0; for test in \
		TestToolSchemasEnforceMissingExtraAndType \
		TestTaskListCursorRecovery \
		TestUnauthorizedSurfaceRecordsAuthzDenied \
		TestResourcesResolveAuthorizedTemplates \
		TestFreshnessCacheModesAndRequestCoalescing \
		TestPromptsAreDeterministicAndDoNotLeakContext \
		TestCompletionIsBoundedAndScopeFiltered \
		TestRateClassesCoverTheWholeSurface \
		TestEveryPublishedToolDeclaresItsRateClass \
		TestGrantsFingerprintChangesWithPermissions \
		TestUnitAndContainerResourcesUseStableIdentity \
		TestResourceCacheInvalidatedByWrite \
		TestCompatibilityServesPromptsAndCompletion \
		TestCompatibilityRefusesDeprecatedPromptCapabilities; do \
		grep -q -- "--- PASS: $$test" $(MCPSURFACE_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "mcpsurface: $$count named acceptance tests ran and passed"

## --- RBAC, resource scopes and Agent ceilings (Issue #31) --------------------
#
# The evidence is runtime authorization behaviour: the preset matrix, custom-role union and
# no-escalation, nested-group scope expansion, scoped pagination, the Agent ceiling, immediate
# permission reduction, deactivation revocation, MCP re-checking and denial audit. Every test uses
# temporary SQLite directories or in-process actors, so the gate needs no service or privilege.

RBAC_DIR ?= $(DIST_DIR)/rbac
RBAC_PACKAGES := ./internal/domain/... ./internal/app/... ./internal/controlplane/authsvc/... ./internal/controlplane/agents/... ./internal/controlplane/nodes/... ./internal/controlplane/policy/... ./internal/controlplane/telemetry/... ./internal/controlplane/notify/... ./internal/controlplane/httpapi/... ./internal/mcp/... ./internal/harness/fixtures/... ./internal/persistence/sqlitestore/...
RBAC_TEST_PATTERN := TestPermissionCatalogueMatchesDocumentedMatrix|TestRoleReductionPrunesAgentWrites|TestAgentGroupScopeExpandsDescendantGroups|TestGrantOwnerDisabledBeforeWrite|TestGrantRevisionUpgradeFrom0041|TestUserScopeGrantReplayAndAccountRecovery|TestGrantRevisionRaceAndAuthorizedReplay|TestAgentGrantRaceRechecksCurrentAuthority|TestHostWriteRequirements|TestHostWritePermissionCeiling|TestAgentHostWriteSnapshotIsolation|TestPresetRoleMatrix|TestCustomRoleNoEscalation|TestAgentPermissionCeiling|TestScopeProjectsNestedGroups|TestViewerCannotExportEvidence|TestRBACCustomRolePersistence|TestRBACAgentGrantsAndOwnerRevocation|TestCustomRolePersistenceAndEffectivePermissions|TestPermissionReductionAppliesImmediately|TestUserDisableRevokesAgentsAndScopes|TestDenialAuditIsRecorded|TestMCPPermissionAuthorizerEnforcesMatrix|TestListNodesFiltersByScopeBeforePagination|TestNodeMembershipAuthorization|TestNodeMembershipArchiveAndRetry|TestNodeMembershipConcurrentEdits|TestNodeGroupScopedPagination|TestNodeGroupLifecycle|TestNodeGroupAuditRollback|TestNodeGroupSessionScopeRefresh|TestAgentSnapshotDoesNotBroadenOnOwnerIncrease|TestAuthorizationMatrixDecisions|TestUnresolvedAgentCapabilityFailsClosed|TestAgentRouteDenialWritesAuditEvent|TestGrantManagementRoutes|TestGrantRouteRevokesAcrossPages

.PHONY: rbac-test
rbac-test: ## Run RBAC, scope, Agent-ceiling and denial-audit tests
	mkdir -p $(RBAC_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic 		-coverprofile=$(RBAC_DIR)/coverage.out 		-coverpkg=./internal/domain/...,./internal/controlplane/authsvc/...,./internal/controlplane/agents/...,./internal/controlplane/nodes/...,./internal/mcp/... 		-run '$(RBAC_TEST_PATTERN)' $(RBAC_PACKAGES) 2>&1 | tee $(RBAC_DIR)/test.log

.PHONY: rbac-coverage
rbac-coverage: ## Report RBAC package coverage from the last run
	@if [ -s $(RBAC_DIR)/coverage.out ]; then 		$(GO) tool cover -func=$(RBAC_DIR)/coverage.out | tail -n 1; 	else 		echo "no coverage profile; run make rbac-test first"; exit 1; 	fi

.PHONY: rbac-verify
rbac-verify: rbac-test rbac-coverage ## Run the RBAC gate and assert named evidence
	@count=0; for test in TestPermissionCatalogueMatchesDocumentedMatrix TestRoleReductionPrunesAgentWrites TestAgentGroupScopeExpandsDescendantGroups TestGrantOwnerDisabledBeforeWrite TestGrantRevisionUpgradeFrom0041 TestUserScopeGrantReplayAndAccountRecovery TestGrantRevisionRaceAndAuthorizedReplay TestAgentGrantRaceRechecksCurrentAuthority TestHostWriteRequirements TestHostWritePermissionCeiling TestAgentHostWriteSnapshotIsolation TestPresetRoleMatrix TestCustomRoleNoEscalation TestAgentPermissionCeiling TestScopeProjectsNestedGroups TestViewerCannotExportEvidence TestRBACCustomRolePersistence TestRBACAgentGrantsAndOwnerRevocation TestCustomRolePersistenceAndEffectivePermissions TestPermissionReductionAppliesImmediately TestUserDisableRevokesAgentsAndScopes TestDenialAuditIsRecorded TestMCPPermissionAuthorizerEnforcesMatrix TestListNodesFiltersByScopeBeforePagination TestNodeMembershipAuthorization TestNodeMembershipArchiveAndRetry TestNodeMembershipConcurrentEdits TestNodeGroupScopedPagination TestNodeGroupLifecycle TestNodeGroupAuditRollback TestNodeGroupSessionScopeRefresh TestAgentSnapshotDoesNotBroadenOnOwnerIncrease TestAuthorizationMatrixDecisions TestUnresolvedAgentCapabilityFailsClosed TestAgentRouteDenialWritesAuditEvent TestGrantManagementRoutes TestGrantRouteRevokesAcrossPages; do 		grep -q -- "--- PASS: $$test" $(RBAC_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; 		count=$$((count + 1)); 	done; 	echo "rbac: $$count named acceptance tests ran and passed"

.PHONY: go-build
go-build: ## Build the host binaries into $(GOBIN_DIR)
	mkdir -p $(GOBIN_DIR)
	for b in $(GO_BINARIES); do
		$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $(GOBIN_DIR)/$$b ./cmd/$$b
	done

.PHONY: cross-build
cross-build: ## Cross-build every Go binary for linux/amd64 and linux/arm64 into $(DIST_DIR)
	for arch in $(TARGET_ARCHES); do
		for b in $(GO_BINARIES); do
			out=$(DIST_DIR)/$(TARGET_OS)-$$arch/$$b
			mkdir -p "$$(dirname $$out)"
			echo "building $$out"
			CGO_ENABLED=0 GOOS=$(TARGET_OS) GOARCH=$$arch \
				$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $$out ./cmd/$$b
		done
	done

## --- MCP Agent credentials and rate limits (Issue #37) ----------------------
#
# The evidence is runtime behaviour: static-token and OAuth lifecycle, hash-only storage,
# rotation overlap, immediate revocation, permission reduction, expiry reminders, the
# bounded global/per-principal limiter, the client-side refresh/backoff path and the MCP
# transport's bearer branch. Every test uses temporary SQLite directories or httptest, so
# the gate needs no service, container, real issuer or production credential.

CREDENTIALS_DIR ?= $(DIST_DIR)/credentials
CREDENTIALS_PACKAGES := ./internal/controlplane/credentials/... ./internal/controlplane/ratelimit/... ./internal/credclient/... ./internal/credential/... ./internal/controlplane/mcpcompat/... ./internal/controlplane/mcphttp/... ./internal/controlplane/httpapi/...
CREDENTIALS_TESTS := TestStaticTokenLifecycleAndHashOnlyStorage TestOAuthClientCredentialsIssuesShortLivedOpaqueTokens TestOAuthSecretRotationKeepsBoundedDualSecretOverlap TestClientSecretRotationKeepsIssuedAccessTokens TestOAuthClientCredentialIsIssuerBound TestAutomaticOAuthSecretRotationUsesOverlap TestOAuthClientCanRotateItsOwnSecret TestRevocationAndPermissionReductionApplyOnTheNextRequest TestPermissionIncreaseDoesNotWidenAnAgentCredential TestStaticTokenExpiryAndReminder TestCredentialOperationsRequireManagementPermissionAndScope TestBearerFailureAndAuditDoNotContainThePresentedValue TestPermanentCredentialNeverExpires TestCustomExpiryIsHonored TestCredentialAuditDetailIsStructured TestConcurrentRevocationAndAuthentication TestConcurrentCreationDoesNotExceedThePerAgentBound TestReadAndWriteBudgetsAreSeparate TestBurstThenRetryAfter TestPerPrincipalIsolation TestOwnerBypassesOrdinaryQuotaButNotSystemOverload TestGlobalQuotaAppliesAcrossPrincipals TestBucketMapIsBounded TestUnknownRateClassIsRejected TestConcurrentBurstIsExact TestClientCredentialsObtainsAndRefreshesAutomatically TestClientCredentialsRetriesRetryableFailureAndHonoursRetryAfter TestClientCredentialsDoesNotRetryInvalidClient TestClientCredentialsKeepsTheSecretOutOfTheURL TestClientCredentialsRequiresHTTPSByDefault TestClientCredentialsRotatesSecretAutomatically TestStaticToken TestTokenEndpointErrorBodyIsNotEchoed TestFileStoreProtectsSecrets TestFileStoreRejectsTraversalAndSymlinks TestEnvStoreIsReadOnly TestMemoryStore TestBearerAuthenticationResolvesTheAgentPrincipal TestListenRefreshFailures TestListenBearerRevalidation TestListenBearerClosure TestBearerAuthenticationFailureIsRejectedWithoutEcho TestNonBearerAuthorizationIsRejected TestCompatibilityInitializeIsRateLimited TestCompatibilityTranslatedRequestDoesNotDoubleChargeTheQuota TestCompatibilityTransportRateLimitIsEnforced TestConcurrentListenStreamsRespectTheLimit TestOAuthRotateHandlerReturnsTheNewSecretOnce TestMixedCredentialsAreRejected TestHumanRESTRejectsBearerAndMixedCredentials TestAgentRouteRejectsMixedCredentials

.PHONY: credentials-test
credentials-test: ## Run credential, limiter, client and bearer-transport tests
	mkdir -p $(CREDENTIALS_DIR)
	$(GO) test -race -count=1 -v -covermode=atomic \
		-coverprofile=$(CREDENTIALS_DIR)/coverage.out \
		-coverpkg=./internal/controlplane/credentials/...,./internal/controlplane/ratelimit/...,./internal/credclient/...,./internal/credential/...,./internal/controlplane/mcpcompat/...,./internal/controlplane/mcphttp/... \
		$(CREDENTIALS_PACKAGES) 2>&1 | tee $(CREDENTIALS_DIR)/test.log

.PHONY: credentials-coverage
credentials-coverage: ## Report credential package coverage from the last run
	@if [ -s $(CREDENTIALS_DIR)/coverage.out ]; then \
		$(GO) tool cover -func=$(CREDENTIALS_DIR)/coverage.out | tail -n 1; \
	else \
		echo "no coverage profile; run make credentials-test first"; exit 1; \
	fi

.PHONY: credentials-verify
credentials-verify: credentials-test credentials-coverage ## Run the credential gate and assert named evidence
	@count=0; for test in $(CREDENTIALS_TESTS); do \
		grep -q -- "--- PASS: $$test" $(CREDENTIALS_DIR)/test.log || { echo "missing acceptance test: $$test"; exit 1; }; \
		count=$$((count + 1)); \
	done; \
	echo "credentials: $$count named acceptance tests ran and passed"

## --- Web -------------------------------------------------------------------

.PHONY: web-install
web-install: ## Install Web dependencies exactly as locked
	cd $(WEB_DIR) && $(NPM) ci --no-audit --no-fund

.PHONY: web-verify
web-verify: web-lint web-format-check web-typecheck web-test web-build ## Run every Web gate

.PHONY: web-lint
web-lint: ## Run ESLint over the Web workspace
	cd $(WEB_DIR) && $(NPM) run lint

.PHONY: web-format-check
web-format-check: ## Fail if any Web file is not Prettier-clean
	cd $(WEB_DIR) && $(NPM) run format:check

.PHONY: web-typecheck
web-typecheck: ## Type-check the Web workspace without emitting
	cd $(WEB_DIR) && $(NPM) run typecheck

.PHONY: web-test
web-test: ## Run Web unit tests with coverage
	cd $(WEB_DIR) && $(NPM) run test:coverage

.PHONY: web-test-e2e
web-test-e2e: ## Run the mocked-API end-to-end Web flows
	cd $(WEB_DIR) && $(NPM) run test:e2e

.PHONY: web-test-real-cp
web-test-real-cp: ## Run the jsdom setup/login/node flow against a real Control Plane
	cd $(WEB_DIR) && FLEETOPS_WEB_ACCEPTANCE=1 FLEETOPS_WEB_BINARIES=$(CURDIR)/bin $(NPM) run test:real-cp

.PHONY: web-build
web-build: ## Produce the Web production build into web/dist
	cd $(WEB_DIR) && $(NPM) run build

## --- i18n (Issue #57) ------------------------------------------------------
#
# The catalog validator runs on plain `node`: no build step and no dependencies, so it can gate
# a pull request before (and independently of) the Web bundle. It checks locale metadata, key and
# placeholder parity, plural categories, unused keys (with explicit exemptions), dynamically
# built keys and user-visible strings written inline instead of in a catalog.

.PHONY: i18n-validate
i18n-validate: ## Validate every locale catalog and its usage in the Web sources
	node tools/i18n/validate.mjs

.PHONY: i18n-test
i18n-test: ## Run the Web i18n unit and component tests
	cd $(WEB_DIR) && $(NPM) run test:i18n

## --- contracts (Issue #3) --------------------------------------------------
#
# The OpenAPI document is the single source for enums, state machines, error codes and
# DTOs. Generated Go/TypeScript/JSON artefacts are committed, so drift is a diff, not a
# convention. `contracts-verify` fails when a committed artefact is stale.

CONTRACT_SOURCE := api/openapi/fleetops.v1.yaml
CONTRACT_BUNDLE := contracts/generated/fleetops.v1.bundle.json
REDOCLY_CLI_VERSION ?= 2.91.0
REDOCLY ?= npx --yes @redocly/cli@$(REDOCLY_CLI_VERSION)
TSCHECK_DIR ?= $(DIST_DIR)/contracts-tscheck

.PHONY: contracts-bundle
contracts-bundle: ## Resolve every external $ref into the committed bundle
	node tools/contract-gen/bundle.mjs

.PHONY: contracts-lint
contracts-lint: ## Lint the OpenAPI 3.1 document
	$(REDOCLY) lint $(CONTRACT_SOURCE)

.PHONY: contracts-generate
contracts-generate: ## Regenerate Go/TypeScript/JSON contract outputs
	node tools/contract-gen/contract-gen.mjs --write

.PHONY: contracts-verify
contracts-verify: ## Fail if a committed generated contract artefact is stale
	node tools/contract-gen/contract-gen.mjs --check

.PHONY: contracts-test
contracts-test: contracts-test-go contracts-test-ts ## Run every contract test

.PHONY: contracts-test-go
contracts-test-go: ## Run domain and contract tests (race detector)
	$(GO) test -race ./internal/domain/...
	route_log="$$(mktemp)"
	trap 'rm -f "$$route_log"' EXIT
	$(GO) test -race -count=1 -v -run '^TestRouteContract' ./internal/controlplane/httpapi | tee "$$route_log"
	for name in TestRouteContractInventory TestRouteContractDetectsDrift TestRouteContractDiscovery TestRouteContractNodeObservations TestRouteContractClientOperations TestRouteContractIdentityMatrix; do
		grep -Fq -- "--- PASS: $$name (" "$$route_log" || { echo "Missing pass: $$name"; exit 1; }
	done

# Vitest, not `node --test`: the contract tests are TypeScript files under web/src/api,
# so a stale `*.test.mjs` glob matched nothing and exited 0, reporting a pass for zero
# tests. Vitest exits non-zero when it finds no test file, so the gate cannot pass empty.
.PHONY: contracts-test-ts
contracts-test-ts: ## Run the TypeScript contract tests
	cd $(WEB_DIR) && $(NPM) run test:contracts

.PHONY: contracts-typecheck-ts
contracts-typecheck-ts: ## Type-check the generated client types in isolation
	rm -rf $(TSCHECK_DIR)
	mkdir -p $(TSCHECK_DIR)
	cp web/src/api/schema.gen.ts web/src/api/locale.ts $(TSCHECK_DIR)/
	printf '%s\n' '{"compilerOptions":{"strict":true,"noEmit":true,"target":"ES2023","module":"ESNext","moduleResolution":"bundler","skipLibCheck":false},"include":["*.ts"]}' > $(TSCHECK_DIR)/tsconfig.json
	npx --yes -p typescript@6.0.3 tsc --noEmit -p $(TSCHECK_DIR)

.PHONY: contracts-neat
contracts-neat: contracts-bundle contracts-lint contracts-generate contracts-verify contracts-test contracts-typecheck-ts ## Bundle, lint, regenerate and test everything

## --- integration harness ---------------------------------------------------

# Harness artifacts are never committed: the default is under dist/ (gitignored),
# and GitHub Actions overrides it with the runner's temporary directory so the
# checkout stays untouched. `make clean` removes the default location.
HARNESS_ARTIFACTS ?= $(DIST_DIR)/harness
HARNESS_TIMEOUT ?= 20m
# The unit packages, explicitly excluding the suite: running the topology in both
# targets would double the cost of the gate for no extra coverage.
HARNESS_UNIT_PACKAGES := \
	./internal/harness/fault/... \
	./internal/harness/fixtures/... \
	./internal/harness/mcpclient/... \
	./internal/harness/mock/... \
	./internal/harness/process/... \
	./internal/harness/redact/... \
	./internal/harness/report/... \
	./internal/harness/store/... \
	./internal/harness/topology/...

.PHONY: integration
integration: go-build ## Run the integration harness suite into $(HARNESS_ARTIFACTS)
	# An already-exported FLEETOPS_HARNESS_ARTIFACTS wins, so CI can point the run
	# at the runner's temp directory and upload exactly what the suite wrote.
	artifacts="$${FLEETOPS_HARNESS_ARTIFACTS:-$(HARNESS_ARTIFACTS)}"; \
	mkdir -p "$$artifacts"; \
	FLEETOPS_HARNESS_ARTIFACTS="$$artifacts" \
	FLEETOPS_HARNESS_BINARIES=$(GOBIN_DIR) \
		$(GO) test -count=1 -timeout $(HARNESS_TIMEOUT) -v ./internal/harness/integration/... \
		| tee "$$artifacts/harness-gotest.log"
	grep -q -- "--- PASS: TestTaskReadScopeBeforePagination " "$${FLEETOPS_HARNESS_ARTIFACTS:-$(HARNESS_ARTIFACTS)}/harness-gotest.log"
	grep -q -- "--- PASS: TestDisableUserStopsTasks " "$${FLEETOPS_HARNESS_ARTIFACTS:-$(HARNESS_ARTIFACTS)}/harness-gotest.log"

.PHONY: harness-verify
harness-verify: ## Run the harness unit tests (the suite runs under `integration`)
	$(GO) test -race -count=1 $(HARNESS_UNIT_PACKAGES)

## --- security --------------------------------------------------------------

.PHONY: secret-scan
secret-scan: ## Scan the working tree for committed secrets (needs gitleaks)
	gitleaks dir . --config .gitleaks.toml --redact --no-banner --exit-code 1

.PHONY: go-vulncheck
go-vulncheck: ## Run govulncheck against the Go module (needs govulncheck)
	govulncheck $(GO_PACKAGES)

.PHONY: web-audit
web-audit: ## Audit Web dependencies at high severity and above
	cd $(WEB_DIR) && $(NPM) audit --audit-level=high

.PHONY: audit
audit: go-vulncheck web-audit secret-scan ## Run every security gate

## --- release (Issue #29) ----------------------------------------------------
#
# The release workflow uses these targets so a local invocation and the published gate run the
# same commands. `release-verify` expects the linux/amd64 binaries from `make cross-build` and the
# built Web bundle; it never opens a real data directory.

RELEASE_ARCH ?= amd64
RELEASE_OUT_DIR ?= $(DIST_DIR)/release
RELEASE_BIN_DIR ?= $(DIST_DIR)/linux-$(RELEASE_ARCH)
RELEASE_WEB_DIR ?= $(WEB_DIR)/dist
RELEASE_OLDDB_VERSION ?= 34
RELEASE_CI_RUN_URL ?=
RELEASE_SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)

.PHONY: release-required-checks
release-required-checks: ## Print the required-check names derived from ci-required.needs
	python3 tools/release/required_checks.py .github/workflows/ci.yml

.PHONY: release-package
release-package: ## Package one architecture's binaries and Web bundle into $(RELEASE_OUT_DIR)
	RELEASE_VERSION='$(VERSION)' RELEASE_COMMIT='$(COMMIT)' RELEASE_ARCH='$(RELEASE_ARCH)' \
	RELEASE_BIN_DIR='$(RELEASE_BIN_DIR)' RELEASE_WEB_DIR='$(RELEASE_WEB_DIR)' \
	RELEASE_OUT_DIR='$(RELEASE_OUT_DIR)' RELEASE_SOURCE_DATE_EPOCH='$(RELEASE_SOURCE_DATE_EPOCH)' \
	./tools/release/package.sh

.PHONY: release-verify
release-verify: ## Validate empty install, migration, backup/restore and shutdown on built artifacts
	RELEASE_BIN_DIR='$(DIST_DIR)/linux-amd64' RELEASE_WEB_DIR='$(RELEASE_WEB_DIR)' \
	RELEASE_REPO_ROOT='$(CURDIR)' RELEASE_VERSION='$(VERSION)' \
	RELEASE_OLDDB_VERSION='$(RELEASE_OLDDB_VERSION)' \
	RELEASE_REPORT_PATH='$(RELEASE_OUT_DIR)/validation/validation-report.json' \
	./tools/release/verify-release.sh

.PHONY: release-assemble
release-assemble: ## Write manifest.json, RELEASE-NOTES.md and SHA256SUMS.txt from downloaded artifacts
	RELEASE_DIR='$(RELEASE_OUT_DIR)' RELEASE_VERSION='$(VERSION)' RELEASE_COMMIT='$(COMMIT)' \
	RELEASE_CI_RUN_URL='$(RELEASE_CI_RUN_URL)' RELEASE_SOURCE_DATE_EPOCH='$(RELEASE_SOURCE_DATE_EPOCH)' \
	python3 tools/release/assemble.py

## --- housekeeping ----------------------------------------------------------

.PHONY: clean
clean: ## Remove output produced by these targets
	rm -rf $(GOBIN_DIR) $(DIST_DIR) $(WEB_DIR)/dist $(WEB_DIR)/coverage
