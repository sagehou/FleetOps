// Package messages holds the CLI's own human-readable strings.
//
// This is a temporary home. Issue #57 owns localization (`internal/i18n`): the CLI already uses
// its resolver and its JSON writer, but #57's catalog currently carries only the version report,
// so the CLI's own strings live here until that catalog grows to cover them.
//
// The identifiers are #57 `i18n.MessageID` values, dotted and stable, so absorbing them into
// #57's catalog is a move, not a rename: the constants and the translations move unchanged.
//
// TODO(#57): delete this package once `internal/i18n` publishes CLI messages; call sites already
// render through `Catalog.T`/`Tf`, so only the constructor in `command.resolveSession` changes.
package messages

import "github.com/sagehou/FleetOps/internal/i18n"

// Message identifiers for every string the CLI prints.
//
// Keys are grouped by feature domain and are stable once published; a key is never reused for
// different text. Machine values (error codes, enum values, IDs, timestamps) are never messages:
// they are substituted into a template and are not translated.
const (
	// Root and help.
	MsgAppShort        i18n.MessageID = "cli.app.short"
	MsgAppDescription  i18n.MessageID = "cli.app.description"
	MsgHelpUsage       i18n.MessageID = "cli.help.usage"
	MsgHelpCommands    i18n.MessageID = "cli.help.commands"
	MsgHelpGlobalFlags i18n.MessageID = "cli.help.globalFlags"
	MsgHelpExamples    i18n.MessageID = "cli.help.examples"
	MsgHelpEnvironment i18n.MessageID = "cli.help.environment"

	// Shared table and value words.
	MsgLabelID        i18n.MessageID = "cli.label.id"
	MsgLabelName      i18n.MessageID = "cli.label.name"
	MsgLabelHostname  i18n.MessageID = "cli.label.hostname"
	MsgLabelStatus    i18n.MessageID = "cli.label.status"
	MsgLabelPlatform  i18n.MessageID = "cli.label.platform"
	MsgLabelTags      i18n.MessageID = "cli.label.tags"
	MsgLabelHeartbeat i18n.MessageID = "cli.label.heartbeat"
	MsgLabelAgent     i18n.MessageID = "cli.label.agent"
	MsgLabelCreated   i18n.MessageID = "cli.label.created"
	MsgLabelUpdated   i18n.MessageID = "cli.label.updated"
	MsgLabelGroup     i18n.MessageID = "cli.label.group"
	MsgLabelPolicy    i18n.MessageID = "cli.label.policy"
	MsgLabelRevision  i18n.MessageID = "cli.label.revision"
	MsgLabelPage      i18n.MessageID = "cli.label.page"

	MsgValueNone      i18n.MessageID = "cli.value.none"
	MsgValueYes       i18n.MessageID = "cli.value.yes"
	MsgValueNo        i18n.MessageID = "cli.value.no"
	MsgValueMorePages i18n.MessageID = "cli.value.morePages"
	MsgValueLastPage  i18n.MessageID = "cli.value.lastPage"

	// Node lifecycle status words. The machine value is always the node status enum from the
	// contract; these keys only render it.
	MsgStatusPending     i18n.MessageID = "cli.node.status.pending"
	MsgStatusActive      i18n.MessageID = "cli.node.status.active"
	MsgStatusDegraded    i18n.MessageID = "cli.node.status.degraded"
	MsgStatusUnreachable i18n.MessageID = "cli.node.status.unreachable"
	MsgStatusDisabled    i18n.MessageID = "cli.node.status.disabled"
	MsgStatusRetired     i18n.MessageID = "cli.node.status.retired"

	// Health.
	MsgHealthState       i18n.MessageID = "cli.health.state"
	MsgHealthCheckedAt   i18n.MessageID = "cli.health.checkedAt"
	MsgHealthVersion     i18n.MessageID = "cli.health.version"
	MsgHealthAPIVersion  i18n.MessageID = "cli.health.apiVersion"
	MsgHealthComponents  i18n.MessageID = "cli.health.components"
	MsgHealthErrorCode   i18n.MessageID = "cli.health.errorCode"
	MsgHealthStateOK     i18n.MessageID = "cli.health.state.ok"
	MsgHealthStateDegrad i18n.MessageID = "cli.health.state.degraded"
	MsgHealthStateUnavai i18n.MessageID = "cli.health.state.unavailable"

	// Node list and detail.
	MsgNodesEmpty i18n.MessageID = "cli.nodes.empty"
	MsgNodesCount i18n.MessageID = "cli.nodes.count"

	// Task reconciliation history and manual decisions.
	MsgReconciliationsTitle i18n.MessageID = "cli.reconciliations.title"
	MsgReconciliationsEmpty i18n.MessageID = "cli.reconciliations.empty"
	MsgReconciliationsCount i18n.MessageID = "cli.reconciliations.count"
	MsgLabelTaskID          i18n.MessageID = "cli.label.taskId"
	MsgLabelType            i18n.MessageID = "cli.label.type"
	MsgLabelRisk            i18n.MessageID = "cli.label.risk"
	MsgLabelSequence        i18n.MessageID = "cli.label.sequence"
	MsgLabelKind            i18n.MessageID = "cli.label.kind"
	MsgLabelDecision        i18n.MessageID = "cli.label.decision"
	MsgLabelFrom            i18n.MessageID = "cli.label.from"
	MsgLabelTo              i18n.MessageID = "cli.label.to"
	MsgLabelAttempt         i18n.MessageID = "cli.label.attempt"
	MsgLabelEvidence        i18n.MessageID = "cli.label.evidence"
	MsgLabelReason          i18n.MessageID = "cli.label.reason"
	MsgLabelActor           i18n.MessageID = "cli.label.actor"
	MsgLabelRole            i18n.MessageID = "cli.label.role"
	MsgLabelStepUpMethod    i18n.MessageID = "cli.label.stepUpMethod"
	MsgLabelStepUpAt        i18n.MessageID = "cli.label.stepUpAt"
	MsgLabelCorrection      i18n.MessageID = "cli.label.correction"
	MsgLabelSupersedes      i18n.MessageID = "cli.label.supersedes"

	// Collection policy.
	MsgPolicyResolvedFrom i18n.MessageID = "cli.policy.resolvedFrom"
	MsgPolicyCategories   i18n.MessageID = "cli.policy.categories"
	MsgPolicySampling     i18n.MessageID = "cli.policy.sampling"
	MsgPolicyUpload       i18n.MessageID = "cli.policy.upload"
	MsgPolicyTier         i18n.MessageID = "cli.policy.tier"
	MsgPolicySecondsBody  i18n.MessageID = "cli.policy.secondsBody"
	MsgPolicyCriticalImm  i18n.MessageID = "cli.policy.criticalImmediate"

	// Authentication and credential handling.
	MsgLoginStored               i18n.MessageID = "cli.login.stored"
	MsgLoginVerifiedAs           i18n.MessageID = "cli.login.verifiedAs"
	MsgLoginLoggedOut            i18n.MessageID = "cli.login.loggedOut"
	MsgLoginTokenRejected        i18n.MessageID = "cli.login.tokenRejected"
	MsgLoginNeedStdin            i18n.MessageID = "cli.login.needStdin"
	MsgLoginTokenEnv             i18n.MessageID = "cli.login.tokenEnv"
	MsgStatusTitle               i18n.MessageID = "cli.status.title"
	MsgStatusServer              i18n.MessageID = "cli.status.server"
	MsgStatusCredential          i18n.MessageID = "cli.status.credential"
	MsgStatusTokenSource         i18n.MessageID = "cli.status.tokenSource"
	MsgStatusAuthenticate        i18n.MessageID = "cli.status.authenticated"
	MsgStatusLoggedOut           i18n.MessageID = "cli.status.loggedOut"
	MsgStatusCredentialElsewhere i18n.MessageID = "cli.status.credentialElsewhere"

	// MCP client configuration (Issue #39).
	MsgMCPAlias        i18n.MessageID = "cli.mcp.alias"
	MsgMCPProfile      i18n.MessageID = "cli.mcp.profile"
	MsgMCPPath         i18n.MessageID = "cli.mcp.path"
	MsgMCPState        i18n.MessageID = "cli.mcp.state"
	MsgMCPVersion      i18n.MessageID = "cli.mcp.version"
	MsgMCPInstalled    i18n.MessageID = "cli.mcp.installed"
	MsgMCPUpdated      i18n.MessageID = "cli.mcp.updated"
	MsgMCPRemoved      i18n.MessageID = "cli.mcp.removed"
	MsgMCPRolledBack   i18n.MessageID = "cli.mcp.rolledBack"
	MsgMCPSecretStored i18n.MessageID = "cli.mcp.secretStored"
	MsgMCPBackup       i18n.MessageID = "cli.mcp.backup"
	MsgMCPEmpty        i18n.MessageID = "cli.mcp.empty"

	// Errors. Every message prints the stable machine code verbatim; these strings only add
	// a readable sentence around it.
	MsgErrorTitle           i18n.MessageID = "cli.error.title"
	MsgErrorCode            i18n.MessageID = "cli.error.code"
	MsgErrorDetail          i18n.MessageID = "cli.error.detail"
	MsgErrorRequestID       i18n.MessageID = "cli.error.requestId"
	MsgErrorRecovery        i18n.MessageID = "cli.error.recovery"
	MsgErrorInvalidParam    i18n.MessageID = "cli.error.invalidParam"
	MsgErrorRetryAfter      i18n.MessageID = "cli.error.retryAfter"
	MsgErrorUnauthenticated i18n.MessageID = "cli.error.unauthenticated"
	MsgErrorPermission      i18n.MessageID = "cli.error.permissionDenied"
	MsgErrorNotFound        i18n.MessageID = "cli.error.notFound"
	MsgErrorTransport       i18n.MessageID = "cli.error.transport"
	MsgErrorConfig          i18n.MessageID = "cli.error.config"
	MsgErrorMutationSession i18n.MessageID = "cli.error.mutationSession"
	MsgErrorMissingServer   i18n.MessageID = "cli.error.missingServer"
	MsgErrorUsage           i18n.MessageID = "cli.error.usage"
	MsgErrorUnknownCommand  i18n.MessageID = "cli.error.unknownCommand"
)
