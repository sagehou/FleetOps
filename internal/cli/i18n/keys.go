package i18n

// Message keys used by the CLI.
//
// Keys are stable identifiers grouped by feature domain, matching the Issue #57 naming rule.
// A key is never built from user input or concatenation, so catalog completeness stays a
// static property that CI can check.
const (
	// Root and help.
	KeyAppShort        Key = "cli.app.short"
	KeyAppDescription  Key = "cli.app.description"
	KeyHelpUsage       Key = "cli.help.usage"
	KeyHelpCommands    Key = "cli.help.commands"
	KeyHelpGlobalFlags Key = "cli.help.globalFlags"
	KeyHelpExamples    Key = "cli.help.examples"
	KeyHelpEnvironment Key = "cli.help.environment"

	// Shared table and value words.
	KeyLabelID        Key = "cli.label.id"
	KeyLabelName      Key = "cli.label.name"
	KeyLabelHostname  Key = "cli.label.hostname"
	KeyLabelStatus    Key = "cli.label.status"
	KeyLabelPlatform  Key = "cli.label.platform"
	KeyLabelTags      Key = "cli.label.tags"
	KeyLabelHeartbeat Key = "cli.label.heartbeat"
	KeyLabelAgent     Key = "cli.label.agent"
	KeyLabelCreated   Key = "cli.label.created"
	KeyLabelUpdated   Key = "cli.label.updated"
	KeyLabelGroup     Key = "cli.label.group"
	KeyLabelPolicy    Key = "cli.label.policy"
	KeyLabelRevision  Key = "cli.label.revision"
	KeyLabelPage      Key = "cli.label.page"

	KeyValueNone      Key = "cli.value.none"
	KeyValueYes       Key = "cli.value.yes"
	KeyValueNo        Key = "cli.value.no"
	KeyValueMorePages Key = "cli.value.morePages"
	KeyValueLastPage  Key = "cli.value.lastPage"

	// Node lifecycle status words. The machine value is always the node status enum from the
	// contract; these keys only render it.
	KeyStatusPending     Key = "cli.node.status.pending"
	KeyStatusActive      Key = "cli.node.status.active"
	KeyStatusDegraded    Key = "cli.node.status.degraded"
	KeyStatusUnreachable Key = "cli.node.status.unreachable"
	KeyStatusDisabled    Key = "cli.node.status.disabled"
	KeyStatusRetired     Key = "cli.node.status.retired"

	// Health.
	KeyHealthState       Key = "cli.health.state"
	KeyHealthCheckedAt   Key = "cli.health.checkedAt"
	KeyHealthVersion     Key = "cli.health.version"
	KeyHealthAPIVersion  Key = "cli.health.apiVersion"
	KeyHealthComponents  Key = "cli.health.components"
	KeyHealthErrorCode   Key = "cli.health.errorCode"
	KeyHealthStateOK     Key = "cli.health.state.ok"
	KeyHealthStateDegrad Key = "cli.health.state.degraded"
	KeyHealthStateUnavai Key = "cli.health.state.unavailable"

	// Node list and detail.
	KeyNodesEmpty Key = "cli.nodes.empty"
	KeyNodesCount Key = "cli.nodes.count"

	// Collection policy.
	KeyPolicyResolvedFrom Key = "cli.policy.resolvedFrom"
	KeyPolicyCategories   Key = "cli.policy.categories"
	KeyPolicySampling     Key = "cli.policy.sampling"
	KeyPolicyUpload       Key = "cli.policy.upload"
	KeyPolicyTier         Key = "cli.policy.tier"
	KeyPolicySecondsBody  Key = "cli.policy.secondsBody"
	KeyPolicyCriticalImm  Key = "cli.policy.criticalImmediate"

	// Authentication and credential handling.
	KeyLoginStored               Key = "cli.login.stored"
	KeyLoginVerifiedAs           Key = "cli.login.verifiedAs"
	KeyLoginLoggedOut            Key = "cli.login.loggedOut"
	KeyLoginTokenRejected        Key = "cli.login.tokenRejected"
	KeyLoginNeedStdin            Key = "cli.login.needStdin"
	KeyLoginTokenEnv             Key = "cli.login.tokenEnv"
	KeyStatusTitle               Key = "cli.status.title"
	KeyStatusServer              Key = "cli.status.server"
	KeyStatusCredential          Key = "cli.status.credential"
	KeyStatusTokenSource         Key = "cli.status.tokenSource"
	KeyStatusAuthenticate        Key = "cli.status.authenticated"
	KeyStatusLoggedOut           Key = "cli.status.loggedOut"
	KeyStatusCredentialElsewhere Key = "cli.status.credentialElsewhere"

	// Errors. Every message prints the stable machine code verbatim; these strings only add
	// a readable sentence around it.
	KeyErrorTitle           Key = "cli.error.title"
	KeyErrorCode            Key = "cli.error.code"
	KeyErrorDetail          Key = "cli.error.detail"
	KeyErrorRequestID       Key = "cli.error.requestId"
	KeyErrorRecovery        Key = "cli.error.recovery"
	KeyErrorInvalidParam    Key = "cli.error.invalidParam"
	KeyErrorRetryAfter      Key = "cli.error.retryAfter"
	KeyErrorUnauthenticated Key = "cli.error.unauthenticated"
	KeyErrorPermission      Key = "cli.error.permissionDenied"
	KeyErrorNotFound        Key = "cli.error.notFound"
	KeyErrorTransport       Key = "cli.error.transport"
	KeyErrorConfig          Key = "cli.error.config"
	KeyErrorMissingServer   Key = "cli.error.missingServer"
	KeyErrorUsage           Key = "cli.error.usage"
	KeyErrorUnknownCommand  Key = "cli.error.unknownCommand"
)
