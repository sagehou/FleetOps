package messages

import "github.com/sagehou/FleetOps/internal/i18n"

// catalog holds every CLI string in every supported locale.
//
// Rules (the same ones Issue #57 applies to the shared catalog):
//   - every key exists in every locale with an identical `{placeholder}` set;
//   - keys are grouped by feature domain and are stable once published;
//   - no entry contains a machine value: error codes, enum values, IDs and timestamps are
//     inserted as arguments and are never translated.
//
// The test suite asserts full coverage in both directions, so a new key cannot ship in only one
// language, and it asserts placeholder parity so a translation cannot silently drop an argument.
var catalog = map[i18n.MessageID]map[string]string{
	// Root and help.
	MsgAppShort:        {"en-US": "fleetopsctl is the FleetOps command-line client.", "zh-CN": "fleetopsctl 是 FleetOps 的命令行客户端。"},
	MsgAppDescription:  {"en-US": "It talks to the Control Plane REST API v1 and never bypasses authorization or audit.", "zh-CN": "它只通过 Control Plane REST API v1 工作，不会绕过授权与审计。"},
	MsgHelpUsage:       {"en-US": "Usage", "zh-CN": "用法"},
	MsgHelpCommands:    {"en-US": "Commands", "zh-CN": "命令"},
	MsgHelpGlobalFlags: {"en-US": "Global flags", "zh-CN": "全局选项"},
	MsgHelpExamples:    {"en-US": "Examples", "zh-CN": "示例"},
	MsgHelpEnvironment: {"en-US": "Environment", "zh-CN": "环境变量"},

	// Shared labels.
	MsgLabelID:        {"en-US": "ID", "zh-CN": "ID"},
	MsgLabelName:      {"en-US": "Name", "zh-CN": "名称"},
	MsgLabelHostname:  {"en-US": "Hostname", "zh-CN": "主机名"},
	MsgLabelStatus:    {"en-US": "Status", "zh-CN": "状态"},
	MsgLabelPlatform:  {"en-US": "Platform", "zh-CN": "平台"},
	MsgLabelTags:      {"en-US": "Tags", "zh-CN": "标签"},
	MsgLabelHeartbeat: {"en-US": "Last heartbeat", "zh-CN": "最近心跳"},
	MsgLabelAgent:     {"en-US": "Agent registered", "zh-CN": "Agent 已注册"},
	MsgLabelCreated:   {"en-US": "Created", "zh-CN": "创建时间"},
	MsgLabelUpdated:   {"en-US": "Updated", "zh-CN": "更新时间"},
	MsgLabelGroup:     {"en-US": "Node group", "zh-CN": "节点组"},
	MsgLabelPolicy:    {"en-US": "Collection policy", "zh-CN": "采集策略"},
	MsgLabelRevision:  {"en-US": "Revision", "zh-CN": "修订版本"},
	MsgLabelPage:      {"en-US": "Page", "zh-CN": "分页"},

	// Shared values.
	MsgValueNone:      {"en-US": "none", "zh-CN": "无"},
	MsgValueYes:       {"en-US": "yes", "zh-CN": "是"},
	MsgValueNo:        {"en-US": "no", "zh-CN": "否"},
	MsgValueMorePages: {"en-US": "more pages available; use --cursor {cursor}", "zh-CN": "还有更多页；请使用 --cursor {cursor}"},
	MsgValueLastPage:  {"en-US": "last page", "zh-CN": "最后一页"},

	// Node lifecycle.
	MsgStatusPending:     {"en-US": "pending", "zh-CN": "待注册"},
	MsgStatusActive:      {"en-US": "active", "zh-CN": "正常"},
	MsgStatusDegraded:    {"en-US": "degraded", "zh-CN": "降级"},
	MsgStatusUnreachable: {"en-US": "unreachable", "zh-CN": "不可达"},
	MsgStatusDisabled:    {"en-US": "disabled", "zh-CN": "已停用"},
	MsgStatusRetired:     {"en-US": "retired", "zh-CN": "已退役"},

	// Health.
	MsgHealthState:       {"en-US": "State", "zh-CN": "状态"},
	MsgHealthCheckedAt:   {"en-US": "Checked at", "zh-CN": "检查时间"},
	MsgHealthVersion:     {"en-US": "Control Plane version", "zh-CN": "Control Plane 版本"},
	MsgHealthAPIVersion:  {"en-US": "API version", "zh-CN": "API 版本"},
	MsgHealthComponents:  {"en-US": "Components", "zh-CN": "组件"},
	MsgHealthErrorCode:   {"en-US": "Last error code", "zh-CN": "最近错误码"},
	MsgHealthStateOK:     {"en-US": "ok", "zh-CN": "正常"},
	MsgHealthStateDegrad: {"en-US": "degraded (still serving)", "zh-CN": "降级（仍在提供服务）"},
	MsgHealthStateUnavai: {"en-US": "unavailable", "zh-CN": "不可用"},

	// Nodes.
	MsgNodesEmpty: {"en-US": "No nodes are visible to this account.", "zh-CN": "当前账号没有可见的节点。"},
	MsgNodesCount: {"en-US": "{count} node(s)", "zh-CN": "{count} 个节点"},

	// Task reconciliation.
	MsgReconciliationsTitle: {"en-US": "Reconciliation history", "zh-CN": "核对历史"},
	MsgReconciliationsEmpty: {"en-US": "This task has no reconciliation records.", "zh-CN": "该任务没有核对记录。"},
	MsgReconciliationsCount: {"en-US": "{count} record(s)", "zh-CN": "{count} 条记录"},
	MsgLabelTaskID:          {"en-US": "Task", "zh-CN": "任务"},
	MsgLabelType:            {"en-US": "Type", "zh-CN": "类型"},
	MsgLabelRisk:            {"en-US": "Risk", "zh-CN": "风险"},
	MsgLabelSequence:        {"en-US": "Sequence", "zh-CN": "序号"},
	MsgLabelKind:            {"en-US": "Kind", "zh-CN": "类型"},
	MsgLabelDecision:        {"en-US": "Decision", "zh-CN": "决定"},
	MsgLabelFrom:            {"en-US": "From", "zh-CN": "原状态"},
	MsgLabelTo:              {"en-US": "To", "zh-CN": "新状态"},
	MsgLabelAttempt:         {"en-US": "Attempt", "zh-CN": "尝试"},
	MsgLabelEvidence:        {"en-US": "Evidence snapshot", "zh-CN": "证据快照"},
	MsgLabelReason:          {"en-US": "Reason", "zh-CN": "原因"},
	MsgLabelActor:           {"en-US": "Actor", "zh-CN": "操作者"},
	MsgLabelRole:            {"en-US": "Role", "zh-CN": "角色"},
	MsgLabelStepUpMethod:    {"en-US": "Step-up method", "zh-CN": "二次验证方式"},
	MsgLabelStepUpAt:        {"en-US": "Step-up at", "zh-CN": "二次验证时间"},
	MsgLabelCorrection:      {"en-US": "Correction", "zh-CN": "更正"},
	MsgLabelSupersedes:      {"en-US": "Supersedes", "zh-CN": "取代记录"},

	// Collection policy.
	MsgPolicyResolvedFrom: {"en-US": "Resolved from", "zh-CN": "解析来源"},
	MsgPolicyCategories:   {"en-US": "Categories", "zh-CN": "指标类别"},
	MsgPolicySampling:     {"en-US": "Sampling", "zh-CN": "采样"},
	MsgPolicyUpload:       {"en-US": "Upload", "zh-CN": "上报"},
	MsgPolicyTier:         {"en-US": "Current tier", "zh-CN": "当前分级"},
	MsgPolicySecondsBody:  {"en-US": "normal {normal}s, anomaly {anomaly}s, severe {severe}s", "zh-CN": "正常 {normal} 秒，普通异常 {anomaly} 秒，严重异常 {severe} 秒"},
	MsgPolicyCriticalImm:  {"en-US": "Critical events are delivered immediately.", "zh-CN": "Critical 事件立即上报。"},

	// MCP client configuration (Issue #39).
	MsgMCPAlias:        {"en-US": "Alias", "zh-CN": "别名"},
	MsgMCPProfile:      {"en-US": "Profile", "zh-CN": "客户端"},
	MsgMCPPath:         {"en-US": "Path", "zh-CN": "路径"},
	MsgMCPState:        {"en-US": "State", "zh-CN": "状态"},
	MsgMCPVersion:      {"en-US": "Contract version", "zh-CN": "契约版本"},
	MsgMCPInstalled:    {"en-US": "installed {alias} at {path}", "zh-CN": "已安装 {alias} 到 {path}"},
	MsgMCPUpdated:      {"en-US": "updated {alias} at {path} to contract {version}", "zh-CN": "已将 {alias}（{path}）更新到契约 {version}"},
	MsgMCPRemoved:      {"en-US": "removed {alias} from {path}", "zh-CN": "已从 {path} 移除 {alias}"},
	MsgMCPRolledBack:   {"en-US": "restored {alias} at {path} from {backup}", "zh-CN": "已用 {backup} 恢复 {path} 中的 {alias}"},
	MsgMCPSecretStored: {"en-US": "stored the rotated credential for {alias}", "zh-CN": "已为 {alias} 保存轮换后的凭据"},
	MsgMCPBackup:       {"en-US": "backup written to {path}", "zh-CN": "备份已写入 {path}"},
	MsgMCPEmpty:        {"en-US": "no MCP client configurations are installed", "zh-CN": "尚未安装任何 MCP 客户端配置"},

	// Authentication.
	MsgLoginStored:        {"en-US": "Stored credential for {server}.", "zh-CN": "已保存 {server} 的凭据。"},
	MsgLoginVerifiedAs:    {"en-US": "Verified as {username}.", "zh-CN": "已验证身份：{username}。"},
	MsgLoginLoggedOut:     {"en-US": "Removed the stored credential.", "zh-CN": "已删除保存的凭据。"},
	MsgLoginTokenRejected: {"en-US": "Do not pass the session cookie as a flag: it would be visible in process listings and shell history. Use the {env} environment variable, or pipe it on stdin.", "zh-CN": "会话 Cookie 不能通过命令行参数传入：它会出现在进程列表和 shell 历史中。请改用环境变量 {env}，或通过 stdin 传入。"},
	MsgLoginNeedStdin:     {"en-US": "No session cookie supplied. Pipe it on stdin, or set the {env} environment variable.", "zh-CN": "未提供会话 Cookie。请通过 stdin 传入，或设置环境变量 {env}。"},
	MsgLoginTokenEnv:      {"en-US": "The session cookie was read from the {env} environment variable and was not written to disk.", "zh-CN": "会话 Cookie 来自环境变量 {env}，未写入磁盘。"},

	// Status.
	MsgStatusTitle:               {"en-US": "fleetopsctl status", "zh-CN": "fleetopsctl 状态"},
	MsgStatusServer:              {"en-US": "Server", "zh-CN": "服务端"},
	MsgStatusCredential:          {"en-US": "Credential file", "zh-CN": "凭据文件"},
	MsgStatusTokenSource:         {"en-US": "Credential source", "zh-CN": "凭据来源"},
	MsgStatusAuthenticate:        {"en-US": "Run `fleetopsctl login` or set {env} to authenticate.", "zh-CN": "请运行 `fleetopsctl login` 或设置 {env} 进行认证。"},
	MsgStatusLoggedOut:           {"en-US": "not signed in", "zh-CN": "未登录"},
	MsgStatusCredentialElsewhere: {"en-US": "The stored credential belongs to {server}, so it is not sent here. Run `fleetopsctl login` for this server.", "zh-CN": "已保存的凭据属于 {server}，不会发送到当前服务端。请为当前服务端运行 `fleetopsctl login`。"},

	// Errors.
	MsgErrorTitle:           {"en-US": "Error", "zh-CN": "错误"},
	MsgErrorCode:            {"en-US": "Code", "zh-CN": "错误码"},
	MsgErrorDetail:          {"en-US": "Detail", "zh-CN": "详情"},
	MsgErrorRequestID:       {"en-US": "Request ID", "zh-CN": "请求 ID"},
	MsgErrorRecovery:        {"en-US": "Recovery", "zh-CN": "恢复建议"},
	MsgErrorInvalidParam:    {"en-US": "invalid {field}: {code}", "zh-CN": "字段 {field} 无效：{code}"},
	MsgErrorRetryAfter:      {"en-US": "Retry after {seconds} second(s).", "zh-CN": "请在 {seconds} 秒后重试。"},
	MsgErrorUnauthenticated: {"en-US": "The credential is missing, expired or rejected.", "zh-CN": "凭据缺失、已过期或被拒绝。"},
	MsgErrorPermission:      {"en-US": "This account is not allowed to perform that action.", "zh-CN": "当前账号无权执行该操作。"},
	MsgErrorNotFound:        {"en-US": "The requested object does not exist or is not visible.", "zh-CN": "请求的对象不存在或不可见。"},
	MsgErrorTransport:       {"en-US": "Could not reach the Control Plane.", "zh-CN": "无法连接到 Control Plane。"},
	MsgErrorConfig:          {"en-US": "Invalid configuration", "zh-CN": "配置无效"},
	MsgErrorMutationSession: {"en-US": "This operation changes server state. Sign in with `fleetopsctl login` so the stored browser session includes its CSRF token; FLEETOPS_SESSION is read-only.", "zh-CN": "该操作会修改服务端状态。请使用 `fleetopsctl login` 登录，使保存的浏览器会话包含 CSRF 令牌；FLEETOPS_SESSION 仅用于只读操作。"},
	MsgErrorMissingServer:   {"en-US": "No server is configured. Pass --server, set {env}, or run `fleetopsctl login --server <url>`.", "zh-CN": "未配置服务端。请使用 --server、设置 {env}，或运行 `fleetopsctl login --server <url>`。"},
	MsgErrorUsage:           {"en-US": "Invalid usage", "zh-CN": "用法错误"},
	MsgErrorUnknownCommand:  {"en-US": "Unknown command {command}. Run `fleetopsctl --help`.", "zh-CN": "未知命令 {command}。请运行 `fleetopsctl --help`。"},
}
