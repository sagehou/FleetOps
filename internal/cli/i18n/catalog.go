package i18n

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
var catalog = map[Key]map[Locale]string{
	// Root and help.
	KeyAppShort:        {LocaleENUS: "fleetopsctl is the FleetOps command-line client.", LocaleZHCN: "fleetopsctl 是 FleetOps 的命令行客户端。"},
	KeyAppDescription:  {LocaleENUS: "It talks to the Control Plane REST API v1 and never bypasses authorization or audit.", LocaleZHCN: "它只通过 Control Plane REST API v1 工作，不会绕过授权与审计。"},
	KeyHelpUsage:       {LocaleENUS: "Usage", LocaleZHCN: "用法"},
	KeyHelpCommands:    {LocaleENUS: "Commands", LocaleZHCN: "命令"},
	KeyHelpGlobalFlags: {LocaleENUS: "Global flags", LocaleZHCN: "全局选项"},
	KeyHelpExamples:    {LocaleENUS: "Examples", LocaleZHCN: "示例"},
	KeyHelpEnvironment: {LocaleENUS: "Environment", LocaleZHCN: "环境变量"},

	// Shared labels.
	KeyLabelID:        {LocaleENUS: "ID", LocaleZHCN: "ID"},
	KeyLabelName:      {LocaleENUS: "Name", LocaleZHCN: "名称"},
	KeyLabelHostname:  {LocaleENUS: "Hostname", LocaleZHCN: "主机名"},
	KeyLabelStatus:    {LocaleENUS: "Status", LocaleZHCN: "状态"},
	KeyLabelPlatform:  {LocaleENUS: "Platform", LocaleZHCN: "平台"},
	KeyLabelTags:      {LocaleENUS: "Tags", LocaleZHCN: "标签"},
	KeyLabelHeartbeat: {LocaleENUS: "Last heartbeat", LocaleZHCN: "最近心跳"},
	KeyLabelAgent:     {LocaleENUS: "Agent registered", LocaleZHCN: "Agent 已注册"},
	KeyLabelCreated:   {LocaleENUS: "Created", LocaleZHCN: "创建时间"},
	KeyLabelUpdated:   {LocaleENUS: "Updated", LocaleZHCN: "更新时间"},
	KeyLabelGroup:     {LocaleENUS: "Node group", LocaleZHCN: "节点组"},
	KeyLabelPolicy:    {LocaleENUS: "Collection policy", LocaleZHCN: "采集策略"},
	KeyLabelRevision:  {LocaleENUS: "Revision", LocaleZHCN: "修订版本"},
	KeyLabelPage:      {LocaleENUS: "Page", LocaleZHCN: "分页"},

	// Shared values.
	KeyValueNone:      {LocaleENUS: "none", LocaleZHCN: "无"},
	KeyValueYes:       {LocaleENUS: "yes", LocaleZHCN: "是"},
	KeyValueNo:        {LocaleENUS: "no", LocaleZHCN: "否"},
	KeyValueMorePages: {LocaleENUS: "more pages available; use --cursor {cursor}", LocaleZHCN: "还有更多页；请使用 --cursor {cursor}"},
	KeyValueLastPage:  {LocaleENUS: "last page", LocaleZHCN: "最后一页"},

	// Node lifecycle.
	KeyStatusPending:     {LocaleENUS: "pending", LocaleZHCN: "待注册"},
	KeyStatusActive:      {LocaleENUS: "active", LocaleZHCN: "正常"},
	KeyStatusDegraded:    {LocaleENUS: "degraded", LocaleZHCN: "降级"},
	KeyStatusUnreachable: {LocaleENUS: "unreachable", LocaleZHCN: "不可达"},
	KeyStatusDisabled:    {LocaleENUS: "disabled", LocaleZHCN: "已停用"},
	KeyStatusRetired:     {LocaleENUS: "retired", LocaleZHCN: "已退役"},

	// Health.
	KeyHealthState:       {LocaleENUS: "State", LocaleZHCN: "状态"},
	KeyHealthCheckedAt:   {LocaleENUS: "Checked at", LocaleZHCN: "检查时间"},
	KeyHealthVersion:     {LocaleENUS: "Control Plane version", LocaleZHCN: "Control Plane 版本"},
	KeyHealthAPIVersion:  {LocaleENUS: "API version", LocaleZHCN: "API 版本"},
	KeyHealthComponents:  {LocaleENUS: "Components", LocaleZHCN: "组件"},
	KeyHealthErrorCode:   {LocaleENUS: "Last error code", LocaleZHCN: "最近错误码"},
	KeyHealthStateOK:     {LocaleENUS: "ok", LocaleZHCN: "正常"},
	KeyHealthStateDegrad: {LocaleENUS: "degraded (still serving)", LocaleZHCN: "降级（仍在提供服务）"},
	KeyHealthStateUnavai: {LocaleENUS: "unavailable", LocaleZHCN: "不可用"},

	// Nodes.
	KeyNodesEmpty: {LocaleENUS: "No nodes are visible to this account.", LocaleZHCN: "当前账号没有可见的节点。"},
	KeyNodesCount: {LocaleENUS: "{count} node(s)", LocaleZHCN: "{count} 个节点"},

	// Collection policy.
	KeyPolicyResolvedFrom: {LocaleENUS: "Resolved from", LocaleZHCN: "解析来源"},
	KeyPolicyCategories:   {LocaleENUS: "Categories", LocaleZHCN: "指标类别"},
	KeyPolicySampling:     {LocaleENUS: "Sampling", LocaleZHCN: "采样"},
	KeyPolicyUpload:       {LocaleENUS: "Upload", LocaleZHCN: "上报"},
	KeyPolicyTier:         {LocaleENUS: "Current tier", LocaleZHCN: "当前分级"},
	KeyPolicySecondsBody:  {LocaleENUS: "normal {normal}s, anomaly {anomaly}s, severe {severe}s", LocaleZHCN: "正常 {normal} 秒，普通异常 {anomaly} 秒，严重异常 {severe} 秒"},
	KeyPolicyCriticalImm:  {LocaleENUS: "Critical events are delivered immediately.", LocaleZHCN: "Critical 事件立即上报。"},

	// Authentication.
	KeyLoginStored:        {LocaleENUS: "Stored credential for {server}.", LocaleZHCN: "已保存 {server} 的凭据。"},
	KeyLoginVerifiedAs:    {LocaleENUS: "Verified as {username}.", LocaleZHCN: "已验证身份：{username}。"},
	KeyLoginLoggedOut:     {LocaleENUS: "Removed the stored credential.", LocaleZHCN: "已删除保存的凭据。"},
	KeyLoginTokenRejected: {LocaleENUS: "Do not pass the credential as a flag: it would be visible in process listings and shell history. Use the {env} environment variable, or pipe it on stdin.", LocaleZHCN: "凭据不能通过命令行参数传入：它会出现在进程列表和 shell 历史中。请改用环境变量 {env}，或通过 stdin 传入。"},
	KeyLoginNeedStdin:     {LocaleENUS: "No credential supplied. Pipe it on stdin, or set the {env} environment variable.", LocaleZHCN: "未提供凭据。请通过 stdin 传入，或设置环境变量 {env}。"},
	KeyLoginTokenEnv:      {LocaleENUS: "The credential was read from the {env} environment variable and was not written to disk.", LocaleZHCN: "凭据来自环境变量 {env}，未写入磁盘。"},

	// Status.
	KeyStatusTitle:               {LocaleENUS: "fleetopsctl status", LocaleZHCN: "fleetopsctl 状态"},
	KeyStatusServer:              {LocaleENUS: "Server", LocaleZHCN: "服务端"},
	KeyStatusCredential:          {LocaleENUS: "Credential file", LocaleZHCN: "凭据文件"},
	KeyStatusTokenSource:         {LocaleENUS: "Credential source", LocaleZHCN: "凭据来源"},
	KeyStatusAuthenticate:        {LocaleENUS: "Run `fleetopsctl login` or set {env} to authenticate.", LocaleZHCN: "请运行 `fleetopsctl login` 或设置 {env} 进行认证。"},
	KeyStatusLoggedOut:           {LocaleENUS: "not signed in", LocaleZHCN: "未登录"},
	KeyStatusCredentialElsewhere: {LocaleENUS: "The stored credential belongs to {server}, so it is not sent here. Run `fleetopsctl login` for this server.", LocaleZHCN: "已保存的凭据属于 {server}，不会发送到当前服务端。请为当前服务端运行 `fleetopsctl login`。"},

	// Errors.
	KeyErrorTitle:           {LocaleENUS: "Error", LocaleZHCN: "错误"},
	KeyErrorCode:            {LocaleENUS: "Code", LocaleZHCN: "错误码"},
	KeyErrorDetail:          {LocaleENUS: "Detail", LocaleZHCN: "详情"},
	KeyErrorRequestID:       {LocaleENUS: "Request ID", LocaleZHCN: "请求 ID"},
	KeyErrorRecovery:        {LocaleENUS: "Recovery", LocaleZHCN: "恢复建议"},
	KeyErrorInvalidParam:    {LocaleENUS: "invalid {field}: {code}", LocaleZHCN: "字段 {field} 无效：{code}"},
	KeyErrorRetryAfter:      {LocaleENUS: "Retry after {seconds} second(s).", LocaleZHCN: "请在 {seconds} 秒后重试。"},
	KeyErrorUnauthenticated: {LocaleENUS: "The credential is missing, expired or rejected.", LocaleZHCN: "凭据缺失、已过期或被拒绝。"},
	KeyErrorPermission:      {LocaleENUS: "This account is not allowed to perform that action.", LocaleZHCN: "当前账号无权执行该操作。"},
	KeyErrorNotFound:        {LocaleENUS: "The requested object does not exist or is not visible.", LocaleZHCN: "请求的对象不存在或不可见。"},
	KeyErrorTransport:       {LocaleENUS: "Could not reach the Control Plane.", LocaleZHCN: "无法连接到 Control Plane。"},
	KeyErrorConfig:          {LocaleENUS: "Invalid configuration", LocaleZHCN: "配置无效"},
	KeyErrorMissingServer:   {LocaleENUS: "No server is configured. Pass --server, set {env}, or run `fleetopsctl login --server <url>`.", LocaleZHCN: "未配置服务端。请使用 --server、设置 {env}，或运行 `fleetopsctl login --server <url>`。"},
	KeyErrorUsage:           {LocaleENUS: "Invalid usage", LocaleZHCN: "用法错误"},
	KeyErrorUnknownCommand:  {LocaleENUS: "Unknown command {command}. Run `fleetopsctl --help`.", LocaleZHCN: "未知命令 {command}。请运行 `fleetopsctl --help`。"},
}
