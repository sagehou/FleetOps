/**
 * 简体中文 catalog。
 *
 * 与 `en-US.ts` 保持同一 key 结构；`satisfies Messages` 会在编译期强制这一点。中文的 CLDR
 * 复数规则只有 `other`，因此这里不提供 `one` 变体——缺少的分类回退到 `other`，不需要为了
 * 对齐而复制一份相同文案。
 *
 * 该模块会被 catalog 校验工具用 `node` 直接加载（不经过构建），因此只允许 `import type`。
 */

import type { Messages } from '../messages'
import type { LocaleMetadataEntry } from '../types'

export const metadata = {
  tag: 'zh-CN',
  nativeName: '简体中文',
  direction: 'ltr',
  pluralRule: 'other-only',
} as const satisfies LocaleMetadataEntry

export const messages = {
  app: {
    name: 'FleetOps',
    documentTitle: '{page} · FleetOps',
    skipToContent: '跳到主要内容',
    primaryNavigation: '主导航',
  },
  common: {
    retry: '重试',
    dismiss: '关闭',
    requestId: '请求 ID：{requestId}',
  },
  nav: {
    dashboard: '仪表盘',
    nodes: '节点',
    tasks: '任务',
    collectionPolicies: '采集策略',
    settings: '设置',
    account: '账户',
  },
  pages: {
    placeholder: {
      body: '此区域将在后续控制台更新中提供。',
    },
    login: {
      title: '登录',
    },
    setup: {
      title: '初始化',
    },
    settings: {
      appearance: '外观',
      account: '账号',
      username: '用户名',
      memberSince: '加入时间',
      mfa: '多因素认证',
      mfaEnrolled: '已启用',
      mfaMissing: '未启用',
    },
    notFound: {
      title: '页面不存在',
      body: '请求的页面不存在。',
      back: '返回仪表盘',
    },
  },
  shell: {
    loading: '加载中…',
    loadFailed: '控制台无法启动。',
    errorTitle: '出现问题',
    errorBody: '请重新加载页面或重试；若问题持续，请联系管理员。',
  },
  theme: {
    label: '主题',
    system: '跟随系统',
    light: '浅色',
    dark: '深色',
  },
  locale: {
    picker: {
      label: '语言',
      auto: '自动（跟随浏览器）',
      available: {
        other: '共 {count, number} 种可用语言',
      },
      hint: '语言只决定文案和日期、数字、时间的格式，不会改变时区。',
    },
  },
  emptyState: {
    default: '暂无内容。',
  },
  auth: {
    common: {
      loading: '加载中…',
      back: '返回',
    },
    setup: {
      title: '初始设置',
      intro: '创建第一个 Owner 账户。一次性 Setup Token 位于数据卷的 bootstrap/setup-token。',
      token: 'Setup Token',
      tokenHint: '请从宿主机上的文件读取，Token 不会在浏览器中显示。',
      username: '用户名',
      displayName: '显示名称',
      email: '邮箱（可选）',
      password: '密码',
      passwordHint: '至少 16 个字符。',
      begin: '继续',
      totpTitle: '添加第二因素',
      totpHint: '将该密钥添加到身份验证器应用，然后确认六位验证码。',
      secret: '密钥',
      uri: '配置链接',
      code: '验证码',
      verify: '确认',
      recoveryTitle: '保存恢复码',
      recoveryHint: '每个恢复码只能使用一次，且仅显示这一次。请妥善保存。',
      finish: '前往登录',
    },
    login: {
      title: '登录',
      username: '用户名或邮箱',
      password: '密码',
      submit: '登录',
      oidc: '使用以下方式继续',
      providerError: '外部登录提供商暂不可用，本地登录仍然可用。',
    },
    mfa: {
      title: '第二因素',
      verifyHint: '输入身份验证器应用中的六位验证码，或使用恢复码。',
      enrollHint: '将该密钥添加到身份验证器应用，然后确认六位验证码。',
      secret: '密钥',
      uri: '配置链接',
      code: '验证码',
      recoveryCode: '恢复码',
      verify: '验证',
      useRecovery: '使用恢复码',
      useTotp: '使用验证器验证码',
      recoveryTitle: '恢复码',
      recoveryHint: '每个恢复码只能使用一次，且仅显示这一次。',
      continue: '继续',
    },
    home: {
      title: '账户',
      signedInAs: '当前登录：{username}',
      role: '角色：{role}',
      logout: '退出登录',
      sessions: '活动会话',
      current: '当前设备',
      revoke: '撤销',
      noSessions: '没有其他会话。',
      changePassword: '修改密码',
      currentPassword: '当前密码',
      newPassword: '新密码',
      updatePassword: '更新密码',
      passwordChanged: '密码已修改，其他会话已退出。',
      recovery: '恢复码',
      regenerate: '生成新的恢复码',
      links: '已关联身份',
      noLinks: '尚未关联外部身份。',
      unlink: '解除关联',
      link: '关联 {provider}',
      linkPassword: '确认你的密码',
    },
  },
  errors: {
    validation_failed: '部分字段不合要求，请检查标出的内容后重试。',
    unauthenticated: '请先登录后再继续。',
    permission_denied: '你没有执行该操作的权限。',
    not_found: '请求的内容已不存在。',
    conflict: '该内容在你加载之后已被修改，请刷新后重试。',
    idempotency_conflict: '同一请求已用不同内容提交过。',
    idempotency_key_required: '该请求需要幂等键。',
    rate_limited: '请求过于频繁，请稍后重试。',
    payload_too_large: '请求内容过大，无法处理。',
    unsupported_media_type: '不支持该文件类型。',
    version_unsupported: '当前客户端版本已不再受支持，请升级后重试。',
    state_transition_rejected: '当前状态下不允许该操作。',
    approval_required: '该操作需要审批后才能执行。',
    approval_expired: '审批在执行前已过期。',
    plan_fingerprint_mismatch: '计划在审批之后发生了变更。',
    plan_not_executable: '计划在当前状态下无法执行。',
    task_not_cancellable: '该任务已无法取消。',
    task_unknown_outcome: '任务结果未知，请在重试前确认任务状态。',
    precondition_failed: '该操作的前置条件未满足。',
    dependency_unavailable: '依赖的服务暂时不可用，请稍后重试。',
    mfa_required: '继续前需要完成第二因素验证。',
    mfa_invalid: '验证码无效，请检查后重试。',
    session_expired: '会话已过期，请重新登录。',
    step_up_required: '继续前请再次确认第二因素。',
    setup_required: '实例尚未完成初始化。',
    setup_closed: '初始化已完成，请直接登录。',
    oidc_failed: '外部登录失败，仍可使用本地登录。',
    internal_error: '服务端出现异常，请重试；若持续出现请联系管理员。',
    unknown: '出现未知错误。',
  },
} as const satisfies Messages
