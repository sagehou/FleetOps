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
  },
  pages: {
    placeholder: {
      body: '此区域将在后续控制台更新中提供。',
    },
    login: {
      title: '登录',
      body: '当前控制台版本尚未启用身份认证。',
    },
    setup: {
      title: '初始化',
      body: '当前控制台版本尚未启用初始化向导。',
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
    internal_error: '服务端出现异常，请重试；若持续出现请联系管理员。',
    unknown: '出现未知错误。',
  },
} as const satisfies Messages
