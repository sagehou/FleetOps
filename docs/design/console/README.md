# FleetOps Web Console 设计稿

可直接在浏览器打开 [index.html](index.html) 预览全部页面、浅/深色主题、数据图表、响应式表格与关键弹窗，无需构建或启动后端。

## 视觉与排版原则

- **95% 纯中性黑白灰**：浅色（`#fafafa` / `#ffffff` / `#09090b`）与深色（`#0a0a0a` / `#111111` / `#fafafa`）零色偏，主按钮采用高对比黑白反色；色彩仅克制地用于 6px 状态点、告警条与严重风险标记，杜绝五颜六色。
- **严格对齐与比例**：顶部统一为单条 52px 顶栏（左侧与 220px 侧栏对齐放品牌，右侧放全局命令入口、主题与头像，不重复堆叠 `FleetOps / 当前页名` 面包屑）；4 列指标并入统一细线分割条确保基线与高度完全一致；双栏布局保持等宽对齐，内容长度动态变化的列表/表格卡片采用自然高度（`align-items: start`），仅仪表盘概览配对面板做等高拉伸；表格文本左对齐、数值/时间/操作严格右对齐；键值对采用左键右值水平行；主从分栏固定 `minmax(0, 1fr) 316px`（`< 72rem` 改为上下堆叠）。
- **窄屏与高密度响应式**：窄屏（`< 52rem`）合并为单条品牌+工具顶栏与单行横向滚动导航（`white-space: nowrap; flex: none`），禁止纵向断字与重复标题栏；数据表通过容器查询（`@container (width < 29rem)`）折叠为首行通栏标题 + 下方紧凑双列元数据卡片（`< 20rem` 退回单列），保持窄屏信息密度。
- **后续页面扩展约束**：新增页面与组件继续复用现有令牌、面板、统一指标条、`DataTable`、`.split-inspector`、状态点、图示图例（`.legend` / `.swatch`，用图形/线型/色块样本而非「反白/黄框/实线」等说明性文字）、阻断态按钮（`.btn--blocked` / `.button--blocked` 将阻断原因合并在按钮内）与五选组件库；页面级安全/未知状态告警条一律置于页头下方顶部区域，不沉底；不引入新装饰色或独立样式体系。

## 文件结构

- [tokens.css](tokens.css) — 颜色、字体、间距、圆角与阴影令牌（单一 `light-dark()` 定义，支持 `system` / `light` / `dark` 与 Forced Colors Mode）
- [console.css](console.css) — 外壳与可复用组件样式（导航、面板、KPI、容器查询响应式表格、状态/风险标签、时间线、审计哈希链、脱敏日志/配置 Diff、原生 `<dialog>`）
- [index.html](index.html) — 18 个完整交互视图与 5 个核心模态弹窗（已冻结）

## 页面与功能规划映射

| 路由 / 锚点 | 页面 | 对应 Issue / 能力 |
|---|---|---|
| `#login` / `#setup` | 登录（密码/OIDC + MFA）、首次初始化向导 | #6, #8 |
| `#dashboard` | 仪表盘（节点健康矩阵、待审批、运行中任务、事件与审计链状态） | #10, #12, #32, #33 |
| `#nodes` | 节点列表、搜索筛选、签发一次性注册令牌 | #9, #12 |
| `#node` | 节点详情（概览/资源、脱敏配置漂移与 Drop-in、采集策略层级解析、ML-DSA-65 身份） | #12, #17, #18, #22, #23, #30, #54, #55 |
| `#graph` | 资源图谱与影响分析（含不可读/未知资源阻断计划态） | #40, #41 |
| `#logs` | 有界日志查询与实时流（规则脱敏高亮） | #19 |
| `#tasks` | 持久化任务引擎列表与状态机检查器（含 `unknown` 状态核对） | #20, #43 |
| `#approvals` | 不可变 Dry Run 计划、指纹校验与 MFA 二次审批 | #25, #42, #43 |
| `#packages` | Linux 软件包更新检测与批量生成计划 | #24, #26 |
| `#audit` | 追加式审计日志、哈希链尾与签名检查点校验 | #33 |
| `#evidence` | 证据导出任务（AES-256 ZIP / 严格脱敏 ZIP）、配额与法律保留 | #44–#49 |
| `#policies` | 采集策略（节点 > 节点组 > 全局）与自适应采样/Median-MAD 参数 | #11, #12, #32 |
| `#mcp` | MCP 2026-07-28 / 2025-11-25 端点、Agent 凭据与多客户端配置片段 | #14, #34–#39 |
| `#users` | 多用户 RBAC、资源范围与内置角色能力矩阵 | #31 |
| `#settings` | 偏好（主题/双语/IANA 时区）、Gotify/Healthchecks 通知、OIDC、SQLite/Restic 保留与备份 | #8, #15, #27, #28, #50, #51, #57 |
| `#account` | 账户与安全（Passkey/TOTP/恢复码、活跃会话、OIDC 绑定） | #8 |
| `#system` | 设计规范与基础组件展示 | 全站统一 |

## 确认的 React 交互组件选型（落地 `web/` 时使用）

- **TanStack Table** (`@tanstack/react-table`)：节点/任务/软件包/审计/证据等高密度表格列模型、排序与多选，复用语义 `<table>` + 容器查询响应式卡片样式。
- **Sonner**：非阻塞操作反馈 Toast（复制、刷新、通知测试），严禁承载一次性密钥/解压密码/`unknown` 阻断提示。
- **cmdk**：顶部 `⌘K` / `/` 全局命令面板（跨页面、节点、快捷操作与主题切换）。
- **Floating UI** (`@floating-ui/react-dom`)：行尾操作菜单、浮层定位。
- **Input OTP** (`input-otp`)：6 格 MFA 验证码输入（登录、高风险审批二次验证）。

## 落地到 `web/` 的衔接方式

当前已在独立分支 `agent/ui-console-redesign`（基于 `origin/main`）完成首期落地：
1. **已落地 — 设计令牌与全站样式**：冻结版极简黑白灰令牌与响应式布局已并入 `web/src/index.css`（及 `web/index.html` 的 `color-scheme`），兼容既有 `ThemeProvider` 与 `LocaleProvider`（`zh-CN`/`en-US`）。
2. **已落地 — 外壳与确认组件库**：
   - `AppShell` 升级为 52px 对齐顶栏/侧栏、分组导航、面包屑、用户头像与 `⌘K` 快捷键入口；
   - 接入 `@tanstack/react-table` v9（`DataTable` 排序）、`cmdk`（`CommandPalette`）、`sonner`（`Toaster`）、`@floating-ui/react-dom`（`PopoverMenu`）与 `input-otp`（`OtpInput`）；
   - `TasksPage` 由占位页升级为真实任务列表 + 右侧详情检查器（消费已冻结 `GET /tasks` 契约），`NodesPage` 接入可排序表头与右对齐数值列。
3. **后续规划页面**：其余规划页（`Approvals`、`Logs`、`Audit`、`Evidence`、`Graph`、`Packages`、`Users`）继续按 `api/openapi/fleetops.v1.yaml` 冻结契约分批接入。
