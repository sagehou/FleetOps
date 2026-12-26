# FleetOps 执行与验收计划

**主线尚未达到完整 V1 交付标准。** 先复核任务提交、读取与撤权，再将分页和账号停用两项增量转到主线验证。建议优先验收只读监控。是否缩小下一版本范围由发布负责人在 G01 明确。在决议通过前，仍按原声明逐项验收。

依据 [#1](https://github.com/sagehou/FleetOps/issues/1)、[进度索引 #56](https://github.com/sagehou/FleetOps/issues/56)、[发布要求 #29](https://github.com/sagehou/FleetOps/issues/29)、[仓库规约](AGENTS.md) 和 [55 项交付审查](FLEETOPS-DELIVERY-REVIEW.zh-CN.md)。审查基线为 [v0.1.0 的 a91d251](https://github.com/sagehou/FleetOps/commit/a91d25188a9290d1b33bedf0a58c94d0bb571da4)。原 Issue 编号用于追溯需求，表中编号用于排期。优先级、顺序和测试场景为本次建议。

## 执行看板

共 60 项工作和 3 项契约决策。P0 含授权与审计 11 项、治理 5 项。P1 含监控与账号 14 项、运维 15 项。P2 含证据 7 项、客户端与恢复 4 项。另有 4 项发布验收。先按下表推进修复，再按模块依赖逐项交付。P0 和 P1 的对应条件满足后即可单独评估只读候选。

| 顺序 | 状态 | 工作 | 完成后留下的证据 |
|---|---|---|---|
| 1 | 真实会话回归 | S01 · [#122](https://github.com/sagehou/FleetOps/issues/122) · [PR #123](https://github.com/sagehou/FleetOps/pull/123) | [691f79a](https://github.com/sagehou/FleetOps/actions/runs/51813463831) 复核持久化账号、TOTP 会话、范围变化和登出后重放 |
| 2 | CI 通过，待独立评审合并 | S02 · [#124](https://github.com/sagehou/FleetOps/issues/124) · [PR #125](https://github.com/sagehou/FleetOps/pull/125) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51684842739) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51684842739/job/159779402807) |
| 3 | CI 通过，待独立评审合并 | S03 · [#126](https://github.com/sagehou/FleetOps/issues/126) · [PR #127](https://github.com/sagehou/FleetOps/pull/127) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51688490626) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51688490626/job/159791404578) |
| 4a | 草稿，依赖 #127 | S04a · [#145](https://github.com/sagehou/FleetOps/issues/145) · [PR #146](https://github.com/sagehou/FleetOps/pull/146) | [3eb1a11](https://github.com/sagehou/FleetOps/actions/runs/51813263499) 复核账号停用、两用户隔离、跨批回滚与恢复 |
| 4b | 待排 | S04b 角色降级、S04c 范围变化 | 逐项比较变更前后有效权限，范围管理契约待 #3 确认 |
| 5a | CI 通过，待独立评审合并 | S05a · [#128](https://github.com/sagehou/FleetOps/issues/128) · [PR #129](https://github.com/sagehou/FleetOps/pull/129) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51692440882) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51692440882/job/159801365524) |
| 5b | CI 通过，待独立评审合并 | S05b · [#130](https://github.com/sagehou/FleetOps/issues/130) · [PR #131](https://github.com/sagehou/FleetOps/pull/131) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51695388373) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51695388373/job/159814202570) |
| 5c | 待排 | S05c–d → S06 → S07 · 会话因子、审批漂移、MCP 逐次鉴权 | 服务端时间线、审批失效记录、两版 MCP 的拒绝审计 |
| 6a | CI 通过，待独立评审合并 | S08 · [#132](https://github.com/sagehou/FleetOps/issues/132) · [PR #133](https://github.com/sagehou/FleetOps/pull/133) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51710363764) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51710363764/job/159863534484) |
| 6b | CI 通过，待独立评审合并 | S09a/b · [#134](https://github.com/sagehou/FleetOps/issues/134) · [PR #135](https://github.com/sagehou/FleetOps/pull/135) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51737251516) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51737251516/job/159951298677) |
| 7a | CI 通过，待独立评审合并 | G04a · [#136](https://github.com/sagehou/FleetOps/issues/136) · [PR #137](https://github.com/sagehou/FleetOps/pull/137) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51741455578) 的 51 个作业全部成功，含 [ci-required](https://github.com/sagehou/FleetOps/actions/runs/51741455578/job/159962697153) |
| 7b | 待决 | [G04b #142](https://github.com/sagehou/FleetOps/issues/142) → S10 → G05 | 认证契约、授权矩阵和禁用能力拒绝记录 |
| 7c | 草稿，依赖 #125 | S11 · [#143](https://github.com/sagehou/FleetOps/issues/143) · [PR #144](https://github.com/sagehou/FleetOps/pull/144) | [958086f](https://github.com/sagehou/FleetOps/actions/runs/51810580737) 验证同一时间跨页、缩权、重启及 REST 和 MCP 的错误恢复 |
| 8 | 两阶段隔离验收通过，待独立评审合并 | R01a · [#140](https://github.com/sagehou/FleetOps/issues/140) · [PR #141](https://github.com/sagehou/FleetOps/pull/141) | [Actions](https://github.com/sagehou/FleetOps/actions/runs/51744613713) 的 integration 已通过。完整检查和合入状态以 PR 当前提交为准 |
| 治理 | [G01a 资料复核](https://github.com/sagehou/FleetOps/issues/138) | G01b、G02–G03、D01–D03 | 范围、规则、契约决定。仅阻塞各自关联的工作 |

### 评审和复验顺序

九个实施 PR 以 a91d251 为基线，另有两个草稿按前置 PR 的提交比较差异。每次评审核对当前提交、基线、Actions 汇总及未跳过的专项记录。两个草稿均不可合入父分支。若父分支变化，原来的差异和测试结果都需要重新核对。

1. 先审 #123、#125、#127。#123 提交时检查所有目标，#125 列表在分页前检查所有目标，#127 撤销时处理全部批次。协调 Task Engine、集成测试与 Makefile 的共同改动，保留三个入口的必验用例。
2. #125 合入后将 #144 转向 main。核对比较范围只包含分页增量，在当前主线上重新验证无权限行不会改变页边界，租约失效后无法续读。
3. #127 合入后将 #146 转向 main。核对提交事务复查身份和 #123 的真实账号用例同时存在，复验任务写入先提交、停用先提交两种次序。与 #144 合并时保留存储层的组合游标、用户撤权选择条件和读取范围，不能通过放宽授权消除冲突。
4. 依次复核 #129、#131、#133、#135、#137、#141。合入后检查同一 main 提交上的审批时间、因子来源、预授权审计、Healthchecks 本地事务、契约差异及数据库隔离。S05c 需要 #131 和 #123 均已合入。
5. 最终报告按用例 ID 查验。任务重放、读范围、停用和数据库隔离都须在同一候选提交有记录。S06、S07、W04 的跳过仍各自阻塞对应范围，分支用例数不能相加。

每次只认领一个 Issue。待排任务尚未批量建单。轮到该项时，从原 Issue 复核最终条款、依赖和未合并 PR，创建一条独立修复 Issue。以最新远端 main 为基线。若 Issue 已明确记录前置分支和合入顺序，可先以该分支为比较基线提交草稿。使用 `agent/NN-short-slug` 分支及独立 PR。接口缺失先按 #3 提契约变更，重复涉及共享契约时顺序合入。任何冲突只暂停相关实现。禁止直接推送 main、自行合并或改写他人分支。

### S01 实际验收记录

[691f79a 的集成报告](https://github.com/sagehou/FleetOps/actions/runs/51813463831/artifacts/17859936671) 已覆盖认证服务建号、TOTP 登录和正式 REST 请求的 CSRF 校验。用例直接在 SQLite 变更范围。首次提交前和重放前缩权均被拒绝，恢复范围后仍返回同一个已取消任务。撤销会话后返回 401，未暴露任务 ID 或重放标记。共 27 项通过、3 项跳过、0 项失败。[任务专项](https://github.com/sagehou/FleetOps/actions/runs/51813463831/artifacts/17859483158) 通过 69 项。管理端变更范围仍需 S04c 验证。

#123 的 [telemetry 作业](https://github.com/sagehou/FleetOps/actions/runs/51813463831/job/160183603424) 和 #144 的 [Go 作业](https://github.com/sagehou/FleetOps/actions/runs/51810580737/job/160174611925) 首轮均在 TestListenStreamThroughBufferingProxy 读取事件时提前断流。复跑结果看各自提交的最新 ci-required。单次复跑通过仍需跟踪代理流稳定性。

[提交 b637ce0](https://github.com/sagehou/FleetOps/commit/b637ce070f4a44c5c3e842a55088e03269af3bbe) 在任务服务中统一授权顺序。正式 HTTP 处理器、任务服务和 SQLite 参与验收，初版测试替代已登录会话和 CSRF 校验。下表保留初版记录。

| 证据 | 实测 |
|---|---|
| [任务报告](https://github.com/sagehou/FleetOps/actions/runs/51597398353/artifacts/17773197908) | verify.log 中 69 项指定测试通过。TestSubmitRequiresCurrentPermissionAndAllTargets 验证权限和全部目标。TestConcurrentSubmissionsBindOneTask 验证四路并发。TestSubmitBindsTheApprovedPlanExactlyOnce 验证不同键重试及指纹拒绝 |
| [集成报告](https://github.com/sagehou/FleetOps/actions/runs/51597398353/artifacts/17772173620) | report.md 和 junit.xml 中 execution.7 对应的重复提交用例已执行通过。首次 201，取消后授权重试 200 且返回原 ID 和已取消状态。首次和重放的范围拒绝均为 403。SQLite 一条任务，审计一次创建、两次拒绝 |
| [v0.1.0 基线](https://github.com/sagehou/FleetOps/actions/runs/49730584386/artifacts/16968108132) | 同一组 30 个集成用例，由 26 通过、4 跳过变为 27 通过、3 跳过，两次均无失败。剩余跳过由 S06、W04、S07 负责。persistence.4 仍待 R01 提供登记证据 |

## P0 授权、审批和审计

| 任务及原需求 | 依赖与交付物 | GitHub Actions 验收条件 |
|---|---|---|
| S01 #20 #31 #42 #53 | 已有任务和审批服务。统一首次提交和重放的目标检查 | 首次 201，授权重试 200 且 ID 相同、状态为取消后的当前值。部分范围、缺操作权限均拒绝。四路并发只有一条创建记录。有权者的错误指纹仍按原错误码拒绝。execution.7 缺失、跳过均失败 |
| S02 #20 #31 | 与 S01 合并后联合验收。统一任务列表、详情的授权，分页前完成过滤 | 两节点计划仅授权其一时，列表不出现该任务，详情拒绝。混合目标、节点组、资源归属及不同角色均覆盖。页大小为 1 时隐藏项不挤占可见结果，has_more、next_cursor 和每页结果不暴露隐藏项。当前无总量字段 |
| S03 #20 #31 | 与 S02 合并后联合验收。覆盖已批准与已租用任务的全部分页，保留撤权时间界限 | 已批准任务超过 MaxPageLimit，租约按实际并发约束构造，跨页无遗漏、无重复。已批准的受影响任务和已领取任务取消，运行中转停止流程。已终结、其他节点、替代身份后续工作不变。重复撤权不增加审计 |
| S04 #8 #9 #20 #31 #37 #43 | S03。打通用户停用、角色降级、范围缩减与显式撤销 | 从管理接口触发，受影响身份无法继续领任务，已运行工作在安全检查点停。中断重启后继续收敛，未失权工作保留。自然到期不取消已接受工作。复用账号不恢复旧授权 |
| S05 #8 #25 #43 | 已有认证与审批。服务端保存真实验证因子和时间，绑定主体、会话与审批 | 本地 MFA、模拟 OIDC 再认证、错因子、过期、跨主体、自批、续验均有断言。客户端声明无法延长新鲜期。分别验证 24h、2h、30m、15m 审批到期边界 |
| S06 #25 #41 #42 #53 | S05。替换 fingerprint-change-invalidates-approval 跳过项 | 修改目标、参数或实质影响后旧批准不能执行，副作用为零。无关图变化不误拒。并发消费一次性授权最多成功一次，审计可追到计划和任务 |
| S07 #31 #34 #35 #37 #53 | S04。替换 recheck-on-call 跳过项 | 两版 MCP 均先发现工具再缩权，原连接调用、读资源和订阅重新鉴权。缓存不返回旧内容，拒绝有脱敏审计。仅令牌自然到期时区分新请求与已受理任务 |
| S08 #33 #48 | 已有审计接口。预授权创建、撤销与审计同事务 | 分别在写审计时注入失败，业务和审计均不部分提交。重试或重启后业务变更及对应审计各一次，链验证通过 |
| S09 #27 #33 | 同 S08 的故障方法。Healthchecks 绑定事务与外部调用核对 | 本地写失败无残留，外部请求已生效但响应丢失时核对后重试，无重复绑定，通知故障不阻塞原任务 |
| S10 #31 #40 #41 | S04、G04。补自定义角色与组、节点、项目、资源授权管理 | 从管理员入口建受限用户。角色与范围独立，提权不自动扩大 Agent 权限。Viewer 不能写或导出。跨端读、图关系两端、间接影响和后台动作均验权限 |
| S11 #4 #20 | S02。修正同一创建时间的列表游标 | 同时刻多任务跨页，正序、逆序及按范围过滤均无重复和遗漏。无效游标稳定拒绝，旧游标兼容行为有文档 |

### S02 验收记录

[提交 5f2ca58](https://github.com/sagehou/FleetOps/commit/5f2ca586f7fe9cfe6d669b9a918b9e3ce6098f30) 的 [任务报告](https://github.com/sagehou/FleetOps/actions/runs/51684842739/artifacts/17808861290) 中，69 个指定测试通过。TestTaskReadScopeMatchesEveryTarget 对 10 个任务和 8 组权限逐一比对列表与详情。TestAgentTaskReadsRequireLiveOwnedLeaseAndScope 验证缺失读取权限、非持有者、权限收窄和租约到期均被拒绝。

[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51684842739/artifacts/17809276387) 中，authz/task-read-scope-before-pagination 已通过。正式 HTTP 处理器、任务服务和 SQLite 使用合成登录会话。缩权后 6 项任务中 2 项可读，4 项拒绝并留下 4 条拒绝审计。正逆序、每页 1 项、节点过滤和旧游标均已核对。此分支独立基于 a91d251，共 31 项，27 通过，0 失败，4 项基线跳过。未合并的 S01 和 S02 不可相加当作主分支结果。

### S02 验收步骤

1. 核对 [列表与详情服务](internal/controlplane/tasks/service.go#L312) 和 [SQLite 范围过滤](internal/persistence/sqlitestore/task.go#L335)。基线列表按任一节点命中，详情逐项检查。用正式 GET 列表和详情验证差异已消除。
2. 用 A、B 两个节点创建仅 A、仅 B、A+B 三项工作。分别用无范围、仅 A、A+B、实例范围读取，核对所有页的 ID 并集等于可读详情集合。增加节点组、混合资源和撤权后的复查。不允许先分页再丢弃越权项。
3. 统一服务层规则及存储过滤，覆盖所有复用列表的入口。保留领取者租约约束，避免扩大权限。提交 tasks、rbac、integration 的脱敏对照报告。
4. [现有翻页代码](internal/persistence/sqlitestore/task.go#L292) 按创建时间与 ID 排序，游标仅携带时间。S11 单独处理此问题。S03 不能假设旧游标能遍历同一时刻的全部任务。

### S03 验收记录

[提交 0f0f3f3](https://github.com/sagehou/FleetOps/commit/0f0f3f3962417632a37fa84c885c023aa8845c01) 采用单次任务写事务，每批从仍需处理的任务中取第一页，避免相同时间戳的游标遗漏。撤销身份先提交。若后续任务事务失败，调用方须重试显式撤销。写锁持续至处理结束，待通知集合内存占用随任务量增长。

| 证据 | 实测 |
|---|---|
| [任务报告](https://github.com/sagehou/FleetOps/actions/runs/51688490626/artifacts/17810475779) | 70 项指定测试通过。200、201、401 条同时间任务逐 ID 核对通过。通过仓储构造 201 条租约，运行中的任务转为协作停止，其余已领取任务取消 |
| TestAgentRevocationRollsBackAndReplaysAfterRestart | 第 201 条转换审计失败时，任务和审计一起回滚，已提交数为零，未发出任务事件。关闭并重新打开 SQLite 后，身份仍已撤销。并发两次重试后逐 ID 核对审计无重复，后续处理量为零 |
| [集成报告](https://github.com/sagehou/FleetOps/actions/runs/51688490626/artifacts/17808949787) | 通过 Agent 服务显式撤销，日志记录取消 1 条已领取及 201 条已批准任务。独立基线的 30 项集成用例中 26 通过、4 跳过、0 失败。尚未包含 S01、S02 |

### S03 验收步骤

1. 在 `internal/controlplane/tasks/service.go` 的 `CancelOnPermissionRevocation` 核对租约持有者和直接目标两组选择条件。先查 `internal/persistence/sqlitestore/task.go` 的分页排序和时间边界，保留现有组、实例及替代 Agent 语义。
2. 在任务服务测试中分别构造 200、201、401 个已批准任务，覆盖当前页上限及跨页边界，混入相同时间戳、无关节点、已终结任务和撤权之后创建的任务。用预期 ID 集合比较，不能仅比总数。
3. 使用稳定顺序处理受影响任务，避免状态更新让后续页向前移动而被漏读。每个状态变化与审计保持事务一致，仅提交成功后发布事件。若拆为多事务，必须先确定持久恢复和停止新领取的机制。
4. 从显式撤销入口执行首轮、重复请求、处理中断与重启。核对第二次新增取消数为零、每个状态变更的审计唯一、无关任务零变化。把用例加入 tasks 必验清单，PR 链接 tasks、rbac、integration 与 ci-required。
5. S04 单独检查 `internal/controlplane/authsvc/users.go`、`internal/controlplane/agents/service.go` 以及生产依赖装配。先证明触发来自用户管理请求，再引用 S03 结果。直接调用引擎只能验收 S03 的内部行为。

### S11 分页增量

[任务专项](https://github.com/sagehou/FleetOps/actions/runs/51810580737/artifacts/17857987828) 通过 72 项。在 403 条任务中放入 401 条同一创建时间的记录，另两条在前后各相差一纳秒。每页 1 或 200 条，正逆序逐 ID 比较。游标有效期 15 分钟，最多 4096 个，重启或淘汰后从首页重读。页面按请求时的权限和租约返回，不能当作固定快照。

[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51810580737/artifacts/17858158053) 中 27 项通过、4 项跳过、0 项失败。6 条同时间记录在缩权后仅剩 2 条可见。10 种无效请求返回 422 和 refresh_cursor。[MCP 专项](https://github.com/sagehou/FleetOps/actions/runs/51810580737/artifacts/17858725491) 通过 14 项。空值与超长游标由参数校验拒绝，通过格式检查后失效的句柄返回与 REST 一致的恢复提示。

### S04 用户管理变更与任务联动

| 子任务 | 代码边界 | 必验场景 |
|---|---|---|
| S04a 账号停用 | [用户变更事务](internal/controlplane/authsvc/users.go#L257)、[批量撤销](internal/persistence/sqlitestore/agent.go#L354)、[控制面装配](cmd/fleetops-controlplane/main.go#L721) | 两名用户各有 Agent。停用一人后，原会话、注册凭据及 Agent 失效。其发起的待执行任务和对应 Agent 的工作按权限规则停止。另一人的独立任务不变。关闭并重启后结果一致。恢复账号不得恢复旧授权 |
| S04b 角色变化 | 预设角色、[自定义角色](internal/controlplane/authsvc/roles.go) 和现有有效权限求并集逻辑 | 降级、解除角色、归档时比较变更前后的实际权限。保留仍有其他合法授权的工作，不扩大现有 Agent 授权。区分人类任务发起者、Agent 所有者和实际租约持有者 |
| S04c 资源范围变化 | [UserPatchInput](internal/app/auth.go#L325) 与现有 OpenAPI UserPatch 只有角色和状态。先由 #3 协调范围更新契约，衔接 S10 的管理入口 | 缩小节点、组、资源授权时只影响相应任务。混合目标失去部分权限时不得继续执行。验证列表、详情、领取、运行时停止、审计及重启 |

S04 的事务方案须避免在 SQLite 写事务内开启第二个写事务。若权限变更和停止任务分次提交，需在首次提交时持久记录待办、限制新领取并覆盖重启补偿。仅内存回调或要求管理员再次停用账号，均不满足 S04 验收。

### S04a 停用增量

[任务专项](https://github.com/sagehou/FleetOps/actions/runs/51813263499/artifacts/17860162042) 通过 73 项。第 201 次转换审计失败时停用与任务一起回滚，未发布事件。两路并发重试逐 ID 检查唯一转换。确定性测试让停用先于任务创建或领取写入，旧请求均被拒绝。单独检查缺少联动依赖与主体不存在的拒绝行为。

[管理端集成报告](https://github.com/sagehou/FleetOps/actions/runs/51813263499/artifacts/17859401737) 共 27 项通过、4 项跳过、0 项失败。合成会话经真实认证、CSRF 和 PATCH 路由，检查 12 种任务组合。账号审计追加后模拟磁盘满，核对原会话、Agent 密钥、授权、任务和审计均回滚。成功重试后仅 6 项发生转换。重开数据库并恢复账号后，旧授权和任务未复活。运行中任务只到 cancelling，不能认定宿主机已停止。

### S04b 角色变更的执行顺序

1. 列出 [预设角色](internal/controlplane/authsvc/users.go) 和 [自定义角色](internal/controlplane/authsvc/roles.go) 的更新、归档、绑定与解绑入口。写事务内按用户读取前后两次有效权限的并集结果。另一角色仍授予所需权限时，原工作保持不变。
2. 单独核对发起人、Agent 所有者和租约持有者。现有 [能力映射](internal/domain/rbac.go#L528) 将多项写操作能力映射为 resources.read，[任务领取](internal/domain/task_engine.go#L114) 检查目标、能力和范围。先由 #3、#20、#31 确定写操作所需的所有者权限和 Agent 快照规则。仅有读取权限不能作为授予写操作的依据。
3. 对每个角色入口分别验证保留授权、失去最后授权、重新授权三种情况。至少覆盖直接目标与混合目标、两用户绑定同一角色、已有和新增租约、跨页处理、审计失败回滚及重启。验证重新授权不自动恢复历史工作。实际安全检查点和最终状态另由 Agent 证据判定。

### S05a 验收记录

[提交 06eb2ea](https://github.com/sagehou/FleetOps/commit/06eb2ea47edd269103aa936199da3fba0a0e5d95) 的 [approval-reports](https://github.com/sagehou/FleetOps/actions/runs/51692440882/artifacts/17811990405) 和 [stepup-reports](https://github.com/sagehou/FleetOps/actions/runs/51692440882/artifacts/17811558097) 各有 24 项指定测试通过。TestApprovalExpiresByRisk 验证四档审批期限。TestStepUpRefusalIsForbiddenAndAudited 使用合成会话经正式 REST 路由验证第 4 分钟批准、第 4 分 59 秒重试、第 5 分钟提交时返回 403 并写入拒绝审计。TestStepUpRejectionUsesVerifiedTime 验证拒绝记录使用认证时间。

TestStepUpRenewalUsesVerifiedTimeOnce 验证 4 次相同证据并发续验只有一次续验审计，同时写入的 Owner 例外保留。跨主体、过旧和冲突证据均拒绝，审批时刻、到期时间、计划指纹保持不变。以上 stepup 测试在 repeat.log 另有 3 轮竞态检测通过。[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51692440882/artifacts/17810509854) 为 30 项中 26 通过、4 项基线跳过、0 失败。

### S05b 验收记录

[提交 078b96f](https://github.com/sagehou/FleetOps/commit/078b96f8a973a8f63234a67d0ca505a3e7239ab2) 的 [认证专项](https://github.com/sagehou/FleetOps/actions/runs/51695388373/artifacts/17813162518) 验证恢复码登录 6 分钟后另开 TOTP 会话，前者改密仍只有过期的恢复码验证。并发改密只有一个成功。过期、跨账号、撤销场景均拒绝。直接可信 OIDC 登录不记录本地方法，转本地验证后记录 TOTP。

[存储专项](https://github.com/sagehou/FleetOps/actions/runs/51695388373/artifacts/17812917142) 通过 TestSessionMFAMigrationAndRestore。带旧会话的 0039 升级，重启并恢复前后两份快照。旧会话方法为空，新会话方法、时间不变，未知值写入被拒绝。两份专项均无跳过。迁移测试通过一次竞态检测，未纳入额外五轮重复集。[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51695388373/artifacts/17812709768) 为 26 通过、4 项基线跳过、0 失败。S05c 须在 #131 和 #123 合入后切换审批来源，防止合成会话缺字段导致合并后回归。

### S05 分项验收

| 子任务 | 实现边界 | GitHub Actions 必验场景 |
|---|---|---|
| S05a 审批时钟 | [领域审批](internal/domain/plan.go)、[审批服务](internal/controlplane/tasks/plan_service.go)、[续验事务](internal/controlplane/tasks/override.go) | 以认证上下文为准。验证后第 4 分钟批准，第 4 分 59 秒重试，第 5 分钟执行拒绝。拒绝决定同样记录验证时间。仅原审批人能以更新证据续验。4 个相同请求并发，保留同时写入的 Owner 例外及一条续验审计。四档审批期限前 1 纳秒成功，到期拒绝 |
| S05b 会话来源 | [签发和轮换](internal/controlplane/authsvc/login.go)、[会话记录](internal/persistence/auth.go)、[SQLite](internal/persistence/sqlitestore/auth_accounts.go) | 逐条核对 TOTP 登录、首次绑定、恢复码、密码轮换、OIDC 和存量会话。原登录验证已超时，改密码后旧会话均失效，新会话仍不具备新鲜 MFA。密码轮换不得继承其他会话的验证。新增迁移只追加，复核从旧库升级、重启、备份恢复以及未知方法拒绝。不得从账号已绑定因子反推实际使用方法 |
| S05c REST 审批来源 | [REST 适配器](internal/controlplane/httpapi/plan_handlers.go) 与正式认证、CSRF、审批、审计和 SQLite | 用真实登录签发会话，分别以正确、错误、缺失因子批准或拒绝。旧会话、不同主体、已撤销会话或仅有 OIDC 泛化 MFA 声明无法产生本地因子证据。拒绝不产生业务变更，审计可追溯。用 #123 的真实 TOTP 会话验收正向路径，禁止为兼容测试接受客户端自报因子 |
| S05d OIDC 再认证 | [OIDC 回调](internal/controlplane/authsvc/oidc.go) 与 [身份声明](internal/auth/oidc.go)。沿用 #8、#25，先核对 #3 的契约 | mock Provider 覆盖显式信任、验证时间、确切因子、issuer + subject、一致的会话与单次挑战。无信任或缺失可核验信息转本地 MFA，错误用户、过期、未来和重复回调拒绝。不能将回调时间或令牌签发时间当作验证时间。现有 step_up_method 只含 webauthn、totp、recovery_code，通用 mfa/otp 声明不能直接记成上述任一项 |

升级时必须区分新写入的记录和旧审批。旧记录无法还原真实验证时间，S05a 的运维约束为最后一个旧写入者停止后，暂停高风险与关键风险提交满 5 分钟。S05b–d 仍需核实认证服务实际提供的证据，时间测试通过不代表因子来源已可信。

### S08 验收记录

[提交 67ac079](https://github.com/sagehou/FleetOps/commit/67ac0794dd0d4652e516c473a6dd2d8505e4ea34) 的 [MCP 导出专项](https://github.com/sagehou/FleetOps/actions/runs/51710363764/artifacts/17818138463) 通过 45 个指定测试。TestExportGrantRequiresTransactionalWiring 和 TestExportGrantAuditTransaction 覆盖以下步骤，事务用例另通过三轮竞态重跑。使用合成身份、真实 SQLite 和链式审计服务，授权记录和追加审计在同一库中提交。身份和范围来自另一套测试装配，范围拒绝由测试替身记录。[审计专项](https://github.com/sagehou/FleetOps/actions/runs/51710363764/artifacts/17818448297) 无跳过，含并发追加和脱敏。[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51710363764/artifacts/17819024457) 为 26 通过、4 项基线跳过、0 失败。


1. 以正式 MCP 导出服务、SQLite 和 #33 审计服务构建测试。验证缺少授权存储或审计能力不能装配。用合成 Agent、账号与节点核对范围拒绝，不能留下成功事件。
2. 创建、撤销各在审计写入后注入失败，检查服务返回空结果。关闭并重新打开同一数据库，核对授权列表、活动授权、审计序号、链头与操作前一致。
3. 回滚后重试，两个并发撤销一个成功、一个冲突。重启后只保留一条已撤销授权和创建、撤销各一条审计，编号、主体、范围和结果均可核对。使用 #33 的 VerifyChain 验证全部事件。
4. 申请字段仍用 preauthorization_id。历史审计中该字段会被通用脱敏规则屏蔽。新增创建与撤销事件使用 grant_id 记录服务端生成的 UUID。创建响应丢失后的去重仍需业务幂等契约，不能用回滚后重试代替。

### S09a/b 验收记录

[提交 0ac1a84](https://github.com/sagehou/FleetOps/commit/0ac1a84fc559dc16ef639656bf5a4a3b6842042c) 的 [Healthchecks 专项](https://github.com/sagehou/FleetOps/actions/runs/51737251516/artifacts/17829873900) 通过 25 项，另 5 轮竞态重跑 125 次通过。TestHealthchecksInsertAuditRollback、TestHealthchecksStopAuditRollback、TestHealthchecksThresholdAuditRollback 在真实审计追加后注入失败，重开 SQLite 核对链头、绑定和待发记录。失败和恢复各回滚一次，模拟远端共收到 4 次请求，本地提交 2 次结果、各一条阈值事件。TestHealthchecksLateWorkAfterUnbind 验证暂停、入队、投递晚于解绑。TestHealthchecksOverlappingDelivery 的 3 次外部尝试仅计 2 次失败和 1 次告警。自动暂停失败时保留诊断并停止向停用节点投递。无法确认远端检查是否仍有绑定时不执行补偿。

[审计专项](https://github.com/sagehou/FleetOps/actions/runs/51737251516/artifacts/17829352301) 的并发追加、篡改检测和脱敏通过。[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51737251516/artifacts/17829916431) 为 26 通过、4 项基线跳过、0 失败。本项只验收服务和本地事务，外部状态核对及入口分别见 S09c、M12。

独立复核后增补两项。TestHealthchecksLateBindingConflict 验证托管与关联两种并发冲突都返回 ErrConflict，重开后只保留胜出方的绑定和审计。TestHealthchecksDisabledNodeCannotEvictPendingWork 将队列容量设为 1，停用节点在自动暂停失败后收到迟到通知，其他节点的待发记录保持不变。

### S09 分项验收

| 子任务 | 改动范围 | 故障与验收 |
|---|---|---|
| S09a 本地绑定事务 | [绑定服务](internal/controlplane/healthchecks/service.go) 的托管创建、关联已有检查、暂停、解绑、节点停用处理 | 把本地绑定变更、必要的待发送记录终止和 #33 审计一起提交。在审计追加后注入失败，重新打开数据库验证三者均未变化。并发暂停和解绑不恢复已解绑状态。外部请求留在事务外，已有检查不能因本地失败被暂停或删除 |
| S09b 投递结果与阈值 | 同文件 deliverPing 和 [投递仓储](internal/persistence/sqlitestore/healthcheck.go) 的尝试次数比较更新 | 事务内重读绑定，投递结果、计数和跨阈值审计同事务。覆盖失败阈值、恢复、并发解绑、超时和审计失败。无重复计数、无已停用绑定复活。原任务状态始终不受通知失败影响 |
| S09c 远端结果不确定 | [HTTP 适配器](internal/controlplane/healthchecks/client.go)、#27 和 #3/#4 的请求去重及重启核对契约 | 当前 API 按 UUID 获取、创建和暂停。若创建成功但响应丢失，客户端没有 UUID，不能仅凭名称认领已有检查。先确认远端可用的唯一关联和查询机制。模拟对端已成功、客户端超时、重启并重试。结果无法确认时保留可查状态，禁止盲目重建。暂停可按 UUID 核对。不得将仅本地唯一索引作为远端不重复证明 |

### S09c 远端核对契约提案

[Healthchecks Management API v3](https://healthchecks.io/docs/api/) 的创建参数 unique 会在匹配时**更新已有检查**并返回 200，新建返回 201。按 slug 查询允许多个匹配。只读密钥的响应省略 UUID 和 ping_url。默认配置下，暂停后到达的 ping 还可能恢复检查。这些行为限制了自动补偿的安全范围。

| 先后顺序 | 需要 #3、#4、#27 明确的行为 | GitHub Actions 故障场景 |
|---|---|---|
| 1 | 请求首次提交前持久保存作用域、调用者、参数摘要、生成的操作编号和远端项目关联。相同编号不同参数拒绝。定义未决操作的查询与授权 | 写盘失败时零 HTTP。两个相同请求并发只发一次。重启后仍能按相同请求查询结果，不泄露密钥、完整 ping URL 或其他用户信息 |
| 2 | 仅对新建托管检查附加不可复用的关联标识，禁止按名称或 unique 更新已有检查。缺 UUID、结果不唯一、项目变化或来源无法确认时保留未决，禁止自动绑定、重新创建或暂停 | 服务端已创建后丢响应。分别模拟读回零条、单条但参数不同、多条、延迟出现及只读凭据。核查原有检查字段与历史完全不变，明确可信归属所需证据 |
| 3 | 暂停按 UUID 查询状态并记录结果，防止旧的在途投递导致远端恢复。评估仅在新建托管检查时设置 manual_resume。已有检查设置变更须明确确认 | 模拟暂停已生效但响应丢失、暂停后旧 ping 才到达、恢复过程中解绑或改绑。最终本地状态、待发数、远端状态和审计须一致，未能核实则可查询且不重复执行 |
| 4 | 外部调用前持久化尝试意图和次数上限，记录绑定版本。新的绑定或重新启用节点时，旧请求不能改变新绑定的状态 | 审计连续失败并重启后，远端尝试次数仍有上限。核对并发改绑、节点重新启用、旧通知晚到及无法判断远端是否生效时的状态和审计 |

## P0 发布治理与契约

| 任务及原需求 | 责任与交付物 | 通过条件 |
|---|---|---|
| G01 #1 #29 #56 | 发布负责人逐项复核 [22 项发布声明](docs/RELEASE-NOTES.md)，拟定已发版勘误，登记下版纳入、关闭、延期项，更新 #56 | 每项能追到入口、关联 Issue、证据或缺口。保留历史 tag 和校验值。#7 归 #6，#27 继续按 Healthchecks 跟踪 |
| G02 #2 | 仓库管理员落实 main 的 PR、审查和必需检查规则 | 通过 GitHub API 回读实际生效规则，按 [CI 规则](docs/CI-REQUIRED-CHECKS.md#L312) 确认强制 PR、至少一人审批、推送后旧审批失效、分支保持最新、ci-required、禁止强推和删除。当前账号无管理权限，不能据一次 CI 成功宣称已启用 |
| G03 #16 #53 #29 | G01。维护版本必验用例表，验收报告由实际断言生成 | 在 Actions 用伪造的缺项、Skip、失败、缺报告和 SHA 不一致测试门禁，全部应拒绝。聚合报告逐步记录执行结果。四个跳过项分别由 S01、S06、S07、W04 补齐，逐条判定，不能只看不变量覆盖总数 |
| G04 #3 | 契约负责人建立路径、方法、鉴权和错误码双向检查 | 对照 OpenAPI 与生产路由，登记审查列出的 16 个缺失组合，逐项关联 M01、M03、M04、W03、W10、E04。反向补漂移、Watchtower、MCP 兼容会话、MCP 客户端及 Skills，已有差异只减不增，候选范围内差异归零，生成可复现 |
| G05 #29 #34 #35 | G01、G04。统一发布范围与服务端能力开关 | 关闭的功能不出现在控制台、CLI 能力发现及 MCP 清单。直接发起请求、旧凭据和后台调用都不能产生被禁用的副作用。保留建号、纳管、偏好及受限策略管理所需操作 |

### G04a 验收记录

[提交 a9c25fd](https://github.com/sagehou/FleetOps/commit/a9c25fdbee159a437cc3ba3ef0f95207a48b6637) 的 [contract-reports](https://github.com/sagehou/FleetOps/actions/runs/51741455578/artifacts/17831513170) 记录了 114 个不同操作。OpenAPI 和启用可选依赖的 HTTP 测试装配各有 98 项，47 项在本次检查范围内一致。另有 67 项[已登记差异](https://github.com/sagehou/FleetOps/blob/a9c25fdbee159a437cc3ba3ef0f95207a48b6637/internal/controlplane/httpapi/testdata/route-gaps.txt)，仍需分别处理。

| 差异 | 数量 | 分类与处理 |
|---|---|---|
| 缺少注册 | 16 | 版本与偏好、节点、组、审计、导出、MCP 管理 |
| 缺少 OpenAPI 声明 | 16 | 漂移、Watchtower、客户端配置和 Skills 共 15 项，另有兼容会话 DELETE /mcp |
| 凭据方式不同 | 35 | 33 项继承 Bearer 与 Cookie 而实际只走会话，1 项签名密钥轮换只走签名，POST /mcp 声明仅会话而实现另有 Bearer 和 Agent 签名分流 |

TestRouteContractDetectsDrift 的 11 个场景通过。TestRouteContractInventory 验证 13 个匿名入口，并经正式注册服务验证缺失、仅 Cookie、过短 Bearer、过长 JSON 引导凭据均为 401。过短和过长令牌已按既有错误契约修正。MCP 的 POST 与 DELETE 分别验证四种拒绝响应，旧 SSE 的六次请求均返回 405。[MCP 专项](https://github.com/sagehou/FleetOps/actions/runs/51741455578/artifacts/17831586844) 4 项通过。[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51741455578/artifacts/17830618421) 为 26 通过、4 项基线跳过、0 失败。契约检查中的身份验证使用拒绝型替身，不能证明有效凭据与业务成功。

### G04 契约差异处理顺序

1. G04a 固定双向差异清单并验证未登录错误。检查实际挂载的 REST 操作，单独检查 `POST /mcp` 和兼容会话 `DELETE /mcp` 的凭据分流与错误响应。注册检查无法证明业务成功，协议认证仍按 S07 验证。
2. G04b 由 #3 与 #8、#9、#13、#34、#37 确认各操作接收的身份与凭据。全局允许 Bearer 的声明不能作为接受任意令牌的依据。Agent 换签名密钥时须保留原签名与持有证明。明确浏览器、CLI、MCP 及 Agent 调用的边界，按身份分别验证正负向请求。
3. 已声明但未注册的操作按 M01、M03、M04、W03、W10、E04 逐项补齐。已注册但未声明的操作按 M06、X01、X02、S07 交给 #3 维护契约。同步公开文档与生成物，在同一 PR 删除对应差异记录，检查调用端和生产装配。
4. 在候选版本的实际启用配置上重跑。所有纳入范围的差异清零，禁用能力按 G05 验证。G04a 仅作为下游排期的检查基础，完整 G04 仍须逐项消除差异。

### G04b 人类 CLI 使用的接口

按 [#13](https://github.com/sagehou/FleetOps/issues/13) 和 [#142](https://github.com/sagehou/FleetOps/issues/142) 逐项确认凭据。当前 [CLI 客户端](internal/cli/apiclient/client.go) 只实现下列读取。在 G04a 已登记的 33 个仅接受 Cookie 的 REST 操作中，首批 CLI 的业务读取对应其中 3 个。其余 30 个操作不能因 CLI 需要读取而直接增加 Bearer 支持。

| 命令 | 客户端请求 | 现状与交付条件 |
|---|---|---|
| health | GET /api/v1/health/live 或 GET /api/v1/health/ready | 公开探针。返回健康状态不能证明登录成功 |
| [login](internal/cli/command/auth.go#L84) | GET /api/v1/profile | M01 尚未注册。登录在保存凭据前要求成功读到本人的 Profile。M08 需明确人类凭据签发、MFA、撤销与过期 |
| [nodes list、node get](internal/cli/command/nodes.go#L85) | GET /api/v1/nodes 和 GET /api/v1/nodes/{nodeId} | CLI 提交 Bearer，服务端读取浏览器会话。测试须使用正式 CLI 与控制面验证当前范围、跨节点拒绝和分页 |
| [collection-policy get](internal/cli/command/nodes.go#L192) | GET /api/v1/nodes/{nodeId}/collection-policy | 同一身份读取本节点的有效采集策略，范围缩减后重读必须拒绝 |
| [node metrics](internal/cli/apiclient/client.go#L800) | 客户端本地报告缺少契约 | M05 先定义历史指标查询。Agent 上报不能替代按节点、标签和时间窗读取 |

对这三项读取和 Profile，要求分别验证有效的人类身份、无凭据、过期、撤销、MCP 凭据、Agent 凭据、另一账号及范围变化。核对失败码、拒绝审计及日志脱敏。身份方案仍由 #142 决定。

### 实现前必须解决的三处差异

| 决策 | 待统一的行为 | 建议与验收证据 |
|---|---|---|
| D01 #20 #47 | 原需求按资源自适应同步或异步并复用任务引擎，现有导出采用独立异步 worker | 建议按原要求接入统一任务语义，明确阈值、取消、失败清理和重启规则。若坚持仅异步，先通过 Issue 或 ADR 修订基线，阻塞 E03 |
| D02 #48 | 原需求默认 5 MB 阈值切换 Resource 与 HTTPS，现文档规定超限拒绝 | 建议保留原要求，明确阈值单位、等于阈值的分支、客户端能力、Range 和撤权。若决定仅小包，修订需求和发布说明，阻塞 E05 |
| D03 #1 #55 | 当前组件可按适配器能力回滚，主规约禁止未批准的隐式回滚 | 建议统一为默认无回滚，任何补救操作必须受明确计划、审批和审计约束。健康检查失败且未批准时断言零回滚，阻塞 W14 |

三个决定各自记录在 Issue 或 ADR，附最终条款、受影响的契约与自动化场景。决议前保持相关能力未验收，不将本计划建议当作已批准的产品决策。

## P1 只读监控与账号管理

| 任务及原需求 | 前置与交付物 | GitHub Actions 验收条件 |
|---|---|---|
| M01 #3 #4 #8 #57 | G04。补版本、能力与 Profile 读写 | GET version、capabilities 及 GET/PATCH profile 对齐契约。验证未登录、非法语言和时区、不同用户隔离、持久化及重启 |
| M02 #6 #12 #57 | M01。接通会话、设置和共享词典 | 两个隔离浏览器上下文用同一账号同步。显式选择优先于账号、浏览器、en-US。语言即时更新，时区独立，机器字段不变，词典校验通过 |
| M03 #3 #9 #11 #31 | S10、G04。补节点编辑、删除与生命周期转换 | 按契约测试 3 个操作的合法与非法状态，未授权拒绝。活动任务、身份和关联对象按已定义策略处置，无静默删除 |
| M04 #3 #11 #12 | S10、G04。补组列表、创建、读取、删除和策略继承 | 两个组不同授权，列表和明细不泄露。模拟离线重连，核对全局、组、节点覆盖顺序、版本和回退 |
| M05 #3 #10 #32 #84 | G04。打通有界历史指标查询服务与 REST | 同名两网卡、两个挂载点、两个 unit 的聚合互不混淆。Gauge、Counter、状态转换、时间窗、分页、空数据、越界查询和重启回读准确 |
| M06 #17 #18 #22 #23 | G04。补 Docker、Compose、systemd 和观测接口契约与授权读回 | 真实临时 daemon 和模拟 systemctl 产出正确项目、unit 和 timer。区分无数据、关闭采集、无权、已失联。漂移 Diff 脱敏，Watchtower 只观察 |
| M07 #6 #12 #57 | M02、M04–M06。替换节点详情、图表及组筛选占位 | 生产 Web 包连临时控制面，断言可见数值、单位、时间、分组、详细资产、无权限状态和窄屏交互。接口错误不能伪装成零值 |
| M08 #3 #8 #13 #37 | G04、M01。明确人类 CLI 登录、MFA、凭据存放与撤销契约 | 正式 fleetopsctl 连接正式服务，验证成功登录、凭据文件权限、登出、撤销拒绝。Agent 和 MCP 身份不可混用，日志无凭据 |
| M09 #13 #57 #84 | M05、M08。补 CLI 业务读取 | 运行 health、nodes list、node get、node metrics、collection-policy get，核对分页、超时、错误码和退出码。中英输出可切换，JSON 结构和值稳定 |
| M10 #14 #34 #35 #37 | M05、S07。接 MCP 指标源及客户端互通测试 | 2026-07-28、2025-11-25 Streamable HTTP 各以独立客户端完成初始化、发现、读取。拒绝 HTTP+SSE、过期、超范围和过大查询，禁用 OIDC 仍可按授权工作 |
| M11 #8 #57 | M02、S05。补 OIDC 配置管理，另按基线确定 Passkey 范围 | 两个模拟 Provider 以 issuer 与 subject 区分，同邮箱不自动绑定，停用后本地 MFA 和恢复码仍可用。未实现的因子不列入能力 |
| M12 #15 #27 | S09、G04。接通知失败与重试、Healthchecks 创建绑定和暂停入口 | 模拟 Gotify、Healthchecks 的超时、限流、重复请求和恢复，重试有界，失败可查，绑定可撤销，操作者和结果可审计 |
| M13 #5 #9 #10 #16 #53 | M03–M10。建立只读主流程 | 空库创建 Owner，MFA 登录，注册 Agent，上报带标签数据，动态修改策略，离线补报、重复 ACK、重启。REST、Web、CLI、MCP 对同节点同时间窗的可比字段一致，越权均拒绝 |
| M14 #4 #28 #32 | M05。明确负载与延迟目标，发布容量报告 | 先在 Issue 定义负载档、事务延迟上限及采样方法，再跑正常、异常、高频写入和离线补报。报告 CPU、内存、磁盘、WAL、吞吐、错误数和 p50/p95/p99。超标、未定阈值或无原始结果均不得判定达标，不承诺未经测量的节点数 |

## P1 受控运维

| 任务及原需求 | 前置与交付物 | GitHub Actions 验收条件 |
|---|---|---|
| W01 #5 #20 #31 | S03、S04。实现有界长轮询、公平候选和能力交集 | 队首至少 33 条属于其他离线节点，目标 Agent 可取得后续工作。验证超时、唤醒、请求取消、重试原租约、降权和本机缺能力，等待期间不长期占用写事务 |
| W02 #19 #20 #33 | W01。补任务日志、资源锁和断点证据 | 同资源写互斥，不同资源可并行，读操作按策略执行。日志按任务授权、截断、脱敏。重复上报、断电重启和迟到结果不改写终态，缓存和日志有硬上限 |
| W03 #20 #25 #33 #42 #43 #57 | S06、W02、S11、G04。接任务列表、详情、审批、取消及审计查询 | 正式 Web 创建预览、查看完整影响、提交或拒绝、撤销或取消，查到同一 Task、Plan 和审计。只读用户不能审批，跨范围列表、分页和详情均过滤 |
| W04 #20 #42 #43 #53 | W02、S05。替换 unknown-result-reconciled 跳过项，接有次数上限的现场只读核对 | 注入执行后断线和重启，状态进入 Unknown。用新现场证据核对，无法判定时保持 Unknown。不重复执行非幂等动作，重试次数与最后证据可读 |
| W05 #25 #42 #43 #44 | W03、W04。补人工核对和 Owner 风险解除入口 | Admin 限非 Critical，Owner 可处理全部，均需新 MFA、原因和结构化证据。已应用、未应用、部分应用、未解决四种结果均覆盖，原证据不可改，更正仅追加。解除只限计划声明的关系阻塞且仅消费一次 |
| W06 #40 #41 #31 | G04、S10。接资源冲突裁决、历史及关系变更 | 同优先级冲突不静默覆盖，授权裁决后能追溯来源、前后值与操作者。任一端不可见时外部结果不泄露关系，内部影响分析仍完整 |
| W07 #35 #40 #41 | W06、S07。发布独立 MCP 多跳查询并使缓存随权限失效 | 有环图验证深度、分页、路径、截断、双端过滤。撤权后重放旧查询无泄露，计划遇到无权的受影响资源应拒绝 |
| W08 #21 #30 #52 | W01–W05。按发布包运行非特权 Agent 和受限 helper | 只开放固定操作。用临时 Docker 和 fake systemctl 核对批准动作只执行一次、失败停止依赖、可安全独立步骤继续，回传结果和审计。参数不符、无权限、签名失效均拒绝 |
| W09 #21 #52 | W08、W06。补 Compose 服务固定操作和批量熔断 | 仅已纳管服务可操作，验证目标解析、分批、取消、达到熔断条件停止后续批次。不得接管 Watchtower，不提供通用命令 |
| W10 #34 #35 #36 | W03、W07、S07。补发现和租约管理、普通资源与 Critical 订阅 | 主协议和兼容协议按能力协商。普通更新可合并，Critical 持久化并及时投递。断流、租约到期、重新订阅、状态回读和权限变化均可核对 |
| W11 #22 #54 #52 | W08、M06。接 systemd 纳管、漂移确认和 Drop-in 提案 | 按随包 unit 权限只允许写指定目录。纳管、脱敏 Diff、审批、reload、健康检查全程可查。外部变更拒绝覆盖，失败保留证据 |
| W12 #24 #26 #52 | W08。打通软件包检测、计划及受限执行器 | 从 Agent 正常上报的 apt/dnf 清单创建计划，无直接补库。非特权 Agent 仅能提交已批准包版本，清单漂移和维护窗口外拒绝 |
| W13 #20 #24 #26 | W12。补升级批次、节点锁、健康与失败熔断 | 两个以上合成节点验证并发冲突、首批超限后不派发、离线、重启、健康失败及 Unknown 核对。重复报告不重装 |
| W14 #17 #21 #22 #41 #55 | D03、W09、W11。接本地 Compose 快照、版本、Diff 和批准恢复 | 本地文件权威。验证影响范围、并发编辑、替换、符号链接、离线、健康失败和可选 Git 失败。敏感源不上传明文，未独立批准的回滚次数为零 |
| W15 #16 #20 #21 #36 #53 | W01–W10。将纳管主流程延伸到受控操作 | 在生产入口提出计划、人类批准、Agent 执行、核验、审计并经 MCP 读回。重复请求只产生一次宿主副作用，拒绝路径零副作用。各专项能力另附 W11–W14 结果 |

## P2 证据、客户端与恢复

P2 表示建议开发顺序。凡已纳入候选版本的能力，都必须先通过对应验收。

| 任务及原需求 | 前置与交付物 | GitHub Actions 验收条件 |
|---|---|---|
| E01 #44 #45 | W03、W05。补证据预览与隔离处置 | 校验任务、计划、身份、时间、来源与缺失原因。核心证据不全拒绝。双阶段脱敏，ClamAV 超时、不可用、隔离、复扫及 MFA 释放按策略判定 |
| E02 #44 #45 #46 | E01。将标准打包器接入实际生产路径 | 实际下载并用独立工具解包 Web AES-256 ZIP 和严格脱敏普通 ZIP。均有 README.txt、manifest.json，整包 SHA-256 与响应及外部校验文件一致。Web 每包独立 32 字符密码只展示一次，存储、日志及 MCP 没有明文密码 |
| E03 #20 #47 | D01、E02。落实导出调度、配额和取消 | 按决议测阈值两侧和边界。相同键返回相同 Export ID，用户间公平、用户内 FIFO。超限、空间不足、取消或崩溃后无半包可下载，临时目录 0700、文件 0600 |
| E04 #3 #28 #47 | E03、G04。接 Web 创建、列表、详情、下载、删除与持久清理 | 实际 HTTP 验证 ETag、Range、If-Range、续传重鉴权。默认 24h 到期停新下载，已有下载限宽限时间。主动删除或撤权立即终止，失败重试及重启可恢复。元数据与下载记录分开保留 |
| E05 #37 #48 | D02、E04、S08。按预授权交付普通包 | 阈值下、等于、超出分别验证交付方式。HTTPS 入选时必须真实断点续传。白名单、Viewer、同用户异 Agent、下载中撤权逐项断言，记录创建与实际下载身份。禁止通过 MCP 取 AES 或密码 |
| E06 #28 #33 #49 | E04、S05。接申请、批量保全、解锁、复核及清理保护 | 模拟 90 天复核和 MFA 解锁。清理与保全并发时受保护包和关联审计不能被删除，源日志仍按原策略到期，解锁后恢复清理 |
| E07 #44–#49 #53 | E01–E06、W15。延伸生产流程至导出、撤权和清理 | 同一任务导出、独立解包、核对来源、撤权中止、保全与到期清理形成连续证据。报告仅保留脱敏数据，不上传临时密码和原附件 |
| X01 #38 #57 | G04、M02。接 Skills 管理和客户端安装维护 | 临时客户端目录及模拟 GitHub 来源验证全局、项目和自定义路径、锁定版本、来源错误、安装、升级与卸载。停用 Skills 不影响 MCP 授权 |
| X02 #39 | X01、M08。接支持平台密钥库和可选更新 | 在声明平台验证密钥读写、不可用时的安全行为、手工编辑冲突、备份与回滚。Skill 和配置可独立回滚，日志无密钥 |
| X03 #50 | W08、G01。确定 FleetOps 与 RestFleet、vps-backup 的分工，接选定备份对象 | 使用临时文件、卷、数据库、配置和隔离 Local/S3/SSH 后端，验证对象选择、凭据隔离、快照和失败重试。控制面快照单独验收 |
| X04 #51 | X03、W05。实现受管应用冻结、一致性备份和影子恢复 | 经预览、审批、执行后核对内容和应用健康。注入中途失败，保证解冻、部分结果可见、无未经批准的覆盖，恢复演练不接触生产数据 |

## 22 项发布声明与验收任务对照

以下为 [v0.1.0 发布声明](https://github.com/sagehou/FleetOps/blob/a91d25188a9290d1b33bedf0a58c94d0bb571da4/docs/RELEASE-NOTES.md#L11-L32) 的勘误建议。G01a 记录各项证据边界。G01b 由发布负责人逐项确认下版范围。未决项保留原验收要求。历史标签、公开资产和校验值保持不变。

基线集成测试跳过的 4 项依次是重复提交、指纹变化、未知结果核对和 MCP 逐次鉴权，分别对应 S01、S06、W04 和 S07。另有安全不变量 persistence.4 缺少登记证据，交由 R01 处理。

| 原声明序号与内容 | 基线证据与限制 | 必须核查的任务 | 交付判据 |
|---|---|---|---|
| 01 控制面、Web、CLI、Agent | 已有双架构产物。CLI 缺人类登录和业务查询闭环 | M08、M09、M13、R01、R02 | 双架构可用，真实认证业务查询成功 |
| 02 人类登录、MFA、OIDC | 本地登录有证据。再认证时间和因子来源仍需联验 | S05、M11、M13 | 本地与模拟身份源均能完成对应流程 |
| 03 注册、签名、混合 TLS | 注册、身份和轮换有专项。仍需随包代理及 TLS 矩阵 | M13、R02 | 重复注册拒绝，轮换与代理矩阵通过 |
| 04 RBAC、范围、即时撤权 | 任务分页、重放、用户降权和停用联动待补 | S01–S04、S07、S10、S11 | 各入口和后台任务的有效权限一致 |
| 05 心跳、采集、异常 | 上报与聚合有证据。历史查询、容量和延迟待验 | M04、M05、M13、M14 | 真实回读、分级与退避、重启与容量可复核 |
| 06 Docker、Compose、systemd 资产 | 有采集与发现。详细资产缺统一读回及展示 | M06、M07 | 可见数据与实际采集一致 |
| 07 任务、计划、审批 | 审批漂移、未知结果与用户审批入口未完整验收 | S01–S06、W01–W05 | 提交、核验、取消、未知结果全程可追溯 |
| 08 生命周期、升级、Drop-in | 部分依赖替身或直接调用。受限权限下的执行待验 | W08、W09、W11–W13、W15 | 随包权限下按批准内容执行 |
| 09 Compose 配置恢复 | 组件存在。补救动作与批准范围须先统一 | D03、W14 | 保留本地变更，禁止隐式回滚 |
| 10 资源图、依赖与影响 | 图存储和查询存在。写操作影响快照待接入 | W06、W07、S06 | 双端授权、可追溯的影响快照 |
| 11 审计与锚定 | 链验证有专项。部分业务变更与审计分次提交 | S08、S09、W03、R02 | 状态与审计一致，检查点和锚定可复核 |
| 12 MCP 双协议 | 有双版本测试。外部客户端和代理断流仍待验 | M10、W10 | 外部客户端互通及不支持的传输拒绝 |
| 13 MCP 工具、任务、MRTR、订阅 | 发现后撤权、任务进度与重新订阅未闭环 | S07、M10、W07、W10、W15 | 读写分开验收，断流后能重新读取结果 |
| 14 MCP 凭据、配额、配置 | 令牌及配额有专项。配置维护与停用联动待验 | S04、S07、X02 | 轮换、撤销、限流与密钥存放验证 |
| 15 Gotify、Healthchecks | 已有服务。用户入口和远端不确定结果仍待验 | S09、M12 | 可创建、查询失败、受控重试 |
| 16 证据生成和导出 | 正式打包路径缺包内清单和 Web AES 一次性口令流程 | D01、E01–E04、E07 | 从生产下载文件独立解包和核对 |
| 17 MCP 导出和撤权 | 预授权有实现。超限行为、断点交付与撤权待验 | S08、D02、E05、E07 | 预授权与传输中撤权均生效 |
| 18 Skills | 安装服务有证据。客户端维护及更新冲突待验 | X01 | 分发、安装、维护和卸载可重现 |
| 19 Legal Hold | 保全存储存在。申请、解锁和定期复核缺用户路径 | E06、E07 | 复核、并发保护、解锁后清理 |
| 20 应用恢复与演练 | 已覆盖控制面影子恢复。受管业务恢复待验 | X04 | 受管应用恢复后业务健康可验证 |
| 21 Restic 异地副本 | 已有控制面快照适配器。备份对象和后端实测待明确 | X03 | 分别验证所支持的后端和备份对象 |
| 22 国际化 | 双语目录已有校验。账号偏好与跨设备同步待接入 | M01、M02、M07、M09 | 双语目录、独立时区与账号同步 |

## 发布验收

| 任务及原需求 | 前置与交付物 | GitHub Actions 验收条件 |
|---|---|---|
| R01 #4 #5 #28 | 每个候选版本。持久化、升级和恢复报告 | 空库与支持的旧版本迁移，将生产 Control Plane 和 Agent 的独立库路径及各自数据读回接入 persistence.4，验证 SQLite WAL、busy、磁盘满、损坏、停机和隔离恢复。核对业务行、审计完整性、在途状态和保留策略 |
| R02 #2 #29 #30 #31 #33 #52 | G01、G03。候选 SHA 的安全审查与双架构发行包 | AMD64 原生及 ARM64 QEMU 运行随包程序和配置。验证身份轮换、代理与 TLS 策略、路径和命令边界、授权拒绝、重放与审计完整性。提交 SBOM、依赖与镜像扫描、digest、校验和及来源证明 |
| R03 #16 #29 #53 | G01–G05、R01、R02、所选能力的必验流程。汇总可追溯清单 | 同一候选 main SHA 的必需检查全绿。逐项比对声明、真实入口、用例结果、构件和限制。故意缺一项时发布流程拒绝。发布说明含升级说明、兼容矩阵、未支持项与容量报告 |
| R04 #29 | R03。发布负责人授权的 tag 流程 | tag 解引用等于已通过门禁的 main SHA，发布流程再次核对检查结论，生成不可变版本产物。下载核对清单、镜像及两架构摘要与来源记录，失败不得出正式版本 |

### R01a 数据库隔离验收记录

[提交 29a046e](https://github.com/sagehou/FleetOps/commit/29a046e4c4ad59de9678a1c6fcb795f0b0a796c8) 的[纳管报告](https://github.com/sagehou/FleetOps/actions/runs/51744613713/artifacts/17831634496)在步骤 10 和 16 分别检查首次纳管、两端重启重连。重新只读打开两个真实进程的数据库，验证文件身份不同、均为 WAL、全部业务表名没有交集，并核对控制面的该 Agent 心跳、本机身份和配置版本 1。排除 SQLite 自身保留表。未来有意复用业务表名时需重新评审断言。

[集成报告](https://github.com/sagehou/FleetOps/actions/runs/51744613713/artifacts/17831674588)中，TestProductDatabaseIsolation 和 TestDatabaseIsolationGate 通过。覆盖同路径、硬链接、缺文件、双向混表、错误身份或版本、心跳缺失、非 WAL。缺阶段、误登记为替身、用例遗漏、失败或跳过均不能通过全量集成门禁。JUnit 与两份验收 JSON 已核对。

该分支的 persistence.4 仅关联 e2e/cross-module-vertical-slice。安全不变量共 12 项覆盖、3 项跳过、0 项待验证。业务用例仍为 26 通过、4 跳过、0 失败。mcp.1 的传输用例已通过，但逐次授权仍跳过。R01b 继续核对升级、备份恢复、故障和保留策略，R03 须在同一候选 SHA 重验。

### 分阶段放行条件

| 交付目标 | 需通过的工作 | 暂缓条件 |
|---|---|---|
| 只读监控候选 | G01–G05、S01–S11、M01–M10、M13、M14、R01–R03。若包含 Provider 管理和通知，追加 M11、M12 | 任何未验收的写入、证据或恢复能力仍可调用，或跨端数据与权限不一致 |
| 受控运维候选 | 只读范围加 W01–W10、W15。仅开放已验的操作类型，逐类追加 W11–W14 | 暴露写 MCP 时 #20、#21、#25、#30、#31、#33、#34、#36、#42、#43、#52 任一证据不足 |
| 证据导出候选 | 经批准的上游范围、D01–D02、E01–E07，核对 ADR-0009 | #44–#49 任一必需证据缺失，或者只验证库函数、只读内部文件 |
| 完整现有声明 | 逐项回填全部范围，包含 M11、M12、D03、W11–W14、X01–X04。任何正式发版均追加 R04 | 未决冲突、缺失产物、关键跳过、测试与发布 SHA 不匹配，任一项即暂缓 |

### 每张工单的交付记录

- **已实现待验证**需要独立 PR、原需求条款、接口和数据变更说明、风险、限制与回退方案。每个适用场景都要指定成功、拒绝、失败、重试、并发和重启后的可观察结果。
- **可评审**需要 PR 当前提交的 GitHub Actions 通过，正文链接运行记录、必需检查、相关测试名与脱敏产物。仅统计用例数量或出现页面、路由、服务函数均不足以证明用户功能。
- **已合入**需要独立评审、合并和 main 对应检查，保留合并 SHA。未合并的修复不能抵扣已发布版本的缺口。
- **可发布**需要 R03 通过，且每个声明项都能在该候选版本复核。正式发布完成另看 R04。若产品流程未经过正式入口，必须标明替身覆盖的边界。
- **验收记录模板**为 `任务号 / 原 Issue 条款 / 修复 Issue / PR / SHA / 入口和身份 / 输入与故障 / 预期 / 实际 / Actions 作业与构件 / 限制 / 判定`。报告只使用合成数据和脱敏诊断。

---

计划基准日为 2026-12-24 UTC，执行记录更新于 2026-12-25 UTC。所有编译、测试、静态检查与发布验证均限 GitHub Actions。真实 VPS、生产凭据、物理 ARM 和人工部署均不作为验收前提。
