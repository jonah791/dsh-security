# DSH Security Plugin · 架构与契约 v0.1.0

## 1. 定位与边界

DSH 已提供模型推理、上下文管理、任务规划、工具编排、Skills、会话日志和持久化。`dsh-security` 是装在这套运行时上的**安全领域插件**：它把五个已经建成的一期安全基础设施组织为模型可发现、可组合、受限的能力面，并把调查与响应状态持久化，使同一安全结论不必依赖一次上下文。

它不重建模型运行时，也不重建五个引擎。原先构想的 ADE 策略规划器/工作流/评价器与 ASE 自主安全体，不再作为独立应用先行建设：模型的认知与计划由 DSH 原生承担；可执行约束、证据与执行由底层基础设施承担。ADE 的诱饵、移动目标、隔离环境等能力作为后续缺口驱动的扩展，ASE 是 DSH 加载本插件与更多受控能力后形成的运行形态，均不在 v0.1 交付。

```text
DSH model / skills / session log / tool policy
                 │  tool_call / skills
                 ▼
        dsh-security (host-only Cordis plugin)
        ├─ Capability Catalog：41 项语义 + 实时 availability
        ├─ Tool Surface：10 个窄意图工具
        ├─ Investigation State：SQLite cases / records / plans / hash-chained events
        └─ Response Broker：结构化计划 → SCE request / show / execute / release
                 │  argv only, no shell; no arbitrary command
                 ▼
RCI 0.3.0   SBI 0.1.0   SAE 0.1.0   SCE 0.1.0   DiskLens 1.0.1
 (identity)  (behavior)  (finding)   (control)   (disk-space context)
```

**一期不做**：独立常驻服务、后台调度、自动批准、自动重试、自动响应、任意命令工具、对五种引擎内部表的直接访问、文件/进程/注册表写原语、ADF/ADE/ASE 引擎、真实恶意样本、多用户与远端目标。

## 2. DSH 插件契约

- 包 `dsh-security@0.1.0`，`type=module`，Host-only；无 `dsh.client`，不构建 Web bundle。入口 `lib/index.js`；peer 依赖 Cordis、Schemastery、`dsh-tools`、`dsh-skill`、`dsh-system-prompt`；运行时零第三方依赖。
- `inject = ['tools','skills','systemPrompt']`。`apply(ctx, config)` 只通过 `ctx.tools.register`、`ctx.skills.register`、`ctx.systemPrompt.section`、`ctx.effect` 贡献；资源随插件卸载释放。
- 静态提示词 section `dsh-security` 只写行为边界（查能力、经 SCE、保留未知）。不注入动态快照，不读取会话私密上下文；模型可见的工具结果全部是正常 `tool/result` 日志事件。
- `Config` 全部由 Schemastery 校验（见 README 表）。`loadSecuritySkills` 在插件加载时读取随包 `skills/<name>/SKILL.md`；缺 frontmatter、name 不符、无 description 会让加载失败而不是静默跳过。Skills 注册到 runtime provider，按名可加载；`dsh-skill-router` 的域表尚未配置新名称，所以紧凑索引归在 `other`，这是展示分组，不是不可用。
- 配置缺省不含机器路径。`stackRoot` 缺省表现为 `<cwd>/projects`（本机即 `E:/alice/projects`），`dataDir` 缺省 `$DSH_HOME/security-plugin`；实例的本地运行路径写在 profile patch 中，不入库。

Manifest `dsh-plugin.json` 的 `$schema` 是自证 draft 的 `.invalid` 占位，表示不是 Fabric 认证产物；插件形态以真实 DSH Loader 组合为准。

## 3. 能力语义图谱

`src/catalog.ts` 是唯一目录，包含 5 个 Provider、41 个 Capability、113 条关系记录。每项能力声明：

| 字段 | 含义 |
|---|---|
| `id`, `provider`, `backendId?` | DSH 语义 id；SCE 控制/恢复项的对外语义 id 以 `sce.` 为前缀，参数也接受后端 id |
| `purpose`, `targetType`, `intent` | 能力目的、作用对象类型、认知/分析/控制/验证/恢复类别 |
| `access` | `collect`（可经 security_collect 调用）、`control`（仅能进入响应计划）、`recovery`（只由 SCE release）、`owner-cli`（模型不可调用，仅元数据） |
| `prerequisites` | 命名前置条件（如强身份、现有 finding、显式所有者批准、副作用确认、提权执行器） |
| `evidenceConsumed` / `evidenceProduced` | 消耗与产出的证据类别；它们不是可执行 id，关系目标由单测分别校验 |
| `verifiedBy` / `recoveries` / `alternatives` / `enables` | 同为能力 id 的关系边，全部必须已注册 |
| `sideEffects`, `reversibility`, `privilege` | 副作用列表、可逆/不可逆/外部、权限要求 |
| `verification`, `recoveryNote`, `limitations` | 验证判据、恢复语义、诚实限制 |
| `availability`（运行时 overlay） | `{status, reason, probePath}`；status ∈ available/degraded/unavailable，由实时 probe 产生，不写死在语义表 |

能力数量：RCI 6、SBI 7、SAE 6、SCE 15（含 3 个 control、1 个 recovery、11 个只读）、DiskLens 7。可用性规则：

- 任何 provider 先做 CLI `--version` 探针；结果的版本写入 provider runtime，不只凭声明版本。
- 需要既有数据库的只读/分析能力在文件不存在时不可用（`required_database_not_found`）；`sae.file.analyze` 可在无库时由 SAE 自行初始化，不被误列依赖旧库。
- SCE 执行器由 `sce capabilities` 的 `runtime.executor` 探测；`executorAvailable`、`executorElevated` 决定能力可用性。高完整性需求且 `is_admin=false` 时网络阻断/恢复为 `unavailable/elevated_executor_not_ready`；进程终止与 Defender 委托可在普通完整性执行器可用时列为 available。
- 查询有 10 秒 TTL（可配）。任何可能建立/改动数据库的调用（SAE analyze、SCE 非 capabilities 调用）主动 `invalidateProbe()`，防止陈旧“无库”覆盖新证据。
- 五个版本探针 + SCE 能力探测并行运行；外部程序缺失、非零退出、输出超限都落到显式不可用原因。探针输出不进入上下文之外的隐式状态。

## 4. 工具契约（10）

所有工具返回规范 JSON 对象 `{ok:boolean, data?:json, error?:{code,message,details?}}`；`ok:false` 是结构化拒绝/失败，不抛成伪成功。工具 description 是模型看到的前置条件、失败语义与副作用主入口。

| 工具 | 意图 | 关键输入 | 主要失败 |
|---|---|---|---|
| `security_capabilities` | 发现/理解能力与可用性 | `provider?`, `capability?`, `refresh?` | `INVALID_ARGUMENT`, `NOT_FOUND`, `PROBE_FAILED` |
| `security_collect` | 按 allowlist 取只读取证/分析 | `capability`, `params` 严格匹配该能力参数 | `CAPABILITY_UNAVAILABLE`, `PRECONDITION_FAILED`, `NOT_FOUND`（未知或控制/owner 能力） |
| `security_trace` | 从 finding 沿显式 id 追证据 | `finding_id`, `max_related?` | `NOT_FOUND`/上游凭证失败，缺链接进 `gaps` |
| `security_case_open` | 开启持久调查案件 | `title`, `objective` | 参数长度 |
| `security_case_record` | 追加不可变 observation/hypothesis/evidence/finding/gap/decision/note | `case_id`, `record_type`, `summary`, `provider_ref?`, `related?`(≤50), `data?`(≤32768B canonical) | `INVALID_ARGUMENT`, `NOT_FOUND`, `INVALID_STATE`(closed) |
| `security_case_view` | 恢复案件状态或列最近案件 | `case_id?`, `record_limit?`, `event_limit?` | `NOT_FOUND`，无库不创建？该工具首次构造 store 会创建本地状态 DB |
| `security_response_propose` | 生成结构化响应计划并提交 SCE request 到 proposed | `case_id`, `capability`, `target`, `finding_ref`, `objective`, `reason`, `duration_seconds?`, `evaluation?`, `termination?` | `INVALID_ARGUMENT`, `PRECONDITION_FAILED`, `SCE_POLICY_REJECTED`, `SCE_SUBMISSION_UNCERTAIN` |
| `security_response_execute` | 仅 SCE authorized 且契约匹配时执行 | `plan_id` | `AUTHORIZATION_REQUIRED`（不调用 execute）, `PLAN_CONTRACT_MISMATCH`, `EXECUTE_RESPONSE_UNCERTAIN`/`EXECUTION_STATE_UNREADABLE` |
| `security_response_verify` | 独立重读 SCE 验证证据 | `plan_id` | `INVALID_STATE`（未派发）, `SCE_ACTION_UNAVAILABLE`；状态不明确返回 `ok:true` 的 verification 投影而非假成功 |
| `security_response_close` | 调 SCE release；可逆撤销或关闭不可逆记录 | `plan_id`, `reason?` | `INVALID_STATE`, `RELEASE_FAILED`, `RELEASE_STATE_UNREADABLE` |

**`security_collect` allowlist**：只允许 catalog 中 `access=collect`。参数对象拒绝未声明键与类型不符；对 known ID 做格式约束（`res_<32hex>`、`evt_<32hex>`、`finding_<hex>`、`act_<32hex>`、数字范围）。CLI 一律由固定 argv 数组经 `node:child_process.spawn(shell:false)` 发起，调用方数据只入独立 argv/env；没有任何模型可控的 shell、脚本或正则输入。输出上限 4 MiB，超限、超时、中止、非 JSON、退出码非零均返回显式错误，不把部分 stdout 当成功。

**`security_trace`**：先经 `sae.finding.inspect` 读完整 finding；为证据建 `supported_by_evidence` 边；从 finding JSON 显式出现的行为 id (`evt_<32hex>`) 用 `sbi.behavior.inspect` 展开，从资源 id (`res_<32hex>`) 用 `rci.resource.inspect` 展开；证据 payload 包含该 id 时加 `payload_references_behavior/resource` 边。`max_related` 有界；没有显式链接时报 `NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK`，`causal_claim` 恒 `false`。上游解析失败进 `gaps`，不省略成成功。不重算上游 payload hash，只显示上游给出的 `payload_sha256` 摘要。

## 5. 调查状态

SQLite 路径 `<dataDir>/security.db`；`node:sqlite` `DatabaseSync`，WAL、`busy_timeout=5000`、外键开；每次写入一个 `BEGIN IMMEDIATE` 事务。无独立服务。

```text
cases(case_id PK,title,objective,status open|closed,created_at,updated_at,closed_at,close_reason)
case_events(case_id,seq PK,at,kind,payload_json,prev_hash,entry_hash)
case_records(record_id PK,case_id,seq,at,record_type,summary,provider_ref,related_json,data_json,payload_sha256)
plans(plan_id PK,case_id,created_at,updated_at,status,capability,target,finding_ref,objective,
      sce_action_id,contract_sha256,plan_sha256,plan_json,status_reason,sce_state,verification_json)
```

- 追加表：`case_events`、`case_records` 的 UPDATE/DELETE 全部由触发器拒绝。`cases` 身份字段（`case_id,title,objective,created_at`）禁止更新；关闭只能由 `closeCase` 写入状态/关闭时刻/理由。`plans` 身份字段、`plan_json` 禁止更新/删除；仅动态列 `status, status_reason, sce_action_id, contract_sha256, sce_state, verification_json, updated_at` 可前进。通过公开 Store 无删除方法。触发器防应用层误改，不防拥有 SQLite 文件的攻击者 DROP TRIGGER；哈希链消费这一篡改（见下）。
- 事件链：`prev_hash = sha256("case:<case_id>:genesis")`（首条）或上条 `entry_hash`；`entry_hash = sha256(prev_hash + "\n" + canonical({case_id,seq,at,kind,payload}))`。`canonicalJson` 递归按键排序、无空白。`verifyChain` 逐条复算并返回 `{ok,checked,break_at}`；`security_case_view` 随案件返回。它可发现局部改写/重排/断点，**不是数字签名**，不能抵抗能整体重写数据库与重算全部哈希的管理员。
- 记录规范 JSON `payload_sha256` 存于记录；record ID、事件序号与链保证追加顺序。超 32 KiB data、超 4000 字摘要拒绝；不存凭据的边界是操作规范，不是内容分类器。
- 计划状态机（插件投影）：`submitting → proposed → authorized（SCE 侧观察到）→ executed_pending_verification → verified_effective / verification_inconclusive / verification_unknown / verified_not_effective → released_after_verified_effect`；异常：`rejected_by_sce`, `submission_uncertain`, `blocked_contract_mismatch`, `execution_failed`, `execution_uncertain`, `verification_pending`, `release_uncertain`, `rollback_failed`, `released_unverified`。其中 `authorized` 不在插件落库前主动写；执行前通过 SCE show 读到授权后派发，执行后再落投影。SCE 账本才是控制真相；插件 plans 是调查上下文。

## 6. 结构化响应与 SCE 边界

`security_response_propose` 输入不接受命令/脚本/路径/PID/任意约束；只接受注册控制语义 id 和 RCI `res_` 目标。步骤：

1. 校验结构化输入与能力；网络阻断必须整数 `duration_seconds` ∈ [30,86400]，其他必须省略/null。
2. `sae.finding.inspect` 读详情；要求 verdict ∈ {suspicious, malicious}、status ∈ {open, acknowledged}、至少一个 linked evidence；从证据派生 `evidence_refs`（模型不能直接指定任意证据 id）。`evaluation` 取六个指标的子集，`termination` 取五个终止条件的子集，默认全部。
3. 组装 `dsh-security.response-plan.v1`：`objective`, `case_id`, `response{capability,backend_capability,target,finding_ref,evidence_refs,reason,constraints{scope:target_only,duration_seconds,approval:required}}`, `assessment{finding 概要,preconditions,side_effects,reversibility,privilege,verification{required_by_contract,independent_of_plugin_claim,evaluated_by,command_success_is_not_goal_achievement},recovery,termination,evaluation,limits}`。计划核心规范 SHA-256 写入 `plan_sha256`；计划先生成再调用 SCE。
4. 以固定 JSON stdin（`--file -`）调 `sce request`：`{capability:<backend id>, target, justification{finding_ref,evidence_refs,reason}, constraints{scope,target_only,duration_seconds,approval:required}}`。**由 SCE 做最终政策、目标强身份、finding 绑定、冲突、执行器门控**；返回 `proposed` 才写入计划为 `proposed` 并显示所有者审批指引。`rejected` → `rejected_by_sce` + `SCE_POLICY_REJECTED`；没有结构化 action → `submission_uncertain`。

所有者审批不在插件工具面内：由所有者在插件之外使用 SCE CLI `python -m sce approve <act> --reason ...`，不可逆或外部处置能力（`process.terminate`、`defender.scan`）还必须 `--acknowledge-side-effects`。插件不提供批准工具、不连接其它会话替所有者批准、不调用 SCE approve；`security_response_execute` 无法自行把 proposed 变 authorized。

`security_response_execute` 行为：

1. plan 必须处于 `proposed`（或前一轮未派发失败后仍 `proposed`）；调 SCE `show`。
2. 从 SCE 返回的 `action.contract_sha256`（或回退 `data.contract_sha256`）重核与 plan 存储值一致；`contract.capability` 对应 plan 的 backend 能力，`contract.target.resource_id` 对应 plan target；任一漂移写入 `blocked_contract_mismatch` 并拒派发。
3. SCE state 必须恰为 `authorized`，否则返回 `AUTHORIZATION_REQUIRED`（并附当前 state），**不调用** `sce execute`。
4. 调 `sce execute`；无论返回结果如何随后都调 `sce show` 读权威状态。若 show 不可读/execute 失败或超时导致状态不明，返回 `EXECUTE_RESPONSE_UNCERTAIN`/`EXECUTION_STATE_UNREADABLE` 与 `execution_uncertain`，明确禁止盲目重试，转 `sce recover`/检查。
5. execute 调用成功但 authoritative state 未必 `active`。只有 state=`active` 时计划置 `executed_pending_verification` 并返回 `command_success`、`target_achievement_claimed:false`；target achievement 留给 verify。状态 failed/rejected → `execution_failed`；unknown/executing/verifying → `execution_uncertain`。

`security_response_verify` 只读 SCE：

- 未派发状态（submitting/submission_uncertain/proposed/authorized/blocked/rejected_by_sce）直接 `INVALID_STATE`，不改变计划状态。
- 从 `action.evidence[]` 按 role 取最新 `executor_result` 与 `verification`；`command_success` 取 `executor_result.payload.ok`，`independent_verification` 取 `verification.payload.verified === true`，`definitive` 默认 true 除非显式 false。`checks` 显示原始字典；契约要求的 checks 中 `process_instance_absent` 可由 `original_instance_absent=true` 满足。
- `target_achieved` 仅在 `state=active ∧ verified ∧ definitive` 时为 true；state=active 但无验证 → `verification_inconclusive`；state=unknown → `verification_unknown`；failed/rejected → `verified_not_effective`；释放后重新验证保留历史 `released_after_verified_effect` 但当前 `target_achieved=false`；rollback_failed 独立状态。
- 记录 verification evidence id、payload SHA、executor evidence id、checks、criteria、`time_to_active_ms`（若 event 时间可算）、`recovery_note` 和原始限制说明。把摘要写回计划与案件事件。验证值来自 SCE verifier，不是插件自己重做进程/防火墙检测；它独立于执行器返回。

`security_response_close`：调用 `sce release <act> --reason ...` 后重新 show，只有 released 才记 `released`；rollback_failed/failed 等按实际状态写；对不可逆始终 `restored_original_process_instance=false`，不自动重启、不回滚 Defender 外部处置；对可逆防火墙由 SCE release 删除自有规则并确认不存在。没有后台到期调度：所有者要显式运行 `sce sweep` 或通过 chat 请求关闭；插件不假装定时器。

## 7. 失败语义与诚实的未知

- 数据库缺 → 依赖旧库的 collect `CAPABILITY_UNAVAILABLE`；`security_case_*` 第一次使用创建本地状态库，读列表以前已建立。**空成功只在上游明确返回空且 ok 时出现**，并保留下游 `note`/coverage；不可用填入 error，不合成空集合。
- CLI 退出非零但输出结构化 `{ok:false,error}` 透传其 code/hint/details 并附 exitCode；退出 0 但 stdout 非 JSON/无输出/超限/超时都不可当成功。达到 `maxOutputBytes` 视为失败，未截断内容不进入证据。
- 语义未知/观测不足保持 `unknown`：SBI partial；SAE unknown/gaps；SCE unknown 不是成功或失败；验证证据不足不一概判 active。`security_trace` 缺失上游节点给 unresolved 节点 + gap。
- 可用性过期（缓存）在变更操作后显式失效；如果探针失败不能证明库是否可用，按 probe 结果报原因，不默认健康。

## 8. 安全与隐私边界

- **工具面内边界是技术结构**：10 个工具名固定；没有批准/任意命令/原始 request/原始 executor 工具；`security_collect` capability allowlist 排除 control/recovery/owner-cli；target 必须 RCI id；输入要过 schema/格式约束；execute 需 SCE authorized + 契约一致。路径不能直接作为控制目标；`sae.file.analyze` 接受绝对路径仅用于只读目标分析（SAE 自写分析记录），不执行样本、不做控制。
- **宿主边界**：DSH 通用 shell/pwsh 或 OS ACL 不由这个插件授予或撤销。能运行任意宿主命令的使用者可能直接调用其它程序或（用同一 OS 身份）SCE CLI；插件不宣称能防任意宿主代码或同用户恶意软件。真正的高完整性防火墙写入需要所有者显式启动提权 `sce-executor` 并经 SCE 策略；本插件不请求 UAC、不启动提权进程。更强的模型隔离需要宿主工具策略/独立账户/虚机，不在 v0.1。
- **离线**：插件应用代码只 import Node 内置模块与类型级 DSH 包；无 socket/http/URL client，不发起外部网络请求。它只启动配置的本地 CLI；这些 CLI 本身可能产生各自外部行为：Defender 外部引擎可能依据本机 MAPS 云设置，SAE 自带静态/Defender 只读查询可能走本机服务；SCE 控制面离线。不把外部引擎的云策略说成插件的网络访问。
- **数据最小化**：插件不写日志文件、不采集原始凭据；上游返回的白名单/脱敏投影原样作为 tool result（可能含本机路径、SID、PID，属于本地模型可见证据）。案件记录的 `data` 有字节上限，提示不要填凭据或完整敏感原文；这不替代 DLP。验收报告只含计数、ID、是否、摘要哈希，不含账号/SID/路径原文；原始日志留 ignored `.security/`。
- **本地状态**：SQLite 位于 `$DSH_HOME/security-plugin`；文件权限继承用户目录 ACL；没有额外加密。哈希链抗意外/局部改写，不是抗主机管理员签名。没有并发压力/磁盘满/多用户测试。

## 9. 与 ADE / ASE 的演进接口

本版把 ADE 的功能后置，但保留扩展接缝：

| 后续能力 | 接缝 |
|---|---|
| Deception / 诱饵 | 在 catalog 增能力前必须有身份（RCI）、观测器可用性（SBI/Windows 审计）和生命周期；不以文件名或提示词假装已部署；见 `security-deception-defense` skill、`knowledge/`。 |
| Moving Target / 限时权限 | 新的控制必须在 SCE 注册版本化契约、策略门控、可逆性分类、独立验证与恢复路径；插件只消费注册项。 |
| Containment / 隔离环境 | 单独权限/虚机/容器边界，不靠盘符或目录名；当前未实现；不宣称 Sandboxie/Hyper-V 集成。 |
| Adversarial Planner | 当前由 DSH 模型按 Skills 与语义图谱自行组合，无需另造规划器服务。需要结构化策略工作流时先验证模型真实缺口，优先 DSH skills/workflow 原语。 |
| Validation / 指标 | 当前 case 记录决策/缺口，verify 产出 latency/outcome；ADE/ASE 指标(Mttd/Mttr/覆盖率/误报/副作用) 尚无标准化实验执行器，待独立隔离场景与样本量方法建立后再宣称测量。 |

ASE 不独立开发：它将是 DSH 的原生模型/会话/状态运行时加载本插件及受控 ADE 能力后的运行形态。任何新增控制仍不得绕开 SCE 与所有者授权。
