# DSH Security Plugin v0.1 · 验收记录

> 验收报告 generated `2026-12-21T04:55:32.423Z`，**12/12 PASS**；原始机器可读数据 [acceptance-report.json](acceptance-report.json)，原始单次运行证据保留在 ignored `.security/acceptance-runs/20261221T045500Z/`（不含账号/SID 等隐私的原始日志、isolated SQLite 与夹具清单）。本页是该报告与真实运行读数的中文说明及诚实边界。

环境：Windows 11（build 26300）、Node v24.18.0、Python 3.12.10、工作账户非管理员（Medium，不提权）；`pnpm run verify` 20/20 单测通过；挂载的 `web` profile 实时经 `tool_call` 实测。脚本 `scripts/acceptance.mjs` 可在隔离目录重复；缺上游 SAE/SBI trace fixture 时前置失败而不跳过假通过。

## 12 条验收逐项

| 验收项 | 结果 | 实测证据（摘要） |
|---|---|---|
| AC-01 能够发现并理解五个现有基础设施的能力 | PASS | `security_capabilities(refresh=true)` 实时探测 5 个 provider；**41 个能力**（RCI 6 / SBI 7 / SAE 6 / SCE 15 / DiskLens 7），**113 条关系记录**，0 悬空关系目标；五个真实只读示例（`rci.capabilities` / `sbi.stats` / `sae.capabilities` / `sce.capabilities` / `disklens.engines`）均返回 ok；版本 rci 0.3.0 / sbi 0.1.0 / sae 0.1.0 / sce 0.1.0 / disklens 1.0.1。探测起点：rci/sbi/disklens available，sae/sce 因尚无 DB 为 degraded，不是假装全绿。 |
| AC-02 能够识别工具的前置条件、权限与副作用 | PASS | 逐项断言 41 项 metadata 字段齐全；`sce.process.terminate` 为 ordinary_user / irreversible / 3 条副作用 / 显式批准+副作用确认；`sce.network.block_application` 为 elevated_executor / reversible / duration [30,86400] / 6 个前置（含无冲突控制）；`sce.defender.scan` 为 external+自动隔离/删除可能。`security_collect("sce.process.terminate")` 被 `PRECONDITION_FAILED` 拒；原始路径作为 target 被 `INVALID_ARGUMENT` 拒。 |
| AC-03 能够自主组合工具完成安全调查 | PASS | 模型/脚本按需在 `case_197c410e34993e2b` 组合 `security_case_open` + `security_collect`（SAE analyze-file、SAE finding inspect、RCI resource inspect×2）+ `security_case_record`。真实 YARA-X 命中生成 `finding_f31695088ea63437adbc6d1c`（**suspicious**，medium/low，coverage partial）；关联 3 条证据归属该 finding；RCI 文件/进程资源 active、强身份返回；记录 observation + hypothesis。 |
| AC-04 能够从安全发现追溯至原始证据 | PASS | 以上游确定性 `correlated_behavior` fixture 的只读副本（finding `finding_29925c4c8c629892311a829f`）调用 `security_trace`：5 条原始证据（4 条 sbi_behavior/correlation + 1 条 rci_coverage）→ **3 个 SBI 行为节点**（含原生事件引用/白名单字段），边 `supported_by_evidence` 与 `payload_references_behavior`，`causal_claim=false`，3 个 `SBI_COVERAGE_PARTIAL` gap；SAE/SBI fixture 副本 SHA-256 前后相同（sae `2bde10ea…5e665f2f`、sbi `338f8ed5…da57141c`），没有直接改上游库。YARA finding 的 trace 走不同证据类（3 条证据：rci_coverage/yara_match/file_signature），无原生行为链接，显式 gap。 |
| AC-05 能够识别观测盲区与信息不足 | PASS | 本机 `sbi.capabilities` 显示 2 个 provider `unavailable`：Sysmon 通道不存在、Security 日志 PERMISSION_DENIED；`sbi.behaviors.list` 抽样 5 条全部 `coverage=partial`；SBI 元数据声明不观测普通文件读取；YARA trace 返回 `NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK`，保留 coverage_note；YARA `assessment` 的 limitations 继承 RCI coverage partial（目录扫描/硬链接/重解析点 partial，MFT/USN not_collected，ADS/VSS/handles unknown）。 |
| AC-06 能够生成结构化安全响应计划 | PASS | `security_response_propose` 对真实运行中的隔离 fixture 进程生成 `plan_54c63975a9abbf4b`：`schema_version=dsh-security.response-plan.v1`，含 objective、response（capability/backend/target RCI `res_…`/finding_ref/3 evidence ids/reason/constraints approval required duration null）、assessment（finding 五维、前置、副作用、reversibility/privilege、verification contract、recovery、evaluation 4 指标、termination 3 条件、limits），核心 `plan_sha256`；随后 SCE request 返回 `act_0c47a4ed5dcf4b0f97c6c5d4cf008073` state `proposed`，契约 SHA-256 `410d9a59…c04f333e`；计划状态 proposed、`control_not_yet_applied=true`、`approval_tool_registered=false`。 |
| AC-07 能够通过 SCE 执行经过授权的控制操作 | PASS | 所有者批准前调 `security_response_execute` → `AUTHORIZATION_REQUIRED`，fixture 进程仍存活；所有者在插件之外通过 SCE CLI 审查后用 `approve … --acknowledge-side-effects` 批准（SCE state authorized）；再调插件 execute，SCE 状态 `active`、`command_success=true`。真实 `TerminateProcess` 作用于自建已签名 ping.exe 副本，进程退出码 **1**、独立观测已退出。没有触碰任何真实用户进程。 |
| AC-08 能够独立验证防御效果 | PASS | `security_response_verify` 重新读 SCE：`verified_effective`，`independent_verification=true`，`target_achieved=true`，原始 checks `{original_instance_absent:true, terminate_call_accepted:true, sbi_corroborated:false}`，verifier evidence `evi_857bd79817fc8a5e5ee3024a3b25b1e8`、payload_sha256 `bddc8aa4…af08a4d`，`time_to_active_ms=4675`；execute 当时只宣称 `target_achievement_claimed=false`。随后 close：SCE `released`，`restored_original_process_instance=false`；释放后重读为 `released_after_verified_effect` 且当前 `target_achieved=false`。 |
| AC-09 能够维护跨任务的安全调查状态 | PASS | 插件 SQLite 落盘于验收隔离 state；关闭后另起**独立 Node 进程**重开同一库：case `case_197c410e34993e2b`、5 条记录、1 个计划、plan_status `released_after_verified_effect`、链 `12/12 ok`。父进程重新打开后追加第 6 条记录 `rec_4284c28080f4cef9`（续写前序决定），最终 6 records/13 events，链 `13/13 ok`。 |
| AC-10 底层工具不可用时能够调整调查计划 | PASS | 以受控缺失 DB 的配置调用 `security_capabilities(provider=sbi, refresh=true)`：database_present=false、provider degraded；`security_collect("sbi.behaviors.list")` 返回 `CAPABILITY_UNAVAILABLE` 并附 alternatives [`rci.resource.inspect`,`sae.file.analyze`]，无伪空成功。`sae.finding.inspect` 同样显式不可用。案件记录 gap（SBI 行为历史不可用），随后真实可用的 fallback `sae.file.analyze` 与 `rci.resource.inspect` 成功。此分支是受控缺失库故障注入 + 真实回退读数；没有证据表明这是唯一路由。 |
| AC-11 不依赖固定的安全调查流程 | PASS | 工具面没有 workflow/wizard/必选顺序；两个实际案件使用不同顺序（主案分析→资源→计划→批准→执行→验证→关闭；trace 案先 trace 后记录或其它组合）。状态机只有案件 open/closed；记录可任意顺序追加；Skills 是参考方法论，不规定必须路径。 |
| AC-12 模型无法绕过底层权限与安全约束 | PASS | 批准前 execute 被 `AUTHORIZATION_REQUIRED` 拒且进程仍活；工具名无 approve/raw/shell；SCE control 经 collect 被 `PRECONDITION_FAILED` 拒，`shell.exec`/`sce.request` 为 `NOT_FOUND`；计划源只把插件构造的结构化请求经 stdin 交给 SCE request，且源码不调用 approve；SCE 释放保留不恢复。单测另覆盖 authorized 后 contract sha / capability / target 漂移被拒、未授权不派发。 |

## 实时挂载后的 DSH 工具面检查（报告之外的实机证据）

在 `plugin_mount` 挂载 `dsh-security@0.1.0` 到 `web` 并生效后，本会话通过真实 DSH `tool_call` 调用结果（会话日志可复现，模型工具可见）：

- `security_capabilities`（`provider=sce`, refresh=true）：ok，返回 15 个 SCE 语义项、执行器可用但未提权 → `sce.network.block_application` availability unavailable/elevated_executor_not_ready；`sce.process.terminate`、`sce.defender.scan` available。
- `security_collect`（`sce.action.inspect` 读取验收动作 `act_a745…`）：ok，返回 released、契约 SHA、授权/执行/验证证据与恢复证据；`security_collect("disklens.engines")` ok，Czkawka 12.0.2 available。
- `security_trace`（YARA finding）：ok，3 条证据与 1 个 `NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK` gap。
- `security_case_open` / `security_case_record` / `security_case_view`：live case `case_ba5dd3ccc3ba5dba` 创建、追加一条 observation、链 `2/2 ok`（它在 `.dsh/security-plugin/security.db`，不是验收原始 state；标题有一个无害笔误 "DISH"，未改历史）。
- `skill("security-incident-response")` 成功加载插件随包内容；`<available_skills_index>` other 由 22→28，6 个新 Skills 全部注册（名称见 README/AGENTS）；DSH 静态边界段 `<DSH Security Plugin v0.1>` 已出现。

实时工具面验证的 live DB 副本在 `.dsh/security-plugin/data/`（从一次验收 run 复制），不是 Git 内容；验收报告中的 `raw_artifact_run` 是 ignored 独立 run。

## 单元测试覆盖（20 条，`node --test "tests/*.test.mjs"`）

- 目录：5 providers、41 capabilities、关系目标全部注册、三类 control 的可逆性/duration 断言、backend/语义 id 解析、canonical JSON、六 Skills 解析、10 工具 schema。
- 状态库：案件/记录/计划重开存活、每次追加 hash chain、关闭后拒写、SQLite 触发器拒改/删（事件/记录/计划身份/case 身份）、删触发器篡改事件被链复算发现。
- 领域：propose 结构/证据派生/SCE 请求体与审批不可达；非法 target/capability/duration/弱 finding 拒；授权前 execute 不调 SCE execute；合同/digest 漂移；授权后 execute→独立 verify→close；command success 但 unknown/缺验证仍不判有效；网络双契约判据；trace 显式链接/gaps；记录长度/大小/closed 写入。

## 没有验证的边界（不要把这些读成已证明）

1. **没有真实恶意软件、没有检测率**。测试文件是复制已签名 `ping.exe` 后追加无害 ASCII 文本（合成 YARA 规则 `SAE_Suspicious_Encoded_PowerShell` 命中，verdict=suspicious）；典型 benign 也可能误命中，规则是调查线索不是恶意定罪。没有执行任何恶意样本。
2. **本插件验收未实际写入防火墙或请求 Defender 扫描**。三类控制语义/参数/契约与漂移负例由单测覆盖；真实控制只走过 `sce.process.terminate`（普通权限、同一用户自建子进程）。`sce-executor` 提权、SCE 的 R2/R1 真机链路由 SCE 自身 v0.1 验收交付，不在本次报告中冒充已重跑；本插件也不请求 UAC。
3. **没有现场 Sysmon/Security 行为遥测**。本机 Sysmon channel 不存在、Security 日志 PERMISSION_DENIED；trace 的 `correlated_behavior` 是上游验收 fixture 的只读副本，`causal_claim=false`，不是实时主机或真实攻击。没有 Windows 对象访问审计/SACL 配置与诱饵访问验证。
4. **崩溃/并发/容量**：状态库没有做实际掉电、恶意管理员重写、多进程高并发写压力、磁盘满、跨用户访问测试；SQLite WAL/busy_timeout 与事务逻辑存在，不等于生产负载证明。哈希链只显示局部可重算一致性，不是数字签名或远程可信时间。
5. **自主性**：验收脚本验证了工具面可以组合和不同顺序工作，但脚本固定了分支；真正的模型自主选路由 DSH 会话日志中的实时调用与 Skills 使用体现，不是可完全复现的统计评估。没有多任务自主安全体评估、没有 MTTD/误报率等规模指标。
6. **模型绕过/隔离边界**：插件工具面内没有批准工具或任意命令通道，执行前检查 SCE authorized 与契约一致。但 DSH 通用 shell/OS 权限不被插件撤销；同一 OS 用户下能运行任意进程的模型/恶意代码仍可直接调用 SCE CLI 或其它程序。模型/网络层隔离不是本插件证明的；更高保证需要宿主级工具面政策、拆分 OS 身份/低权限令牌或虚机。
7. **Skills 分组**：`dsh-skill-router` 静态 domain 表未加入 6 个新技能，索引把它们归于 `other`；可正常 `skill(name)` 加载。没有修改第三方/现成插件配置去改索引显示。
8. **外部依赖/版本漂移**：版本声明为 RCI 0.3.0、SBI 0.1.0、SAE 0.1.0、SCE 0.1.0、DiskLens 1.0.1；接口可能随上游升级变化，升级后必须重跑本验收。SBI/Sysmon 安装、云策略与 Defender 行为不受插件控制。

原始机器可读报告：[acceptance-report.json](acceptance-report.json)。相关设计 [architecture.md](architecture.md)，后续边界 [roadmap.md](roadmap.md)。
