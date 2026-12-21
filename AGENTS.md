# dsh-security 工作记忆

> 进入 `dsh-security` 域先读本文件与 `README.md`；契约正本 `docs/architecture.md`，验收读数 `docs/acceptance.md`。通用工程不变量以 `E:\alice\AGENTS.md` 为准。

## 对象

`dsh-security` 是 DSH 原生安全领域插件，不是独立智能体应用，也不是引擎。它贡献：五个基础设施的能力语义图谱（41 能力/113 关系）、只读查询与分析入口、持久调查案件、结构化 SCE 响应计划与独立验证读取、6 个领域 Skills 与静态边界段。ADE/ASE 后置。

## 坐标与运行

- 仓库 `E:\alice\self-plugins\dsh-security`（独立仓；包 `dsh-security` 0.1.0；插件导出名 `security-domain`；Cordis 行 id `agent-security`）。
- 运行时纯 Node 内置模块（`node:child_process` / `node:sqlite` / `node:crypto` 等），测试 Node 24；`pnpm install --offline` 只装开发类型依赖。构建 `pnpm run build`；单元测试 `node --test "tests/*.test.mjs"`；集成 `pnpm run verify`。
- 运行服务是现有 `web` profile（`DSH_HOME=E:\alice\.dsh`，http://127.0.0.1:3080）；安装/重启用 `plugin_mount` / `daemon_restart`，不要起替代服务器。
- 当前 web 行显式配置：`stackRoot=E:/alice/projects`、`dataDir=E:/alice/.dsh/security-plugin`、五个 DB 在 `.dsh/security-plugin/data/`。验收原始证据在仓库 ignored `.security/acceptance-runs/<UTC>/`。**不提交 `.security/`、运行 DB 副本、session 原始日志或任何凭据。**
- 工具在 toolface 收窄时不可见不等于没有：`tool_find("security")` → `tool_call(tool="security_capabilities", args={...})` 或 `toolface(action="pick", ...)`。Skills 注册在 runtime provider，dsh-skill-router 的静态域名表不含这 6 个新名字，故索引显示在 `other`（实际可按名 `skill("security-incident-response")` 加载）。

## 不变量（改前必读）

1. **模型只做认知与选择，底层设施做确定性保证**。证据身份、权限、隔离、操作契约、授权、执行与审计仍由 RCI/SBI/SAE/SCE/OS 负责；插件不复制规则引擎、不做自己的威胁评分/因果推断。
2. **语义目录是唯一映射真源**：`src/catalog.ts` 每个能力必须写清 access、prerequisites、evidenceConsumed/Produced、verifiedBy、recoveries、alternatives、sideEffects、reversibility、privilege、verification、limitations。所有关系目标都必须存在；单测检查。可用性永远是实时 overlay，不能写死为 available。
3. **三类控制才可提议**：`sce.network.block_application`（R2，30..86400 秒，可逆）、`sce.process.terminate`（R5，不可逆，无 duration）、`sce.defender.scan`（R1，外部处置，不可逆，无 duration）。`access=control/recovery/owner-cli` 不能经 `security_collect` 执行。target 只接受 RCI `res_<32hex>`，不接受路径/PID/命令/脚本。
4. **证据由服务端派生，不由模型自报**：`security_response_propose` 从 SAE finding 详情的 `evidence[]` 取 linked evidence ids，检查 verdict/status。SCE 才做最终政策、目标强身份、finding 绑定、冲突与执行器门控；拒绝以 `SCE_POLICY_REJECTED` 或前置错误返回，不绕过。
5. **插件无批准能力**：`security_response_propose` 只向 SCE `request` 到 `proposed`。`security_response_execute` 在派发前必须重新 `sce show`，要求 state=authorized、契约 SHA 与计划一致、capability/target 一致；未授权返回 `AUTHORIZATION_REQUIRED` 且**不调用** `sce execute`。不可逆/外部处置的所有者批准须带 `--acknowledge-side-effects`，在插件之外完成。源码绝不出现 `runSce(['approve'...])`；单测用 fake backend 核查。
6. **命令成功 ≠ 目标达成**：execute 后计划只进入 `executed_pending_verification`，返回 `target_achievement_claimed:false`。`security_response_verify` 必须重新读取 SCE `show`，区分 `verified_effective`（state active 且 verification.payload.verified/definitive 为真）、`verification_inconclusive`、`verification_unknown`、`verified_not_effective`、`released_after_verified_effect`；不把 `executor_result.ok` 当效果。验证 return 前若计划尚未派发，返回 `INVALID_STATE`，不能污染计划状态。
7. **SCE 契约验证字段与 verifier checks 名字不完全相同**：process.terminate 的 contract verification 是 `terminate_call_accepted` + `process_instance_absent`，实际 verifier checks 是 `terminate_call_accepted` + `original_instance_absent`。verify 的缺失判据需把 `process_instance_absent` 认作由 `checks.original_instance_absent` 满足；最终仍以 verifier 的 `verified/definitive` 为准，并保留原始 checks。SCE `action` 的 verification/executor_result 在 `action.evidence[]` 按 `role` 里，不在 action 顶层 `verification`/`executor_result`。contract sha 在 `action.contract_sha256`。
8. **释放语义不偷换**：`security_response_close` 只调用 SCE `release`（可逆网络删自有规则并确认不存在；不可逆/外部只关闭记录、`restored=false`、不重启、不回滚外部处置）。`unknown` 不猜成终态。`rollback_failed` 保留给所有者处理。
9. **不可变调查状态**：SQLite `case_events/case_records` 只追加；计划身份字段与案件身份不可改；closure 后拒绝新记录；hash chain 可重算（防意外/局部改写，不是抗管理员重写整库的签名）。记录 data 规范化后 ≤32768 字节；摘要 ≤4000 字；不要记录凭据或完整敏感原文。
10. **观测与隐私边界如实呈现**：SBI 行为覆盖恒 `partial`，无普通文件读取、无命令行；未记录不等于未发生。SAE `no_anomaly_found` 不是安全证明，YARA `suspicious` 不是恶意定罪；覆盖 limitations 必须随结果保留。`security_trace` 只沿显式 `evt_`/`res_` id 追，`causal_claim:false`；没有原生链接时给 gap，不按同路径/同 PID/时间近猜因果。
11. **实时可用性与失败**：五个 provider probe 为 CLI+DB+SCE 执行器；SCE 提权控制缺显式提权执行器时 `unavailable/elevated_executor_not_ready`。DB 缺失或需要 DB 的 collect 返回 `CAPABILITY_UNAVAILABLE`，附 alternatives；不用空成功伪替代。完成 SAE analyze 或 SCE 请求后失效探针缓存（`invalidateProbe`），否则下一次 `sae.finding.inspect` 会读到旧的“无库”。插件运行时不导入网络客户端模块，不主动联网。
12. **不宣称为沙箱**：插件工具面内没有批准/任意命令入口；但 DSH 宿主 shell 与 OS ACL 在插件之外，同一用户任意代码仍能直接调用其它程序或 SCE CLI。抗任意宿主代码需要宿主的工具面策略或 OS 隔离，不靠插件提示词或 manifest。

## 已封的路与坑

- `node:sqlite` 的 `DatabaseSync` 在同一进程测试里：Windows 删除临时目录必须**先关闭 store 再 rm**；测试 cleanup 用一个 after 钩子按 close→rm 顺序执行，不要挂两个 after 依赖顺序。
- SAE `analyze-file` 结果是 `{ok, capability, path, file, assessment, findings, evidence, ...}`，finding 摘要有 `finding_id` 而非 `id`，verdict 在 `assessment.verdict`；`sae finding <id>` 详情才顶层 `verdict` 且 `evidence[]` 用 `evidence_id`。插件 trace/propose 按详情形读取。
- SAE analyze-file 目录缺省时可能先 `CREATE`；`sae.file.analyze` 不应被列为需要既有 DB。YARA-X/规则位置由配置显式传，夹具命中来自 `rules/yara` 的 `SAE_Suspicious_Encoded_PowerShell`；夹具复制已签名 `ping.exe` 后追加 ASCII marker，不使用恶意软件。
- SBI `show` 的覆盖字段在 `behavior.coverage`，`evidence` 对象里没有 coverage；trace 的 `SBI_COVERAGE_PARTIAL` gap 必须读 behavior.coverage。SBI `behaviors.list` 输出的 `coverage` 是每条 behavior 的 partial。
- SBI `capabilities` 给出两个 provider 在当前主机的 availability：Sysmon 通道不可用、Security 日志 PERMISSION_DENIED；这是真实盲区，不是工具坏。
- `rci.register` 返回顶层 `rid`；当前运行副本里真实验收使用过的 RCI 资源/动作 id 可在 `docs/acceptance-report.json` 查。
- SCE `capabilities` 自身不需建库；其他读命令缺库不创建；插件不做直接 SQLite 读上游，全部经 CLI/公开语义；SAE finding/action查询只读。测试中的 trace 使用复制到 `.security/...` 的上游确定性夹具（`acceptance-runs/.../sae.db` + `sbi-fixture.db`），不改上游库；哈希前后一致。
- 本机 `plugin_boot_status` 曾报 dsh-security 需重启（产物 mtime/启动时间比较）；若核验非零，先看是否仅构建产物在重启后重写，再走 `preflight_check` + `daemon_restart`（先看 journal，不能 force 硬闯）。
- `plugin_mount` 的 profile 行由工具生成；不要手写 profile manifest。当前行是 `agent-security` config，不要把 DB 副本写进 Git。
- 本次验收实际工具面后端的 live 数据副本在 `E:/alice/.dsh/security-plugin/data`，由安装后的一次性复制产生，仅本地运行状态；源码默认值不指向它。此副本用 live case `case_ba5dd3ccc3ba5dba` 记录过一次实时调用验证；原始验收 state 在 ignored `.security/acceptance-runs/` 的独立 state 库，互不混。

## 当前状态（2026-12-21）

- **v0.1.0 已挂载 web 并验证**：`pnpm run verify`（tsc + 单测）通过；单元测试 **20/20**；隔离真机验收 **12/12 PASS**，报告 generated `2026-12-21T04:55:32.423Z`（raw run `.security/acceptance-runs/20261221T045500Z`）。真实 SCE 控制为 `process.terminate`（finding `finding_f31695088ea63437adbc6d1c`、case `case_197c410e34993e2b`、计划 `plan_54c63975a9abbf4b`、动作 `act_0c47a4ed5dcf4b0f97c6c5d4cf008073`，state active→released，独立 verifier evidence `evi_857bd79817fc8a5e5ee3024a3b25b1e8`，时间到 active 4675ms，退出码 1，restored=false）。AC-09 子进程重开 chain checked 12、续写后最终 13/13。
- 实测 web 工具面：`security_capabilities`、`security_collect`、`security_trace`、`security_case_open`、`security_case_record`、`security_case_view`、`skill("security-incident-response")` 均成功；live case `case_ba5dd3ccc3ba5dba` chain 2 checked ok（title 有 "DISH" 笔误，纯本地验证记录，不影响交付代码；若要清理请作为数据修正，不改历史记录）。
- 六 Skills：`security-incident-investigation`、`security-threat-hunting`、`security-incident-response`、`security-hardening`、`security-deception-defense`、`security-adversarial-validation`；由 plugin `ctx.skills.register` 注入 runtime provider，卸载即消。
- 未验证边界：无真实恶意软件/检测率；未由本插件实际写入防火墙/Defender（映射与拒绝由单测覆盖）；无 UAC 提权；无真实 Sysmon 行为采集；trace 的关联 finding 是上游夹具；模型绕过仅承诺工具面内，宿主 shell 不在沙箱范围。详见 `docs/acceptance.md`。

## 这个文件怎么长大

- 准入：只写域内对象、坐标、接口、验证过的坑。触发点：新增/改能力语义或适配器、SCE/SAE 契约变化、修改状态 schema、真实验收读数变化。改行为时同步 `docs/architecture.md`、单测/验收脚本与本文件；不要把通用灵魂规则搬来，不写“已安全/已全面防御”。
