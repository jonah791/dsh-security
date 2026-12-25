# dsh-security · DSH Security Plugin v0.1

> 让 DSH 的模型拥有安全领域的**能力语义、调查状态与受控响应中介**；不重建智能体运行时、任务规划器、底层引擎或控制执行器。

`dsh-security` 是 host-only 的 DSH 原生插件，依赖 DSH 的模型、上下文、工具注册、Skills 注册、会话日志与工具编排。它把已经建成的一期能力组织为安全域可调用的表面：

| 底层设施 | 插件如何使用（只读为主） |
|---|---|
| RCI 0.3.0 | 发现、强身份、当前断言与历史、观测覆盖率 |
| SBI 0.1.0 | 已存规范行为、原生白名单证据、行为链与提供者可用性 |
| SAE 0.1.0 | 已有发现与不可变证据、只读文件分析（不执行样本） |
| SCE 0.1.0 | 控制能力/政策/执行器探测；三类控制的响应计划、经所有者批准的派发与独立验证读取；释放 |
| DiskLens 1.0.1 | 快照、目录占用、软件资源、清理台账的只读查询；不暴露清理执行 |

**本期不做**：重新实现 RCI/SBI/SAE/SCE/DiskLens；ADE 欺骗/移动目标/隔离/对抗规划/验证引擎；ASE 自主安全智能体；后台调度、自动响应、自动批准、常驻高权限进程、图形界面。ADE 与 ASE 后置，让真实任务暴露的缺口驱动扩展。

## 快速开始

环境：Windows 11、Python 3.12、Node.js 22+、pnpm；同级项目 `..\..\projects\{resource-cognition,system-behavior,security-analysis,security-control,disklens}`。运行时只使用 Node 内置模块，**零第三方运行时依赖**。

```powershell
cd E:\alice\self-plugins\dsh-security
pnpm install --offline          # 只装 typescript / @types/node 开发依赖（测试环境已验证离线缓存）
pnpm run verify                 # tsc 编译 + 20 条单元测试
node scripts\acceptance.mjs     # 隔离真机验收，写 docs/acceptance-report.json
```

当前机器上插件已挂载到 `web` profile（patch 行 `agent-security`），重启后实测 `security_capabilities`、`security_case_*`、`security_collect`、`security_trace` 可经 DSH `tool_call` 调用，6 个 Skills 经 `skill` 可加载。工具面按 `dsh-agent-toolface` 配置收窄时，先 `tool_find("security")`，再用 `tool_call(tool="security_capabilities", args={...})`；需要 schema 时 `toolface(action="pick", name="security_*")`。

### 最小使用路径

```text
security_capabilities                       # 发现五个设施的能力语义、权限、副作用与实时可用性
  → security_collect                        # 仅按 collect 能力表取结构化证据
  → security_trace                         # 从 SAE finding 沿显式 id 追到证据 / 行为 / 资源
  → security_case_open / _record / _view    # 跨任务持久调查状态与追加证据链
  → security_response_propose               # 结构化防御计划 → 仅向 SCE request 到 proposed
      （所有者必须在插件工具面之外审查并用 SCE CLI 显式批准）
  → security_response_execute               # 仅 SCE 状态 authorized 且契约摘要一致时派发
  → security_response_verify                # 独立读取 SCE 验证证据，不把命令成功当归纳
  → security_response_close                 # 可逆撤销或关闭不可逆记录（不恢复原实例）
```

工具返回统一 JSON：`{ok:true,data}` 或 `{ok:false,error:{code,message,details?}}`。业务拒绝（未授权、策略拒绝、不可用）是结构化的 `ok:false`，不是伪成功；插件不提供 `approve`、任意命令、任意路径控制、PID 控制或原始 SCE 请求工具。

## 配置

`Config` 由 schema 校验，路径全部配置化，没有写死在插件代码里的机器路径。

| 字段 | 缺省 | 说明 |
|---|---|---|
| `enabled` | `true` | 关闭后不注册工具或 Skills |
| `stackRoot` | `''` → `cwd/projects`，可被 `DSH_SECURITY_STACK_ROOT` 覆盖 | 五个同级工程的父目录 |
| `dataDir` | `''` → `$DSH_HOME/security-plugin` | 插件 SQLite 状态库目录 |
| `pythonBin` | `python` | 调用五个 CLI 的解释器 |
| `rciDb/sbiDb/saeDb/sceDb/disklensDb` | `''` → 各项目缺省 DB 或平台本地应用数据路径 | 可显式覆盖 |
| `disklensExe` | `''` → `<disklens>/dist/DiskLens/disklens-cli.exe` | 不存在时使用项目 venv 或 `python -m disklens` |
| `rciCoverageReport` | `''` → `<rci>/docs/coverage-report.json` | 存在时传给 SAE analyze-file |
| `saeYaraX/saeYaraRules` | 项目 `.tools` / `rules/yara` | 存在时显式传给 SAE（保证验收确定性） |
| `probeTimeoutMs` | `12000` | CLI/执行器可用性探测 |
| `commandTimeoutMs` | `30000` | 常规只读 CLI |
| `analysisTimeoutMs` | `120000` | 文件分析 |
| `executeTimeoutMs` | `360000` | SCE 控制执行（Defender 扫描可异步等待） |
| `maxOutputBytes` | `4194304` | 子进程 stdout/stderr 捕获上限，超出即失败而非截断成成功 |
| `probeCacheMs` | `10000` | 可用性探针短期缓存；状态变更操作会失效缓存 |

本机 `web` profile 的行配置为 `stackRoot=E:/alice/projects`、`dataDir=E:/alice/.dsh/security-plugin`，五类 DB 指向 `.dsh/security-plugin/data/` 下的运行副本；原始验收证据仍在仓库 ignored 的 `.security/` 中。插件不创建或修改这些 DB 的 schema 以外的上游内容（SAE analyze 是 SAE 自身写入）。

## 能力语义图谱

`src/catalog.ts` 是唯一目录：5 个提供者、**41 个能力**（RCI 6 / SBI 7 / SAE 6 / SCE 15 / DiskLens 7），每条有 purpose、targetType、access、prerequisites、evidenceConsumed、evidenceProduced、verifiedBy、recoveries、alternatives、sideEffects、reversibility、privilege、verification、recoveryNote、limitations，形成 113 条关系边。关系边目标全部有注册定义（0 个悬空目标，单测锁住）。

- 只有 `access=control` 的 `sce.network.block_application`（R2，可逆，30–86400 秒）、`sce.process.terminate`（R5，不可逆）、`sce.defender.scan`（R1，外部引擎可能不可逆处置）可进入响应计划。
- `access=recovery` 的 `sce.network.remove_block_rule` 不接受普通请求，只能由 SCE release/sweep。
- `access=owner-cli` 的 RCI 登记、SBI 采集、SAE 分诊与 DiskLens 清理不暴露给模型；仅作为元数据解释前置条件。
- **Availability 是实时探测结果**：五个 CLI 版本、数据库存在性、SCE 执行器可用性与是否提权。数据库缺失报 `degraded`/`required_database_not_found`；需要高完整性的网络控制在没有显式启动提权执行器时报 `elevated_executor_not_ready`；不可用不被读成“没有威胁”。

详见 [docs/architecture.md](docs/architecture.md)；D3FEND 与 Windows 观测语义在 [knowledge](knowledge/README.md)。

## 插件贡献

- **工具（10）**：`security_capabilities`、`security_collect`、`security_trace`、`security_case_open`、`security_case_record`、`security_case_view`、`security_response_propose`、`security_response_execute`、`security_response_verify`、`security_response_close`。
- **Skills（6）**：`security-incident-investigation`、`security-threat-hunting`、`security-incident-response`、`security-hardening`、`security-deception-defense`、`security-adversarial-validation`。它们提供方法论与边界，不是固定流程或策略引擎；随插件加载由 `ctx.skills.register` 注册并随插件卸载清理。
- **提示词**：一个静态 `systemPrompt.section`（领域行为边界，随插件作用域生命周期移除）；不向每步注入动态快照。
- **持久状态**：`<dataDir>/security.db`（Node 内置 `node:sqlite`，WAL）。表 `cases`、`case_events`、`case_records`、`plans`；证据/记录/事件只追加，计划和案件身份字段由触发器禁止改写，事件链可重算验证。
- **服务边界**：插件本身不提供新的 Cordis 共享 Service，只消费 DSH `tools`、`skills`、`systemPrompt`；五个底层引擎经其公开 CLI 调用，不跨插件内部 import。

## 验证

```powershell
pnpm run verify                # 20 passed：目录/工具面/契约、状态库与触发器、trace、授权门、验证语义
node scripts\acceptance.mjs    # 12/12 PASS（Windows 11、主机账户非管理员、无 UAC）
```

最新验收：**12/12 PASS**，原始机器可读证据 [docs/acceptance-report.json](docs/acceptance-report.json)，逐条说明 [docs/acceptance.md](docs/acceptance.md)。要点：

- 对一份隔离验收 run 的真实工具组合：RCI 登记合成标记文件与运行中的已签名 `ping.exe` 副本；SAE 真实 YARA-X 命中 `suspicious`；从 finding 追出 3 条证据（其中一条是 RCI 覆盖报告）；SBI 观测覆盖 `partial` 与不可用提供者被显式报告。
- 通过 `security_response_propose` 生成结构化计划并提交 SCE；插件在所有者批准前调用 execute 被 `AUTHORIZATION_REQUIRED` 拒绝，进程仍存活；所有者在插件之外用 SCE CLI `--acknowledge-side-effects` 批准后，插件调用 SCE `process.terminate`，真实测试进程以退出码 1 退出；`security_response_verify` 独立读到 `original_instance_absent=true` 与 `terminate_call_accepted=true`，随后 `security_response_close` 确认 `released`、`restored=false`、不自动重启。
- 独立 Node 进程重新打开同一 SQLite 状态库并继续追加记录，哈希链通过（13 个事件）。
- 实测挂载后的 DSH 工具面：`security_capabilities`、`security_collect`（SCE 已释放动作/ DiskLens 引擎）、`security_trace`（YARA finding 的 3 条证据）、`security_case_open/_record/_view` 均经 `tool_call` 实际调用；`skill("security-incident-response")` 成功加载。

### 诚实边界（摘要）

- **没有运行真实恶意软件**。夹具是追加无害 ASCII 标记的已签名 `ping.exe` 副本和合成文本，命中来自项目自带启发式 YARA 规则；`suspicious` 不是恶意定罪，不声称检测率。
- **没有在本次插件验收中实际写入防火墙或委托 Defender 扫描**；这两类映射与契约漂移由确定性测试覆盖，真实控制只执行了进程终止。提权执行器显式启动时才可用，插件不请求 UAC。
- **没有真实 Sysmon/Security 行为采集**：本机当前主体读不到 Security、Sysmon 通道不存在；行为取证来自上游验收夹具的只读副本，追溯的结果是 `causal_claim=false`，不是实时主机结论。
- **模型绕过边界**：在 DSH 模型工具面内，插件没有批准工具、没有任意命令/原始请求入口，未经授权的 execute 被拒。DSH 宿主的通用 shell 或 OS ACL 在插件之外；同一用户任意 shell 仍可能直接调用其他程序或 SCE CLI。本插件不是对任意宿主代码的沙箱，真正的提权防火墙写入仍由 SCE 的授权/策略与 OS 完整性强制。
- 哈希链防的是意外改写或局部篡改，不是抵抗管理员重写整个 SQLite 文件的数字签名；没有多用户并发/磁盘满/长时间负载实测。
- ADE、ASE、后台自动调度、隔离环境、自动批准、真实恶意样本、第三方模型调用均不在本期。

更多见 [docs/acceptance.md](docs/acceptance.md) 与 [PURPOSE.md](PURPOSE.md)。

## 仓库布局

```text
src/
  catalog.ts          41 个能力及语义关系（唯一目录）
  adapters.ts         五个 CLI 的实时探测、允许列表调用、可用性 overlay
  process.ts          无 shell 的 argv 子进程、超时/取消/字节上限
  security.ts         案件、trace、响应计划、授权执行、独立验证与释放
  store.ts            SQLite schema、仅追加事件/记录、触发器、哈希链
  tools.ts            10 个 defineTool 契约与描述
  settings.ts         配置到路径的显式解析
  index.ts            Cordis 插件入口：tools / skills / static prompt section
skills/               6 个领域 Skill.md
knowledge/            D3FEND 语义锚点与 Windows 观测缺口
docs/                 architecture.md · acceptance.md · acceptance-report.json · roadmap.md
scripts/acceptance.mjs
tests/                20 条 node:test
```

许可证：PolyForm Noncommercial License 1.0.0（源码可用、禁止商业使用；见仓库 LICENSE）。
