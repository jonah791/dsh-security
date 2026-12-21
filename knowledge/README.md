# 安全领域知识锚点

本目录是插件随包的**领域知识参考**，不参与强制执行。执行约束在工具契约、SCE 政策、OS 权限里；这里只帮助模型理解语义和别把观测缺口读成安全。

## D3FEND · 防御语义（只放已核对的定位）

- [MITRE D3FEND · Deceive](https://d3fend.mitre.org/tactic/d3f:Deceive/)：Deceive 战术的意图是向潜在攻击者提供受控但具有欺骗性的环境；其技术包括 **Decoy Object (D3-DO)** 与 **Decoy File (D3-DF, Lure)**。诱饵对象与诱饵文件属于这一语义，而不是普通“文件权限加固”。
- [D3FEND ontology 条目 D3-DF](https://d3fend.mitre.org/ontologies/d3fend/0.9.3-BETA-1/d3fend.ttl)：Decoy File 的定义是为欺骗目的创建的文件；条目说明其可在本地或网络资源上提供并监测访问。知识条目本身不保证某一 Windows 版本具备采集或隔离能力。
- 因此本版 `security-deception-defense` skill 只将其作为未来 ADE 欺骗能力的语义锚点：**当前插件不部署诱饵、不声称拥有 D3-DO/D3-DF 的实现**。未逐项核对的 D3FEND ID 不写入 `src/catalog.ts`；SCE 三项控制的语义用自有字段表达，不猜技术编号。

## Windows 观测语义（影响能回答什么问题）

- **SBI v0.1 只规范化八类动作**：`process.create/exit`、`network.connect`、`file.create/delete`、`registry.modify`、`image.load`、`driver.load`；每条 `coverage=partial`。它不观测普通文件读取，且 Sysmon 的事件设计本身不记录纯文件读取。攻击者打开诱饵文本通常不会使 Sysmon 产生“读取”事件；若未来需要读取观测，必须为特定对象配置并验证 Windows 对象访问审计（如对象 SACL + 适当审计子类的 4663/4656/4660），或者使用带明确权限边界的其他传感器；不要为此贸然开发文件系统驱动。
- **Windows 对象访问审计需要两层同时成立**：审计策略（系统层）与对象 SACL（目标层）。仅改目录属性或仅开审计子类都不够；Security 日志通常需要相应读取权限/完整性。没有核实这两层，就不能把“没有记录”读成“没人访问”。本插件 v0.1 **没有**提供 SACL/审计策略配置工具。
- **SBI 的 `process.create` target 可能带 RCI 引用，但并非身份保证**：SBI 只在 `process.create` 做保守的 RCI 解析（同 PID 与创建时间差 ≤1s 且唯一）；继承后仍标 partial。行为链只基于提供者原生 `ProcessGuid`，`causal_claim:false`；同 PID、同路径、时间邻近都不建边。
- **SAE 的五维独立**：`severity`、`confidence`、`verdict`、`coverage`、`status` 不相互替代。`suspicious`（规则/关联命中）是调查指标，不是恶意定罪；`no_anomaly_found` 只代表已完成检查没有命中，不是主机干净；工具缺失/超时/截断必须进入 gaps 并使 verdict `unknown`。无签名/裸文本不等于恶意。RCI 覆盖的 `partial`/`unknown` 被 SAE 继承，不能靠一次静态分析抹平。
- **RCI 身份不是路径**：文件强身份由卷实例 GUID、文件引用、创建时间构成；路径只是可关闭的位置。进程身份是主机哈希、启动实例、PID、创建时间；PID 复用是常态。RCI 只在显式登记与刷新时保存观测，历史不补写未观测事件；Coverage 的百分比是空间对账，不等于覆盖率。
- **SCE 的验证面有限**：防火墙只验证规则字段与启用的 profile（配置面），不抓包、不证明应用流量真的被阻断、不演绎冲突规则优先级；程序路径规则不抗同路径文件替换。进程终止用固定内核句柄与独立进程查询确认原实例消失，但原进程不可恢复、不自动重启、不杀子进程树。Defender 委托扫描完成需同 Scan ID 的 1000/1001 事件，`Start-MpScan` 接受不等于完成；外部引擎可能自动隔离/删除，SCE 不回滚，云设置归外部引擎。
- **磁盘空间不是安全态势**：DiskLens 的占用、重复文件、软件归属或清理历史不构成恶意性结论；清理能力不属于本插件的安全控制面。

## 常见误读

| 观测 | 不能推出 |
|---|---|
| SBI 没记录某行为 | 行为没有发生（覆盖 partial，采集可能停/失败/未启用） |
| YARA 命中一个字节串 | 样本是恶意软件、主机已失陷 |
| 无嵌入签名（`unsigned`） | 文件恶意或安全；签名有效也不证明发布者善意 |
| 一次扫描无新检出 | 主机干净、文件无恶意、SCE 可保证后续 |
| SCE 命令 `ok:true` | 控制已生效；必须看独立 verifier 与 active 状态 |
| 防火墙规则存在 | 流量真的被阻断；配置与数据面不同 |
| 防火墙 release 成功 | 进程恢复；不可逆动作没有恢复模块 |
| 路径相同 / 同 PID / 时间相邻 | 同一对象、同因或因果 |
| 案件哈希链通过 | 管理员没有整体重写 DB；链不是数字签名 |
