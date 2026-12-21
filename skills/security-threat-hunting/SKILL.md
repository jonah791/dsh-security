---
name: security-threat-hunting
description: 从假设与观测覆盖出发的可组合威胁狩猎：选择行为族、用真实证据验证或推翻假设。
---

# 威胁狩猎

## 适用
没有确定告警但想验证某类可疑活动是否留下可观测痕迹，或需要评估当前遥测能回答什么。狩猎不是把全部日志读一遍。

## 做法
1. 写下可证伪假设与预期信号，例如「某进程创建后连接外部端点」「某类自启动项出现」；同时写「哪些盲区会让没看到不能作为反证」。
2. `security_capabilities {provider: "sbi"}` 查 `sbi.capabilities` 与 `sbi.runs.list` / `sbi.stats`：区分活体提供者不可用、只有已存行为、采集失败三种情况。没有 Sysmon 或 Security 日志读取权限时，明确报告该盲区。
3. 用 `security_collect` 调 `sbi.behaviors.list`，按 action、provider、since/until、limit 收窄。对可疑种子用 `sbi.behavior.inspect` 读原生白名单证据，用 `sbi.behavior.chain` 看共享进程 GUID 的连通行为。不要凭同 PID、同路径或时间相邻补因果（`causal_claim:false`）。
4. 需要文件或程序判断时再用 `sae.findings.list` / `sae.finding.inspect` / `sae.file.analyze`；需要目标定位时用 RCI；清理成本/占用背景才用 DiskLens 只读命令。DiskLens 不提供恶意性判断。
5. 记录命中的证据 id、未命中范围与 unknown/partial 原因；每关掉一个假设就写 decision。把新发现登记为 `security_case_record` 的 evidence/finding/gap。
6. 仅凭一个低置信 YARA 命中或一次外联不升级为「主机已被攻陷」。没有遥测时输出需要补的观测能力，而不是猜测。
