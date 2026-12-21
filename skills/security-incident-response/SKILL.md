---
name: security-incident-response
description: 从目标与证据生成可授权响应：评估可逆性与副作用，经 SCE 计划、显式批准、执行与独立核验。
---

# 安全事件响应

## 硬边界
本技能所在的模型工具面没有批准能力。任何变更必须由资源所有者在插件之外通过 SCE 显式批准；不可逆或外部处置还须确认副作用。不要用 shell 代替所有者批准，不要把 proposed 当授权，不要自行捏造 SCE 状态。

## 做法
1. 先确认目标与证据：目标必须是 RCI 资源编号（`res_...`），不是路径或 PID 字面量；用 `security_trace` 和 `sae.finding.inspect` 看清 verdict、状态、证据与缺口。没有可追溯证据时不做控制，只做调查或记录建议。
2. 在同一案件里比较干预档位与后果（R0 观测 → R1 委托扫描 → R2 限时网络阻断 → R5 精确进程终止）：
   - `sce.network.block_application`：单程序出站阻断，**可逆**，必须给 30..86400 秒的 `duration_seconds`；仅配置面验证，不证明抓包或阻断全部流量。到期需所有者调用 `sce sweep` 或关闭动作。
   - `sce.process.terminate`：终止一个经过 live 身份验证的进程实例，**不可逆**；不恢复内存、不自动杀子进程、不自动重启。目标受保护或自己时 SCE 会拒绝。
   - `sce.defender.scan`：委托本机外部引擎扫描一个文件；可能自动隔离/删除且 SCE 不能回滚，扫描命令返回不等于完成。
   如果证据不足，优先扩展观测/分析或记录缺口；不要为了「做点什么」升级破坏性响应。
3. `security_response_propose` 生成结构化计划并提交 SCE `request`（通常进入 proposed）。计划包含目标、finding/证据、约束、副作用、验证要求、终止条件、评估指标。SCE 政策拒绝就读取原因并修正，不绕过。
4. 把计划交给所有者审查：确认 SCE 动作状态与将要使用的精确能力/目标。只有所有者显式批准后（不可逆/外部处置要 `--acknowledge-side-effects`）才可调用 `security_response_execute`。若返回未授权、计划不符或结果不明，停止；不要自动重试。
5. `security_response_verify` 独立读取 SCE 展示的验证证据。分开陈述：命令是否被接受、独立验证是否通过、当前状态是否 active、unknown 或失败。仅在 `verified_effective` 且状态 active 时报告目标达成；记录证据 id 与残余风险。
6. 结束时用 `security_response_close`：可逆网络控制确认规则不存在后才算 released；不可逆动作只关闭记录（`restored=false`）；`rollback_failed` 或 unknown 留给所有者处置并写进案件。评估时记录响应延迟、副作用、恢复结果、证据完整性。
