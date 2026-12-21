---
name: security-hardening
description: 只读加固评估：核对本机基线、观测覆盖与防御缺口，给出带证据和优先级的建议。
---

# 安全加固

## 适用
需要了解本机防御面、补盲区或安排加固，而不是处置正在发生的单一告警。加固建议不自动变成系统修改。

## 做法
1. 用现有 DSH 宿主姿态工具看只读基线（如 `posture_baseline`、`posture_autoruns`、`posture_connections`）；用 `security_capabilities` 看五个底层设施的实时可用性与限制。没有工具或权限时写缺口，不假设设置是安全的。
2. 用 `security_collect` 调 `rci.coverage` 查看资源观测覆盖与权限盲区，调 `sbi.capabilities` / `sbi.runs.list` 看行为遥测是否真的在采集，调 `sce.capabilities` 看防御控制与执行器现状。覆盖/可用性只说明观测或控制能力，不是主机安全分。
3. 用 `sae.findings.list` / `sae.finding.inspect` 与 `sce.actions.list` 对照已有发现与控制历史；若需要差异快照，使用所有者已有的 SAE 基线/防御能力（不在本插件工具面内，可由所有者显式运行其 CLI）。
4. 输出按「证据 → 风险条件 → 建议改动 → 验证方法 → 副作用/回滚」组织。优先补可观测性和可逆的限时控制，不把删除文件或杀进程当加固建议。所有建议写进 `security_case_record`，需要计划时按 `security-incident-response` 的 SCE 流程处理。
5. 报告里保留「未证明」：配置面不等于实际效果，缺少遥测不等于没发生，防御产品状态不等于没有恶意活动。
