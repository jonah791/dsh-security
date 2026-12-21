---
name: security-incident-investigation
description: 以证据和假设驱动的安全调查方法：定位对象身份、追溯发现、记录盲区并决定下一步取证。
---

# 安全事件调查

## 适用
出现 SAE 发现、主机异常线索、或需要判断「发生了什么、目标是谁、证据够不够」时。不要先写固定流程；先看可用能力和证据缺口。

## 做法
1. 先调用 `security_capabilities`。读取相关能力的 prerequisites、evidenceConsumed、limitations 与实时 availability。不可用不是安全，换路线要在案件里写原因。
2. 用 `security_case_view` 找已有案件，或 `security_case_open` 新建。目标写成可验证的问题，不写「查一下是否安全」。
3. 对每条 finding，先用 `security_trace {finding_id}`。把 finding 结论、原始证据摘要、上游行为/资源节点和 gaps 一起看。路径相同只用于定位，身份仍以 RCI 强 alias 与摘要为准。
4. 根据缺口决定下一条证据，而不是按清单扫一遍：
   - 缺对象身份或新鲜度：`security_collect` 调 `rci.resource.inspect` / `rci.resource.history`，必要时先看 `rci.coverage`。
   - 缺行为上下文：先 `sbi.capabilities` 查活体采集是否可用，再查 `sbi.behaviors.list` / `sbi.behavior.inspect` / `sbi.behavior.chain`。SBI 只含八类行为、覆盖恒 `partial`；不记录普通文件读取，链不是因果。
   - 缺文件内容或规则解释：`sae.finding.inspect` 或 `sae.file.analyze`（只读目标文件，向 SAE 本地库追加分析）。
   - 缺当前防御状态：`sce.defender.status`、`sce.defender.result` 或 `sce.actions.list`。
5. 每次得出中间结论，立刻 `security_case_record`：记录 observation/evidence/gap/hypothesis/decision，带 provider_ref。假设要写「什么证据会支持/推翻它」，不要把假设记成事实。
6. 结论按五维分开说：verdict、severity、confidence、coverage、status 互不替代。`suspicious` 不是恶意定罪；`no_anomaly_found` 不是干净证明；`unknown` 不是失败或安全。没有证据时输出缺口和下一步，不编造结论。
7. 需要控制时转入 `security-incident-response`。调查工具不授予控制权。
