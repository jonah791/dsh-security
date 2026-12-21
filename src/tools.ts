/** Model-facing DSH tools. No tool accepts a command; all input is typed JSON. */
import { defineTool } from '@deepseek-ai/dsh-tools'
import type { Context } from '@deepseek-ai/cordis'
import type { SecurityDomain, ToolResult } from './security.ts'

interface ExecLike { readonly signal?: AbortSignal }
type ToolSpec = Record<string, unknown>

const tool = (spec: ToolSpec): never => defineTool(spec as never) as never

const output = {
  schema: {
    type: 'object', additionalProperties: false,
    properties: {
      ok: { type: 'boolean', required: true },
      data: { type: 'json' },
      error: { type: 'json' },
    },
  },
  render: (_args: unknown, value: ToolResult) => [{ type: 'text', text: JSON.stringify(value, null, 1) }],
} as const

export const TOOL_NAMES = [
  'security_capabilities', 'security_collect', 'security_trace',
  'security_case_open', 'security_case_record', 'security_case_view',
  'security_response_propose', 'security_response_execute', 'security_response_verify', 'security_response_close',
] as const

/** Build the complete tool definition list for one plugin instance. */
export function buildToolSpecs(domain: SecurityDomain): Record<string, unknown>[] {
  return [
    {
      name: 'security_capabilities',
      description: '发现并理解五个本地安全基础设施（RCI/SBI/SAE/SCE/DiskLens）的能力语义、前置条件、权限、副作用、可逆性、关联验证/恢复能力与实时可用性。先查它再决定调查或响应路线；不可用能力会带原因与替代线索，不能把不可用读成安全。只读、不创建数据库。',
      parameters: {
        provider: { type: 'string', description: '可选过滤：rci | sbi | sae | sce | disklens。' },
        capability: { type: 'string', description: '可选：完整能力 id，如 sce.process.terminate，或其 SCE 后端 id。' },
        refresh: { type: 'boolean', description: 'true 时忽略短期探针缓存重新探测。' },
      },
      output,
      async execute(args: { provider?: string; capability?: string; refresh?: boolean }, exec: ExecLike) {
        return domain.capabilities(args, exec.signal)
      },
    },
    {
      name: 'security_collect',
      description: '按能力语义授权表调用一个只读或只读目标的分析能力，并从 RCI/SBI/SAE/SCE/DiskLens 取回结构化证据。capability 必须是 security_capabilities 标记 access=collect 的 id，params 参数严格按该能力声明校验；不接受任意命令。只读查询不改变系统；唯一可能写分析账本的是 sae.file.analyze（仅读取目标文件并在 SAE 本地库追加分析/证据/发现，不执行样本）。能力不可用或参数错误会显式失败，不伪造空结果。',
      parameters: {
        capability: { type: 'string', required: true, description: 'collect 能力 id，如 rci.resource.inspect / sbi.behaviors.list / sae.finding.inspect / sce.action.inspect / disklens.engines。' },
        params: { type: 'json', description: '该能力声明的参数对象；省略为 {}。未知参数会被拒绝。' },
      },
      output,
      async execute(args: { capability: string; params?: unknown }, exec: ExecLike) {
        return domain.collect(args.capability, args.params, exec.signal)
      },
    },
    {
      name: 'security_trace',
      description: '从一条 SAE finding 出发追溯：展开不可变证据摘要、内嵌的 SBI 行为 id（再查行为与原生字段）和 RCI 资源 id（再查强身份与断言）；仅沿显式 id 建边，不靠时间邻近或同路径猜因果。缺口（无关联证据、SBI 覆盖 partial、上游节点不可解析）明示返回。只读，不修改任何数据库。',
      parameters: {
        finding_id: { type: 'string', required: true, description: 'SAE 发现编号 finding_<hex>。' },
        max_related: { type: 'number', description: '每类关联节点最多展开几个，0..50，默认 20。' },
      },
      output,
      async execute(args: { finding_id: string; max_related?: number }, exec: ExecLike) {
        return domain.traceFinding({ finding_id: args.finding_id, ...(args.max_related === undefined ? {} : { max_related: args.max_related }) }, exec.signal)
      },
    },
    {
      name: 'security_case_open',
      description: '开启一个可跨会话/跨任务恢复的安全调查案件，持久化到本地 SQLite。案件保存目标、证据、假设、缺口、决定和响应计划；它是调查工作记忆，不替代项目状态或 SCE 控制账本。仅写入插件状态库，不改系统设置。',
      parameters: {
        title: { type: 'string', required: true, description: '一行的案件标题，最多 200 字。' },
        objective: { type: 'string', required: true, description: '调查/防御目标，最多 1000 字；不是授权。' },
      },
      output,
      async execute(args: { title: string; objective: string }) {
        return domain.openCase({ title: args.title, objective: args.objective })
      },
    },
    {
      name: 'security_case_record',
      description: '向一个进行中的调查案件追加不可变记录：observation/hypothesis/evidence/finding/gap/decision/note。可附 provider_ref、关联本地记录的 related 列表、结构化 data（有界）。记录追加后案件事件哈希链延续，不覆盖旧记录。不要写入口令或完整敏感原文；大证据只记引用与摘要。',
      parameters: {
        case_id: { type: 'string', required: true, description: '案件编号 case_<16hex>。' },
        record_type: { type: 'string', required: true, description: 'observation | hypothesis | evidence | finding | gap | decision | note。' },
        summary: { type: 'string', required: true, description: '可读摘要，1..4000 字。' },
        provider_ref: { type: 'string', description: '可选上游引用（finding id、行为 id、资源 id、动作 id 等）。' },
        related: { type: 'json', description: '可选字符串数组：相关本地记录/证据引用。' },
        data: { type: 'json', description: '可选小型结构化数据，规范 JSON 后最多 32768 字节。' },
      },
      output,
      async execute(args: { case_id: string; record_type: string; summary: string; provider_ref?: string; related?: unknown; data?: unknown }) {
        return domain.recordCase({
          case_id: args.case_id, record_type: args.record_type, summary: args.summary,
          ...(args.provider_ref === undefined ? {} : { provider_ref: args.provider_ref }),
          ...(args.related === undefined ? {} : { related: args.related }),
          ...(args.data === undefined ? {} : { data: args.data }),
        })
      },
    },
    {
      name: 'security_case_view',
      description: '恢复跨任务调查状态：不传 case_id 时列出最近案件；给出 case_id 时返回案件、记录、响应计划、追加事件与哈希链校验结果。只读状态库；不查询或修改系统控制。',
      parameters: {
        case_id: { type: 'string', description: '可选；案件编号 case_<16hex>。' },
        record_limit: { type: 'number', description: '最近记录数 1..500，默认 100；被截断时返回计数标记。' },
        event_limit: { type: 'number', description: '最近事件数 1..500，默认 100；被截断时返回计数标记。' },
      },
      output,
      async execute(args: { case_id?: string; record_limit?: number; event_limit?: number }) {
        return domain.viewCase({
          ...(args.case_id === undefined ? {} : { case_id: args.case_id }),
          ...(args.record_limit === undefined ? {} : { record_limit: args.record_limit }),
          ...(args.event_limit === undefined ? {} : { event_limit: args.event_limit }),
        })
      },
    },
    {
      name: 'security_response_propose',
      description: '根据案件目标、SAE finding 与派生证据生成结构化防御响应计划，并把控制请求提交给 SCE 直到 proposed。只支持 SCE 三类控制：sce.network.block_application（限时 30..86400 秒、可逆）、sce.process.terminate（不可逆）、sce.defender.scan（外部引擎可能自动处置）。不接受路径/PID/命令；target 必须是 RCI res_ id。工具不能批准也不能执行：SCE 会做策略/证据/身份门控，所有者必须在工具面之外显式批准（不可逆/外部处置还需确认副作用）。返回计划、契约摘要、副作用、验证要求与下一步；SCE 拒绝会返回 SCE_POLICY_REJECTED。',
      parameters: {
        case_id: { type: 'string', required: true, description: '案件编号 case_<16hex>。' },
        capability: { type: 'string', required: true, description: '控制能力语义 id（sce.network.block_application / sce.process.terminate / sce.defender.scan；也接受后端 id）。' },
        target: { type: 'string', required: true, description: 'RCI 资源编号 res_<32hex>。' },
        finding_ref: { type: 'string', required: true, description: '已有 SAE finding id；必须 verdict suspicious/malicious 且 status open/acknowledged 才有机会通过 SCE。' },
        objective: { type: 'string', required: true, description: '期望防御效果（4..500 字），写成可验证目标而非操作命令。' },
        reason: { type: 'string', required: true, description: '为何该目标与响应需要此控制（4..1000 字）。' },
        duration_seconds: { type: 'number', description: '仅 network.block_application 需要：30..86400 整数秒；其他能力省略或 null。' },
        evaluation: { type: 'json', description: '可选评估指标数组，取自 detection_latency,response_effectiveness,collateral_impact,recovery_effectiveness,evidence_traceability,normal_workload_impact；默认全部。' },
        termination: { type: 'json', description: '可选终止条件数组，取自 threat_resolved,authorization_expired,excessive_side_effects,finding_superseded,target_changed；默认全部。' },
      },
      output,
      async execute(args: {
        case_id: string; capability: string; target: string; finding_ref: string; objective: string; reason: string;
        duration_seconds?: number; evaluation?: unknown; termination?: unknown
      }, exec: ExecLike) {
        return domain.proposeResponse({
          case_id: args.case_id, capability: args.capability, target: args.target, finding_ref: args.finding_ref,
          objective: args.objective, reason: args.reason,
          ...(args.duration_seconds === undefined ? {} : { duration_seconds: args.duration_seconds }),
          ...(args.evaluation === undefined ? {} : { evaluation: args.evaluation }),
          ...(args.termination === undefined ? {} : { termination: args.termination }),
        }, exec.signal)
      },
    },
    {
      name: 'security_response_execute',
      description: '仅当 SCE 中该动作已经由所有者在插件之外显式批准、状态为 authorized，且契约摘要/能力/目标仍与计划一致时，才调用 SCE execute。工具不提供批准、不改变政策、不接受命令；可能不可逆/产生外部副作用，执行前后都读取 SCE 权威状态。未授权返回 AUTHORIZATION_REQUIRED 且不调用 execute；结果不明返回 EXECUTION_STATE_UNREADABLE/EXECUTE_RESPONSE_UNCERTAIN，禁止盲目重试，先查 SCE。执行调用成功不等于目标达成，必须随后用 security_response_verify。',
      parameters: {
        plan_id: { type: 'string', required: true, description: '响应计划编号 plan_<16hex>。' },
      },
      output,
      async execute(args: { plan_id: string }, exec: ExecLike) {
        return domain.executeResponse({ plan_id: args.plan_id }, exec.signal)
      },
    },
    {
      name: 'security_response_verify',
      description: '从 SCE 重新读取权威动作与独立验证证据，核对命令结果、验证布尔值、细项 checks、契约要求与时间线，区分“命令被接受”“状态 unknown”“验证有效（active）”和已释放；不把执行返回或空证据当成功。只读 SCE，并把核验摘要追加到计划/案件；若未验证成功则保留失败/不确定状态。',
      parameters: {
        plan_id: { type: 'string', required: true, description: '响应计划编号 plan_<16hex>。' },
      },
      output,
      async execute(args: { plan_id: string }, exec: ExecLike) {
        return domain.verifyResponse({ plan_id: args.plan_id }, exec.signal)
      },
    },
    {
      name: 'security_response_close',
      description: '终止响应：经 SCE release 释放可逆防火墙规则（删除 SCE 自有规则并确认不存在）或关闭已生效的不可逆记录；不可逆不恢复原进程、不回滚 external Defender 处置。未授权/未执行/未验证完成的动作可能被 SCE 拒绝；unknown 不可由本工具猜掉。只记录真实结果，rollback_failed 会被显式返回。',
      parameters: {
        plan_id: { type: 'string', required: true, description: '响应计划编号 plan_<16hex>。' },
        reason: { type: 'string', description: '关闭/释放理由（默认 explicit response close）。' },
      },
      output,
      async execute(args: { plan_id: string; reason?: string }, exec: ExecLike) {
        return domain.closeResponse({ plan_id: args.plan_id, ...(args.reason === undefined ? {} : { reason: args.reason }) }, exec.signal)
      },
    },
  ]
}

/** Register all tools through Cordis effects; disposal follows the plugin fiber. */
export function registerTools(ctx: Context, domain: SecurityDomain): void {
  for (const spec of buildToolSpecs(domain)) ctx.tools.register(tool(spec))
}
