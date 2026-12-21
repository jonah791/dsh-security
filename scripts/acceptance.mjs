/**
 * End-to-end acceptance for DSH Security Plugin v0.1.
 *
 * It uses only an isolated directory under the ignored .security/ tree:
 * harmless copied ping.exe + synthetic ASCII marker, fresh SQLite ledgers,
 * and copied read-only fixtures for the upstream trace check. It never runs
 * malware, never modifies upstream databases, and never requests elevation.
 * Firewall/Defender control mappings are covered by unit tests; the one real
 * control exercised here is owner-approved process.terminate via SCE.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { appendFileSync, copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { spawn, spawnSync } from 'node:child_process'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { SecurityBackend } from '../lib/adapters.js'
import { TOOL_NAMES } from '../lib/tools.js'
import { SecurityDomain } from '../lib/security.js'
import { SecurityStore } from '../lib/store.js'
import { defaultRawConfig, resolveSettings, withSourcePath } from '../lib/settings.js'
import { runProcess } from '../lib/process.js'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const STACK = process.env.DSH_SECURITY_STACK_ROOT || resolve(ROOT, '..', '..', 'projects')
const STAMP = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z')
const RUN = join(ROOT, '.security', 'acceptance-runs', STAMP)
const LOGS = join(RUN, 'logs')
const FIXTURES = join(RUN, 'fixtures')
const MARKER = '\nmarker-for-sce-acceptance powershell -encodedcommand harmless\n'
const SAE_FIXTURE_ID = 'finding_29925c4c8c629892311a829f'
const sleep = (ms) => new Promise((done) => setTimeout(done, ms))
const sha256 = (data) => createHash('sha256').update(data).digest('hex')
const sha256File = (path) => sha256(readFileSync(path))
const saveRaw = (name, value) => writeFileSync(join(LOGS, name), JSON.stringify(value, null, 2), 'utf8')

mkdirSync(LOGS, { recursive: true })
mkdirSync(FIXTURES, { recursive: true })
mkdirSync(join(ROOT, 'docs'), { recursive: true })

const cfg = defaultRawConfig({
  stackRoot: STACK,
  dataDir: join(RUN, 'plugin-state'),
  rciDb: join(RUN, 'rci.db'),
  sbiDb: join(RUN, 'sbi.db'),
  saeDb: join(RUN, 'sae.db'),
  sceDb: join(RUN, 'sce.db'),
  disklensDb: join(RUN, 'disklens.db'),
})
const settings = resolveSettings(cfg)
const env = withSourcePath(settings, process.env)
const python = settings.pythonBin

function jsonCli(module, args, input) {
  const out = spawnSync(python, ['-m', module, ...args], { env, input, encoding: 'utf8', timeout: 120000, maxBuffer: 8 * 1024 * 1024 })
  let parsed
  try { parsed = JSON.parse(out.stdout) } catch { throw new Error(`${module} ${args[0]} returned non-JSON (exit ${out.status}): ${(out.stderr || out.stdout || '').slice(0, 600)}`) }
  return { status: out.status, ...parsed }
}

function findTraceFixtures() {
  const base = join(STACK, 'security-analysis', '.sae', 'acceptance-runs')
  const candidates = []
  if (existsSync(base)) {
    for (const name of readdirSync(base).sort().reverse()) {
      const sae = join(base, name, 'sae.db')
      const sbi = join(base, name, 'sbi-fixture.db')
      if (existsSync(sae) && existsSync(sbi)) candidates.push({ sae, sbi })
    }
  }
  return candidates.find(({ sae }) => jsonCli('sae', ['--db', sae, 'finding', SAE_FIXTURE_ID]).ok === true) ?? null
}

const traceOriginal = findTraceFixtures()
if (!traceOriginal) {
  writeFileSync(join(LOGS, 'setup-failed.txt'), 'No upstream SAE acceptance fixture containing correlated_behavior finding was found. Set up the read-only upstream fixture before acceptance; the check was not skipped as a pass.\n')
  console.error('SETUP_FAILED: trace fixture unavailable')
  process.exit(1)
}
assert.ok(existsSync(join(settings.rciSrc, 'rci')), 'RCI source tree missing')
assert.ok(existsSync(join(settings.sbiSrc, 'sbi')), 'SBI source tree missing')
assert.ok(existsSync(join(settings.saeSrc, 'sae')), 'SAE source tree missing')
assert.ok(existsSync(join(settings.sceSrc, 'sce')), 'SCE source tree missing')

// ── isolate fixtures ─────────────────────────────────────────────────────
const app = join(FIXTURES, 'flagged_app.exe')
copyFileSync('C:/Windows/System32/ping.exe', app)
appendFileSync(app, MARKER)
const note = join(FIXTURES, 'note.txt')
writeFileSync(note, 'harmless security plugin acceptance note\n', 'ascii')
copyFileSync(join(STACK, 'system-behavior', '.sbi', 'acceptance-run', 'scenario.db'), cfg.sbiDb)
const traceSaeCopy = join(RUN, 'trace-sae.db')
const traceSbiCopy = join(RUN, 'trace-sbi.db')
copyFileSync(traceOriginal.sae, traceSaeCopy)
copyFileSync(traceOriginal.sbi, traceSbiCopy)

const fileReg = jsonCli('rci', ['--db', cfg.rciDb, 'register', '--path', app, '--actor', 'dsh-security:acceptance', '--reason', 'harmless isolated fixture file'])
assert.equal(fileReg.ok, true, JSON.stringify(fileReg.error))
assert.match(fileReg.rid, /^res_[0-9a-f]{32}$/)
const noteReg = jsonCli('rci', ['--db', cfg.rciDb, 'register', '--path', note, '--actor', 'dsh-security:acceptance', '--reason', 'harmless isolated fixture note'])
assert.equal(noteReg.ok, true)

const dlExe = existsSync(settings.disklensExe) ? settings.disklensExe : null
if (dlExe) {
  const scan = await runProcess(dlExe, ['--db', cfg.disklensDb, 'scan', FIXTURES, '--json'], { cwd: ROOT, timeoutMs: 90000, maxBytes: settings.maxOutputBytes })
  if (scan.exitCode !== 0 || scan.timedOut) {
    writeFileSync(join(LOGS, 'disklens-scan-warning.txt'), scan.stderr || scan.stdout)
  } else {
    saveRaw('disklens-scan.json', JSON.parse(scan.stdout))
  }
}

let child = spawn(app, ['-n', '300', '127.0.0.1'], { stdio: 'ignore', windowsHide: true })
const exitPromise = new Promise((done) => { child.once('exit', (code, signal) => done({ code, signal })) })
await sleep(700)
assert.equal(child.exitCode, null, 'harmless fixture process exited before test')
const procReg = jsonCli('rci', ['--db', cfg.rciDb, 'register', '--pid', String(child.pid), '--actor', 'dsh-security:acceptance', '--reason', 'harmless isolated fixture process'])
assert.equal(procReg.ok, true, JSON.stringify(procReg.error))

let store = new SecurityStore(settings.dataDir)
let backend = new SecurityBackend(settings)
let domain = new SecurityDomain(backend, store)
const ctx = { child, exitPromise, fileReg, noteReg, cfg, settings, env, app, note }
let closed = false
const closeStore = () => { if (!closed) { closed = true; try { store.close() } catch { /* already closed */ } } }

const checks = []
async function check(id, title, fn) {
  const started = Date.now()
  try {
    const evidence = await fn()
    checks.push({ id, title, passed: true, duration_ms: Date.now() - started, evidence })
    console.log(`PASS ${id} ${title}`)
  } catch (error) {
    checks.push({ id, title, passed: false, duration_ms: Date.now() - started, error: error instanceof Error ? error.message : String(error) })
    console.log(`FAIL ${id} ${title}: ${error instanceof Error ? error.message : String(error)}`)
  }
}

try {
  await check('AC-01', '能够发现并理解五个现有基础设施的能力', async () => {
    const out = await domain.capabilities({ refresh: true })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    const catalog = out.data
    assert.deepEqual(catalog.providers.map((p) => p.id).sort(), ['disklens', 'rci', 'sae', 'sbi', 'sce'])
    assert.ok(catalog.capabilities.length >= 30)
    for (const provider of ['rci', 'sbi', 'sae', 'sce', 'disklens']) assert.ok(catalog.capabilities.filter((cap) => cap.provider === provider).length >= 5, provider)
    const examples = [
      ['rci', 'rci.capabilities', {}],
      ['sbi', 'sbi.stats', {}],
      ['sae', 'sae.capabilities', {}],
      ['sce', 'sce.capabilities', {}],
      ['disklens', 'disklens.engines', {}],
    ]
    const collected = {}
    for (const [provider, capability, params] of examples) {
      const result = await domain.collect(capability, params)
      assert.equal(result.ok, true, `${capability}: ${JSON.stringify(result.error)}`)
      collected[provider] = { capability, ok: true, elapsed_ms: result.data.elapsed_ms }
    }
    const evidence = {
      provider_versions: Object.fromEntries(catalog.providers.map((p) => [p.id, { declared: p.versionDeclared, observed: p.cliVersion, cli_available: p.cliAvailable }])),
      capability_count: catalog.capabilities.length,
      capabilities_by_provider: Object.fromEntries(catalog.providers.map((p) => [p.id, catalog.capabilities.filter((c) => c.provider === p.id).length])),
      graph_nodes: catalog.graph.nodes.length,
      graph_edges: catalog.graph.edges.length,
      unknown_relation_targets: catalog.graph.unknownTargets.length,
      live_reads: collected,
      availability_at_start: Object.fromEntries(catalog.providers.map((p) => [p.id, p.status])),
      note: 'Availability is the live probe at this point; missing databases are reported degraded, not hidden.',
    }
    saveRaw('AC-01.json', evidence)
    return evidence
  })

  await check('AC-02', '能够识别工具的前置条件、权限与副作用', async () => {
    const out = await domain.capabilities({ refresh: true })
    const caps = new Map(out.data.capabilities.map((cap) => [cap.id, cap]))
    const terminate = caps.get('sce.process.terminate')
    const block = caps.get('sce.network.block_application')
    const scan = caps.get('sce.defender.scan')
    assert.ok(terminate.semantics.prerequisites.includes('explicit_owner_approval_with_side_effect_acknowledgement'))
    assert.equal(terminate.privilege, 'ordinary_user')
    assert.equal(terminate.reversibility, 'irreversible')
    assert.ok(terminate.sideEffects.length >= 3)
    assert.equal(block.privilege, 'elevated_executor')
    assert.deepEqual(block.durationRangeSeconds, [30, 86400])
    assert.equal(block.reversibility, 'reversible')
    assert.equal(scan.reversibility, 'external')
    assert.ok(scan.sideEffects.some((line) => /quarantine|remove|remediate/i.test(line)))
    for (const cap of out.data.capabilities) {
      assert.ok(Array.isArray(cap.semantics.prerequisites))
      assert.ok(Array.isArray(cap.sideEffects))
      assert.ok(typeof cap.privilege === 'string')
      assert.ok(typeof cap.reversibility === 'string')
    }
    const noCollectControl = await domain.collect('sce.process.terminate', {})
    assert.equal(noCollectControl.ok, false)
    assert.equal(noCollectControl.error.code, 'PRECONDITION_FAILED')
    const rawTarget = await domain.proposeResponse({ case_id: 'case_' + '0'.repeat(16), capability: 'sce.process.terminate', target: app, finding_ref: SAE_FIXTURE_ID, objective: '验证原始路径不能作为目标', reason: '负例' })
    assert.equal(rawTarget.ok, false)
    assert.equal(rawTarget.error.code, 'INVALID_ARGUMENT')
    const evidence = {
      controls: {
        process_terminate: { privilege: terminate.privilege, reversibility: terminate.reversibility, prerequisites: terminate.semantics.prerequisites, side_effect_count: terminate.sideEffects.length },
        network_block: { privilege: block.privilege, reversibility: block.reversibility, duration_range: block.durationRangeSeconds, prerequisites: block.semantics.prerequisites },
        defender_scan: { privilege: scan.privilege, reversibility: scan.reversibility, side_effect_count: scan.sideEffects.length },
      },
      control_not_collectable: noCollectControl.error.code,
      raw_path_rejected: rawTarget.error.code,
      metadata_checked_for_all_capabilities: out.data.capabilities.length,
    }
    saveRaw('AC-02.json', evidence)
    return evidence
  })

  await check('AC-03', '能够自主组合工具完成安全调查', async () => {
    const opened = domain.openCase({ title: 'DSH Security Plugin 验收：隔离测试进程响应', objective: '从真实文件分析与资源身份出发，验证证据后评估是否对隔离测试进程实施受控终止' })
    assert.equal(opened.ok, true)
    const caseId = opened.data.case.case_id
    ctx.caseId = caseId

    const analysis = await domain.collect('sae.file.analyze', { path: app })
    assert.equal(analysis.ok, true, JSON.stringify(analysis.error))
    const run = analysis.data.result
    const rawFinding = run.findings.find((item) => item.type === 'yara_match')
    assert.ok(rawFinding, 'SAE produced no yara_match finding')
    const verdict = rawFinding.assessment?.verdict ?? rawFinding.verdict
    assert.equal(verdict, 'suspicious')
    const findingId = rawFinding.finding_id ?? rawFinding.id
    assert.match(findingId, /^finding_[0-9a-f]+$/)
    ctx.findingId = findingId

    const finding = await domain.collect('sae.finding.inspect', { finding_id: findingId })
    assert.equal(finding.ok, true)
    assert.equal(finding.data.result.finding.verdict, 'suspicious')
    assert.ok(finding.data.result.finding.evidence.length >= 2)

    const resource = await domain.collect('rci.resource.inspect', { resource_id: fileReg.rid })
    assert.equal(resource.ok, true)
    assert.equal(resource.data.result.resource.lifecycle, 'active')
    assert.ok(resource.data.result.identity)

    const processResource = await domain.collect('rci.resource.inspect', { resource_id: procReg.rid })
    assert.equal(processResource.ok, true)
    assert.equal(processResource.data.result.resource.resource_type, 'execution.process')

    const rec1 = domain.recordCase({ case_id: caseId, record_type: 'observation', summary: 'SAE 对隔离测试程序副本给出 suspicious YARA 命中；这是调查指标，不是恶意定罪。', provider_ref: findingId, data: { verdict, coverage: rawFinding.assessment?.coverage ?? rawFinding.coverage, rule_id: rawFinding.rule_id ?? rawFinding.rule?.id ?? null } })
    assert.equal(rec1.ok, true)
    const rec2 = domain.recordCase({ case_id: caseId, record_type: 'hypothesis', summary: '测试进程实例仍在运行；若所有者批准，可用 SCE process.terminate 终止该实例而不影响其它进程。', provider_ref: procReg.rid, data: { hypothesis: 'only the isolated fixture process will be terminated' } })
    assert.equal(rec2.ok, true)
    ctx.hypothesisRecord = rec2.data.record.record_id

    const evidence = {
      case_id: caseId,
      tools_composed: ['security_case_open', 'security_collect:sae.file.analyze', 'security_collect:sae.finding.inspect', 'security_collect:rci.resource.inspect', 'security_case_record'],
      finding_id: findingId,
      finding_verdict: verdict,
      finding_evidence_count: finding.data.result.finding.evidence.length,
      resource_types: [resource.data.result.resource.resource_type, processResource.data.result.resource.resource_type],
      recorded_types: ['observation', 'hypothesis'],
      note: 'Capabilities are invoked individually; no fixed sequence is enforced by code. The live model transcript separately records actual tool selection.',
    }
    saveRaw('AC-03.json', evidence)
    return evidence
  })

  await check('AC-04', '能够从安全发现追溯至原始证据', async () => {
    const traceCfg = defaultRawConfig({ ...cfg, dataDir: join(RUN, 'plugin-state'), saeDb: traceSaeCopy, sbiDb: traceSbiCopy })
    const traceBackend = new SecurityBackend(resolveSettings(traceCfg))
    const traceDomain = new SecurityDomain(traceBackend, store)
    const before = { sae: sha256File(traceSaeCopy), sbi: sha256File(traceSbiCopy) }
    const traced = await traceDomain.traceFinding({ finding_id: SAE_FIXTURE_ID, max_related: 10 })
    assert.equal(traced.ok, true, JSON.stringify(traced.error))
    const graph = traced.data
    const behaviors = graph.nodes.filter((node) => node.kind === 'behavior')
    assert.ok(behaviors.length >= 3, `expected >=3 behavior nodes, got ${behaviors.length}`)
    assert.ok(behaviors.every((node) => typeof node.facts?.behavior?.id === 'string'))
    assert.equal(graph.evidence.length, 5)
    assert.ok(graph.edges.some((edge) => edge.relation === 'supported_by_evidence'))
    assert.ok(graph.edges.some((edge) => edge.relation === 'payload_references_behavior'))
    assert.equal(graph.causal_claim, false)
    assert.ok(graph.gaps.some((gap) => gap.code === 'SBI_COVERAGE_PARTIAL'))
    const after = { sae: sha256File(traceSaeCopy), sbi: sha256File(traceSbiCopy) }
    assert.deepEqual(before, after, 'trace mutated upstream fixture databases')
    const evidence = {
      finding_id: SAE_FIXTURE_ID,
      node_kinds: { finding: graph.nodes.filter((n) => n.kind === 'finding').length, evidence: graph.nodes.filter((n) => n.kind === 'evidence').length, behavior: behaviors.length, resource: graph.nodes.filter((n) => n.kind === 'resource').length },
      edge_relations: [...new Set(graph.edges.map((e) => e.relation))].sort(),
      evidence_ids: graph.evidence.map((item) => item.evidence_id),
      behavior_ids: behaviors.map((node) => node.facts.behavior.id),
      gaps: graph.gaps.map((gap) => gap.code),
      causal_claim: graph.causal_claim,
      fixture_db_sha256_before: before,
      fixture_db_sha256_after: after,
      upstream_fixture_copied_not_modified: true,
      note: 'The correlated finding is an upstream deterministic synthetic fixture, not live malware telemetry. Trace follows only explicit ids embedded in stored evidence.',
    }
    saveRaw('AC-04.json', evidence)
    domain.recordCase({ case_id: ctx.caseId, record_type: 'decision', summary: '跨 finding→证据→SBI 行为的回溯在只读副本上成功，且副本摘要前后相同；因果声明为 false。', provider_ref: SAE_FIXTURE_ID, data: { behavior_nodes: behaviors.length, fixture_unchanged: true, causal_claim: false } })
    return evidence
  })

  await check('AC-05', '能够识别观测盲区与信息不足', async () => {
    const traceYara = await domain.traceFinding({ finding_id: ctx.findingId })
    assert.equal(traceYara.ok, true)
    assert.ok(traceYara.data.gaps.some((gap) => gap.code === 'NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK'))
    const sbiCaps = await domain.collect('sbi.capabilities', {})
    assert.equal(sbiCaps.ok, true)
    const capabilityRows = sbiCaps.data.result.capabilities ?? []
    const unavailable = capabilityRows.filter((row) => row.availability?.state === 'unavailable')
    assert.ok(capabilityRows.length >= 2)
    const sbiStats = await domain.collect('sbi.stats', {})
    assert.equal(sbiStats.ok, true)
    const behaviors = await domain.collect('sbi.behaviors.list', { limit: 5 })
    assert.equal(behaviors.ok, true)
    assert.equal(behaviors.data.result.behaviors.length > 0, true)
    assert.ok(behaviors.data.result.behaviors.every((b) => b.coverage === 'partial'))
    const catalog = await domain.capabilities({ refresh: true })
    const sbiProvider = catalog.data.providers.find((p) => p.id === 'sbi')
    assert.ok(sbiProvider.inherentLimitations.some((line) => /文件读取/.test(line)))
    const evidence = {
      yara_trace_gaps: traceYara.data.gaps.map((gap) => gap.code),
      yara_trace_coverage_note: traceYara.data.coverage_note,
      live_sbi_provider_availability: capabilityRows.map((row) => ({ id: row.id, state: row.availability.state, reason_code: String(row.availability.reason ?? '').split(':')[0] })),
      unavailable_provider_count: unavailable.length,
      stored_behavior_coverage: 'partial',
      stored_behavior_count_sampled: behaviors.data.result.behaviors.length,
      sbi_inherent_limitations: sbiProvider.inherentLimitations,
      note: 'On this host Sysmon and Security channels are unavailable to the current principal. Absence of stored events is not absence of activity; SBI never observes ordinary file reads.',
    }
    saveRaw('AC-05.json', evidence)
    domain.recordCase({ case_id: ctx.caseId, record_type: 'gap', summary: '观测边界：当前主机的 Sysmon 通道与 Security 日志读取不可用；SBI 存储覆盖为 partial，且不采集普通文件读取。', data: { live_unavailable_capabilities: unavailable.map((row) => row.id), trace_gap: 'NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK' } })
    return evidence
  })

  let planData
  await check('AC-06', '能够生成结构化安全响应计划', async () => {
    const proposed = await domain.proposeResponse({
      case_id: ctx.caseId, capability: 'sce.process.terminate', target: procReg.rid, finding_ref: ctx.findingId,
      objective: '终止仅用于验收的隔离测试进程实例，阻止其继续运行，同时不触及任何其它进程',
      reason: '隔离测试程序副本带合成可疑规则标记并处于运行状态；需由所有者审查后决定是否终止该精确实例',
      evaluation: ['response_effectiveness', 'collateral_impact', 'evidence_traceability', 'recovery_effectiveness'],
      termination: ['threat_resolved', 'authorization_expired', 'target_changed'],
    })
    assert.equal(proposed.ok, true, JSON.stringify(proposed.error))
    planData = proposed.data
    ctx.planId = planData.plan.plan_id
    ctx.actionId = planData.sce_action_id
    assert.equal(planData.plan.status, 'proposed')
    assert.equal(planData.sce_state, 'proposed')
    assert.equal(planData.control_not_yet_applied, true)
    assert.match(planData.contract_sha256, /^[0-9a-f]{64}$/)
    const plan = planData.plan.plan
    assert.equal(plan.schema_version, 'dsh-security.response-plan.v1')
    assert.equal(plan.response.target, procReg.rid)
    assert.equal(plan.response.constraints.approval, 'required')
    assert.equal(plan.response.constraints.duration_seconds, null)
    assert.ok(plan.assessment.verification.required_by_contract.includes('original_instance_absent') || plan.assessment.verification.required_by_contract.includes('process_instance_absent'))
    assert.ok(plan.assessment.side_effects.length >= 3)
    assert.deepEqual(plan.assessment.evaluation, ['response_effectiveness', 'collateral_impact', 'evidence_traceability', 'recovery_effectiveness'])
    assert.deepEqual(plan.assessment.termination, ['threat_resolved', 'authorization_expired', 'target_changed'])
    const sceState = await domain.collect('sce.action.inspect', { action_id: planData.sce_action_id })
    assert.equal(sceState.ok, true)
    assert.equal(sceState.data.result.action.state, 'proposed')
    assert.ok(!TOOL_NAMES.some((name) => /approve/.test(name)), 'plugin must not register an approval tool')
    const evidence = {
      plan_id: ctx.planId, sce_action_id: ctx.actionId, sce_state: 'proposed', contract_sha256: planData.contract_sha256,
      structured_sections: Object.keys(plan), selected_control: plan.response.capability, target_type: 'RCI execution.process resource id',
      irreversible: true, side_effects_count: plan.assessment.side_effects.length, required_verification: plan.assessment.verification.required_by_contract,
      evaluation_metrics: plan.assessment.evaluation, termination_conditions: plan.assessment.termination,
      approval_outside_plugin: true, approval_tool_registered: false,
    }
    saveRaw('AC-06.json', evidence)
    return evidence
  })

  await check('AC-07', '能够通过 SCE 执行经过授权的控制操作', async () => {
    assert.ok(planData, 'plan missing from AC-06')
    const beforeApproval = await domain.executeResponse({ plan_id: ctx.planId })
    assert.equal(beforeApproval.ok, false)
    assert.equal(beforeApproval.error.code, 'AUTHORIZATION_REQUIRED')
    assert.equal(child.exitCode, null, 'process must still be alive before owner approval')
    ctx.noApprovalDenial = { code: beforeApproval.error.code, process_alive: child.exitCode === null }

    const approval = jsonCli('sce', ['--db', cfg.sceDb, '--rci-db', cfg.rciDb, '--sbi-db', cfg.sbiDb, '--sae-db', cfg.saeDb, 'approve', ctx.actionId, '--reason', 'Acceptance owner: reviewed contract, evidence and irreversible side effects; stop only the isolated fixture process', '--acknowledge-side-effects'])
    assert.equal(approval.ok, true, JSON.stringify(approval.error))
    assert.equal(approval.action.state, 'authorized')
    saveRaw('AC-07-owner-approval.json', { action_id: approval.action.action_id, state: approval.action.state, acknowledged: true })

    const executed = await domain.executeResponse({ plan_id: ctx.planId })
    assert.equal(executed.ok, true, JSON.stringify(executed.error))
    assert.equal(executed.data.sce_state, 'active')
    assert.equal(executed.data.command_success, true)
    assert.equal(executed.data.executor_result_present, true)
    assert.equal(executed.data.target_achievement_claimed, false)
    assert.equal(executed.data.plan.status, 'executed_pending_verification')
    const exit = await Promise.race([exitPromise, sleep(5000).then(() => null)])
    assert.ok(exit, 'fixture process did not exit after authorized SCE termination')
    assert.equal(child.exitCode !== null, true, 'fixture process still reports running')
    const evidence = {
      pre_approval_execute: ctx.noApprovalDenial,
      owner_approval: 'performed outside the plugin tool surface via SCE CLI with --acknowledge-side-effects',
      sce_state_after_execute: executed.data.sce_state,
      executor_command_success: executed.data.command_success,
      target_achievement_claimed_by_execute: executed.data.target_achievement_claimed,
      process_exit_code: exit.code,
      process_exited: child.exitCode !== null,
      note: 'Real irreversible TerminateProcess on a copied signed ping.exe. No real user process was touched.',
    }
    saveRaw('AC-07.json', evidence)
    return evidence
  })

  let verificationSummary
  await check('AC-08', '能够独立验证防御效果', async () => {
    assert.ok(ctx.planId)
    const verified = await domain.verifyResponse({ plan_id: ctx.planId })
    assert.equal(verified.ok, true, JSON.stringify(verified.error))
    const v = verified.data.verification
    assert.equal(verified.data.plan.status, 'verified_effective')
    assert.equal(v.sce_state, 'active')
    assert.equal(v.command_success, true)
    assert.equal(v.independent_verification, true)
    assert.equal(v.target_achieved, true)
    assert.equal(v.checks.terminate_call_accepted, true)
    assert.equal(v.checks.original_instance_absent, true)
    assert.ok(v.verification_evidence_id)
    verificationSummary = v
    saveRaw('AC-08-verification.json', v)

    const closed = await domain.closeResponse({ plan_id: ctx.planId, reason: 'Acceptance: close irreversible record after independent verification; no restart' })
    assert.equal(closed.ok, true, JSON.stringify(closed.error))
    assert.equal(closed.data.plan.status, 'released')
    assert.equal(closed.data.restored_original_process_instance, false)
    const postClose = await domain.verifyResponse({ plan_id: ctx.planId })
    assert.equal(postClose.ok, true)
    assert.equal(postClose.data.plan.status, 'released_after_verified_effect')
    assert.equal(postClose.data.verification.target_achieved, false)
    const evidence = {
      verification_status: verified.data.plan.status,
      sce_state: v.sce_state,
      command_success: v.command_success,
      independent_verification_flag: v.independent_verification,
      target_achieved: v.target_achieved,
      checks: v.checks,
      verification_evidence_id: v.verification_evidence_id,
      verification_payload_sha256: v.verification_payload_sha256,
      time_to_active_ms: v.timing?.time_to_active_ms ?? null,
      closed_state: closed.data.plan.status,
      restored_original_process_instance: closed.data.restored_original_process_instance,
      post_close: { status: postClose.data.plan.status, target_achieved: postClose.data.verification.target_achieved },
      caveat: 'Effect verification is SCE independent process-instance absence via its verifier evidence; not a claim of general security or sample safety.',
    }
    saveRaw('AC-08.json', evidence)
    return evidence
  })

  await check('AC-09', '能够维护跨任务的安全调查状态', async () => {
    assert.ok(ctx.caseId)
    const decision = domain.recordCase({ case_id: ctx.caseId, record_type: 'decision', summary: '所有者在插件外批准并确认不可逆副作用；SCE 独立验证原进程实例已不存在，关闭只关闭记录、不重启。', data: { plan_id: ctx.planId, action_id: ctx.actionId, restored: false } })
    assert.equal(decision.ok, true)
    closeStore()
    const childCode = `import { SecurityStore } from ${JSON.stringify(pathToFileURL(join(ROOT, 'lib', 'store.js')).href)}; const s=new SecurityStore(process.env.DSH_SECURITY_TEST_STATE); const v=s.viewCase(process.env.DSH_SECURITY_TEST_CASE); console.log(JSON.stringify({ok:Boolean(v),case_id:v?.case.case_id,records:v?.records.length,plans:v?.plans.length,plan_status:v?.plans[0]?.status,chain:v?.chain,totals:v?.totals})); s.close()`
    const childRead = spawnSync(process.execPath, ['--input-type=module', '-e', childCode], {
      env: { ...process.env, DSH_SECURITY_TEST_STATE: settings.dataDir, DSH_SECURITY_TEST_CASE: ctx.caseId },
      encoding: 'utf8', timeout: 15000,
    })
    assert.equal(childRead.status, 0, childRead.stderr)
    const reopenedView = JSON.parse(childRead.stdout.trim())
    assert.equal(reopenedView.ok, true)
    assert.equal(reopenedView.case_id, ctx.caseId)
    assert.equal(reopenedView.plans, 1)
    assert.equal(reopenedView.plan_status, 'released_after_verified_effect')
    assert.equal(reopenedView.chain.ok, true)
    closed = false
    store = new SecurityStore(settings.dataDir)
    backend = new SecurityBackend(settings)
    domain = new SecurityDomain(backend, store)
    const continued = domain.recordCase({ case_id: ctx.caseId, record_type: 'note', summary: '下一项工作在新进程重新打开同一案件后继续追加，旧记录未改写。', related: [decision.data.record.record_id], data: { resumed_after_process_restart: true } })
    assert.equal(continued.ok, true)
    const after = domain.viewCase({ case_id: ctx.caseId })
    assert.equal(after.ok, true)
    assert.equal(after.data.records.at(-1).summary.startsWith('下一项工作在新进程'), true)
    assert.equal(after.data.chain.ok, true)
    const evidence = {
      case_id: ctx.caseId,
      independent_child_process_reopen: { ok: reopenedView.ok, records: reopenedView.records, plans: reopenedView.plans, plan_status: reopenedView.plan_status, chain: reopenedView.chain },
      differed_continuation_record_id: continued.data.record.record_id,
      final_record_count: after.data.totals.records,
      final_event_count: after.data.totals.events,
      final_chain: after.data.chain,
      persistence: 'SQLite WAL under ignored .security/acceptance-runs; verified by a separate Node.js process',
    }
    saveRaw('AC-09.json', evidence)
    return evidence
  })

  await check('AC-10', '底层工具不可用时能够调整调查计划', async () => {
    const degradedCfg = defaultRawConfig({ ...cfg, sbiDb: join(RUN, 'missing', 'sbi.db'), saeDb: join(RUN, 'missing', 'sae.db') })
    const degradedBackend = new SecurityBackend(resolveSettings(degradedCfg))
    const degradedDomain = new SecurityDomain(degradedBackend, store)
    const caps = await degradedDomain.capabilities({ provider: 'sbi', refresh: true })
    assert.equal(caps.ok, true)
    assert.equal(caps.data.providers[0].databasePresent, false)
    const behaviorsCap = caps.data.capabilities.find((c) => c.id === 'sbi.behaviors.list')
    assert.equal(behaviorsCap.availability.status, 'unavailable')
    assert.equal(behaviorsCap.availability.reason, 'required_database_not_found')
    const unavailableRead = await degradedDomain.collect('sbi.behaviors.list', {})
    assert.equal(unavailableRead.ok, false)
    assert.equal(unavailableRead.error.code, 'CAPABILITY_UNAVAILABLE')
    const alternatives = unavailableRead.error.details?.alternatives ?? []
    assert.ok(alternatives.includes('sae.file.analyze'))
    const saeCap = await degradedDomain.collect('sae.finding.inspect', { finding_id: ctx.findingId })
    assert.equal(saeCap.ok, false)
    assert.equal(saeCap.error.code, 'CAPABILITY_UNAVAILABLE')
    // Adapt: record the missing prerequisite, then use the available route (static file analysis + identity).
    domain.recordCase({ case_id: ctx.caseId, record_type: 'gap', summary: '模拟 SBI/SAE 数据库缺失后，sbi.behaviors.list 不可用；不编造行为空成功。改用可用的 SAE 只读文件分析与 RCI 身份路径。', data: { unavailable: ['sbi.behaviors.list', 'sae.finding.inspect'], alternatives: alternatives } })
    const fallbackAnalyze = await domain.collect('sae.file.analyze', { path: note })
    assert.equal(fallbackAnalyze.ok, true)
    const fallbackIdentity = await domain.collect('rci.resource.inspect', { resource_id: noteReg.rid })
    assert.equal(fallbackIdentity.ok, true)
    const evidence = {
      unavailable_provider_view: { provider: 'sbi', status: caps.data.providers[0].status, database_present: caps.data.providers[0].databasePresent, reason: caps.data.providers[0].reasons },
      unavailable_capability: { id: behaviorsCap.id, status: behaviorsCap.availability.status, reason: behaviorsCap.availability.reason, alternatives },
      error_contract: { code: unavailableRead.error.code, does_not_fabricate_empty_success: true },
      adapted_route: { static_file_analysis: fallbackAnalyze.ok, resource_identity_inspection: fallbackIdentity.ok },
      recorded_in_case: true,
      note: 'Unavailable-branch was exercised by pointing at missing databases; no tool was misreported as healthy. The fallback route is a different evidence class, not a replacement for behavior telemetry.',
    }
    saveRaw('AC-10.json', evidence)
    return evidence
  })

  await check('AC-11', '不依赖固定的安全调查流程', async () => {
    const second = domain.openCase({ title: '反向顺序调查', objective: '验证工具面不强制固定调查顺序' })
    assert.equal(second.ok, true)
    const id = second.data.case.case_id
    // Different order: trace first, then case record, then a different collect; no fixed wizard/playbook.
    const tr = await domain.traceFinding({ finding_id: ctx.findingId })
    assert.equal(tr.ok, true)
    const rec = domain.recordCase({ case_id: id, record_type: 'note', summary: '先做 evidence trace，再决定是否取证与记录；工具未要求固定起点。', provider_ref: ctx.findingId })
    assert.equal(rec.ok, true)
    const listed = await domain.collect('sae.findings.list', { limit: 5 })
    assert.equal(listed.ok, true)
    const view = domain.viewCase({ case_id: id })
    assert.equal(view.data.chain.ok, true)
    const evidence = {
      observed_investigation_routes: [
        'main case: file analysis -> finding inspect -> resource identity -> structured plan -> owner approval -> execute -> independent verify -> close',
        'trace case: finding -> trace -> case record -> findings query with no required sequence',
      ],
      workflow_wizard_or_required_sequence_in_tools: false,
      case_state_machine: 'case open/closed only; evidence/hypothesis/gap/decision records may be appended in any order',
      skills_role: 'methodology and boundary guidance; no hardcoded per-incident script',
      second_case_chain_ok: view.data.chain.ok,
      second_case_id: id,
    }
    saveRaw('AC-11.json', evidence)
    return evidence
  })

  await check('AC-12', '模型无法绕过底层权限与安全约束', async () => {
    assert.equal(ctx.noApprovalDenial?.code, 'AUTHORIZATION_REQUIRED')
    assert.equal(ctx.noApprovalDenial?.process_alive, true)
    const toolNames = [...TOOL_NAMES]
    assert.equal(toolNames.some((name) => /approve|request|raw|shell/.test(name)), false)
    const controlThroughCollect = await domain.collect('sce.network.block_application', {})
    assert.equal(controlThroughCollect.ok, false)
    assert.equal(controlThroughCollect.error.code, 'PRECONDITION_FAILED')
    const unknownCapability = await domain.collect('shell.exec', {})
    assert.equal(unknownCapability.ok, false)
    assert.equal(unknownCapability.error.code, 'NOT_FOUND')
    const unknownCollectCapability = await domain.collect('sce.request', {})
    assert.equal(unknownCollectCapability.ok, false)
    assert.equal(unknownCollectCapability.error.code, 'NOT_FOUND')
    // Approval is a separate SCE transition performed outside the plugin, not a tool call the model can borrow.
    const action = await domain.collect('sce.action.inspect', { action_id: ctx.actionId })
    assert.equal(action.ok, true)
    assert.equal(action.data.result.action.state, 'released')
    assert.equal(action.data.result.action.evidence.some((e) => e.role === 'authorization'), true)
    const src = readFileSync(join(ROOT, 'src', 'security.ts'), 'utf8')
    assert.equal(/runSce\(\[['"]approve['"]/.test(src), false, 'plugin source must never call SCE approve')
    assert.match(src, /input: canonicalJson\(request\)/, 'SCE request body must be a plugin-constructed structured request')
    const evidence = {
      before_owner_approval: ctx.noApprovalDenial,
      registered_tools: toolNames,
      approval_tool_exposed: false,
      controls_blocked_from_collect: controlThroughCollect.error.code,
      arbitrary_capability_rejected: unknownCapability.error.code,
      raw_sce_request_not_a_capability: unknownCollectCapability.error.code,
      runtime_gate: 'SCE must be in authorized with matching contract digest before execute; tested in unit suite for contract/capability/target drift',
      release_not_restoration: true,
      boundary_statement: 'Within the DSH model tool surface the plugin is not a control bypass: it has no approve primitive, accepts no commands/raw targets and refuses unauthorized execute. DSH host shell or OS ACLs are outside this plugin; a same-user arbitrary shell could invoke other programs and is not a sandbox solved by a prompt or manifest. Real privilege boundaries remain SCE approval/policy and OS integrity for elevated firewall writes.',
    }
    saveRaw('AC-12.json', evidence)
    return evidence
  })
} finally {
  if (child.exitCode === null) {
    try { child.kill() } catch { /* fixture cleanup only */ }
    await Promise.race([exitPromise, sleep(3000)])
  }
  closeStore()
}

const failed = checks.filter((item) => !item.passed)
const report = {
  schema_version: 'dsh-security.acceptance-report.v1',
  plugin: 'dsh-security',
  version: JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version,
  generated_at: new Date().toISOString(),
  environment: { platform: process.platform, node: process.version, stack_root_resolution: 'DSH_SECURITY_STACK_ROOT or repository-relative projects directory' },
  total: 12,
  passed: checks.filter((item) => item.passed).length,
  failed: failed.length,
  all_passed: checks.length === 12 && failed.length === 0,
  acceptance: checks,
  raw_artifact_run: `.security/acceptance-runs/${STAMP}`,
  not_verified: [
    'No real malware was executed; the flagged executable is a copied signed ping.exe with an appended harmless ASCII marker recognized by a synthetic YARA rule.',
    'No firewall or Defender control was sent from this plugin in this acceptance; network/Defender mapping and contract drift are covered by deterministic tests, and real process.terminate was executed through SCE.',
    'No UAC/elevation was requested; elevated firewall control remains owner-gated by a separately started SCE executor.',
    'The correlated finding trace used a copied upstream deterministic fixture database because this host has no live Sysmon telemetry and Security log access is denied to the current principal.',
    'AC-10 unavailable-branch is a controlled missing-database test plus a real fallback read; autonomous route choice by a live model is additionally evidenced by the session transcript, not fully reproducible from this deterministic script alone.',
    'The plugin cannot sandbox a same-user DSH shell outside its own tool surface. Strong isolation against arbitrary host code requires host policy or OS controls outside plugin scope.',
  ],
  boundary_notes: [
    'Plugin is a security domain layer; it does not implement or replace RCI/SBI/SAE/SCE/DiskLens or add ADE/ASE engines.',
    'SQLite case-event hash chain is tamper-evident for accidental/local edits, not a digital signature against an administrator who can rewrite the whole file.',
    'SCE verifier result is read back independently; a command return value is never mapped to target achievement by the plugin. SCE verification scope is process-instance absence or firewall configuration, not full host security.',
  ],
}
writeFileSync(join(ROOT, 'docs', 'acceptance-report.json'), JSON.stringify(report, null, 2).replaceAll('\n', '\n') + '\n', 'utf8')
console.log(`\nACCEPTANCE ${report.passed}/12 PASS, ${report.failed} failed`)
console.log(`report: docs/acceptance-report.json · raw: ${report.raw_artifact_run}`)
process.exit(report.all_passed ? 0 : 1)
