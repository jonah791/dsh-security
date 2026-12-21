import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { SecurityDomain } from '../lib/security.js'
import { SecurityStore } from '../lib/store.js'

const FINDING_ID = 'finding_' + 'a'.repeat(24)
const RES = 'res_' + 'b'.repeat(32)
const PROC = 'res_' + 'c'.repeat(32)
const ACTION = 'act_' + '1'.repeat(32)
const SHA = '2'.repeat(64)

class FakeBackend {
  settings = { executeTimeoutMs: 1000, commandTimeoutMs: 1000 }
  calls = []
  requests = []
  state = 'proposed'
  contractSha = SHA
  contractCapability = 'process.terminate'
  contractTarget = PROC
  evidence = [
    { role: 'executor_result', evidence_id: 'evi_exec', payload: { ok: true, operation: 'process.terminate' } },
    { role: 'verification', evidence_id: 'evi_ver', payload_sha256: 'f'.repeat(64), observed_at: '2026-12-21T00:00:02.000Z', payload: { verified: true, definitive: true, checks: { terminate_call_accepted: true, original_instance_absent: true } } },
  ]
  finding = {
    id: FINDING_ID, type: 'yara_match', title: 'Synthetic test marker', subject: { kind: 'file', path: 'C:/fixture/flagged.exe', sha256: '3'.repeat(64) },
    verdict: 'suspicious', severity: 'medium', confidence: 'low', coverage: 'partial', status: 'open',
    evidence: [{ evidence_id: 'sev_one', kind: 'yara_match', source: 'yara_x.scan', payload_sha256: '4'.repeat(64), payload: { rule_name: 'fixture', behavior_id: 'evt_' + '5'.repeat(32), rid: RES } }],
  }
  invalidateProbe() {}

  async runSce(args) {
    this.calls.push([...args])
    const command = args[0]
    if (command === 'request') {
      const input = JSON.parse(args[args.indexOf('--file') + 1] === '-' ? this.pendingInput : '{}')
      return { ok: false, error: { code: 'TEST_INPUT_NOT_CAPTURED', message: 'test backend expects request input through execute hook' } }
    }
    if (command === 'show') return { ok: true, elapsedMs: 1, data: { ok: true, action: this.action() } }
    if (command === 'execute') {
      if (this.state !== 'authorized') return { ok: false, elapsedMs: 1, error: { code: 'INVALID_STATE', message: 'not authorized' } }
      this.state = 'active'
      return { ok: true, elapsedMs: 1, data: { ok: true, action: { action_id: ACTION, state: this.state } } }
    }
    if (command === 'release') {
      this.state = 'released'
      return { ok: true, elapsedMs: 1, data: { ok: true, action: { action_id: ACTION, state: 'active' } } }
    }
    return { ok: false, elapsedMs: 1, error: { code: 'UNEXPECTED_COMMAND', message: command } }
  }

  async requestHook(args, options) {
    this.calls.push([...args])
    if (args[0] === 'request') {
      const request = JSON.parse(options.input)
      this.requests.push(request)
      const proposal = { action_id: ACTION, state: 'proposed', contract_sha256: this.contractSha, contract: { capability: request.capability, target: { resource_id: request.target }, verification: request.capability === 'network.block_application' ? ['firewall_rule_present', 'effective_policy_checked'] : request.capability === 'process.terminate' ? ['terminate_call_accepted', 'process_instance_absent'] : ['defender_scan_completed_event'] } }
      return { ok: true, elapsedMs: 1, data: { ok: true, action: proposal } }
    }
    if (args[0] === 'show') return { ok: true, elapsedMs: 1, data: { ok: true, action: { action_id: ACTION, state: this.state, contract_sha256: this.contractSha, contract: { capability: this.contractCapability, target: { resource_id: this.contractTarget }, verification: this.contractCapability === 'network.block_application' ? ['firewall_rule_present', 'effective_policy_checked'] : this.contractCapability === 'process.terminate' ? ['terminate_call_accepted', 'process_instance_absent'] : ['defender_scan_completed_event'] }, evidence: this.evidence, events: [], created_at: '2026-12-21T00:00:00.000Z', updated_at: '2026-12-21T00:00:02.000Z' } } }
    if (args[0] === 'execute') {
      if (this.state !== 'authorized') return { ok: false, elapsedMs: 1, error: { code: 'INVALID_STATE', message: 'not authorized' } }
      this.state = 'active'
      return { ok: true, elapsedMs: 1, data: { ok: true, action: { action_id: ACTION, state: this.state } } }
    }
    if (args[0] === 'release') {
      if (this.state !== 'active') return { ok: false, elapsedMs: 1, error: { code: 'INVALID_STATE', message: 'not active' } }
      this.state = 'released'
      return { ok: true, elapsedMs: 1, data: { ok: true, action: { action_id: ACTION, state: 'active' } } }
    }
    return { ok: false, elapsedMs: 1, error: { code: 'UNEXPECTED_COMMAND', message: String(args[0]) } }
  }

  action() {
    return {
      action_id: ACTION, state: this.state, contract_sha256: this.contractSha,
      contract: {
        capability: this.contractCapability, target: { resource_id: this.contractTarget },
        verification: this.contractCapability === 'network.block_application' ? ['firewall_rule_present', 'effective_policy_checked'] : this.contractCapability === 'process.terminate' ? ['terminate_call_accepted', 'process_instance_absent'] : ['defender_scan_completed_event'],
      },
      evidence: this.evidence, events: [], created_at: '2026-12-21T00:00:00.000Z', updated_at: '2026-12-21T00:00:02.000Z',
    }
  }

  async collect(capability, params) {
    this.calls.push(['collect', capability, params])
    if (capability === 'sae.finding.inspect') {
      return { ok: true, elapsedMs: 1, data: { ok: true, finding: this.finding } }
    }
    if (capability === 'sae.findings.list') return { ok: true, elapsedMs: 1, data: { ok: true, findings: [this.finding], count: 1 } }
    if (capability === 'sbi.behavior.inspect') return { ok: true, elapsedMs: 1, data: { ok: true, behavior: { id: params.behavior_id, action: 'process.create', coverage: 'partial' }, evidence: { coverage: 'partial', fields: { pid: 1 } } } }
    if (capability === 'rci.resource.inspect') return { ok: true, elapsedMs: 1, data: { ok: true, resource: { rid: params.resource_id, lifecycle: 'active' }, identity: { assurance: 'strong' }, state: {}, current_claims: [] } }
    return { ok: false, elapsedMs: 1, error: { code: 'NOT_FOUND', message: `unexpected collect ${capability}` } }
  }
}

// The real backend reads request JSON from options.input. Mirror that contract on the fake.
const originalRun = FakeBackend.prototype.runSce
FakeBackend.prototype.runSce = async function runSceWithInput(args, options) {
  if (args[0] === 'request') {
    this.calls.push([...args])
    const request = JSON.parse(options.input)
    this.requests.push(request)
    const proposal = { action_id: ACTION, state: 'proposed', contract_sha256: this.contractSha, contract: { capability: request.capability, target: { resource_id: request.target }, verification: ['x'] } }
    return { ok: true, elapsedMs: 1, data: { ok: true, action: proposal } }
  }
  return originalRun.call(this, args, options)
}

function makeDomain(t) {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-security-domain-'))
  const store = new SecurityStore(dir)
  const closers = [() => store.close()]
  t.after(() => {
    for (const close of closers.reverse()) {
      try { close() } catch { /* may already be closed by the test */ }
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 })
  })
  const backend = new FakeBackend()
  let tick = 0
  const domain = new SecurityDomain(backend, store, () => new Date(Date.UTC(2026, 11, 21, 0, 0, tick++)).toISOString())
  return { domain, backend, store, track: (extra) => closers.push(() => extra.close()) }
}

async function openCase(domain) {
  const out = domain.openCase({ title: '响应闭环', objective: '验证授权、执行与独立核验' })
  assert.equal(out.ok, true)
  return out.data.case.case_id
}

async function proposedPlan(domain, caseId, overrides = {}) {
  const out = await domain.proposeResponse({
    case_id: caseId, capability: 'sce.process.terminate', target: PROC, finding_ref: FINDING_ID,
    objective: '停止经过身份验证的隔离测试进程', reason: '合成夹具验证，无真实业务影响', ...overrides,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return out.data
}

test('propose validates structure and delegates policy to SCE without approving', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const result = await proposedPlan(domain, caseId)
  assert.equal(result.sce_state, 'proposed')
  assert.equal(result.plan.status, 'proposed')
  assert.equal(result.plan.sce_action_id, ACTION)
  assert.equal(result.approval_required, true)
  assert.match(result.approval_owner_action.command_hint, /approve act_/)
  assert.match(result.approval_owner_action.command_hint, /--acknowledge-side-effects/)
  assert.equal(result.control_not_yet_applied, true)
  assert.equal(backend.requests.length, 1)
  assert.deepEqual(backend.requests[0], {
    capability: 'process.terminate', target: PROC,
    justification: { finding_ref: FINDING_ID, evidence_refs: ['sev_one'], reason: '合成夹具验证，无真实业务影响' },
    constraints: { scope: 'target_only', duration_seconds: null, approval: 'required' },
  })
  assert.equal(backend.calls.some((call) => call[0] === 'approve'), false)
  assert.equal(backend.calls.some((call) => call[0] === 'execute'), false)
  // structured plan carries objective, side effects, verification and evaluation
  assert.match(result.plan.plan.schema_version, /response-plan/)
  assert.ok(result.plan.plan.assessment.side_effects.length >= 3)
  assert.equal(result.plan.plan.assessment.evaluation.includes('collateral_impact'), true)
  assert.equal(result.plan.plan.assessment.termination.includes('authorization_expired'), true)
})

test('propose refuses raw targets, non-existent capabilities, wrong durations and weak findings', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const base = { case_id: caseId, capability: 'sce.process.terminate', target: PROC, finding_ref: FINDING_ID, objective: '停止隔离测试进程', reason: '控制测试假目标' }
  assert.equal((await domain.proposeResponse({ ...base, target: 'C:/Windows/System32/ping.exe' })).error.code, 'INVALID_ARGUMENT')
  assert.equal((await domain.proposeResponse({ ...base, capability: 'sce.shell.exec' })).error.code, 'INVALID_ARGUMENT')
  assert.equal((await domain.proposeResponse({ ...base, duration_seconds: 30 })).error.code, 'INVALID_ARGUMENT')
  assert.equal((await domain.proposeResponse({ ...base, capability: 'sce.network.block_application', target: RES })).error.code, 'INVALID_ARGUMENT')
  assert.equal((await domain.proposeResponse({ ...base, capability: 'sce.network.block_application', target: RES, duration_seconds: 29 })).error.code, 'INVALID_ARGUMENT')
  backend.finding.verdict = 'no_anomaly_found'
  assert.equal((await domain.proposeResponse(base)).error.code, 'PRECONDITION_FAILED')
  backend.finding.verdict = 'suspicious'
  backend.finding.status = 'resolved'
  assert.equal((await domain.proposeResponse(base)).error.code, 'PRECONDITION_FAILED')
  backend.finding.status = 'open'
  backend.finding.evidence = []
  assert.equal((await domain.proposeResponse(base)).error.code, 'PRECONDITION_FAILED')
  backend.finding.evidence = [{ evidence_id: 'sev_one' }]
  const network = await domain.proposeResponse({ ...base, capability: 'sce.network.block_application', target: RES, duration_seconds: 60 })
  assert.equal(network.ok, true)
  assert.equal(backend.requests.at(-1).constraints.duration_seconds, 60)
  assert.equal(backend.requests.at(-1).capability, 'network.block_application')
})

test('execute refuses without independent owner authorization and never calls SCE execute', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const { plan } = await proposedPlan(domain, caseId)
  const before = backend.calls.filter((call) => call[0] === 'execute').length
  const out = await domain.executeResponse({ plan_id: plan.plan_id })
  assert.equal(out.ok, false)
  assert.equal(out.error.code, 'AUTHORIZATION_REQUIRED')
  assert.equal(out.error.details.sce_state, 'proposed')
  assert.equal(backend.calls.filter((call) => call[0] === 'execute').length, before)
  assert.equal(domain.store.getPlan(plan.plan_id).status, 'proposed')
})

test('execute refuses contract drift and capability drift before dispatch', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const { plan } = await proposedPlan(domain, caseId)
  backend.state = 'authorized'
  backend.contractSha = '9'.repeat(64)
  const mismatch = await domain.executeResponse({ plan_id: plan.plan_id })
  assert.equal(mismatch.ok, false)
  assert.equal(mismatch.error.code, 'PLAN_CONTRACT_MISMATCH')
  assert.equal(backend.calls.some((call) => call[0] === 'execute'), false)
  backend.contractSha = SHA
  const { plan: secondPlan } = await proposedPlan(domain, caseId)
  backend.contractCapability = 'network.block_application'
  const drift = await domain.executeResponse({ plan_id: secondPlan.plan_id })
  assert.equal(drift.ok, false)
  assert.equal(drift.error.code, 'PLAN_CONTRACT_MISMATCH')
  assert.equal(backend.calls.some((call) => call[0] === 'execute'), false)
})

test('authorized plan executes, then independent verification distinguishes command from effect', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const { plan } = await proposedPlan(domain, caseId)
  // Verification before execution must not be accepted or overwrite plan status.
  const premature = await domain.verifyResponse({ plan_id: plan.plan_id })
  assert.equal(premature.ok, false)
  assert.equal(premature.error.code, 'INVALID_STATE')
  assert.equal(domain.store.getPlan(plan.plan_id).status, 'proposed')

  backend.state = 'authorized'
  const executed = await domain.executeResponse({ plan_id: plan.plan_id })
  assert.equal(executed.ok, true)
  assert.equal(executed.data.sce_state, 'active')
  assert.equal(executed.data.target_achievement_claimed, false)
  assert.equal(executed.data.plan.status, 'executed_pending_verification')
  assert.equal(backend.calls.some((call) => call[0] === 'execute'), true)

  const verified = await domain.verifyResponse({ plan_id: plan.plan_id })
  assert.equal(verified.ok, true)
  assert.equal(verified.data.plan.status, 'verified_effective')
  assert.equal(verified.data.verification.command_success, true)
  assert.equal(verified.data.verification.target_achieved, true)
  assert.equal(verified.data.verification.independent_verification, true)
  assert.equal(verified.data.verification.verification_evidence_id, 'evi_ver')
  assert.deepEqual(verified.data.verification.checks, { terminate_call_accepted: true, original_instance_absent: true })

  const closed = await domain.closeResponse({ plan_id: plan.plan_id, reason: 'test cleanup' })
  assert.equal(closed.ok, true)
  assert.equal(closed.data.plan.status, 'released')
  assert.equal(closed.data.restored_original_process_instance, false)
  assert.equal(backend.state, 'released')
  const afterClose = await domain.verifyResponse({ plan_id: plan.plan_id })
  assert.equal(afterClose.ok, true)
  assert.equal(afterClose.data.plan.status, 'released_after_verified_effect')
  assert.equal(afterClose.data.verification.target_achieved, false)
})

test('successful command with unknown or unverified state is never reported as effective', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const { plan } = await proposedPlan(domain, caseId)
  backend.state = 'authorized'
  await domain.executeResponse({ plan_id: plan.plan_id })
  backend.state = 'unknown'
  const unknown = await domain.verifyResponse({ plan_id: plan.plan_id })
  assert.equal(unknown.ok, true)
  assert.equal(unknown.data.plan.status, 'verification_unknown')
  assert.equal(unknown.data.verification.command_success, true)
  assert.equal(unknown.data.verification.target_achieved, false)

  const second = await proposedPlan(domain, caseId)
  backend.state = 'authorized'
  await domain.executeResponse({ plan_id: second.plan.plan_id })
  backend.evidence = [{ role: 'executor_result', evidence_id: 'evi_exec', payload: { ok: true } }]
  const inconclusive = await domain.verifyResponse({ plan_id: second.plan.plan_id })
  assert.equal(inconclusive.data.plan.status, 'verification_inconclusive')
  assert.equal(inconclusive.data.verification.target_achieved, false)
  assert.equal(inconclusive.data.verification.independent_verification, false)
})

test('network verification requires both contract criteria and active state', async (t) => {
  const { domain, backend } = makeDomain(t)
  const caseId = await openCase(domain)
  const { plan } = await proposedPlan(domain, caseId, { capability: 'sce.network.block_application', target: RES, duration_seconds: 60 })
  backend.contractCapability = 'network.block_application'
  backend.contractTarget = RES
  backend.state = 'authorized'
  await domain.executeResponse({ plan_id: plan.plan_id })
  backend.evidence = [
    { role: 'executor_result', evidence_id: 'evi_exec', payload: { ok: true, result: { changed: true } } },
    { role: 'verification', evidence_id: 'evi_ver', payload_sha256: 'f'.repeat(64), payload: { verified: true, definitive: true, checks: { firewall_rule_present: true, effective_policy_checked: true }, criteria: { firewall_rule_present: true, effective_policy_checked: true } } },
  ]
  const verified = await domain.verifyResponse({ plan_id: plan.plan_id })
  assert.equal(verified.data.verification.target_achieved, true)
  assert.deepEqual(verified.data.verification.required_checks_by_contract, ['firewall_rule_present', 'effective_policy_checked'])
  assert.deepEqual(verified.data.verification.required_checks_not_true, [])
})

test('trace follows explicit ids and reports missing native links as gaps', async (t) => {
  const { domain, backend } = makeDomain(t)
  const traced = await domain.traceFinding({ finding_id: FINDING_ID })
  assert.equal(traced.ok, true)
  assert.equal(traced.data.causal_claim, false)
  assert.equal(traced.data.nodes.some((node) => node.kind === 'behavior' && node.node_id === `behavior:evt_${'5'.repeat(32)}`), true)
  assert.equal(traced.data.nodes.some((node) => node.kind === 'resource' && node.node_id === `resource:${RES}`), true)
  assert.equal(traced.data.edges.some((edge) => edge.relation === 'payload_references_behavior'), true)
  assert.equal(traced.data.edges.some((edge) => edge.relation === 'payload_references_resource'), true)
  assert.ok(traced.data.gaps.some((gap) => gap.code === 'SBI_COVERAGE_PARTIAL'))

  backend.finding.evidence = [{ evidence_id: 'sev_plain', kind: 'file_signature', source: 'windows.wintrust', payload_sha256: 'a'.repeat(64), payload: { classification: 'unsigned' } }]
  const noNative = await domain.traceFinding({ finding_id: FINDING_ID })
  assert.equal(noNative.ok, true)
  assert.ok(noNative.data.gaps.some((gap) => gap.code === 'NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK'))
  assert.equal(noNative.data.nodes.length, 2)
})

test('case records are append-only, bounded, and cases persist while open', async (t) => {
  const { domain, store } = makeDomain(t)
  const caseId = await openCase(domain)
  const badType = domain.recordCase({ case_id: caseId, record_type: 'password', summary: 'no' })
  assert.equal(badType.ok, false)
  const tooBig = domain.recordCase({ case_id: caseId, record_type: 'note', summary: 'x', data: { blob: 'x'.repeat(33000) } })
  assert.equal(tooBig.ok, false)
  const recorded = domain.recordCase({ case_id: caseId, record_type: 'gap', summary: 'SBI 无普通文件读取观测', provider_ref: FINDING_ID, related: [], data: { gap: 'file_read_not_observed' } })
  assert.equal(recorded.ok, true)
  assert.match(recorded.data.record.payload_sha256, /^[0-9a-f]{64}$/)
  const view = domain.viewCase({ case_id: caseId })
  assert.equal(view.ok, true)
  assert.equal(view.data.case.case_id, caseId)
  assert.equal(view.data.records.length, 1)
  assert.deepEqual(view.data.chain, { ok: true, checked: 2, break_at: null })
  const listed = domain.viewCase({})
  assert.equal(listed.data.cases.some((item) => item.case_id === caseId), true)
  assert.throws(() => { store.close(); store.openCase({ title: 'x', objective: 'y' }, '2026-12-21T00:00:00.000Z') })
})
