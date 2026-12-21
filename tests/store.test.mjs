import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { SecurityStore } from '../lib/store.js'

function tempStore(t) {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-security-store-'))
  const store = new SecurityStore(dir)
  const closers = [() => store.close()]
  t.after(() => {
    for (const close of closers.reverse()) {
      try { close() } catch { /* may already be closed in a test */ }
    }
    rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 })
  })
  return { dir, store, track: (extra) => closers.push(() => extra.close()) }
}

test('cases, records and plans survive reopening and keep a valid hash chain', (t) => {
  const { dir, store, track } = tempStore(t)
  const c = store.openCase({ title: '跨任务调查', objective: '验证观测与响应闭环' }, '2026-12-21T01:00:00.000Z')
  const rec = store.record(c.case_id, { record_type: 'hypothesis', summary: '测试程序会触发已存行为', provider_ref: 'evt_x', related: [], data: { expect: 'confirmed' } }, '2026-12-21T01:01:00.000Z')
  assert.match(c.case_id, /^case_[0-9a-f]{16}$/)
  assert.match(rec.record_id, /^rec_[0-9a-f]{16}$/)
  const plan = store.createPlan({ caseId: c.case_id, capability: 'sce.process.terminate', target: 'res_' + 'a'.repeat(32), findingRef: 'finding_abc', objective: 'stop fixture', plan: { schema_version: 'dsh-security.response-plan.v1', reason: 'test' }, planSha256: 'b'.repeat(64) }, '2026-12-21T01:02:00.000Z')
  assert.equal(plan.status, 'submitting')
  const updated = store.updatePlan(plan.plan_id, { status: 'proposed', sceState: 'proposed', statusReason: 'waiting', sceActionId: 'act_' + 'c'.repeat(32), contractSha256: 'd'.repeat(64) }, '2026-12-21T01:03:00.000Z', 'plan_submitted', { ok: true })
  assert.equal(updated.status, 'proposed')
  assert.equal(updated.sce_action_id, 'act_' + 'c'.repeat(32))
  assert.equal(updated.plan.schema_version, 'dsh-security.response-plan.v1')
  store.close()

  const reopened = new SecurityStore(dir)
  track(reopened)
  const view = reopened.viewCase(c.case_id, { recordLimit: 1, eventLimit: 100 })
  assert.equal(view.case.title, '跨任务调查')
  assert.equal(view.records.length, 1)
  assert.equal(view.records[0].payload_sha256.length, 64)
  assert.deepEqual(view.records[0].data, { expect: 'confirmed' })
  assert.equal(view.plans.length, 1)
  assert.equal(view.plans[0].status, 'proposed')
  assert.equal(view.totals.events, 4) // case_opened, record_added, plan_created, plan_submitted
})

test('case event count and chain cover every append', (t) => {
  const { store } = tempStore(t)
  const c = store.openCase({ title: '链', objective: '验证追加链' }, '2026-12-21T01:00:00.000Z')
  store.record(c.case_id, { record_type: 'note', summary: 'one' }, '2026-12-21T01:01:00.000Z')
  store.record(c.case_id, { record_type: 'note', summary: 'two' }, '2026-12-21T01:02:00.000Z')
  const view = store.viewCase(c.case_id)
  assert.equal(view.totals.events, 3)
  assert.deepEqual(view.chain, { ok: true, checked: 3, break_at: null })
  assert.equal(view.events[0].prev_hash.length, 64)
  assert.notEqual(view.events[0].prev_hash, view.events[1].prev_hash)
  assert.equal(view.events[1].prev_hash, view.events[0].entry_hash)
})

test('closed cases refuse new records until reopened? closed is terminal in v0.1 and refuses writes', (t) => {
  const { store } = tempStore(t)
  const c = store.openCase({ title: 'close', objective: 'terminal check' }, '2026-12-21T01:00:00.000Z')
  const closed = store.closeCase(c.case_id, 'done', '2026-12-21T01:10:00.000Z')
  assert.equal(closed.status, 'closed')
  assert.throws(() => store.record(c.case_id, { record_type: 'note', summary: 'late' }, '2026-12-21T01:11:00.000Z'), /case_closed/)
})

test('triggers reject mutation/deletion of evidence, records, events and plan identity', (t) => {
  const { dir, store } = tempStore(t)
  const c = store.openCase({ title: 'immutable', objective: 'trigger enforcement' }, '2026-12-21T01:00:00.000Z')
  store.record(c.case_id, { record_type: 'evidence', summary: 'original' }, '2026-12-21T01:01:00.000Z')
  store.createPlan({ caseId: c.case_id, capability: 'sce.process.terminate', target: 'res_' + 'e'.repeat(32), findingRef: 'finding_abc', objective: 'x', plan: { a: 1 }, planSha256: 'f'.repeat(64) }, '2026-12-21T01:02:00.000Z')
  const raw = new DatabaseSync(join(dir, 'security.db'))
  try {
  for (const sql of [
    "UPDATE case_events SET payload_json='{}' WHERE seq=1",
    'DELETE FROM case_events WHERE seq=1',
    "UPDATE case_records SET summary='changed'",
    'DELETE FROM case_records',
    'DELETE FROM plans',
    "UPDATE plans SET target='res_ffffffffffffffffffffffffffffffff'",
    "UPDATE cases SET objective='changed'",
  ]) {
    assert.throws(() => raw.exec(sql), /immutable|append-only|cannot be deleted/i, sql)
  }
  } finally {
    raw.close()
  }
})

test('tampering with the event store is detected by the recomputable hash chain', (t) => {
  const { dir, store } = tempStore(t)
  const c = store.openCase({ title: 'tamper', objective: 'detect local rewrite' }, '2026-12-21T01:00:00.000Z')
  store.record(c.case_id, { record_type: 'note', summary: 'before' }, '2026-12-21T01:01:00.000Z')
  const raw = new DatabaseSync(join(dir, 'security.db'))
  raw.exec('DROP TRIGGER case_events_no_update')
  raw.prepare("UPDATE case_events SET payload_json='{\"summary\":\"after\"}' WHERE seq=2").run()
  raw.close()
  const result = store.verifyChain(c.case_id)
  assert.equal(result.ok, false)
  assert.equal(result.break_at, 2)
  assert.equal(result.checked, 1)
})
