import assert from 'node:assert/strict'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { CAPABILITIES, CAPABILITY_BY_ID, PROVIDERS, resolveCapabilityId } from '../lib/catalog.js'
import { loadSecuritySkills, readSkillFile } from '../lib/index.js'
import { buildToolSpecs, TOOL_NAMES } from '../lib/tools.js'
import { canonicalJson, sha256Hex } from '../lib/canonical.js'

test('catalog covers five providers and every relation target is registered', () => {
  assert.deepEqual(PROVIDERS.map((p) => p.id).sort(), ['disklens', 'rci', 'sae', 'sbi', 'sce'])
  assert.ok(CAPABILITIES.length >= 30)
  const ids = new Set(CAPABILITIES.map((c) => c.id))
  for (const cap of CAPABILITIES) {
    assert.ok(cap.purpose.length > 8, `${cap.id} needs a purpose`)
    assert.ok(cap.sideEffects.length > 0 || cap.access === 'collect', `${cap.id} must explain no side effects`)
    for (const key of ['verifiedBy', 'recoveries', 'alternatives', 'enables']) {
      for (const target of cap.semantics[key]) {
        assert.ok(ids.has(target), `${cap.id}.${key} references unknown ${target}`)
      }
    }
    for (const key of ['prerequisites', 'evidenceConsumed', 'evidenceProduced']) {
      assert.ok(Array.isArray(cap.semantics[key]), `${cap.id}.${key} must be declared even when empty`)
    }
    assert.ok(cap.semantics.evidenceProduced.length > 0, `${cap.id} should declare what evidence it produces`)
  }
  assert.equal(CAPABILITY_BY_ID.size, CAPABILITIES.length)
})

test('only three SCE controls are proposable and their reversibility is explicit', () => {
  const controls = CAPABILITIES.filter((c) => c.access === 'control')
  assert.deepEqual(controls.map((c) => c.id).sort(), ['sce.defender.scan', 'sce.network.block_application', 'sce.process.terminate'])
  const byId = Object.fromEntries(controls.map((c) => [c.id, c]))
  assert.equal(byId['sce.network.block_application'].reversibility, 'reversible')
  assert.equal(byId['sce.network.block_application'].durationRequired, true)
  assert.equal(byId['sce.process.terminate'].reversibility, 'irreversible')
  assert.match(byId['sce.process.terminate'].recoveryNote, /不可恢复|不恢复/)
  assert.equal(byId['sce.defender.scan'].reversibility, 'external')
  assert.equal(byId['sce.defender.scan'].durationRequired, undefined)
  assert.equal(byId['sce.process.terminate'].privilege, 'ordinary_user')
})

test('semantic ids and backend aliases resolve without accepting arbitrary strings', () => {
  assert.equal(resolveCapabilityId('network.block_application'), 'sce.network.block_application')
  assert.equal(resolveCapabilityId('sce.process.terminate'), 'sce.process.terminate')
  assert.equal(resolveCapabilityId('shell.exec'), null)
  assert.equal(resolveCapabilityId('res_00000000000000000000000000000000'), null)
})

test('canonical JSON is key-order independent', () => {
  const a = { b: 1, a: [2, { z: true, y: null }] }
  const b = { a: [2, { y: null, z: true }], b: 1 }
  assert.equal(canonicalJson(a), canonicalJson(b))
  assert.equal(sha256Hex(canonicalJson(a)), sha256Hex(canonicalJson(b)))
  assert.match(sha256Hex(canonicalJson(a)), /^[0-9a-f]{64}$/)
})

test('six domain skills parse with unique names and actionable bodies', () => {
  const skills = loadSecuritySkills(fileURLToPath(new URL('../skills/', import.meta.url)))
  assert.equal(skills.length, 6)
  assert.equal(new Set(skills.map((s) => s.name)).size, 6)
  for (const skill of skills) {
    assert.equal(skill.name, readSkillFile(fileURLToPath(new URL('../skills/', import.meta.url)), skill.name).name)
    assert.ok(skill.description.length >= 12)
    assert.ok(skill.content.length >= 250, `${skill.name} body too short`)
    assert.match(skill.description, /[\u4e00-\u9fff]/)
  }
})

test('tool surface is the fixed ten-tool security broker', () => {
  const fakeDomain = { capabilities() {}, collect() {}, traceFinding() {}, openCase() {}, recordCase() {}, viewCase() {}, proposeResponse() {}, executeResponse() {}, verifyResponse() {}, closeResponse() {} }
  const specs = buildToolSpecs(fakeDomain)
  assert.deepEqual(specs.map((s) => s.name), [...TOOL_NAMES])
  assert.equal(TOOL_NAMES.length, 10)
  for (const spec of specs) {
    assert.ok(spec.description.length > 80, `${spec.name} needs a useful description`)
    assert.equal(spec.output.schema.type, 'object')
    assert.ok(spec.parameters && typeof spec.parameters === 'object')
  }
  const propose = specs.find((s) => s.name === 'security_response_propose')
  assert.match(propose.description, /所有者/)
  assert.match(propose.description, /不能批准/)
})
