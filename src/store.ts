/** SQLite-backed investigation state with append-only case events and plans. */
import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { canonicalJson, randomId, sha256Hex } from './canonical.ts'
import type { CaseRecordRow, CaseRow, PlanRow } from './types.ts'

type Row = Record<string, unknown>

export interface CaseView {
  readonly case: CaseRow
  readonly records: readonly CaseRecordRow[]
  readonly plans: readonly PlanRow[]
  readonly events: readonly Record<string, unknown>[]
  readonly totals: { records: number; plans: number; events: number; records_truncated: boolean; events_truncated: boolean }
  readonly chain: { ok: boolean; checked: number; break_at: number | null }
}

export interface PlanPatch {
  readonly status?: string | null
  readonly statusReason?: string | null
  readonly sceActionId?: string | null
  readonly contractSha256?: string | null
  readonly sceState?: string | null
  readonly verification?: unknown
}

function parseJson(text: unknown, fallback: unknown): unknown {
  if (typeof text !== 'string') return fallback
  try {
    return JSON.parse(text)
  } catch {
    return fallback
  }
}

/**
 * One connection per plugin instance; every mutation opens its own short
 * `BEGIN IMMEDIATE` transaction so concurrent tool calls cannot interleave
 * case sequence numbers or hash-chain links.
 */
export class SecurityStore {
  private readonly db: DatabaseSync
  readonly path: string

  constructor(dataDir: string) {
    mkdirSync(dataDir, { recursive: true })
    this.path = join(dataDir, 'security.db')
    this.db = new DatabaseSync(this.path)
    this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;')
    this.migrate()
  }

  close(): void {
    this.db.close()
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        objective TEXT NOT NULL,
        status TEXT NOT NULL CHECK(status IN ('open','closed')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT,
        close_reason TEXT
      );
      CREATE TRIGGER IF NOT EXISTS cases_identity_immutable
      BEFORE UPDATE OF case_id,title,objective,created_at ON cases
      BEGIN SELECT RAISE(ABORT,'immutable case identity'); END;

      CREATE TABLE IF NOT EXISTS case_events (
        case_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        at TEXT NOT NULL,
        kind TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        PRIMARY KEY (case_id, seq),
        FOREIGN KEY (case_id) REFERENCES cases(case_id)
      );
      CREATE TRIGGER IF NOT EXISTS case_events_no_update
      BEFORE UPDATE ON case_events BEGIN SELECT RAISE(ABORT,'case_events is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS case_events_no_delete
      BEFORE DELETE ON case_events BEGIN SELECT RAISE(ABORT,'case_events is append-only'); END;

      CREATE TABLE IF NOT EXISTS case_records (
        record_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        at TEXT NOT NULL,
        record_type TEXT NOT NULL,
        summary TEXT NOT NULL,
        provider_ref TEXT,
        related_json TEXT NOT NULL,
        data_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL,
        FOREIGN KEY (case_id) REFERENCES cases(case_id),
        UNIQUE (case_id, seq)
      );
      CREATE TRIGGER IF NOT EXISTS case_records_no_update
      BEFORE UPDATE ON case_records BEGIN SELECT RAISE(ABORT,'case_records is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS case_records_no_delete
      BEFORE DELETE ON case_records BEGIN SELECT RAISE(ABORT,'case_records is append-only'); END;

      CREATE TABLE IF NOT EXISTS plans (
        plan_id TEXT PRIMARY KEY,
        case_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        status TEXT NOT NULL,
        capability TEXT NOT NULL,
        target TEXT NOT NULL,
        finding_ref TEXT NOT NULL,
        objective TEXT NOT NULL,
        sce_action_id TEXT,
        contract_sha256 TEXT,
        plan_sha256 TEXT NOT NULL,
        plan_json TEXT NOT NULL,
        status_reason TEXT,
        sce_state TEXT,
        verification_json TEXT,
        FOREIGN KEY (case_id) REFERENCES cases(case_id)
      );
      CREATE TRIGGER IF NOT EXISTS plans_identity_immutable
      BEFORE UPDATE OF plan_id,case_id,created_at,capability,target,finding_ref,objective,plan_sha256,plan_json ON plans
      BEGIN SELECT RAISE(ABORT,'immutable plan identity'); END;
      CREATE TRIGGER IF NOT EXISTS plans_no_delete
      BEFORE DELETE ON plans BEGIN SELECT RAISE(ABORT,'plans cannot be deleted'); END;
    `)
  }

  private transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE')
    try {
      const value = fn()
      this.db.exec('COMMIT')
      return value
    } catch (error) {
      try { this.db.exec('ROLLBACK') } catch { /* preserve the original failure */ }
      throw error
    }
  }

  private caseRow(caseId: string): CaseRow | null {
    const row = this.db.prepare('SELECT * FROM cases WHERE case_id = ?').get(caseId) as Row | undefined
    if (!row) return null
    return {
      case_id: String(row.case_id), title: String(row.title), objective: String(row.objective),
      status: String(row.status) === 'closed' ? 'closed' : 'open',
      created_at: String(row.created_at), updated_at: String(row.updated_at),
      closed_at: row.closed_at === null ? null : String(row.closed_at),
      close_reason: row.close_reason === null ? null : String(row.close_reason),
    }
  }

  private requireOpenCase(caseId: string): CaseRow {
    const found = this.caseRow(caseId)
    if (!found) throw new Error(`case_not_found: ${caseId}`)
    if (found.status !== 'open') throw new Error(`case_closed: ${caseId}`)
    return found
  }

  private appendEventTx(caseId: string, kind: string, payload: unknown, at: string): number {
    const last = this.db.prepare('SELECT seq, entry_hash FROM case_events WHERE case_id = ? ORDER BY seq DESC LIMIT 1').get(caseId) as Row | undefined
    const seq = last ? Number(last.seq) + 1 : 1
    const prevHash = last ? String(last.entry_hash) : sha256Hex(`case:${caseId}:genesis`)
    const payloadJson = canonicalJson(payload)
    const entryHash = sha256Hex(`${prevHash}\n${canonicalJson({ case_id: caseId, seq, at, kind, payload })}`)
    this.db.prepare('INSERT INTO case_events(case_id,seq,at,kind,payload_json,prev_hash,entry_hash) VALUES(?,?,?,?,?,?,?)')
      .run(caseId, seq, at, kind, payloadJson, prevHash, entryHash)
    return seq
  }

  openCase(input: { title: string; objective: string }, at: string): CaseRow {
    return this.transaction(() => {
      const caseId = randomId('case')
      this.db.prepare('INSERT INTO cases(case_id,title,objective,status,created_at,updated_at) VALUES(?,?,?,?,?,?)')
        .run(caseId, input.title, input.objective, 'open', at, at)
      this.appendEventTx(caseId, 'case_opened', { title: input.title, objective: input.objective }, at)
      return this.caseRow(caseId) as CaseRow
    })
  }

  listCases(limit = 20): CaseRow[] {
    const rows = this.db.prepare('SELECT * FROM cases ORDER BY updated_at DESC, case_id DESC LIMIT ?').all(limit) as Row[]
    return rows.map((row) => this.caseRow(String(row.case_id)) as CaseRow)
  }

  record(caseId: string, input: {
    record_type: string; summary: string; provider_ref?: string; related?: unknown; data?: unknown
  }, at: string): CaseRecordRow {
    return this.transaction(() => {
      this.requireOpenCase(caseId)
      const seqRow = this.db.prepare('SELECT COALESCE(MAX(seq),0) AS n FROM case_records WHERE case_id = ?').get(caseId) as Row
      const seq = Number(seqRow.n) + 1
      const recordId = randomId('rec')
      const payload = {
        record_id: recordId, record_type: input.record_type, summary: input.summary,
        provider_ref: input.provider_ref ?? null, related: input.related ?? [], data: input.data ?? null,
      }
      const payloadSha = sha256Hex(canonicalJson(payload))
      this.db.prepare(`INSERT INTO case_records(record_id,case_id,seq,at,record_type,summary,provider_ref,related_json,data_json,payload_sha256)
        VALUES(?,?,?,?,?,?,?,?,?,?)`).run(
        recordId, caseId, seq, at, input.record_type, input.summary, input.provider_ref ?? null,
        canonicalJson(input.related ?? []), canonicalJson(input.data ?? null), payloadSha,
      )
      this.db.prepare('UPDATE cases SET updated_at = ? WHERE case_id = ?').run(at, caseId)
      this.appendEventTx(caseId, 'record_added', { ...payload, payload_sha256: payloadSha }, at)
      return {
        record_id: recordId, case_id: caseId, at, record_type: input.record_type, summary: input.summary,
        provider_ref: input.provider_ref ?? null, related: input.related ?? [], data: input.data ?? null, payload_sha256: payloadSha,
      }
    })
  }

  createPlan(input: {
    caseId: string; capability: string; target: string; findingRef: string; objective: string;
    plan: Record<string, unknown>; planSha256: string
  }, at: string): PlanRow {
    return this.transaction(() => {
      this.requireOpenCase(input.caseId)
      const planId = randomId('plan')
      this.db.prepare(`INSERT INTO plans(plan_id,case_id,created_at,updated_at,status,capability,target,finding_ref,objective,plan_sha256,plan_json)
        VALUES(?,?,?,?,?,?,?,?,?,?,?)`).run(
        planId, input.caseId, at, at, 'submitting', input.capability, input.target, input.findingRef,
        input.objective, input.planSha256, canonicalJson(input.plan),
      )
      this.appendEventTx(input.caseId, 'plan_created', { plan_id: planId, capability: input.capability, target: input.target, finding_ref: input.findingRef, plan_sha256: input.planSha256 }, at)
      return this.getPlan(planId) as PlanRow
    })
  }

  private planRow(row: Row | undefined): PlanRow | null {
    if (!row) return null
    return {
      plan_id: String(row.plan_id), case_id: String(row.case_id), created_at: String(row.created_at),
      updated_at: String(row.updated_at), status: String(row.status), capability: String(row.capability),
      target: String(row.target), finding_ref: String(row.finding_ref), objective: String(row.objective),
      sce_action_id: row.sce_action_id === null ? null : String(row.sce_action_id),
      contract_sha256: row.contract_sha256 === null ? null : String(row.contract_sha256),
      plan_sha256: String(row.plan_sha256), plan: parseJson(row.plan_json, {}) as Record<string, unknown>,
      status_reason: row.status_reason === null ? null : String(row.status_reason),
      sce_state: row.sce_state === null ? null : String(row.sce_state),
      verification: parseJson(row.verification_json, null),
    }
  }

  getPlan(planId: string): PlanRow | null {
    return this.planRow(this.db.prepare('SELECT * FROM plans WHERE plan_id = ?').get(planId) as Row | undefined)
  }

  updatePlan(planId: string, patch: PlanPatch, at: string, eventKind: string, eventPayload: Record<string, unknown>): PlanRow {
    return this.transaction(() => {
      const current = this.getPlan(planId)
      if (!current) throw new Error(`plan_not_found: ${planId}`)
      const sets: string[] = ['updated_at = ?']
      const values: (string | null)[] = [at]
      if (patch.status !== undefined) { sets.push('status = ?'); values.push(patch.status) }
      if (patch.statusReason !== undefined) { sets.push('status_reason = ?'); values.push(patch.statusReason) }
      if (patch.sceActionId !== undefined) { sets.push('sce_action_id = ?'); values.push(patch.sceActionId) }
      if (patch.contractSha256 !== undefined) { sets.push('contract_sha256 = ?'); values.push(patch.contractSha256) }
      if (patch.sceState !== undefined) { sets.push('sce_state = ?'); values.push(patch.sceState) }
      if (patch.verification !== undefined) { sets.push('verification_json = ?'); values.push(canonicalJson(patch.verification)) }
      this.db.prepare(`UPDATE plans SET ${sets.join(', ')} WHERE plan_id = ?`).run(...values, planId)
      this.db.prepare('UPDATE cases SET updated_at = ? WHERE case_id = ?').run(at, current.case_id)
      this.appendEventTx(current.case_id, eventKind, { plan_id: planId, ...eventPayload }, at)
      return this.getPlan(planId) as PlanRow
    })
  }

  closeCase(caseId: string, reason: string, at: string): CaseRow {
    return this.transaction(() => {
      this.requireOpenCase(caseId)
      this.db.prepare("UPDATE cases SET status = 'closed', updated_at = ?, closed_at = ?, close_reason = ? WHERE case_id = ?")
        .run(at, at, reason, caseId)
      this.appendEventTx(caseId, 'case_closed', { reason }, at)
      return this.caseRow(caseId) as CaseRow
    })
  }

  verifyChain(caseId: string): { ok: boolean; checked: number; break_at: number | null } {
    const rows = this.db.prepare('SELECT * FROM case_events WHERE case_id = ? ORDER BY seq ASC').all(caseId) as Row[]
    let prev = sha256Hex(`case:${caseId}:genesis`)
    let checked = 0
    for (const row of rows) {
      const seq = Number(row.seq)
      if (Number.isNaN(seq) || seq !== checked + 1) return { ok: false, checked, break_at: seq }
      const payload = parseJson(row.payload_json, null)
      const expected = sha256Hex(`${prev}\n${canonicalJson({ case_id: caseId, seq, at: String(row.at), kind: String(row.kind), payload })}`)
      if (String(row.prev_hash) !== prev || String(row.entry_hash) !== expected) {
        return { ok: false, checked, break_at: seq }
      }
      prev = expected
      checked += 1
    }
    return { ok: true, checked, break_at: null }
  }

  viewCase(caseId: string, options: { recordLimit?: number; eventLimit?: number } = {}): CaseView | null {
    const found = this.caseRow(caseId)
    if (!found) return null
    const recordLimit = Math.max(1, Math.min(500, options.recordLimit ?? 100))
    const eventLimit = Math.max(1, Math.min(500, options.eventLimit ?? 100))
    const recordTotal = Number((this.db.prepare('SELECT COUNT(*) AS n FROM case_records WHERE case_id = ?').get(caseId) as Row).n)
    const eventTotal = Number((this.db.prepare('SELECT COUNT(*) AS n FROM case_events WHERE case_id = ?').get(caseId) as Row).n)
    const recRows = this.db.prepare('SELECT * FROM case_records WHERE case_id = ? ORDER BY seq DESC LIMIT ?').all(caseId, recordLimit) as Row[]
    const eventRows = this.db.prepare('SELECT * FROM case_events WHERE case_id = ? ORDER BY seq DESC LIMIT ?').all(caseId, eventLimit) as Row[]
    const planRows = this.db.prepare('SELECT plan_id FROM plans WHERE case_id = ? ORDER BY created_at DESC, plan_id DESC').all(caseId) as Row[]
    const records: CaseRecordRow[] = recRows.reverse().map((row) => ({
      record_id: String(row.record_id), case_id: String(row.case_id), at: String(row.at),
      record_type: String(row.record_type), summary: String(row.summary),
      provider_ref: row.provider_ref === null ? null : String(row.provider_ref),
      related: parseJson(row.related_json, []), data: parseJson(row.data_json, null),
      payload_sha256: String(row.payload_sha256),
    }))
    const events = eventRows.reverse().map((row) => ({
      seq: Number(row.seq), at: String(row.at), kind: String(row.kind), payload: parseJson(row.payload_json, null),
      prev_hash: String(row.prev_hash), entry_hash: String(row.entry_hash),
    }))
    const plans = planRows.map((row) => this.getPlan(String(row.plan_id))).filter((plan): plan is PlanRow => plan !== null)
    return {
      case: found, records, plans, events,
      totals: {
        records: recordTotal, plans: plans.length, events: eventTotal,
        records_truncated: recordTotal > recordLimit, events_truncated: eventTotal > eventLimit,
      },
      chain: this.verifyChain(caseId),
    }
  }
}
