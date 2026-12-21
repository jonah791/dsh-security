import type { CaseRecordRow, CaseRow, PlanRow } from './types.ts';
export interface CaseView {
    readonly case: CaseRow;
    readonly records: readonly CaseRecordRow[];
    readonly plans: readonly PlanRow[];
    readonly events: readonly Record<string, unknown>[];
    readonly totals: {
        records: number;
        plans: number;
        events: number;
        records_truncated: boolean;
        events_truncated: boolean;
    };
    readonly chain: {
        ok: boolean;
        checked: number;
        break_at: number | null;
    };
}
export interface PlanPatch {
    readonly status?: string | null;
    readonly statusReason?: string | null;
    readonly sceActionId?: string | null;
    readonly contractSha256?: string | null;
    readonly sceState?: string | null;
    readonly verification?: unknown;
}
/**
 * One connection per plugin instance; every mutation opens its own short
 * `BEGIN IMMEDIATE` transaction so concurrent tool calls cannot interleave
 * case sequence numbers or hash-chain links.
 */
export declare class SecurityStore {
    private readonly db;
    readonly path: string;
    constructor(dataDir: string);
    close(): void;
    private migrate;
    private transaction;
    private caseRow;
    private requireOpenCase;
    private appendEventTx;
    openCase(input: {
        title: string;
        objective: string;
    }, at: string): CaseRow;
    listCases(limit?: number): CaseRow[];
    record(caseId: string, input: {
        record_type: string;
        summary: string;
        provider_ref?: string;
        related?: unknown;
        data?: unknown;
    }, at: string): CaseRecordRow;
    createPlan(input: {
        caseId: string;
        capability: string;
        target: string;
        findingRef: string;
        objective: string;
        plan: Record<string, unknown>;
        planSha256: string;
    }, at: string): PlanRow;
    private planRow;
    getPlan(planId: string): PlanRow | null;
    updatePlan(planId: string, patch: PlanPatch, at: string, eventKind: string, eventPayload: Record<string, unknown>): PlanRow;
    closeCase(caseId: string, reason: string, at: string): CaseRow;
    verifyChain(caseId: string): {
        ok: boolean;
        checked: number;
        break_at: number | null;
    };
    viewCase(caseId: string, options?: {
        recordLimit?: number;
        eventLimit?: number;
    }): CaseView | null;
}
