import type { SecurityBackend } from './adapters.ts';
import { SecurityStore } from './store.ts';
export interface ToolResult {
    readonly ok: boolean;
    readonly data?: unknown;
    readonly error?: {
        readonly code: string;
        readonly message: string;
        readonly details?: unknown;
    };
}
/**
 * Application service shared by the registered DSH tools. It never turns a CLI
 * return into authorization: SCE remains the sole approval and control path.
 */
export declare class SecurityDomain {
    readonly backend: SecurityBackend;
    readonly store: SecurityStore;
    private readonly now;
    constructor(backend: SecurityBackend, store: SecurityStore, now?: () => string);
    capabilities(args: {
        provider?: string;
        capability?: string;
        refresh?: boolean;
    }, signal?: AbortSignal): Promise<ToolResult>;
    collect(capability: string, params: unknown, signal?: AbortSignal): Promise<ToolResult>;
    traceFinding(args: {
        finding_id: string;
        max_related?: number;
    }, signal?: AbortSignal): Promise<ToolResult>;
    openCase(args: {
        title: unknown;
        objective: unknown;
    }): ToolResult;
    recordCase(args: {
        case_id: unknown;
        record_type: unknown;
        summary: unknown;
        provider_ref?: unknown;
        related?: unknown;
        data?: unknown;
    }): ToolResult;
    viewCase(args: {
        case_id?: unknown;
        record_limit?: unknown;
        event_limit?: unknown;
    }): ToolResult;
    proposeResponse(args: {
        case_id: unknown;
        capability: unknown;
        target: unknown;
        finding_ref: unknown;
        objective: unknown;
        reason: unknown;
        duration_seconds?: unknown;
        evaluation?: unknown;
        termination?: unknown;
    }, signal?: AbortSignal): Promise<ToolResult>;
    executeResponse(args: {
        plan_id: unknown;
    }, signal?: AbortSignal): Promise<ToolResult>;
    verifyResponse(args: {
        plan_id: unknown;
    }, signal?: AbortSignal): Promise<ToolResult>;
    closeResponse(args: {
        plan_id: unknown;
        reason?: unknown;
    }, signal?: AbortSignal): Promise<ToolResult>;
}
