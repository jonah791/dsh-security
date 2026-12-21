import { type Settings } from './settings.ts';
import type { CapabilityView, CatalogResult, CliResult, ProviderRuntime } from './types.ts';
/** Domain validation error surfaced as structured tool failure. */
export declare class InputError extends Error {
    readonly code: string;
    constructor(message: string, code?: string);
}
/** Runtime backend facade. One instance owns its probe cache. */
export declare class SecurityBackend {
    readonly settings: Settings;
    private probeCache;
    constructor(settings: Settings);
    private raw;
    private decodeCli;
    /** Raw SCE JSON CLI call used by the response broker with strict argument arrays. */
    runSce(args: string[], options?: {
        input?: string;
        timeoutMs?: number;
        signal?: AbortSignal;
    }): Promise<CliResult<Record<string, unknown>>>;
    /** Drop cached readiness after an operation that may have created or changed a database. */
    invalidateProbe(): void;
    private version;
    /** Probe all five infrastructures, optionally using the in-instance TTL cache. */
    probeAll(refresh?: boolean, signal?: AbortSignal): Promise<ProviderRuntime[]>;
    private probeOne;
    private availabilityFor;
    capabilitiesView(runtimes: readonly ProviderRuntime[]): CapabilityView[];
    /** Full graph and live provider readiness; never creates a database. */
    catalog(options?: {
        refresh?: boolean;
        provider?: string;
        capability?: string;
        signal?: AbortSignal;
    }): Promise<CatalogResult>;
    private addEdge;
    /** Validate and run only read-only/analysis capabilities from the catalog. */
    collect(rawCapability: string, rawParams: unknown, signal?: AbortSignal): Promise<CliResult<Record<string, unknown>>>;
    private error;
    private dispatch;
    private runDiskLens;
}
/** Export pure helper for tests and for other modules that need a CLI view. */
export declare function availabilityReason(code: string): string;
