/** Public data model for the DSH Security Plugin. */
export type ProviderId = 'rci' | 'sbi' | 'sae' | 'sce' | 'disklens';
export type AvailabilityStatus = 'available' | 'degraded' | 'unavailable';
export type CapabilityAccess = 'collect' | 'control' | 'recovery' | 'owner-cli';
export type Reversibility = 'not_applicable' | 'reversible' | 'irreversible' | 'external';
export type PrivilegeLevel = 'none' | 'ordinary_user' | 'elevated_executor';
export interface CapabilityParameter {
    readonly name: string;
    readonly type: 'string' | 'number' | 'boolean' | 'string[]';
    readonly required: boolean;
    readonly description: string;
}
export interface CapabilitySemantics {
    readonly prerequisites: readonly string[];
    readonly evidenceConsumed: readonly string[];
    readonly evidenceProduced: readonly string[];
    readonly verifiedBy: readonly string[];
    readonly recoveries: readonly string[];
    readonly alternatives: readonly string[];
    readonly enables: readonly string[];
}
export interface CapabilitySpec {
    readonly id: string;
    readonly backendId?: string;
    readonly provider: ProviderId;
    readonly title: string;
    readonly purpose: string;
    readonly targetType: string;
    readonly intent: 'discover' | 'identify' | 'observe' | 'analyze' | 'control' | 'verify' | 'recover' | 'administer';
    readonly access: CapabilityAccess;
    readonly availabilityRequirement: ProviderRequirement;
    readonly requiresExistingDatabase: boolean;
    readonly responseLevel?: string;
    readonly reversibility: Reversibility;
    readonly privilege: PrivilegeLevel;
    readonly sideEffects: readonly string[];
    readonly durationRequired?: boolean;
    readonly durationRangeSeconds?: readonly [number, number];
    readonly offline: boolean;
    readonly parameters: readonly CapabilityParameter[];
    readonly verification: readonly string[];
    readonly recoveryNote: string;
    readonly limitations: readonly string[];
    readonly semantics: CapabilitySemantics;
    readonly d3fend?: readonly string[];
}
export type ProviderRequirement = 'cli' | 'database' | 'executor' | 'runtime';
export interface ProviderRuntime {
    readonly id: ProviderId;
    readonly title: string;
    readonly purpose: string;
    readonly versionDeclared: string;
    readonly cliVersion: string | null;
    readonly cliAvailable: boolean;
    readonly databasePath: string;
    readonly databasePresent: boolean;
    readonly executorAvailable: boolean | null;
    readonly executorElevated: boolean | null;
    readonly status: AvailabilityStatus;
    readonly reasons: readonly string[];
    readonly inherentLimitations: readonly string[];
    readonly probedAt: string;
}
export interface CapabilityView extends Omit<CapabilitySpec, 'availabilityRequirement' | 'requiresExistingDatabase' | 'backendId'> {
    readonly backendId?: string;
    readonly availability: {
        readonly status: AvailabilityStatus;
        readonly reason: string;
        readonly probePath: ProviderRequirement;
    };
}
export interface CatalogResult {
    readonly version: string;
    readonly generatedAt: string;
    readonly providers: readonly ProviderRuntime[];
    readonly capabilities: readonly CapabilityView[];
    readonly graph: {
        readonly nodes: readonly string[];
        readonly edges: readonly {
            from: string;
            relation: string;
            to: string;
        }[];
        readonly unknownTargets: readonly string[];
    };
    readonly note: string;
}
export interface ProcessOutcome {
    readonly exitCode: number | null;
    readonly stdout: string;
    readonly stderr: string;
    readonly timedOut: boolean;
    readonly aborted: boolean;
    readonly truncated: boolean;
    readonly elapsedMs: number;
}
export interface CliResult<T = Record<string, unknown>> {
    readonly ok: boolean;
    readonly data?: T;
    readonly error?: {
        readonly code: string;
        readonly message: string;
        readonly exitCode?: number | null;
        readonly details?: unknown;
    };
    readonly elapsedMs: number;
}
export interface CaseRow {
    readonly case_id: string;
    readonly title: string;
    readonly objective: string;
    readonly status: 'open' | 'closed';
    readonly created_at: string;
    readonly updated_at: string;
    readonly closed_at: string | null;
    readonly close_reason: string | null;
}
export interface CaseRecordRow {
    readonly record_id: string;
    readonly case_id: string;
    readonly at: string;
    readonly record_type: string;
    readonly summary: string;
    readonly provider_ref: string | null;
    readonly related: unknown;
    readonly data: unknown;
    readonly payload_sha256: string;
}
export interface PlanRow {
    readonly plan_id: string;
    readonly case_id: string;
    readonly created_at: string;
    readonly updated_at: string;
    readonly status: string;
    readonly capability: string;
    readonly target: string;
    readonly finding_ref: string;
    readonly objective: string;
    readonly sce_action_id: string | null;
    readonly contract_sha256: string | null;
    readonly plan_sha256: string;
    readonly plan: Record<string, unknown>;
    readonly status_reason: string | null;
    readonly sce_state: string | null;
    readonly verification: unknown;
}
