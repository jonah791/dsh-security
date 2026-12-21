/**
 * Semantic catalog for the five security infrastructures.
 *
 * The catalog is navigation and policy metadata, not a second implementation of
 * any engine. Availability is always overlaid at runtime by adapters.ts.
 */
import type { CapabilitySpec, ProviderId } from './types.ts';
export declare const CATALOG_VERSION = "security.catalog.v1";
export interface ProviderDefinition {
    readonly id: ProviderId;
    readonly title: string;
    readonly purpose: string;
    readonly versionDeclared: string;
    readonly inherentLimitations: readonly string[];
}
export declare const PROVIDERS: readonly ProviderDefinition[];
export declare const CAPABILITIES: readonly CapabilitySpec[];
export declare const CAPABILITY_BY_ID: ReadonlyMap<string, CapabilitySpec>;
/** Resolve either the DSH semantic id (sce.x) or backend capability id (x). */
export declare function resolveCapabilityId(input: string): string | null;
