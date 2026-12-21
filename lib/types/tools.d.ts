import type { Context } from '@deepseek-ai/cordis';
import type { SecurityDomain } from './security.ts';
export declare const TOOL_NAMES: readonly ["security_capabilities", "security_collect", "security_trace", "security_case_open", "security_case_record", "security_case_view", "security_response_propose", "security_response_execute", "security_response_verify", "security_response_close"];
/** Build the complete tool definition list for one plugin instance. */
export declare function buildToolSpecs(domain: SecurityDomain): Record<string, unknown>[];
/** Register all tools through Cordis effects; disposal follows the plugin fiber. */
export declare function registerTools(ctx: Context, domain: SecurityDomain): void;
