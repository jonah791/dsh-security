import type { Context } from '@deepseek-ai/cordis';
import z from '@deepseek-ai/schemastery';
import { SecurityBackend } from './adapters.ts';
import { SecurityDomain } from './security.ts';
import { resolveSettings, type RawConfig } from './settings.ts';
import { SecurityStore } from './store.ts';
export declare const name = "security-domain";
export declare const inject: readonly ["tools", "skills", "systemPrompt"];
export interface Config extends RawConfig {
}
export declare const Config: z<Schemastery.ObjectS<NoInfer<{
    enabled: z<boolean, boolean, "defined">;
    stackRoot: z<string, string, "defined">;
    dataDir: z<string, string, "defined">;
    pythonBin: z<string, string, "defined">;
    rciDb: z<string, string, "defined">;
    sbiDb: z<string, string, "defined">;
    saeDb: z<string, string, "defined">;
    sceDb: z<string, string, "defined">;
    disklensDb: z<string, string, "defined">;
    disklensExe: z<string, string, "defined">;
    rciCoverageReport: z<string, string, "defined">;
    saeYaraX: z<string, string, "defined">;
    saeYaraRules: z<string, string, "defined">;
    probeTimeoutMs: z<number, number, "defined">;
    commandTimeoutMs: z<number, number, "defined">;
    analysisTimeoutMs: z<number, number, "defined">;
    executeTimeoutMs: z<number, number, "defined">;
    maxOutputBytes: z<number, number, "defined">;
    probeCacheMs: z<number, number, "defined">;
}>>, Schemastery.ObjectT<NoInfer<{
    enabled: z<boolean, boolean, "defined">;
    stackRoot: z<string, string, "defined">;
    dataDir: z<string, string, "defined">;
    pythonBin: z<string, string, "defined">;
    rciDb: z<string, string, "defined">;
    sbiDb: z<string, string, "defined">;
    saeDb: z<string, string, "defined">;
    sceDb: z<string, string, "defined">;
    disklensDb: z<string, string, "defined">;
    disklensExe: z<string, string, "defined">;
    rciCoverageReport: z<string, string, "defined">;
    saeYaraX: z<string, string, "defined">;
    saeYaraRules: z<string, string, "defined">;
    probeTimeoutMs: z<number, number, "defined">;
    commandTimeoutMs: z<number, number, "defined">;
    analysisTimeoutMs: z<number, number, "defined">;
    executeTimeoutMs: z<number, number, "defined">;
    maxOutputBytes: z<number, number, "defined">;
    probeCacheMs: z<number, number, "defined">;
}>>, "plain">;
interface SkillFrontmatter {
    readonly name: string;
    readonly description: string;
    readonly whenToUse?: string;
}
interface SkillFile extends SkillFrontmatter {
    readonly content: string;
    readonly resourceDir: string;
}
/** Parse the deliberately small YAML subset used by shipped skill metadata. */
export declare function readSkillFile(directory: string, name: string): SkillFile;
/** Load all planner skills bundled under the package's top-level `skills/`. */
export declare function loadSecuritySkills(skillsRoot: string): SkillFile[];
export declare function apply(ctx: Context, config: Config): void;
export type { RawConfig, SecurityBackend, SecurityDomain, SecurityStore };
export { resolveSettings };
export * from './catalog.ts';
export * from './security.ts';
