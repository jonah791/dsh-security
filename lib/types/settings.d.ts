export interface RawConfig {
    enabled: boolean;
    stackRoot: string;
    dataDir: string;
    pythonBin: string;
    rciDb: string;
    sbiDb: string;
    saeDb: string;
    sceDb: string;
    disklensDb: string;
    disklensExe: string;
    rciCoverageReport: string;
    saeYaraX: string;
    saeYaraRules: string;
    probeTimeoutMs: number;
    commandTimeoutMs: number;
    analysisTimeoutMs: number;
    executeTimeoutMs: number;
    maxOutputBytes: number;
    probeCacheMs: number;
}
export interface Settings {
    readonly stackRoot: string;
    readonly dataDir: string;
    readonly pythonBin: string;
    readonly rciSrc: string;
    readonly sbiSrc: string;
    readonly saeSrc: string;
    readonly sceSrc: string;
    readonly rciDb: string;
    readonly sbiDb: string;
    readonly saeDb: string;
    readonly sceDb: string;
    readonly disklensDb: string;
    readonly disklensExe: string;
    readonly disklensPython: string;
    readonly rciCoverageReport: string;
    readonly saeYaraX: string;
    readonly saeYaraRules: string;
    readonly probeTimeoutMs: number;
    readonly commandTimeoutMs: number;
    readonly analysisTimeoutMs: number;
    readonly executeTimeoutMs: number;
    readonly maxOutputBytes: number;
    readonly probeCacheMs: number;
}
/** Schema defaults in plain TypeScript form for scripts and tests. */
export declare function defaultRawConfig(overrides?: Partial<RawConfig>): RawConfig;
export declare function resolveSettings(config: RawConfig, env?: NodeJS.ProcessEnv, cwd?: string): Settings;
/** Merge source directories into the child process PYTHONPATH. */
export declare function withSourcePath(settings: Settings, env?: NodeJS.ProcessEnv): NodeJS.ProcessEnv;
