import type { ProcessOutcome } from './types.ts';
export interface ProcessOptions {
    readonly cwd?: string;
    readonly env?: NodeJS.ProcessEnv;
    readonly input?: string;
    readonly timeoutMs: number;
    readonly maxBytes: number;
    readonly signal?: AbortSignal;
}
/**
 * Run one executable with an argument array. Caller-controlled values never
 * pass through a shell or string concatenation.
 * @param file Executable path or name resolved by the OS.
 * @param args Literal argument array.
 * @param options Working directory, environment, input and bounds.
 * @returns Captured output, exit state and timeout/truncation facts.
 */
export declare function runProcess(file: string, args: readonly string[], options: ProcessOptions): Promise<ProcessOutcome>;
