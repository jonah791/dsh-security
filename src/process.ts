/** Argument-array subprocess execution with explicit deadlines and no shell. */
import { spawn } from 'node:child_process'
import type { ProcessOutcome } from './types.ts'

export interface ProcessOptions {
  readonly cwd?: string
  readonly env?: NodeJS.ProcessEnv
  readonly input?: string
  readonly timeoutMs: number
  readonly maxBytes: number
  readonly signal?: AbortSignal
}

/**
 * Run one executable with an argument array. Caller-controlled values never
 * pass through a shell or string concatenation.
 * @param file Executable path or name resolved by the OS.
 * @param args Literal argument array.
 * @param options Working directory, environment, input and bounds.
 * @returns Captured output, exit state and timeout/truncation facts.
 */
export function runProcess(file: string, args: readonly string[], options: ProcessOptions): Promise<ProcessOutcome> {
  return new Promise((resolve) => {
    const started = Date.now()
    let stdout = Buffer.alloc(0)
    let stderr = Buffer.alloc(0)
    let truncated = false
    let timedOut = false
    let aborted = false
    let settled = false
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(file, [...args], {
        cwd: options.cwd,
        env: options.env,
        shell: false,
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch (error) {
      resolve({
        exitCode: null, stdout: '', stderr: error instanceof Error ? error.message : String(error),
        timedOut: false, aborted: false, truncated: false, elapsedMs: Date.now() - started,
      })
      return
    }
    const finish = (exitCode: number | null): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      options.signal?.removeEventListener('abort', onAbort)
      resolve({
        exitCode,
        stdout: stdout.toString('utf8'),
        stderr: stderr.toString('utf8'),
        timedOut,
        aborted,
        truncated,
        elapsedMs: Date.now() - started,
      })
    }
    const terminate = (): void => {
      if (child.exitCode === null) child.kill()
    }
    const timer = setTimeout(() => {
      timedOut = true
      terminate()
    }, Math.max(1, options.timeoutMs))
    const onAbort = (): void => {
      aborted = true
      terminate()
    }
    if (options.signal) {
      if (options.signal.aborted) onAbort()
      else options.signal.addEventListener('abort', onAbort, { once: true })
    }
    const collect = (target: 'stdout' | 'stderr') => (chunk: Buffer): void => {
      const current = target === 'stdout' ? stdout : stderr
      const remaining = options.maxBytes - current.length
      if (remaining <= 0) {
        truncated = true
        return
      }
      const accepted = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk
      if (chunk.length > remaining) truncated = true
      const next = Buffer.concat([current, accepted])
      if (target === 'stdout') stdout = next
      else stderr = next
    }
    const stdoutStream = child.stdout
    const stderrStream = child.stderr
    const stdinStream = child.stdin
    if (stdoutStream === null || stderrStream === null || stdinStream === null) {
      finish(null)
      return
    }
    stdoutStream.on('data', collect('stdout'))
    stderrStream.on('data', collect('stderr'))
    child.on('error', (error) => {
      if (!settled && stderr.length === 0) stderr = Buffer.from(error.message, 'utf8')
      finish(null)
    })
    child.on('close', (code) => finish(code))
    if (options.input !== undefined) {
      stdinStream.end(options.input, 'utf8')
    } else {
      stdinStream.end()
    }
  })
}
