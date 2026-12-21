/** Resolve deployment-specific paths without hardcoding them in the plugin. */
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'

export interface RawConfig {
  enabled: boolean
  stackRoot: string
  dataDir: string
  pythonBin: string
  rciDb: string
  sbiDb: string
  saeDb: string
  sceDb: string
  disklensDb: string
  disklensExe: string
  rciCoverageReport: string
  saeYaraX: string
  saeYaraRules: string
  probeTimeoutMs: number
  commandTimeoutMs: number
  analysisTimeoutMs: number
  executeTimeoutMs: number
  maxOutputBytes: number
  probeCacheMs: number
}

export interface Settings {
  readonly stackRoot: string
  readonly dataDir: string
  readonly pythonBin: string
  readonly rciSrc: string
  readonly sbiSrc: string
  readonly saeSrc: string
  readonly sceSrc: string
  readonly rciDb: string
  readonly sbiDb: string
  readonly saeDb: string
  readonly sceDb: string
  readonly disklensDb: string
  readonly disklensExe: string
  readonly disklensPython: string
  readonly rciCoverageReport: string
  readonly saeYaraX: string
  readonly saeYaraRules: string
  readonly probeTimeoutMs: number
  readonly commandTimeoutMs: number
  readonly analysisTimeoutMs: number
  readonly executeTimeoutMs: number
  readonly maxOutputBytes: number
  readonly probeCacheMs: number
}

/** Schema defaults in plain TypeScript form for scripts and tests. */
export function defaultRawConfig(overrides: Partial<RawConfig> = {}): RawConfig {
  return {
    enabled: true,
    stackRoot: '',
    dataDir: '',
    pythonBin: 'python',
    rciDb: '',
    sbiDb: '',
    saeDb: '',
    sceDb: '',
    disklensDb: '',
    disklensExe: '',
    rciCoverageReport: '',
    saeYaraX: '',
    saeYaraRules: '',
    probeTimeoutMs: 12000,
    commandTimeoutMs: 30000,
    analysisTimeoutMs: 120000,
    executeTimeoutMs: 360000,
    maxOutputBytes: 4 * 1024 * 1024,
    probeCacheMs: 10000,
    ...overrides,
  }
}

export function resolveSettings(
  config: RawConfig,
  env: NodeJS.ProcessEnv = process.env,
  cwd: string = process.cwd(),
): Settings {
  const home = env.DSH_HOME && env.DSH_HOME.trim() !== '' ? env.DSH_HOME : join(homedir(), '.dsh')
  const stackRoot = config.stackRoot.trim() !== ''
    ? config.stackRoot
    : (env.DSH_SECURITY_STACK_ROOT?.trim() || join(cwd, 'projects'))
  const dataDir = config.dataDir.trim() !== '' ? config.dataDir : join(home, 'security-plugin')
  const disklensData = env.DISKLENS_DATA_DIR?.trim()
    || join(env.LOCALAPPDATA?.trim() || homedir(), 'DiskLens')
  const root = (name: string): string => join(stackRoot, name)
  const rci = root('resource-cognition')
  const sbi = root('system-behavior')
  const sae = root('security-analysis')
  const sce = root('security-control')
  const disklens = root('disklens')
  return {
    stackRoot,
    dataDir,
    pythonBin: config.pythonBin.trim() === '' ? 'python' : config.pythonBin,
    rciSrc: join(rci, 'src'),
    sbiSrc: join(sbi, 'src'),
    saeSrc: join(sae, 'src'),
    sceSrc: join(sce, 'src'),
    rciDb: config.rciDb.trim() !== '' ? config.rciDb : join(rci, '.rci', 'rci.db'),
    sbiDb: config.sbiDb.trim() !== '' ? config.sbiDb : join(sbi, '.sbi', 'sbi.db'),
    saeDb: config.saeDb.trim() !== '' ? config.saeDb : join(sae, '.sae', 'sae.db'),
    sceDb: config.sceDb.trim() !== '' ? config.sceDb : join(sce, '.sce', 'sce.db'),
    disklensDb: config.disklensDb.trim() !== '' ? config.disklensDb : join(disklensData, 'disklens.db'),
    disklensExe: config.disklensExe.trim() !== '' ? config.disklensExe : join(disklens, 'dist', 'DiskLens', 'disklens-cli.exe'),
    disklensPython: join(disklens, '.venv', 'Scripts', 'python.exe'),
    rciCoverageReport: config.rciCoverageReport.trim() !== ''
      ? config.rciCoverageReport
      : join(rci, 'docs', 'coverage-report.json'),
    saeYaraX: config.saeYaraX.trim() !== ''
      ? config.saeYaraX
      : join(sae, '.tools', 'extracted', 'yara-x', 'yr.exe'),
    saeYaraRules: config.saeYaraRules.trim() !== ''
      ? config.saeYaraRules
      : join(sae, 'rules', 'yara'),
    probeTimeoutMs: config.probeTimeoutMs,
    commandTimeoutMs: config.commandTimeoutMs,
    analysisTimeoutMs: config.analysisTimeoutMs,
    executeTimeoutMs: config.executeTimeoutMs,
    maxOutputBytes: config.maxOutputBytes,
    probeCacheMs: config.probeCacheMs,
  }
}

/** Merge source directories into the child process PYTHONPATH. */
export function withSourcePath(settings: Settings, env: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const sources = [settings.sceSrc, settings.saeSrc, settings.sbiSrc, settings.rciSrc]
  const existing = env.PYTHONPATH?.split(delimiter).filter((item) => item !== '') ?? []
  return { ...env, PYTHONPATH: [...new Set([...sources, ...existing])].join(delimiter) }
}
