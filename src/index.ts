/**
 * dsh-security — DSH Security Plugin v0.1.
 *
 * A host-only domain layer on top of DSH: it contributes capability semantics,
 * read-only evidence access, investigative state and a response broker whose
 * only control path is SCE's explicit authorization and independent verifier.
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Context } from '@deepseek-ai/cordis'
import type {} from '@deepseek-ai/dsh-skill'
import type {} from '@deepseek-ai/dsh-system-prompt'
import z from '@deepseek-ai/schemastery'
import { SecurityBackend } from './adapters.ts'
import { SecurityDomain } from './security.ts'
import { resolveSettings, type RawConfig } from './settings.ts'
import { SecurityStore } from './store.ts'
import { registerTools } from './tools.ts'

export const name = 'security-domain'
export const inject = ['tools', 'skills', 'systemPrompt'] as const

export interface Config extends RawConfig {}

export const Config = z.object({
  enabled: z.boolean().default(true),
  stackRoot: z.string().default(''),
  dataDir: z.string().default(''),
  pythonBin: z.string().default('python'),
  rciDb: z.string().default(''),
  sbiDb: z.string().default(''),
  saeDb: z.string().default(''),
  sceDb: z.string().default(''),
  disklensDb: z.string().default(''),
  disklensExe: z.string().default(''),
  rciCoverageReport: z.string().default(''),
  saeYaraX: z.string().default(''),
  saeYaraRules: z.string().default(''),
  probeTimeoutMs: z.number().default(12000),
  commandTimeoutMs: z.number().default(30000),
  analysisTimeoutMs: z.number().default(120000),
  executeTimeoutMs: z.number().default(360000),
  maxOutputBytes: z.number().default(4 * 1024 * 1024),
  probeCacheMs: z.number().default(10000),
})

interface SkillFrontmatter {
  readonly name: string
  readonly description: string
  readonly whenToUse?: string
}

interface SkillFile extends SkillFrontmatter {
  readonly content: string
  readonly resourceDir: string
}

function scalar(frontmatter: string, key: string): string | undefined {
  const match = new RegExp(`^${key}:\\s*(.*?)\\s*$`, 'm').exec(frontmatter)
  if (!match) return undefined
  const raw = match[1] ?? ''
  if (raw === '') return undefined
  if (raw.startsWith('"') && raw.endsWith('"')) {
    try { return JSON.parse(raw) as string } catch { throw new Error(`invalid quoted frontmatter value for ${key}`) }
  }
  if (raw.startsWith("'") && raw.endsWith("'")) return raw.slice(1, -1).replaceAll("''", "'")
  return raw
}

/** Parse the deliberately small YAML subset used by shipped skill metadata. */
export function readSkillFile(directory: string, name: string): SkillFile {
  const file = join(directory, name, 'SKILL.md')
  const raw = readFileSync(file, 'utf8').replaceAll('\r\n', '\n')
  const match = /^---\n([\s\S]*?)\n---\n([\s\S]*)$/.exec(raw)
  if (!match) throw new Error(`skill ${name} is missing YAML frontmatter`)
  const meta = match[1] ?? ''
  const declaredName = scalar(meta, 'name')
  const description = scalar(meta, 'description')
  if (declaredName !== name) throw new Error(`skill directory ${name} declares name=${String(declaredName)}`)
  if (!description) throw new Error(`skill ${name} has no description`)
  const whenToUse = scalar(meta, 'whenToUse')
  return {
    name, description, ...(whenToUse === undefined ? {} : { whenToUse }),
    content: (match[2] ?? '').trim(), resourceDir: join(directory, name),
  }
}

/** Load all planner skills bundled under the package's top-level `skills/`. */
export function loadSecuritySkills(skillsRoot: string): SkillFile[] {
  const names = readdirSync(skillsRoot, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => entry.name)
    .sort()
  return names.map((skillName) => readSkillFile(skillsRoot, skillName))
}

export function apply(ctx: Context, config: Config): void {
  if (!config.enabled) return
  const settings = resolveSettings(config)
  const backend = new SecurityBackend(settings)
  const store = new SecurityStore(settings.dataDir)
  const domain = new SecurityDomain(backend, store)
  ctx.effect(() => () => store.close(), 'dsh-security.store')
  registerTools(ctx, domain)

  const skillsRoot = fileURLToPath(new URL('../skills/', import.meta.url))
  for (const skill of loadSecuritySkills(skillsRoot)) {
    ctx.skills.register({
      name: skill.name,
      description: skill.description,
      content: skill.content,
      source: 'runtime',
      resourceBase: { kind: 'directory', path: skill.resourceDir },
      ...(skill.whenToUse === undefined ? {} : { whenToUse: skill.whenToUse }),
    })
  }

  // Static contract text is a stable system-prompt section, not a per-step snapshot.
  ctx.systemPrompt.section({
    name: 'dsh-security',
    order: 60,
    text: [
      '[DSH Security Plugin v0.1]',
      '安全能力先查 security_capabilities，再按需用 security_collect / security_trace 取证；持久调查状态用 security_case_*。',
      '响应计划只能经 security_response_* 交给 SCE；插件不批准控制，不绕过 SCE 策略、显式授权、副作用确认或独立验证。',
      '证据边界：SBI/SAE 覆盖不是完整安全证明；不可用或未知要如实保留，改了计划要说明为什么；不要在安全案件记录里写凭据或完整敏感原文。',
    ].join('\n'),
  })

  ctx.logger('dsh-security').info(
    `ready: ${settings.dataDir} · stack=${settings.stackRoot} · tools=${10} · skills=${loadSecuritySkills(skillsRoot).length}`,
  )
}

export type { RawConfig, SecurityBackend, SecurityDomain, SecurityStore }
export { resolveSettings }
export * from './catalog.ts'
export * from './security.ts'
