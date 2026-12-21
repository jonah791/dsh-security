/** Runtime probes and allowlisted calls into the five local infrastructures. */
import { existsSync } from 'node:fs';
import { isAbsolute, join } from 'node:path';
import { CAPABILITIES, CAPABILITY_BY_ID, PROVIDERS, resolveCapabilityId } from "./catalog.js";
import { runProcess } from "./process.js";
import { withSourcePath } from "./settings.js";
function normalizeCliError(raw) {
    if (raw && typeof raw === 'object') {
        const value = raw;
        const code = typeof value.code === 'string' ? value.code : 'CLI_ERROR';
        const message = typeof value.message === 'string' ? value.message : 'CLI returned ok=false';
        const out = { code, message };
        if (typeof value.hint === 'string')
            out.hint = value.hint;
        if (value.details !== undefined)
            out.details = value.details;
        return out;
    }
    return { code: 'CLI_ERROR', message: typeof raw === 'string' ? raw : 'CLI returned ok=false' };
}
function parseJsonObject(text) {
    try {
        const parsed = JSON.parse(text);
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
            return { object: null, hasOk: false, ok: false, error: { code: 'CLI_PROTOCOL_ERROR', message: 'CLI output was not a JSON object' } };
        }
        const object = parsed;
        if (typeof object.ok === 'boolean') {
            const error = object.ok ? undefined : normalizeCliError(object.error);
            return error === undefined
                ? { object, hasOk: true, ok: true }
                : { object, hasOk: true, ok: false, error };
        }
        return { object, hasOk: false, ok: true };
    }
    catch {
        return { object: null, hasOk: false, ok: false, error: { code: 'CLI_PROTOCOL_ERROR', message: 'CLI output was not parseable JSON' } };
    }
}
function clip(text, limit = 1200) {
    return text.length > limit ? `${text.slice(0, limit)}…(${text.length} chars)` : text;
}
function providerDef(id) {
    const found = PROVIDERS.find((item) => item.id === id);
    if (!found)
        throw new Error(`missing provider definition: ${id}`);
    return found;
}
function clampLimit(value, fallback, max) {
    if (typeof value !== 'number' || !Number.isInteger(value))
        return fallback;
    return Math.max(1, Math.min(max, value));
}
function expectStringArray(value, key) {
    if (value === undefined)
        return [];
    if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string')) {
        throw new InputError(`${key} must be an array of strings`);
    }
    return value;
}
function optionalString(params, key) {
    const value = params[key];
    if (value === undefined || value === null)
        return undefined;
    if (typeof value !== 'string' || value.trim() === '')
        throw new InputError(`${key} must be a non-empty string`);
    return value;
}
function requiredString(params, key) {
    const value = optionalString(params, key);
    if (value === undefined)
        throw new InputError(`${key} is required`);
    return value;
}
function optionalNumber(params, key) {
    const value = params[key];
    if (value === undefined || value === null)
        return undefined;
    if (typeof value !== 'number' || !Number.isFinite(value))
        throw new InputError(`${key} must be a finite number`);
    return value;
}
function requiredInteger(params, key, min, max) {
    const value = params[key];
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
        throw new InputError(`${key} must be an integer in [${min}, ${max}]`);
    }
    return value;
}
function optionalInteger(params, key, min, max) {
    const value = params[key];
    if (value === undefined || value === null)
        return undefined;
    if (typeof value !== 'number' || !Number.isInteger(value) || value < min || value > max) {
        throw new InputError(`${key} must be an integer in [${min}, ${max}]`);
    }
    return value;
}
/** Domain validation error surfaced as structured tool failure. */
export class InputError extends Error {
    code;
    constructor(message, code = 'INVALID_ARGUMENT') {
        super(message);
        this.name = 'InputError';
        this.code = code;
    }
}
/** Runtime backend facade. One instance owns its probe cache. */
export class SecurityBackend {
    settings;
    probeCache = null;
    constructor(settings) {
        this.settings = settings;
    }
    async raw(module, args, options = {}) {
        const started = Date.now();
        const outcome = await runProcess(this.settings.pythonBin, ['-m', module, ...args], {
            env: withSourcePath(this.settings),
            input: options.input,
            timeoutMs: options.timeoutMs ?? this.settings.commandTimeoutMs,
            maxBytes: this.settings.maxOutputBytes,
            signal: options.signal,
        });
        return this.decodeCli(outcome, started);
    }
    decodeCli(outcome, started) {
        const elapsedMs = outcome.elapsedMs;
        if (outcome.timedOut) {
            return { ok: false, elapsedMs, error: { code: 'COMMAND_TIMEOUT', message: `local CLI exceeded its deadline (${elapsedMs} ms)`, exitCode: null } };
        }
        if (outcome.aborted) {
            return { ok: false, elapsedMs, error: { code: 'CANCELLED', message: 'command cancelled', exitCode: null } };
        }
        if (outcome.truncated) {
            return { ok: false, elapsedMs, error: { code: 'OUTPUT_TRUNCATED', message: 'local CLI output exceeded the configured byte bound', exitCode: outcome.exitCode } };
        }
        const stdout = outcome.stdout.trim();
        let parsed = stdout === '' ? null : parseJsonObject(stdout);
        if (parsed === null) {
            if (outcome.exitCode !== 0 || outcome.stderr.trim() !== '') {
                return {
                    ok: false, elapsedMs, error: {
                        code: outcome.exitCode === 0 ? 'CLI_PROTOCOL_ERROR' : 'CLI_EXIT_NONZERO',
                        message: `local CLI exited ${String(outcome.exitCode)} without valid JSON: ${clip(outcome.stderr.trim() || 'no output')}`,
                        exitCode: outcome.exitCode,
                    },
                };
            }
            return { ok: false, elapsedMs, error: { code: 'CLI_PROTOCOL_ERROR', message: 'local CLI produced no JSON output', exitCode: outcome.exitCode } };
        }
        if (!parsed.ok) {
            const error = parsed.error ?? { code: 'CLI_ERROR', message: 'local CLI failed' };
            return {
                ok: false, elapsedMs,
                error: { ...error, exitCode: outcome.exitCode },
            };
        }
        if (outcome.exitCode !== 0) {
            return {
                ok: false, elapsedMs,
                error: {
                    code: 'CLI_EXIT_NONZERO',
                    message: `local CLI reported ok but exited ${String(outcome.exitCode)}; refusing to treat as success`,
                    exitCode: outcome.exitCode,
                },
            };
        }
        return { ok: true, data: parsed.object ?? {}, elapsedMs };
    }
    /** Raw SCE JSON CLI call used by the response broker with strict argument arrays. */
    async runSce(args, options = {}) {
        const prefix = [
            '--db', this.settings.sceDb,
            '--rci-db', this.settings.rciDb,
            '--sbi-db', this.settings.sbiDb,
            '--sae-db', this.settings.saeDb,
        ];
        const result = await this.raw('sce', [...prefix, ...args], options);
        if (args[0] !== 'capabilities')
            this.invalidateProbe();
        return result;
    }
    /** Drop cached readiness after an operation that may have created or changed a database. */
    invalidateProbe() {
        this.probeCache = null;
    }
    async version(provider, timeoutMs) {
        if (provider === 'disklens') {
            const exe = this.settings.disklensExe;
            const invocation = existsSync(exe)
                ? { file: exe, args: ['--version'] }
                : existsSync(this.settings.disklensPython)
                    ? { file: this.settings.disklensPython, args: ['-m', 'disklens', '--version'] }
                    : { file: this.settings.pythonBin, args: ['-m', 'disklens', '--version'] };
            const out = await runProcess(invocation.file, invocation.args, {
                cwd: this.settings.stackRoot, timeoutMs, maxBytes: this.settings.maxOutputBytes,
            });
            const version = /disklens\s+(\S+)/.exec(`${out.stdout}\n${out.stderr}`)?.[1] ?? null;
            return { available: out.exitCode === 0 && !out.timedOut, version, detail: clip(out.stderr.trim() || out.stdout.trim() || `exit ${String(out.exitCode)}`, 300) };
        }
        const out = await runProcess(this.settings.pythonBin, ['-m', provider, '--version'], {
            env: withSourcePath(this.settings), timeoutMs, maxBytes: this.settings.maxOutputBytes,
        });
        const text = `${out.stdout}\n${out.stderr}`;
        const parsed = new RegExp(`^${provider}\\s+(\\S+)`, 'm').exec(text)?.[1] ?? null;
        const available = out.exitCode === 0 && !out.timedOut && parsed !== null;
        return { available, version: parsed ?? null, detail: clip(out.stderr.trim() || out.stdout.trim() || `disklens exit ${String(out.exitCode)}`, 300) };
    }
    /** Probe all five infrastructures, optionally using the in-instance TTL cache. */
    async probeAll(refresh = false, signal) {
        const now = Date.now();
        if (!refresh && this.probeCache && now - this.probeCache.at < this.settings.probeCacheMs) {
            return this.probeCache.runtimes;
        }
        const runtimes = await Promise.all(PROVIDERS.map(async (def) => this.probeOne(def, signal)));
        this.probeCache = { at: Date.now(), runtimes };
        return runtimes;
    }
    async probeOne(def, signal) {
        const version = await this.version(def.id, this.settings.probeTimeoutMs);
        const timeout = this.settings.probeTimeoutMs;
        void signal;
        const databasePath = def.id === 'disklens'
            ? this.settings.disklensDb
            : def.id === 'rci' ? this.settings.rciDb : def.id === 'sbi' ? this.settings.sbiDb : def.id === 'sae' ? this.settings.saeDb : this.settings.sceDb;
        const databasePresent = existsSync(databasePath);
        let executorAvailable = null;
        let executorElevated = null;
        const reasons = [];
        if (!version.available)
            reasons.push(`${def.id}_cli_unavailable: ${version.detail}`);
        if (def.id === 'sce' && version.available) {
            const cli = await this.runSce(['capabilities'], { timeoutMs: timeout });
            if (cli.ok && cli.data) {
                const runtime = cli.data.runtime;
                const executor = runtime?.executor;
                executorAvailable = executor?.available === true;
                const principal = executor?.executor;
                executorElevated = typeof principal?.is_admin === 'boolean' ? principal.is_admin : null;
                if (!executorAvailable)
                    reasons.push('sce_executor_unavailable');
                else if (!executorElevated)
                    reasons.push('sce_executor_not_elevated: elevated controls require an explicitly started high-integrity executor');
            }
            else if (cli.error) {
                reasons.push(`sce_capabilities_probe_failed: ${cli.error.code}`);
            }
        }
        if (!databasePresent)
            reasons.push(`required_database_not_found: ${databasePath}`);
        const status = !version.available ? 'unavailable' : (databasePresent ? 'available' : 'degraded');
        return {
            id: def.id, title: def.title, purpose: def.purpose, versionDeclared: def.versionDeclared,
            cliVersion: version.version, cliAvailable: version.available, databasePath, databasePresent,
            executorAvailable, executorElevated, status, reasons,
            inherentLimitations: def.inherentLimitations, probedAt: new Date().toISOString(),
        };
    }
    availabilityFor(spec, runtime) {
        const base = { probePath: spec.availabilityRequirement };
        const requirement = spec.availabilityRequirement;
        if (!runtime.cliAvailable) {
            return { ...base, status: 'unavailable', reason: `${spec.provider}_cli_unavailable` };
        }
        if (requirement === 'executor') {
            if (runtime.executorAvailable === false)
                return { ...base, status: 'unavailable', reason: 'sce_executor_unavailable' };
            if (runtime.executorAvailable === null && spec.provider === 'sce') {
                return { ...base, status: 'unavailable', reason: 'sce_executor_state_unknown' };
            }
            if (spec.privilege === 'elevated_executor' && runtime.executorElevated !== true) {
                return { ...base, status: 'unavailable', reason: 'elevated_executor_not_ready' };
            }
        }
        if (spec.requiresExistingDatabase && !runtime.databasePresent) {
            return { ...base, status: 'unavailable', reason: 'required_database_not_found' };
        }
        return { ...base, status: 'available', reason: 'runtime_probe_satisfied_declared_requirement' };
    }
    capabilitiesView(runtimes) {
        const byId = new Map(runtimes.map((runtime) => [runtime.id, runtime]));
        return CAPABILITIES.map((spec) => {
            const runtime = byId.get(spec.provider);
            if (!runtime)
                throw new Error(`missing runtime probe for ${spec.provider}`);
            const { availabilityRequirement: _req, requiresExistingDatabase: _db, backendId, ...rest } = spec;
            const availability = this.availabilityFor(spec, runtime);
            return {
                ...rest,
                ...(backendId === undefined ? {} : { backendId }),
                availability: accessibilityForOwnerCli(spec, availability),
            };
        });
    }
    /** Full graph and live provider readiness; never creates a database. */
    async catalog(options = {}) {
        const runtimes = await this.probeAll(options.refresh === true, options.signal);
        let caps = this.capabilitiesView(runtimes);
        if (options.provider !== undefined)
            caps = caps.filter((cap) => cap.provider === options.provider);
        if (options.capability !== undefined)
            caps = caps.filter((cap) => cap.id === options.capability || cap.backendId === options.capability || cap.id.replace(/^sce\./, '') === options.capability);
        const ids = new Set(CAPABILITIES.map((cap) => cap.id));
        const edges = [];
        const unknown = new Set();
        for (const cap of CAPABILITIES) {
            for (const target of cap.semantics.verifiedBy)
                this.addEdge(edges, ids, unknown, cap.id, 'verified_by', target);
            for (const target of cap.semantics.recoveries)
                this.addEdge(edges, ids, unknown, cap.id, 'recoverable_by', target);
            for (const target of cap.semantics.alternatives)
                this.addEdge(edges, ids, unknown, cap.id, 'alternative_for', target);
            for (const target of cap.semantics.enables)
                this.addEdge(edges, ids, unknown, cap.id, 'enables', target);
            for (const target of cap.semantics.evidenceProduced)
                edges.push({ from: cap.id, relation: 'produces_evidence', to: target });
        }
        return {
            version: 'security.catalog.v1',
            generatedAt: new Date().toISOString(),
            providers: options.provider === undefined ? runtimes : runtimes.filter((runtime) => runtime.id === options.provider),
            capabilities: caps,
            graph: { nodes: [...ids].sort(), edges, unknownTargets: [...unknown].sort() },
            note: 'Availability is a live local probe. Capability metadata is not a grant: every control still requires SCE policy, owner approval and independent verification.',
        };
    }
    addEdge(edges, ids, unknown, from, relation, to) {
        edges.push({ from, relation, to });
        if (!ids.has(to))
            unknown.add(to);
    }
    /** Validate and run only read-only/analysis capabilities from the catalog. */
    async collect(rawCapability, rawParams, signal) {
        const resolved = resolveCapabilityId(rawCapability);
        const cap = resolved === null ? undefined : CAPABILITY_BY_ID.get(resolved);
        if (!cap)
            return this.error('NOT_FOUND', `unknown security capability: ${rawCapability}; call security_capabilities first`, 0);
        if (cap.access !== 'collect') {
            return this.error('PRECONDITION_FAILED', `${cap.id} is not a read/analysis capability exposed through security_collect (access=${cap.access})`, 0);
        }
        const params = (rawParams === undefined || rawParams === null ? {} : rawParams);
        if (typeof params !== 'object' || Array.isArray(params))
            return this.error('INVALID_ARGUMENT', 'params must be a JSON object', 0);
        const declared = new Set(cap.parameters.map((entry) => entry.name));
        for (const [name, value] of Object.entries(params)) {
            if (!declared.has(name))
                return this.error('INVALID_ARGUMENT', `unknown parameter for ${cap.id}: ${name}`, 0);
            if (value !== undefined && value !== null) {
                const def = cap.parameters.find((entry) => entry.name === name);
                if (!def)
                    continue;
                const valid = def.type === 'string' ? typeof value === 'string'
                    : def.type === 'number' ? typeof value === 'number' && Number.isFinite(value)
                        : def.type === 'boolean' ? typeof value === 'boolean'
                            : Array.isArray(value) && value.every((item) => typeof item === 'string');
                if (!valid)
                    return this.error('INVALID_ARGUMENT', `parameter ${name} for ${cap.id} must be ${def.type}`, 0);
            }
        }
        for (const def of cap.parameters) {
            if (def.required && (params[def.name] === undefined || params[def.name] === null)) {
                return this.error('INVALID_ARGUMENT', `missing required parameter: ${def.name}`, 0);
            }
        }
        const runtimes = await this.probeAll(false, signal);
        const runtime = runtimes.find((item) => item.id === cap.provider);
        if (!runtime)
            return this.error('INTERNAL', `missing provider runtime: ${cap.provider}`, 0);
        const availability = accessibilityForOwnerCli(cap, this.availabilityFor(cap, runtime));
        if (cap.access === 'collect' && availability.status === 'unavailable') {
            return {
                ok: false, elapsedMs: 0,
                error: {
                    code: 'CAPABILITY_UNAVAILABLE',
                    message: `${cap.id} is unavailable: ${availability.reason}. Inspect alternatives in security_capabilities; do not fabricate evidence.`,
                    details: { availability, alternatives: cap.semantics.alternatives },
                },
            };
        }
        try {
            const result = await this.dispatch(cap.id, params, signal);
            if (result.ok && cap.id === 'sae.file.analyze')
                this.invalidateProbe();
            return result;
        }
        catch (error) {
            if (error instanceof InputError)
                return this.error(error.code, error.message, 0);
            return this.error('INTERNAL', error instanceof Error ? error.message : String(error), 0);
        }
    }
    error(code, message, elapsedMs, details) {
        return { ok: false, elapsedMs, error: details === undefined ? { code, message } : { code, message, details } };
    }
    async dispatch(id, p, signal) {
        const s = this.settings;
        const rciPrefix = ['--db', s.rciDb];
        const sbiPrefix = ['--db', s.sbiDb];
        const saePrefix = ['--db', s.saeDb];
        switch (id) {
            case 'rci.capabilities': {
                const cap = optionalString(p, 'capability');
                return this.raw('rci', [...rciPrefix, 'capabilities', ...(cap === undefined ? [] : [cap])], { signal });
            }
            case 'rci.coverage': {
                const volumes = expectStringArray(p.volumes, 'volumes');
                return this.raw('rci', [...rciPrefix, 'coverage', ...volumes], { signal });
            }
            case 'rci.resources.list': {
                const type = optionalString(p, 'resource_type');
                return this.raw('rci', [...rciPrefix, 'list', ...(type === undefined ? [] : ['--type', type])], { signal });
            }
            case 'rci.resource.inspect': {
                const rid = requiredString(p, 'resource_id');
                if (!/^res_[0-9a-f]{32}$/.test(rid))
                    throw new InputError('resource_id must match res_<32 lowercase hex>');
                return this.raw('rci', [...rciPrefix, 'inspect', rid], { signal });
            }
            case 'rci.resource.history': {
                const rid = requiredString(p, 'resource_id');
                if (!/^res_[0-9a-f]{32}$/.test(rid))
                    throw new InputError('resource_id must match res_<32 lowercase hex>');
                return this.raw('rci', [...rciPrefix, 'history', rid], { signal });
            }
            case 'sbi.capabilities': {
                const cap = optionalString(p, 'capability_id');
                return this.raw('sbi', [...sbiPrefix, 'capabilities', ...(cap === undefined ? [] : [cap])], { signal });
            }
            case 'sbi.behaviors.list': {
                const args = [...sbiPrefix, 'behaviors'];
                for (const [key, flag] of [['action', '--action'], ['provider', '--provider'], ['since', '--since'], ['until', '--until']]) {
                    const value = optionalString(p, key);
                    if (value !== undefined)
                        args.push(flag, value);
                }
                const limit = clampLimit(p.limit, 100, 5000);
                args.push('--limit', String(limit));
                return this.raw('sbi', args, { signal });
            }
            case 'sbi.behavior.inspect': {
                const bid = requiredString(p, 'behavior_id');
                if (!/^evt_[0-9a-f]{32}$/.test(bid))
                    throw new InputError('behavior_id must match evt_<32 lowercase hex>');
                return this.raw('sbi', [...sbiPrefix, 'show', bid], { signal });
            }
            case 'sbi.behavior.chain': {
                const bid = requiredString(p, 'behavior_id');
                if (!/^evt_[0-9a-f]{32}$/.test(bid))
                    throw new InputError('behavior_id must match evt_<32 lowercase hex>');
                const max = clampLimit(p.max_behaviors, 100, 5000);
                return this.raw('sbi', [...sbiPrefix, 'chain', bid, '--max-behaviors', String(max)], { signal });
            }
            case 'sbi.runs.list': {
                const limit = clampLimit(p.limit, 20, 500);
                return this.raw('sbi', [...sbiPrefix, 'runs', '--limit', String(limit)], { signal });
            }
            case 'sbi.stats':
                return this.raw('sbi', [...sbiPrefix, 'stats'], { signal });
            case 'sae.capabilities':
                return this.raw('sae', [...saePrefix, 'capabilities'], { signal });
            case 'sae.findings.list': {
                const args = [...saePrefix, 'findings'];
                for (const [key, flag] of [['finding_type', '--type'], ['severity', '--severity'], ['verdict', '--verdict'], ['status', '--status']]) {
                    const value = optionalString(p, key);
                    if (value !== undefined)
                        args.push(flag, value);
                }
                args.push('--limit', String(clampLimit(p.limit, 100, 500)));
                return this.raw('sae', args, { signal });
            }
            case 'sae.finding.inspect': {
                const fid = requiredString(p, 'finding_id');
                if (!/^finding_[0-9a-f]+$/.test(fid))
                    throw new InputError('finding_id must match finding_<lowercase hex>');
                return this.raw('sae', [...saePrefix, 'finding', fid], { signal });
            }
            case 'sae.stats':
                return this.raw('sae', [...saePrefix, 'stats'], { signal });
            case 'sae.file.analyze': {
                const path = requiredString(p, 'path');
                if (!isAbsolute(path) || path.includes('\0'))
                    throw new InputError('path must be an absolute local path without NUL');
                const args = [...saePrefix, 'analyze-file', path, '--rci-db', s.rciDb];
                if (existsSync(s.rciCoverageReport))
                    args.push('--coverage-report', s.rciCoverageReport);
                if (existsSync(s.saeYaraX))
                    args.push('--yara-x', s.saeYaraX);
                if (existsSync(s.saeYaraRules))
                    args.push('--yara-rules', s.saeYaraRules);
                return this.raw('sae', args, { signal, timeoutMs: s.analysisTimeoutMs });
            }
            case 'sce.capabilities': {
                const cap = optionalString(p, 'capability');
                return this.runSce(['capabilities', ...(cap === undefined ? [] : [cap])], { signal });
            }
            case 'sce.policy':
                return this.runSce(['policy'], { signal });
            case 'sce.action.inspect': {
                const aid = requiredString(p, 'action_id');
                if (!/^act_[0-9a-f]{32}$/.test(aid))
                    throw new InputError('action_id must match act_<32 lowercase hex>');
                return this.runSce(['show', aid], { signal });
            }
            case 'sce.actions.list': {
                const args = ['actions'];
                const state = optionalString(p, 'state');
                const cap = optionalString(p, 'capability');
                if (state !== undefined)
                    args.push('--state', state);
                if (cap !== undefined)
                    args.push('--capability', cap);
                args.push('--limit', String(clampLimit(p.limit, 50, 500)));
                return this.runSce(args, { signal });
            }
            case 'sce.stats':
                return this.runSce(['stats'], { signal });
            case 'sce.audit.list': {
                const args = ['audit'];
                const aid = optionalString(p, 'action_id');
                if (aid !== undefined)
                    args.push('--action', aid);
                args.push('--limit', String(clampLimit(p.limit, 100, 500)));
                return this.runSce(args, { signal });
            }
            case 'sce.audit.verify':
                return this.runSce(['audit-verify'], { signal });
            case 'sce.defender.status':
                return this.runSce(['defender-status'], { signal, timeoutMs: 40000 });
            case 'sce.defender.result': {
                const since = optionalString(p, 'since');
                return this.runSce(['defender-result', ...(since === undefined ? [] : ['--since', since])], { signal, timeoutMs: 40000 });
            }
            case 'sce.process.inspect': {
                const pid = requiredInteger(p, 'pid', 1, 2147483647);
                return this.runSce(['inspect-process', String(pid)], { signal });
            }
            case 'sce.network.rule.inspect': {
                const aid = requiredString(p, 'action_id');
                if (!/^act_[0-9a-f]{32}$/.test(aid))
                    throw new InputError('action_id must match act_<32 lowercase hex>');
                return this.runSce(['network-rule', aid], { signal });
            }
            case 'disklens.engines':
                return this.runDiskLens(['engines'], signal);
            case 'disklens.snapshots.list': {
                const args = ['snapshots'];
                const volume = optionalString(p, 'volume');
                if (volume !== undefined)
                    args.push('--volume', volume);
                return this.runDiskLens(args, signal);
            }
            case 'disklens.snapshot.tree': {
                const sid = requiredInteger(p, 'snapshot_id', 1, 2147483647);
                const args = ['tree', String(sid)];
                const rel = optionalString(p, 'rel');
                if (rel !== undefined)
                    args.push('--rel', rel);
                const depth = optionalInteger(p, 'depth', 1, 20);
                if (depth !== undefined)
                    args.push('--depth', String(depth));
                return this.runDiskLens(args, signal);
            }
            case 'disklens.snapshot.top': {
                const sid = requiredInteger(p, 'snapshot_id', 1, 2147483647);
                const args = ['top', String(sid), '--limit', String(clampLimit(p.limit, 50, 500))];
                const minBytes = optionalInteger(p, 'min_bytes', 0, Number.MAX_SAFE_INTEGER);
                if (minBytes !== undefined)
                    args.push('--min-bytes', String(minBytes));
                return this.runDiskLens(args, signal);
            }
            case 'disklens.snapshot.software': {
                const sid = requiredInteger(p, 'snapshot_id', 1, 2147483647);
                return this.runDiskLens(['software', String(sid)], signal);
            }
            case 'disklens.operations.list':
                return this.runDiskLens(['ops', 'list'], signal);
            default:
                return this.error('NOT_FOUND', `capability has no read-only adapter: ${id}`, 0);
        }
    }
    async runDiskLens(args, signal) {
        const s = this.settings;
        const exe = existsSync(s.disklensExe);
        const python = existsSync(s.disklensPython) ? s.disklensPython : s.pythonBin;
        const prefix = exe ? [] : ['-m', 'disklens'];
        const dbArgs = args[0] === 'engines' ? [] : ['--db', s.disklensDb];
        const base = exe ? [s.disklensExe] : [python, ...prefix];
        const fullArgs = [...base, ...dbArgs, ...args, '--json'];
        const out = await runProcess(exe ? s.disklensExe : python, fullArgs.slice(1), {
            cwd: exe ? s.stackRoot : join(s.stackRoot, 'disklens'), env: process.env,
            timeoutMs: s.commandTimeoutMs, maxBytes: s.maxOutputBytes, signal,
        });
        if (out.timedOut)
            return { ok: false, elapsedMs: out.elapsedMs, error: { code: 'COMMAND_TIMEOUT', message: 'DiskLens exceeded its deadline' } };
        if (out.aborted)
            return { ok: false, elapsedMs: out.elapsedMs, error: { code: 'CANCELLED', message: 'command cancelled' } };
        if (out.truncated)
            return { ok: false, elapsedMs: out.elapsedMs, error: { code: 'OUTPUT_TRUNCATED', message: 'DiskLens output exceeded the configured byte bound' } };
        if (out.exitCode !== 0) {
            const parsed = out.stdout.trim() === '' ? null : parseJsonObject(out.stdout);
            return {
                ok: false, elapsedMs: out.elapsedMs,
                error: {
                    code: parsed?.error?.code ?? 'CLI_EXIT_NONZERO',
                    message: parsed?.error?.message ?? clip(out.stderr.trim() || out.stdout.trim() || `DiskLens exited ${String(out.exitCode)}`),
                    exitCode: out.exitCode,
                    ...(parsed?.error?.details === undefined ? {} : { details: parsed.error.details }),
                },
            };
        }
        try {
            const parsed = JSON.parse(out.stdout);
            if (parsed === null || typeof parsed !== 'object')
                throw new Error('not an object');
            return { ok: true, elapsedMs: out.elapsedMs, data: parsed };
        }
        catch {
            return { ok: false, elapsedMs: out.elapsedMs, error: { code: 'CLI_PROTOCOL_ERROR', message: `DiskLens returned invalid JSON: ${clip(out.stderr.trim() || out.stdout.trim())}`, exitCode: out.exitCode } };
        }
    }
}
function accessibilityForOwnerCli(spec, availability) {
    if (spec.access === 'owner-cli') {
        if (availability.status === 'unavailable') {
            return { ...availability, reason: `${availability.reason}; owner_cli_only_not_exposed_to_model` };
        }
        if (spec.availabilityRequirement === 'runtime') {
            return { ...availability, status: 'degraded', reason: 'owner_cli_only_runtime_not_probed_by_plugin' };
        }
        return {
            ...availability,
            reason: 'owner_cli_only_not_exposed_to_model; runtime paths are probed by the owning command',
        };
    }
    return availability;
}
/** Export pure helper for tests and for other modules that need a CLI view. */
export function availabilityReason(code) {
    switch (code) {
        case 'CAPABILITY_UNAVAILABLE': return 'capability unavailable; inspect alternatives and do not fabricate evidence';
        case 'AUTHORIZATION_REQUIRED': return 'owner approval or explicit side-effect acknowledgement is missing';
        case 'PLAN_CONTRACT_MISMATCH': return 'SCE contract no longer matches the approved plan';
        default: return code;
    }
}
