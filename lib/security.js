/** Domain layer: investigation state, evidence tracing, response planning and verification. */
import { canonicalJson, sha256Hex } from "./canonical.js";
import { CAPABILITIES, CAPABILITY_BY_ID, resolveCapabilityId } from "./catalog.js";
const EVALUATION_METRICS = [
    'detection_latency', 'response_effectiveness', 'collateral_impact',
    'recovery_effectiveness', 'evidence_traceability', 'normal_workload_impact',
];
const TERMINATION_CONDITIONS = [
    'threat_resolved', 'authorization_expired', 'excessive_side_effects', 'finding_superseded', 'target_changed',
];
const RECORD_TYPES = ['observation', 'hypothesis', 'evidence', 'finding', 'gap', 'decision', 'note'];
function ok(data) {
    return { ok: true, data };
}
function fail(code, message, details) {
    return details === undefined ? { ok: false, error: { code, message } } : { ok: false, error: { code, message, details } };
}
function asRecord(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value : null;
}
function stringOf(value) {
    return typeof value === 'string' ? value : undefined;
}
function validId(value, pattern) {
    return typeof value === 'string' && pattern.test(value);
}
function requireString(value, name, min, max) {
    if (typeof value !== 'string')
        return null;
    const trimmed = value.trim();
    return trimmed.length >= min && trimmed.length <= max ? trimmed : null;
}
function stringList(value, allowed) {
    if (value === undefined || value === null)
        return [];
    if (!Array.isArray(value) || value.some((entry) => typeof entry !== 'string'))
        return null;
    const out = [...new Set(value)];
    if (allowed && out.some((entry) => !allowed.includes(entry)))
        return null;
    return out;
}
function contractSha(data) {
    const action = asRecord(data.action);
    const top = stringOf(data.contract_sha256) ?? stringOf(action?.contract_sha256);
    if (top)
        return top;
    const contract = asRecord(action?.contract) ?? asRecord(data.contract);
    return contract ? sha256Hex(canonicalJson(contract)) : null;
}
function actionRecord(result) {
    return result.ok && result.data ? asRecord(result.data.action) : null;
}
function evidenceByRole(action, role) {
    const list = action.evidence;
    if (!Array.isArray(list))
        return null;
    for (let index = list.length - 1; index >= 0; index -= 1) {
        const item = asRecord(list[index]);
        if (item?.role === role)
            return item;
    }
    return null;
}
function cliFailure(result, prefix = 'SCE_CLI_ERROR') {
    return fail(result.error?.code ?? prefix, result.error?.message ?? 'local infrastructure call failed', {
        exit_code: result.error?.exitCode ?? null,
        ...(result.error?.details === undefined ? {} : { upstream: result.error.details }),
    });
}
/**
 * Application service shared by the registered DSH tools. It never turns a CLI
 * return into authorization: SCE remains the sole approval and control path.
 */
export class SecurityDomain {
    backend;
    store;
    now;
    constructor(backend, store, now = () => new Date().toISOString()) {
        this.backend = backend;
        this.store = store;
        this.now = now;
    }
    async capabilities(args, signal) {
        const provider = args.provider;
        if (provider !== undefined && !['rci', 'sbi', 'sae', 'sce', 'disklens'].includes(provider)) {
            return fail('INVALID_ARGUMENT', 'provider must be one of rci, sbi, sae, sce, disklens');
        }
        if (args.capability !== undefined) {
            const resolved = resolveCapabilityId(args.capability);
            if (resolved === null)
                return fail('NOT_FOUND', `unknown capability: ${args.capability}`);
        }
        try {
            const catalog = await this.backend.catalog({ refresh: args.refresh === true, provider, capability: args.capability, signal });
            return ok({
                ...catalog,
                exposed_tool_groups: {
                    collect: CAPABILITIES.filter((spec) => spec.access === 'collect').map((spec) => spec.id),
                    response_planning: CAPABILITIES.filter((spec) => spec.access === 'control').map((spec) => spec.id),
                    owner_cli_only: CAPABILITIES.filter((spec) => spec.access === 'owner-cli').map((spec) => spec.id),
                    recovery_only: CAPABILITIES.filter((spec) => spec.access === 'recovery').map((spec) => spec.id),
                },
            });
        }
        catch (error) {
            return fail('PROBE_FAILED', error instanceof Error ? error.message : String(error));
        }
    }
    async collect(capability, params, signal) {
        const result = await this.backend.collect(capability, params, signal);
        if (!result.ok)
            return fail(result.error?.code ?? 'COLLECT_FAILED', result.error?.message ?? 'collection failed', result.error?.details);
        const resolved = resolveCapabilityId(capability);
        const spec = resolved === null ? null : CAPABILITY_BY_ID.get(resolved);
        return ok({
            capability: resolved,
            provider: spec?.provider ?? 'unknown',
            access: spec?.access ?? 'unknown',
            side_effects: spec?.sideEffects ?? [],
            observed_at: this.now(),
            elapsed_ms: result.elapsedMs,
            result: result.data,
            evidence_note: 'Upstream structured output is returned as evidence material. Gaps, coverage and verdict semantics remain in the result; the plugin does not upgrade them.',
        });
    }
    async traceFinding(args, signal) {
        const fid = args.finding_id;
        if (!validId(fid, /^finding_[0-9a-f]+$/))
            return fail('INVALID_ARGUMENT', 'finding_id must match finding_<lowercase hex>');
        const maxRelated = Math.max(0, Math.min(50, typeof args.max_related === 'number' && Number.isInteger(args.max_related) ? args.max_related : 20));
        const fetched = await this.backend.collect('sae.finding.inspect', { finding_id: fid }, signal);
        if (!fetched.ok)
            return cliFailure(fetched, 'SAE_FINDING_UNAVAILABLE');
        const root = asRecord(fetched.data);
        const finding = asRecord(root?.finding);
        if (!finding)
            return fail('INVALID_UPSTREAM_OUTPUT', 'SAE finding response did not include a finding object');
        const rawEvidence = Array.isArray(finding.evidence) ? finding.evidence : [];
        const evidence = rawEvidence.map((item) => {
            const row = asRecord(item) ?? {};
            return {
                evidence_id: stringOf(row.evidence_id) ?? stringOf(row.id) ?? null,
                kind: stringOf(row.kind) ?? null, source: stringOf(row.source) ?? null,
                observed_at: stringOf(row.observed_at) ?? null, recorded_at: stringOf(row.recorded_at) ?? null,
                payload_sha256: stringOf(row.payload_sha256) ?? null, payload: row.payload ?? null,
            };
        });
        const nodes = [{
                node_id: `finding:${fid}`, kind: 'finding', provider: 'sae',
                label: stringOf(finding.title) ?? fid,
                facts: {
                    type: finding.type, verdict: finding.verdict, severity: finding.severity, confidence: finding.confidence,
                    coverage: finding.coverage, status: finding.status, subject: finding.subject,
                    rule: finding.rule, assessment: finding.assessment,
                },
            }];
        const edges = [];
        const gaps = [];
        const seenEvidence = new Set();
        for (const item of evidence) {
            if (item.evidence_id !== null) {
                if (seenEvidence.has(item.evidence_id))
                    continue;
                seenEvidence.add(item.evidence_id);
                const nodeId = `evidence:${item.evidence_id}`;
                nodes.push({ node_id: nodeId, kind: 'evidence', provider: item.source?.split('.')[0] || 'upstream', label: item.kind ?? item.evidence_id, facts: item });
                edges.push({ from: `finding:${fid}`, relation: 'supported_by_evidence', to: nodeId });
            }
        }
        if (evidence.length === 0)
            gaps.push({ code: 'NO_LINKED_EVIDENCE', detail: 'Finding detail contains no evidence entries; do not present the finding as independently corroborated.' });
        const serialized = JSON.stringify(finding);
        const behaviorIds = [...new Set([...serialized.matchAll(/\bevt_[0-9a-f]{32}\b/g)].map((match) => match[0]))];
        const resourceIds = [...new Set([...serialized.matchAll(/\bres_[0-9a-f]{32}\b/g)].map((match) => match[0]))];
        const evidenceText = JSON.stringify(evidence);
        const relatedLimit = Math.max(1, maxRelated || 1);
        for (const bid of behaviorIds.slice(0, maxRelated)) {
            const shown = await this.backend.collect('sbi.behavior.inspect', { behavior_id: bid }, signal);
            const nodeId = `behavior:${bid}`;
            if (!shown.ok) {
                nodes.push({ node_id: nodeId, kind: 'behavior', provider: 'sbi', facts: null, unresolved: { code: shown.error?.code, message: shown.error?.message } });
                gaps.push({ code: 'UPSTREAM_BEHAVIOR_UNRESOLVED', detail: `${bid}: ${shown.error?.code ?? 'unavailable'}` });
            }
            else {
                const payload = asRecord(shown.data) ?? {};
                const behavior = asRecord(payload.behavior) ?? {};
                const nativeEvidence = asRecord(payload.evidence) ?? {};
                nodes.push({ node_id: nodeId, kind: 'behavior', provider: 'sbi', facts: { behavior, native_evidence: nativeEvidence } });
                if (behavior.coverage === 'partial')
                    gaps.push({ code: 'SBI_COVERAGE_PARTIAL', detail: `${bid}: SBI coverage is partial; an absent later event is not proof of non-occurrence.` });
            }
            const owner = evidence.find((item) => item.evidence_id !== null && evidenceText.includes(`"${bid}"`) && JSON.stringify(item.payload ?? '').includes(bid))?.evidence_id;
            for (const eid of owner ? [owner] : evidence.map((item) => item.evidence_id).filter((id) => id !== null)) {
                if (owner ? eid === owner : evidence.length <= 4)
                    edges.push({ from: `evidence:${eid}`, relation: 'payload_references_behavior', to: nodeId });
            }
        }
        for (const rid of resourceIds.slice(0, maxRelated)) {
            const inspected = await this.backend.collect('rci.resource.inspect', { resource_id: rid }, signal);
            const nodeId = `resource:${rid}`;
            if (!inspected.ok) {
                nodes.push({ node_id: nodeId, kind: 'resource', provider: 'rci', facts: null, unresolved: { code: inspected.error?.code, message: inspected.error?.message } });
                gaps.push({ code: 'UPSTREAM_RESOURCE_UNRESOLVED', detail: `${rid}: ${inspected.error?.code ?? 'unavailable'}` });
            }
            else {
                const result = asRecord(inspected.data) ?? {};
                nodes.push({ node_id: nodeId, kind: 'resource', provider: 'rci', facts: { resource: result.resource, identity: result.identity, state: result.state, claims: result.current_claims, active_aliases: result.active_aliases_history } });
            }
            const owner = evidence.find((item) => JSON.stringify(item.payload ?? '').includes(rid))?.evidence_id;
            if (owner)
                edges.push({ from: `evidence:${owner}`, relation: 'payload_references_resource', to: nodeId });
            else
                edges.push({ from: `finding:${fid}`, relation: 'references_resource', to: nodeId });
        }
        if (behaviorIds.length === 0 && resourceIds.length === 0) {
            gaps.push({ code: 'NO_NATIVE_BEHAVIOR_OR_RESOURCE_LINK', detail: 'The finding/evidence does not embed an SBI behavior id or RCI resource id. Evidence payloads above are the end of the explicit chain; a matching path alone is not used as identity.' });
        }
        if (behaviorIds.length > relatedLimit || resourceIds.length > relatedLimit) {
            gaps.push({ code: 'RELATED_NODE_LIMIT', detail: `Only ${relatedLimit} related behavior/resource nodes per type were expanded; inspect upstream ids individually for the rest.` });
        }
        return ok({
            finding_id: fid,
            finding: {
                id: finding.id, type: finding.type, title: finding.title, subject: finding.subject,
                verdict: finding.verdict, severity: finding.severity, confidence: finding.confidence,
                coverage: finding.coverage, status: finding.status, occurrence_count: finding.occurrence_count,
                first_seen_at: finding.first_seen_at, last_seen_at: finding.last_seen_at,
            },
            evidence: evidence.map(({ payload: _payload, ...summary }) => summary),
            nodes, edges, gaps,
            coverage_note: 'Trace follows only explicit ids present in stored upstream records. Missing links are reported as gaps, not inferred from timestamps or matching paths.',
            causal_claim: false,
        });
    }
    openCase(args) {
        const title = requireString(args.title, 'title', 1, 200);
        const objective = requireString(args.objective, 'objective', 1, 1000);
        if (title === null || objective === null)
            return fail('INVALID_ARGUMENT', 'title (1..200 chars) and objective (1..1000 chars) are required');
        const created = this.store.openCase({ title, objective }, this.now());
        return ok({ case: created });
    }
    recordCase(args) {
        if (!validId(args.case_id, /^case_[0-9a-f]{16}$/))
            return fail('INVALID_ARGUMENT', 'case_id must match case_<16 lowercase hex>');
        if (typeof args.record_type !== 'string' || !RECORD_TYPES.includes(args.record_type)) {
            return fail('INVALID_ARGUMENT', `record_type must be one of ${RECORD_TYPES.join(', ')}`);
        }
        const summary = requireString(args.summary, 'summary', 1, 4000);
        if (summary === null)
            return fail('INVALID_ARGUMENT', 'summary must contain 1..4000 characters');
        let providerRef;
        if (args.provider_ref !== undefined && args.provider_ref !== null) {
            if (typeof args.provider_ref !== 'string' || args.provider_ref.trim().length === 0 || args.provider_ref.length > 400 || /[\u0000-\u001f]/.test(args.provider_ref)) {
                return fail('INVALID_ARGUMENT', 'provider_ref must be a single-line string up to 400 characters');
            }
            providerRef = args.provider_ref.trim();
        }
        const related = args.related === undefined ? [] : stringList(args.related);
        if (related === null || related.length > 50 || related.some((entry) => entry.length > 120 || /[\u0000-\u001f]/.test(entry))) {
            return fail('INVALID_ARGUMENT', 'related must be an array of up to 50 short single-line locators');
        }
        if (args.data !== undefined) {
            let bytes = 0;
            try {
                bytes = Buffer.byteLength(canonicalJson(args.data), 'utf8');
            }
            catch {
                return fail('INVALID_ARGUMENT', 'data must be JSON-serializable');
            }
            if (bytes > 32768)
                return fail('INVALID_ARGUMENT', 'data exceeds the 32768-byte case record bound; store a summary and provider_ref instead of bulk payloads');
        }
        try {
            const record = this.store.record(args.case_id, {
                record_type: args.record_type, summary, ...(providerRef === undefined ? {} : { provider_ref: providerRef }),
                related, ...(args.data === undefined ? {} : { data: args.data }),
            }, this.now());
            return ok({ record });
        }
        catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            if (message.startsWith('case_not_found'))
                return fail('NOT_FOUND', `case not found: ${args.case_id}`);
            if (message.startsWith('case_closed'))
                return fail('INVALID_STATE', `case is closed: ${args.case_id}`);
            return fail('STORE_ERROR', `could not record case evidence: ${message}`);
        }
    }
    viewCase(args) {
        if (args.case_id === undefined || args.case_id === null || args.case_id === '') {
            const limit = typeof args.record_limit === 'number' && Number.isInteger(args.record_limit) ? Math.max(1, Math.min(100, args.record_limit)) : 20;
            return ok({ cases: this.store.listCases(limit) });
        }
        if (!validId(args.case_id, /^case_[0-9a-f]{16}$/))
            return fail('INVALID_ARGUMENT', 'case_id must match case_<16 lowercase hex>');
        const recordLimit = typeof args.record_limit === 'number' && Number.isInteger(args.record_limit) ? Math.max(1, Math.min(500, args.record_limit)) : 100;
        const eventLimit = typeof args.event_limit === 'number' && Number.isInteger(args.event_limit) ? Math.max(1, Math.min(500, args.event_limit)) : 100;
        const view = this.store.viewCase(args.case_id, { recordLimit, eventLimit });
        if (!view)
            return fail('NOT_FOUND', `case not found: ${args.case_id}`);
        return ok(view);
    }
    async proposeResponse(args, signal) {
        if (!validId(args.case_id, /^case_[0-9a-f]{16}$/))
            return fail('INVALID_ARGUMENT', 'case_id must match case_<16 lowercase hex>');
        if (typeof args.capability !== 'string')
            return fail('INVALID_ARGUMENT', 'capability is required');
        const resolved = resolveCapabilityId(args.capability);
        const spec = resolved === null ? undefined : CAPABILITY_BY_ID.get(resolved);
        if (!spec || spec.access !== 'control' || !spec.backendId) {
            return fail('INVALID_ARGUMENT', 'capability must be one of the three registered SCE control capabilities: sce.network.block_application, sce.process.terminate, sce.defender.scan (backend ids accepted)');
        }
        if (!validId(args.target, /^res_[0-9a-f]{32}$/))
            return fail('INVALID_ARGUMENT', 'target must be an RCI resource id (res_<32 lowercase hex>), never a raw path, PID, or command');
        if (!validId(args.finding_ref, /^finding_[0-9a-f]+$/))
            return fail('INVALID_ARGUMENT', 'finding_ref must be an existing SAE finding id');
        const objective = requireString(args.objective, 'objective', 4, 500);
        const reason = requireString(args.reason, 'reason', 4, 1000);
        if (objective === null || reason === null)
            return fail('INVALID_ARGUMENT', 'objective (4..500 chars) and reason (4..1000 chars) are required');
        let duration = null;
        if (spec.durationRequired) {
            if (typeof args.duration_seconds !== 'number' || !Number.isInteger(args.duration_seconds)) {
                return fail('INVALID_ARGUMENT', `${spec.id} requires an integer duration_seconds in [30,86400]`);
            }
            const [min, max] = spec.durationRangeSeconds ?? [30, 86400];
            if (args.duration_seconds < min || args.duration_seconds > max)
                return fail('INVALID_ARGUMENT', `duration_seconds for ${spec.id} must be within [${min},${max}]`);
            duration = args.duration_seconds;
        }
        else if (args.duration_seconds !== undefined && args.duration_seconds !== null) {
            return fail('INVALID_ARGUMENT', `${spec.id} is not a timed control; duration_seconds must be omitted or null`);
        }
        const evaluation = args.evaluation === undefined ? [...EVALUATION_METRICS] : stringList(args.evaluation, EVALUATION_METRICS);
        const termination = args.termination === undefined ? [...TERMINATION_CONDITIONS] : stringList(args.termination, TERMINATION_CONDITIONS);
        if (evaluation === null || evaluation.length === 0)
            return fail('INVALID_ARGUMENT', `evaluation must be a non-empty subset of ${EVALUATION_METRICS.join(', ')}`);
        if (termination === null || termination.length === 0)
            return fail('INVALID_ARGUMENT', `termination must be a non-empty subset of ${TERMINATION_CONDITIONS.join(', ')}`);
        const caseView = this.store.viewCase(args.case_id, { recordLimit: 1, eventLimit: 1 });
        if (!caseView)
            return fail('NOT_FOUND', `case not found: ${args.case_id}`);
        if (caseView.case.status !== 'open')
            return fail('INVALID_STATE', `case is closed: ${args.case_id}`);
        // Read the finding and its linked evidence from SAE; callers never supply evidence ids directly.
        const sae = await this.backend.collect('sae.finding.inspect', { finding_id: args.finding_ref }, signal);
        if (!sae.ok)
            return cliFailure(sae, 'SAE_FINDING_UNAVAILABLE');
        const finding = asRecord(asRecord(sae.data)?.finding);
        if (!finding)
            return fail('INVALID_UPSTREAM_OUTPUT', 'SAE finding detail missing finding object');
        if (finding.verdict !== 'suspicious' && finding.verdict !== 'malicious') {
            return fail('PRECONDITION_FAILED', `SCE requires verdict suspicious or malicious; finding verdict is ${String(finding.verdict)}`);
        }
        if (finding.status !== 'open' && finding.status !== 'acknowledged') {
            return fail('PRECONDITION_FAILED', `SCE requires finding status open or acknowledged; actual status is ${String(finding.status)}`);
        }
        const evidenceList = Array.isArray(finding.evidence) ? finding.evidence : [];
        const evidenceRefs = [...new Set(evidenceList.map((item) => stringOf(asRecord(item)?.evidence_id) ?? stringOf(asRecord(item)?.id)).filter((id) => typeof id === 'string' && id.length > 0))];
        if (evidenceRefs.length === 0)
            return fail('PRECONDITION_FAILED', 'finding has no linked evidence; SCE will not authorize a control without evidence');
        const model = {
            schema_version: 'dsh-security.response-plan.v1',
            objective,
            case_id: args.case_id,
            response: {
                capability: spec.id,
                backend_capability: spec.backendId,
                target: args.target,
                finding_ref: args.finding_ref,
                evidence_refs: evidenceRefs,
                reason,
                constraints: { scope: 'target_only', duration_seconds: duration, approval: 'required' },
            },
            assessment: {
                finding: {
                    finding_id: args.finding_ref, type: finding.type ?? null, verdict: finding.verdict, severity: finding.severity ?? null,
                    confidence: finding.confidence ?? null, coverage: finding.coverage ?? null, status: finding.status,
                    subject: finding.subject ?? null,
                },
                preconditions: spec.semantics.prerequisites,
                side_effects: spec.sideEffects,
                reversibility: spec.reversibility,
                privilege: spec.privilege,
                verification: {
                    required_by_contract: spec.verification,
                    independent_of_plugin_claim: true,
                    evaluated_by: 'SCE independent verifier on a fresh read observation; read back through security_response_verify',
                    command_success_is_not_goal_achievement: true,
                },
                recovery: { mode: spec.reversibility, capability: spec.semantics.recoveries[0] ?? null, note: spec.recoveryNote },
                termination,
                evaluation,
                limits: spec.limitations,
            },
        };
        const planSha256 = sha256Hex(canonicalJson(model));
        let plan;
        try {
            plan = this.store.createPlan({
                caseId: args.case_id, capability: spec.id, target: args.target, findingRef: args.finding_ref,
                objective, plan: model, planSha256,
            }, this.now());
        }
        catch (error) {
            return fail('STORE_ERROR', error instanceof Error ? error.message : String(error));
        }
        const request = {
            capability: spec.backendId, target: args.target,
            justification: { finding_ref: args.finding_ref, evidence_refs: evidenceRefs, reason },
            constraints: { scope: 'target_only', duration_seconds: duration, approval: 'required' },
        };
        // Round-trip through our JSON canonicalizer to ensure only plain data reaches SCE stdin.
        const submitted = await this.backend.runSce(['request', '--file', '-'], { input: canonicalJson(request), signal });
        if (!submitted.ok) {
            const updated = this.store.updatePlan(plan.plan_id, { status: 'submission_uncertain', statusReason: `${submitted.error?.code ?? 'SCE_CLI_ERROR'}: ${submitted.error?.message ?? ''}` }, this.now(), 'plan_submission_uncertain', { error_code: submitted.error?.code ?? null });
            return fail('SCE_SUBMISSION_UNCERTAIN', 'SCE request did not return a structured action; inspect SCE actions before retrying and do not assume the control was authorized or applied', { plan: updated });
        }
        const action = actionRecord(submitted);
        if (!action) {
            const updated = this.store.updatePlan(plan.plan_id, { status: 'submission_uncertain', statusReason: 'SCE response missing action object' }, this.now(), 'plan_submission_uncertain', {});
            return fail('SCE_SUBMISSION_UNCERTAIN', 'SCE request returned ok without an action object; inspect SCE before retrying', { plan: updated });
        }
        const aid = stringOf(action.action_id);
        const state = stringOf(action.state);
        const sha = contractSha(submitted.data ?? {});
        const reasonText = stringOf(action.state_reason) ?? null;
        if (state === 'rejected') {
            const updated = this.store.updatePlan(plan.plan_id, {
                status: 'rejected_by_sce', statusReason: reasonText, sceActionId: aid ?? null, contractSha256: sha ?? null, sceState: 'rejected',
            }, this.now(), 'plan_rejected_by_sce', { sce_action_id: aid ?? null, reason: reasonText });
            return fail('SCE_POLICY_REJECTED', reasonText ?? 'SCE rejected the control request', { plan: updated });
        }
        if (state !== 'proposed' || !aid || !sha) {
            const updated = this.store.updatePlan(plan.plan_id, {
                status: 'submission_uncertain', statusReason: `unexpected SCE state=${String(state)} sha_present=${String(Boolean(sha))}`, sceActionId: aid ?? null, contractSha256: sha ?? null, sceState: state ?? 'unknown',
            }, this.now(), 'plan_submission_uncertain', { sce_action_id: aid ?? null, state: state ?? null });
            return fail('SCE_SUBMISSION_UNCERTAIN', `SCE returned unexpected state ${String(state)}; inspect the ledger before any further action`, { plan: updated });
        }
        const acknowledged = spec.reversibility === 'irreversible' || spec.reversibility === 'external';
        const updated = this.store.updatePlan(plan.plan_id, {
            status: 'proposed', statusReason: 'Waiting for a separate owner approval in SCE; plugin does not expose an approval tool.',
            sceActionId: aid, contractSha256: sha, sceState: 'proposed',
        }, this.now(), 'plan_submitted', { sce_action_id: aid, contract_sha256: sha });
        return ok({
            plan: updated, contract_sha256: sha, sce_action_id: aid, sce_state: 'proposed',
            approval_required: true,
            approval_owner_action: {
                actor: 'resource owner, outside the DSH model tool surface',
                command_hint: `python -m sce --db <sce-db> approve ${aid} --reason "<reviewed rationale>"${acknowledged ? ' --acknowledge-side-effects' : ''}`,
                note: acknowledged
                    ? 'Irreversible/external side effects must be explicitly acknowledged by the owner. The plugin cannot approve or execute on the owner\'s behalf.'
                    : 'Owner must inspect the contract and explicitly approve in SCE. The plugin cannot approve or execute on the owner\'s behalf.',
            },
            next_action: 'After independent owner approval, call security_response_execute with this plan_id. A proposed plan is not authorization.',
            side_effects: spec.sideEffects, reversibility: spec.reversibility, privilege: spec.privilege,
            request_dispatched_to_sce: true, control_not_yet_applied: true,
        });
    }
    async executeResponse(args, signal) {
        if (!validId(args.plan_id, /^plan_[0-9a-f]{16}$/))
            return fail('INVALID_ARGUMENT', 'plan_id must match plan_<16 lowercase hex>');
        const plan = this.store.getPlan(args.plan_id);
        if (!plan)
            return fail('NOT_FOUND', `plan not found: ${args.plan_id}`);
        if (!plan.sce_action_id)
            return fail('INVALID_STATE', 'plan has no SCE action id; it was rejected or submission was uncertain and cannot be executed by this plugin');
        if (!['proposed', 'authorized'].includes(plan.status)) {
            return fail('INVALID_STATE', `plan status is ${plan.status}; execute is only valid while awaiting/read in SCE. Do not retry unknown outcomes; inspect SCE instead.`, { plan });
        }
        const pre = await this.backend.runSce(['show', plan.sce_action_id], { signal });
        if (!pre.ok)
            return cliFailure(pre, 'SCE_ACTION_UNAVAILABLE');
        const before = actionRecord(pre);
        if (!before)
            return fail('INVALID_UPSTREAM_OUTPUT', 'SCE show response missing action');
        const beforeState = stringOf(before.state) ?? 'unknown';
        const beforeSha = contractSha(pre.data ?? {});
        if (!beforeSha || beforeSha !== plan.contract_sha256) {
            const blocked = this.store.updatePlan(plan.plan_id, { status: 'blocked_contract_mismatch', statusReason: 'SCE contract digest no longer matches the persisted plan', sceState: beforeState }, this.now(), 'execution_blocked', { reason: 'contract_sha256_mismatch' });
            return fail('PLAN_CONTRACT_MISMATCH', 'SCE contract digest no longer matches the persisted plan; execution refused', { plan: blocked });
        }
        const beforeContract = asRecord(before.contract);
        const expectedBackend = plan.plan.response && asRecord(plan.plan.response)?.backend_capability;
        if (typeof expectedBackend === 'string' && beforeContract?.capability !== expectedBackend) {
            return fail('PLAN_CONTRACT_MISMATCH', 'SCE contract capability does not match the plan', { expected: expectedBackend, actual: beforeContract?.capability ?? null });
        }
        const targetObj = asRecord(beforeContract?.target);
        if (targetObj && typeof targetObj.resource_id === 'string' && targetObj.resource_id !== plan.target) {
            return fail('PLAN_CONTRACT_MISMATCH', 'SCE contract target resource id does not match the plan', { expected: plan.target, actual: targetObj.resource_id });
        }
        if (beforeState !== 'authorized') {
            if (beforeState !== plan.sce_state) {
                this.store.updatePlan(plan.plan_id, { status: beforeState === 'proposed' ? 'proposed' : `sce_${beforeState}`, statusReason: `SCE state is ${beforeState}; execute refused`, sceState: beforeState }, this.now(), 'execution_refused', { state: beforeState });
            }
            return fail('AUTHORIZATION_REQUIRED', `SCE action is in state ${beforeState}, not authorized. A separate owner approval is required; this tool cannot approve.`, {
                plan_id: plan.plan_id, sce_action_id: plan.sce_action_id, sce_state: beforeState,
            });
        }
        const dispatched = await this.backend.runSce(['execute', plan.sce_action_id], { timeoutMs: this.backend.settings.executeTimeoutMs, signal });
        const after = await this.backend.runSce(['show', plan.sce_action_id], { signal });
        if (!after.ok) {
            const updated = this.store.updatePlan(plan.plan_id, { status: 'execution_uncertain', statusReason: `execute_response=${dispatched.ok ? 'ok' : dispatched.error?.code ?? 'error'}; subsequent show failed: ${after.error?.code ?? 'error'}`, sceState: 'unknown' }, this.now(), 'execution_uncertain', { execute_ok: dispatched.ok, error_code: after.error?.code ?? null });
            return fail('EXECUTION_STATE_UNREADABLE', 'execute was dispatched but the authoritative state could not be read afterward; do not retry blindly. Inspect SCE show/recover first.', { plan: updated });
        }
        const post = actionRecord(after);
        const state = stringOf(post?.state) ?? 'unknown';
        const status = state === 'active' ? 'executed_pending_verification'
            : state === 'failed' || state === 'rejected' || state === 'rollback_failed' ? 'execution_failed'
                : state === 'unknown' || state === 'executing' || state === 'verifying' ? 'execution_uncertain'
                    : state === 'authorized' && dispatched.ok ? 'execution_uncertain' : state;
        const reason = dispatched.ok ? `SCE state after execute: ${state}` : `execute reported ${dispatched.error?.code ?? 'error'}; SCE state is ${state}`;
        const updated = this.store.updatePlan(plan.plan_id, { status, statusReason: reason, sceState: state }, this.now(), dispatched.ok ? 'execution_dispatched' : 'execution_error_observed', {
            execute_ok: dispatched.ok, sce_state: state, error_code: dispatched.error?.code ?? null,
        });
        if (!dispatched.ok) {
            return fail('EXECUTE_RESPONSE_UNCERTAIN', `execute call returned ${dispatched.error?.code ?? 'error'}; authoritative SCE state is ${state}. Do not retry execute; inspect SCE ledger and recover/release only as its policy allows.`, { plan: updated, execute_ok: false, sce_state: state });
        }
        const executor = evidenceByRole(post ?? {}, 'executor_result');
        return ok({
            plan: updated, sce_state: state,
            executor_result_present: executor !== null,
            command_success: asRecord(executor?.payload)?.ok === true,
            target_achievement_claimed: false,
            next_action: 'security_response_verify must independently read the verification evidence before any effectiveness claim.',
        });
    }
    async verifyResponse(args, signal) {
        if (!validId(args.plan_id, /^plan_[0-9a-f]{16}$/))
            return fail('INVALID_ARGUMENT', 'plan_id must match plan_<16 lowercase hex>');
        const plan = this.store.getPlan(args.plan_id);
        if (!plan)
            return fail('NOT_FOUND', `plan not found: ${args.plan_id}`);
        if (!plan.sce_action_id)
            return fail('INVALID_STATE', 'plan has no SCE action id; there is no control action to verify');
        if (['submitting', 'submission_uncertain', 'proposed', 'authorized', 'blocked_contract_mismatch', 'rejected_by_sce'].includes(plan.status)) {
            return fail('INVALID_STATE', `plan status is ${plan.status}; it has not been dispatched for execution. Independent verification applies only after SCE execute.`);
        }
        const read = await this.backend.runSce(['show', plan.sce_action_id], { signal });
        if (!read.ok)
            return cliFailure(read, 'SCE_ACTION_UNAVAILABLE');
        const action = actionRecord(read);
        if (!action)
            return fail('INVALID_UPSTREAM_OUTPUT', 'SCE show response missing action');
        const state = stringOf(action.state) ?? 'unknown';
        const previous = asRecord(plan.verification);
        const verificationEv = evidenceByRole(action, 'verification');
        const executorEv = evidenceByRole(action, 'executor_result');
        const verificationPayload = asRecord(verificationEv?.payload);
        const executorPayload = asRecord(executorEv?.payload);
        const checks = asRecord(verificationPayload?.checks);
        const criteria = asRecord(verificationPayload?.criteria);
        const verifiedFlag = verificationPayload?.verified === true;
        const definitive = verificationPayload?.definitive !== false;
        const commandSuccess = typeof executorPayload?.ok === 'boolean' ? executorPayload.ok : null;
        let targetAchieved = state === 'active' && verifiedFlag && definitive;
        let status;
        let outcome;
        if (state === 'active' && targetAchieved) {
            status = 'verified_effective';
            outcome = 'control_verified_effective';
        }
        else if (state === 'active') {
            status = 'verification_inconclusive';
            targetAchieved = false;
            outcome = 'active_without_verified_evidence';
        }
        else if (state === 'failed' || state === 'rejected') {
            status = 'verified_not_effective';
            targetAchieved = false;
            outcome = `sce_terminal_${state}`;
        }
        else if (state === 'unknown') {
            status = 'verification_unknown';
            targetAchieved = false;
            outcome = 'sce_state_unknown_not_success_or_failure';
        }
        else if (state === 'released') {
            const historical = previous?.target_achieved === true;
            status = historical ? 'released_after_verified_effect' : 'released_unverified';
            targetAchieved = false;
            outcome = historical ? 'released_after_verified_effect' : 'released_without_prior_verified_effect';
        }
        else if (state === 'rollback_failed') {
            status = 'rollback_failed';
            targetAchieved = false;
            outcome = 'recovery_failed_requires_operator';
        }
        else {
            status = 'verification_pending';
            targetAchieved = false;
            outcome = `sce_state_${state}`;
        }
        const contract = asRecord(action.contract);
        const requiredChecks = Array.isArray(contract?.verification) ? contract.verification.filter((item) => typeof item === 'string') : [];
        const checkSatisfied = (name) => checks?.[name] === true || criteria?.[name] === true ||
            (name === 'process_instance_absent' && checks?.original_instance_absent === true);
        const missingRequiredChecks = requiredChecks.filter((name) => !checkSatisfied(name));
        const timing = { evaluated_at: this.now(), action_created_at: action.created_at ?? null, action_updated_at: action.updated_at ?? null };
        const createdMs = typeof action.created_at === 'string' ? Date.parse(action.created_at) : Number.NaN;
        const events = Array.isArray(action.events) ? action.events : [];
        const activeEvent = events.map(asRecord).find((event) => event?.to_state === 'active' && typeof event.at === 'string');
        if (Number.isFinite(createdMs) && typeof activeEvent?.at === 'string') {
            const activeMs = Date.parse(activeEvent.at);
            if (Number.isFinite(activeMs))
                timing.time_to_active_ms = Math.max(0, activeMs - createdMs);
        }
        const summary = {
            sce_state: state, independent_verification: verifiedFlag, definitive, target_achieved: targetAchieved,
            command_success: commandSuccess, checks: checks ?? null, criteria: criteria ?? null,
            required_checks_by_contract: requiredChecks,
            required_checks_not_true: missingRequiredChecks,
            verification_evidence_id: verificationEv ? stringOf(verificationEv.evidence_id) ?? null : null,
            verification_payload_sha256: verificationEv ? stringOf(verificationEv.payload_sha256) ?? null : null,
            verification_observed_at: verificationPayload?.observed_at ?? verificationEv?.observed_at ?? null,
            executor_evidence_id: executorEv ? stringOf(executorEv.evidence_id) ?? null : null,
            executor_ok: commandSuccess,
            recovery_note: asRecord(plan.plan.assessment)?.recovery ?? null,
            timing,
            caveat: 'The plugin trusts SCE verifier records only as explicitly displayed; command return is not goal achievement. Verification scope is limited to SCE checks and configuration surface, not packet capture or malware absence.',
        };
        const stored = { ...summary, outcome };
        const updated = this.store.updatePlan(plan.plan_id, { status, statusReason: outcome, sceState: state, verification: stored }, this.now(), 'verification_observed', { outcome, target_achieved: targetAchieved });
        return ok({ plan: updated, verification: stored });
    }
    async closeResponse(args, signal) {
        if (!validId(args.plan_id, /^plan_[0-9a-f]{16}$/))
            return fail('INVALID_ARGUMENT', 'plan_id must match plan_<16 lowercase hex>');
        const reason = args.reason === undefined ? 'explicit response close' : requireString(args.reason, 'reason', 1, 500);
        if (reason === null)
            return fail('INVALID_ARGUMENT', 'reason must contain 1..500 characters');
        const plan = this.store.getPlan(args.plan_id);
        if (!plan)
            return fail('NOT_FOUND', `plan not found: ${args.plan_id}`);
        if (!plan.sce_action_id)
            return fail('INVALID_STATE', 'plan has no SCE action id; nothing can be released');
        if (plan.status === 'proposed')
            return fail('INVALID_STATE', 'plan is only proposed; there is no active control to close');
        const released = await this.backend.runSce(['release', plan.sce_action_id, '--reason', reason], { timeoutMs: this.backend.settings.commandTimeoutMs, signal });
        const shown = await this.backend.runSce(['show', plan.sce_action_id], { signal });
        if (!shown.ok) {
            const uncertain = this.store.updatePlan(plan.plan_id, { status: 'release_uncertain', statusReason: `release_response=${released.ok ? 'ok' : released.error?.code ?? 'error'}; show failed: ${shown.error?.code ?? 'error'}` }, this.now(), 'release_uncertain', { release_ok: released.ok });
            return fail('RELEASE_STATE_UNREADABLE', 'release was attempted but authoritative state could not be read; inspect SCE before any further action', { plan: uncertain });
        }
        const action = actionRecord(shown);
        const state = stringOf(action?.state) ?? 'unknown';
        const status = state === 'released' ? 'released' : state === 'rollback_failed' ? 'rollback_failed' : `release_${state}`;
        const updated = this.store.updatePlan(plan.plan_id, { status, statusReason: released.ok ? `SCE state after release: ${state}` : `SCE release returned ${released.error?.code ?? 'error'}; state=${state}`, sceState: state }, this.now(), 'response_closed', { release_ok: released.ok, sce_state: state, error_code: released.error?.code ?? null });
        if (!released.ok)
            return fail('RELEASE_FAILED', released.error?.message ?? 'SCE release did not report success', { plan: updated, sce_state: state });
        return ok({
            plan: updated, sce_state: state,
            reversible_effect_revoked: plan.capability === 'sce.network.block_application' && state === 'released' ? true : null,
            restored_original_process_instance: false,
            note: 'Releasing an irreversible action only closes its record; it never restores the original process or rolls back external Defender actions. A rollback_failed rule remains and requires operator attention.',
        });
    }
}
