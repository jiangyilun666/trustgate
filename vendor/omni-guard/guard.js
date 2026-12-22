/**
 * createGuard — the drop-in trust guard.
 *
 * One object owns: the action catalog, the policy configuration, the e-stop
 * flag, the approval requests (with their frozen parameter snapshots) and the
 * append-only audit chain. Nothing here is persisted or sent anywhere; the
 * host decides where approvals live (in memory, by default) and where the
 * audit chain is stored (by reading `guard.audit()`).
 *
 * Approval state machine (SPEC.md §10):
 *
 *   pending ──approve──▶ approved ──execute──▶ consumed
 *      │
 *      └──deny──▶ denied
 *
 * Expiry is derived from the injectable clock, not stored as a status:
 * `approve`, `deny` and `execute` refuse an expired request with APPR_EXPIRED.
 */
import { appendGuardEvent, verifyGuardAudit } from "./audit.js";
import { defineCatalog, EXAMPLE_CATALOG } from "./catalog.js";
import { GuardConfigError, GuardError } from "./errors.js";
import { fingerprint } from "./hash.js";
import { redactSecretShapes } from "./mask.js";
import { authorize, normalizeParams } from "./policy.js";
import { buildPreview, DEFAULT_PREVIEW_MAX_CHARS, pickResource } from "./preview.js";
import { createTaintTracker } from "./sequence.js";
/** Default approval lifetime: five minutes. */
export const DEFAULT_APPROVAL_TTL_MS = 5 * 60 * 1000;
function cloneParams(params) {
    return normalizeParams(params);
}
/** Copies handed to callers: nothing returned to the host shares state with an approval record. */
function clonePreview(preview) {
    return {
        ...preview,
        params: JSON.parse(JSON.stringify(preview.params)),
        notes: [...preview.notes],
    };
}
function cloneDecision(decision) {
    const copy = { ...decision, reasonKeys: [...decision.reasonKeys] };
    if (decision.redline !== undefined)
        copy.redline = { ...decision.redline };
    if (decision.sequence !== undefined)
        copy.sequence = { ...decision.sequence, labels: [...decision.sequence.labels] };
    return copy;
}
/** Bounded, secret-shape-redacted text from a thrown value (for the returned outcome only). */
function boundedMessage(error) {
    let text;
    if (error instanceof Error)
        text = error.message || error.name || 'Error';
    else if (typeof error === 'string')
        text = error;
    else {
        try {
            text = JSON.stringify(error) ?? String(error);
        }
        catch {
            text = String(error);
        }
    }
    const cleaned = redactSecretShapes(text);
    return cleaned.length > 200 ? `${cleaned.slice(0, 199)}…` : cleaned;
}
function cleanApprover(approver) {
    if (typeof approver !== 'string')
        return '';
    const trimmed = approver.trim();
    return trimmed === '' ? '' : redactSecretShapes(trimmed).slice(0, 80);
}
/**
 * Create a trust guard. See `GuardOptions` for the configuration and
 * `Guard` for the returned API. Invalid configuration (negative TTL, an
 * unreadable audit seed, malformed actions) throws `GuardConfigError`.
 */
export function createGuard(options = {}) {
    const catalog = options.catalog ?? (options.actions !== undefined ? defineCatalog(options.actions) : EXAMPLE_CATALOG);
    const agentId = typeof options.agent === 'string' ? options.agent : options.agent?.id;
    const rawPermissions = options.permissions ??
        (typeof options.agent === 'object' && options.agent !== null ? options.agent.permissions : undefined);
    const permissions = rawPermissions !== undefined ? [...rawPermissions] : undefined;
    const connectedServices = options.connectedServices !== undefined ? [...options.connectedServices] : undefined;
    let egressEnabled;
    if (options.egressEnabled === undefined || typeof options.egressEnabled === 'boolean') {
        egressEnabled = options.egressEnabled;
    }
    else if (typeof options.egressEnabled === 'object' &&
        options.egressEnabled !== null &&
        !Array.isArray(options.egressEnabled)) {
        egressEnabled = { ...options.egressEnabled };
    }
    else {
        throw new GuardConfigError('GUARD_CONFIG_INVALID', 'omni-guard: egressEnabled must be a boolean or a record of service to boolean');
    }
    const allowedRoots = [...(options.allowedRoots ?? [])];
    const rules = [...(options.rules ?? [])];
    const tracker = options.sequence !== undefined ? createTaintTracker(options.sequence) : undefined;
    const approvalTtlMs = options.approvalTtlMs ?? DEFAULT_APPROVAL_TTL_MS;
    if (typeof approvalTtlMs !== 'number' || !Number.isFinite(approvalTtlMs) || approvalTtlMs <= 0) {
        throw new GuardConfigError('GUARD_CONFIG_INVALID', 'omni-guard: approvalTtlMs must be a positive finite number');
    }
    const previewMaxChars = options.previewMaxChars ?? DEFAULT_PREVIEW_MAX_CHARS;
    if (typeof previewMaxChars !== 'number' || !Number.isFinite(previewMaxChars)) {
        throw new GuardConfigError('GUARD_CONFIG_INVALID', 'omni-guard: previewMaxChars must be a finite number');
    }
    const seed = options.audit ?? [];
    const seedVerdict = verifyGuardAudit(seed);
    if (!seedVerdict.ok) {
        throw new GuardConfigError('AUDIT_CHAIN_INVALID', `omni-guard: audit seed chain is not valid (${seedVerdict.reason} at seq ${seedVerdict.brokenAtSeq})`, [seedVerdict.reason ?? 'invalid']);
    }
    const chain = [...seed];
    const clock = options.now ?? Date.now;
    const defaultActor = options.actor ?? agentId ?? 'host';
    const agentLabel = agentId ?? 'unknown';
    let eStop = options.eStop === true;
    const approvals = new Map();
    let fallbackIdCounter = 0;
    const time = () => {
        const value = clock();
        if (typeof value !== 'number' || !Number.isFinite(value)) {
            throw new GuardError('GUARD_CLOCK_INVALID', 'omni-guard: now() must return a finite epoch-millisecond number');
        }
        return value;
    };
    const actorOf = (context) => {
        const actor = context?.actor;
        return typeof actor === 'string' && actor.trim() !== '' ? actor.trim().slice(0, 80) : defaultActor;
    };
    const requestIdOf = (context) => {
        const requestId = context?.requestId;
        return typeof requestId === 'string' && requestId !== '' ? requestId.slice(0, 80) : undefined;
    };
    // Context labels only: never part of policy. Non-empty, trimmed, shape-redacted, ≤128 chars.
    const evidenceIdOf = (context) => {
        const evidenceId = context?.evidenceId;
        if (typeof evidenceId !== 'string')
            return undefined;
        const trimmed = evidenceId.trim();
        if (trimmed === '')
            return undefined;
        return redactSecretShapes(trimmed).slice(0, 128);
    };
    // Resource-state commitment: absent/blank means "not bound"; anything else must
    // be a non-empty string of at most 256 characters (fail closed otherwise).
    const stateDigestOf = (context) => {
        const raw = context?.stateDigest;
        if (raw === undefined)
            return { ok: true };
        if (typeof raw !== 'string')
            return { ok: false };
        const trimmed = raw.trim();
        if (trimmed === '')
            return { ok: true };
        if (trimmed.length > 256)
            return { ok: false };
        return { ok: true, value: trimmed };
    };
    const policyContext = (now) => ({
        catalog,
        eStop,
        agentId,
        permissions,
        connectedServices,
        egressEnabled,
        allowedRoots,
        rules,
        now,
        ...(tracker !== undefined ? { sequence: { tracker } } : {}),
    });
    const writeEvent = (actor, requestId, evidenceId, input) => {
        const event = appendGuardEvent(chain, {
            ...input,
            actor,
            agent: agentLabel,
            requestId,
            ...(evidenceId !== undefined ? { evidenceId } : {}),
            ts: time(),
        });
        chain.push(event);
        return event;
    };
    const viewOf = (request) => {
        const view = {
            approvalId: request.approvalId,
            action: request.action,
            status: request.status,
            verdict: request.verdict,
            fingerprint: request.fingerprint,
            preview: clonePreview(request.preview),
            createdAt: request.createdAt,
            expiresAt: request.expiresAt,
        };
        if (request.approver !== undefined)
            view.approver = request.approver;
        if (request.decidedAt !== undefined)
            view.decidedAt = request.decidedAt;
        if (request.consumedAt !== undefined)
            view.consumedAt = request.consumedAt;
        if (request.denyReason !== undefined)
            view.denyReason = request.denyReason;
        if (request.stateDigest !== undefined)
            view.stateDigest = request.stateDigest;
        return view;
    };
    const newApprovalId = (now) => {
        const cryptoObj = globalThis.crypto;
        if (cryptoObj && typeof cryptoObj.randomUUID === 'function')
            return `apr-${cryptoObj.randomUUID()}`;
        fallbackIdCounter += 1;
        return `apr-${now.toString(36)}-${fallbackIdCounter.toString(36)}`;
    };
    const evaluate = (actionId, params, _context) => authorize(actionId, params, policyContext(time()));
    const preview = (actionId, params) => buildPreview(catalog, typeof actionId === 'string' ? actionId : '', params, previewMaxChars);
    const requestApproval = (action, params, decision, context, evidenceId, stateDigest) => {
        const now = time();
        const snapshot = cloneParams(params);
        const fp = fingerprint(snapshot);
        const approvalId = newApprovalId(now);
        const verdict = decision.verdict;
        const request = {
            approvalId,
            action,
            status: 'pending',
            verdict,
            fingerprint: fp,
            params: snapshot,
            ...(stateDigest !== undefined ? { stateDigest } : {}),
            preview: buildPreview(catalog, action, snapshot, previewMaxChars),
            createdAt: now,
            expiresAt: now + approvalTtlMs,
            decision,
        };
        approvals.set(approvalId, request);
        writeEvent(actorOf(context), requestIdOf(context), evidenceId, {
            type: 'approval_requested',
            action,
            service: decision.service,
            resource: request.preview.resource,
            params: snapshot,
            riskLevel: decision.riskLevel,
            verdict,
            result: 'pending',
            reasonKeys: decision.reasonKeys,
            approvalId,
            fingerprint: fp,
        });
        return {
            status: verdict === 'approve' ? 'approval_required' : 'confirmation_required',
            action,
            approvalId,
            fingerprint: fp,
            ...(stateDigest !== undefined ? { stateDigest } : {}),
            preview: clonePreview(request.preview),
            expiresAt: request.expiresAt,
            decision: cloneDecision(decision),
            reasonKeys: [...decision.reasonKeys],
        };
    };
    const runHandler = async (action, params, handler, decision, verdict, run) => {
        const resource = pickResource(params, action);
        // Labels of tainted parameters consumed by this call, read before the
        // handler runs (the handler may itself mark values through guard.taint).
        const consumedLabels = tracker !== undefined ? tracker.match(params) : [];
        try {
            // The handler gets its own copy: mutating it cannot change the snapshot or the audit.
            const result = await handler(cloneParams(params));
            // Cross-call taint: remember string leaves of the result (bounded) unless
            // the action is a declassify action. Never blocks the call that produced it.
            if (tracker !== undefined)
                tracker.recordResult(action, result, consumedLabels);
            writeEvent(run.actor, run.requestId, run.evidenceId, {
                type: 'executed',
                action,
                service: decision.service,
                resource,
                params,
                riskLevel: decision.riskLevel,
                verdict,
                result: 'success',
                reasonKeys: decision.reasonKeys,
                approvalId: run.approvalId,
                approver: run.approver,
                fingerprint: run.fingerprint,
            });
            return {
                status: 'success',
                action,
                verdict,
                result,
                decision: cloneDecision(decision),
                ...(run.approvalId !== undefined ? { approvalId: run.approvalId } : {}),
                ...(run.approver !== undefined ? { approver: run.approver } : {}),
            };
        }
        catch (error) {
            writeEvent(run.actor, run.requestId, run.evidenceId, {
                type: 'executed',
                action,
                service: decision.service,
                resource,
                params,
                riskLevel: decision.riskLevel,
                verdict,
                result: 'failure',
                reasonKeys: decision.reasonKeys,
                errorCode: 'HANDLER_ERROR',
                approvalId: run.approvalId,
                approver: run.approver,
                fingerprint: run.fingerprint,
            });
            return {
                status: 'failure',
                action,
                errorCode: 'HANDLER_ERROR',
                message: boundedMessage(error),
                decision: cloneDecision(decision),
                ...(run.approvalId !== undefined ? { approvalId: run.approvalId } : {}),
            };
        }
    };
    const call = async (actionId, rawParams, handler, context) => {
        if (typeof handler !== 'function')
            throw new TypeError('omni-guard: handler must be a function');
        const action = typeof actionId === 'string' ? actionId : '';
        const actor = actorOf(context);
        const requestId = requestIdOf(context);
        const evidenceId = evidenceIdOf(context);
        const now = time();
        const decision = authorize(action, rawParams, policyContext(now));
        let params;
        try {
            params = normalizeParams(rawParams);
        }
        catch {
            params = undefined;
        }
        if (decision.verdict === 'block') {
            const errorCode = decision.errorCode ?? 'GUARD_BLOCKED';
            writeEvent(actor, requestId, evidenceId, {
                type: 'blocked',
                action,
                service: decision.service,
                resource: params ? pickResource(params, action) : pickResource({}, action),
                params: params ?? {},
                riskLevel: decision.riskLevel,
                verdict: 'block',
                result: 'blocked',
                reasonKeys: decision.reasonKeys,
                errorCode,
            });
            return {
                status: 'blocked',
                action,
                errorCode,
                reasonKeys: [...decision.reasonKeys],
                decision: cloneDecision(decision),
                ...(decision.redline !== undefined ? { redline: { ...decision.redline } } : {}),
            };
        }
        if (!params) {
            // Defense in depth: a non-block verdict implies the parameters normalized.
            writeEvent(actor, requestId, evidenceId, {
                type: 'blocked',
                action,
                service: decision.service,
                resource: action,
                params: {},
                riskLevel: decision.riskLevel,
                verdict: 'block',
                result: 'blocked',
                reasonKeys: ['reason.invalidParams'],
                errorCode: 'GUARD_INVALID_PARAMS',
            });
            return { status: 'blocked', action, errorCode: 'GUARD_INVALID_PARAMS', reasonKeys: ['reason.invalidParams'], decision: cloneDecision(decision) };
        }
        const state = stateDigestOf(context);
        if (!state.ok) {
            writeEvent(actor, requestId, evidenceId, {
                type: 'blocked',
                action,
                service: decision.service,
                resource: pickResource(params, action),
                params,
                riskLevel: decision.riskLevel,
                verdict: 'block',
                result: 'blocked',
                reasonKeys: ['reason.invalidStateDigest'],
                errorCode: 'GUARD_INVALID_STATE_DIGEST',
            });
            return {
                status: 'blocked',
                action,
                errorCode: 'GUARD_INVALID_STATE_DIGEST',
                reasonKeys: ['reason.invalidStateDigest'],
                decision: cloneDecision(decision),
            };
        }
        if (decision.verdict === 'allow') {
            // The fingerprint binds the executed event to the exact normalized
            // parameters (same value an approval and a receipt carry), including on
            // the direct allow path.
            return runHandler(action, params, handler, decision, 'allow', {
                actor,
                requestId,
                evidenceId,
                fingerprint: fingerprint(params),
            });
        }
        return requestApproval(action, params, decision, context, evidenceId, state.value);
    };
    const approve = (approvalId, approver) => {
        const request = approvals.get(approvalId);
        if (!request)
            return { ok: false, approvalId, errorCode: 'APPR_NOT_FOUND' };
        const name = cleanApprover(approver);
        if (!name)
            return { ok: false, approvalId, errorCode: 'GUARD_APPROVER_INVALID' };
        if (request.status !== 'pending')
            return { ok: false, approvalId, errorCode: 'APPR_ALREADY_DECIDED' };
        const now = time();
        if (now >= request.expiresAt)
            return { ok: false, approvalId, errorCode: 'APPR_EXPIRED' };
        request.status = 'approved';
        request.approver = name;
        request.decidedAt = now;
        writeEvent(name, undefined, undefined, {
            type: 'approval_approved',
            action: request.action,
            service: request.decision.service,
            resource: request.preview.resource,
            params: request.params,
            riskLevel: request.decision.riskLevel,
            verdict: request.verdict,
            result: 'approved',
            reasonKeys: request.decision.reasonKeys,
            approvalId,
            approver: name,
            fingerprint: request.fingerprint,
        });
        return { ok: true, approval: viewOf(request) };
    };
    const deny = (approvalId, approver, reason) => {
        const request = approvals.get(approvalId);
        if (!request)
            return { ok: false, approvalId, errorCode: 'APPR_NOT_FOUND' };
        const name = cleanApprover(approver);
        if (!name)
            return { ok: false, approvalId, errorCode: 'GUARD_APPROVER_INVALID' };
        if (request.status !== 'pending')
            return { ok: false, approvalId, errorCode: 'APPR_ALREADY_DECIDED' };
        const now = time();
        if (now >= request.expiresAt)
            return { ok: false, approvalId, errorCode: 'APPR_EXPIRED' };
        request.status = 'denied';
        request.approver = name;
        request.decidedAt = now;
        if (typeof reason === 'string' && reason.trim() !== '') {
            request.denyReason = redactSecretShapes(reason.trim()).slice(0, 200);
        }
        writeEvent(name, undefined, undefined, {
            type: 'approval_denied',
            action: request.action,
            service: request.decision.service,
            resource: request.preview.resource,
            params: request.params,
            riskLevel: request.decision.riskLevel,
            verdict: request.verdict,
            result: 'denied',
            reasonKeys: request.decision.reasonKeys,
            approvalId,
            approver: name,
            fingerprint: request.fingerprint,
            ...(request.denyReason !== undefined ? { note: request.denyReason } : {}),
        });
        return { ok: true, approval: viewOf(request) };
    };
    const getApproval = (approvalId) => {
        const request = approvals.get(approvalId);
        return request ? viewOf(request) : undefined;
    };
    const execute = async (approvalId, handler, params, context) => {
        if (typeof handler !== 'function')
            throw new TypeError('omni-guard: handler must be a function');
        const now = time();
        const actor = actorOf(context);
        const requestId = requestIdOf(context);
        const evidenceId = evidenceIdOf(context);
        const request = approvals.get(approvalId);
        const refuse = (errorCode, reasonKeys, extra = {}) => {
            const action = request?.action ?? 'unknown';
            const decision = extra.decision ?? request?.decision;
            writeEvent(actor, requestId, evidenceId, {
                type: 'blocked',
                action,
                service: extra.service ?? decision?.service ?? 'unknown',
                resource: extra.resource ?? (request ? request.preview.resource : action),
                params: extra.params ?? request?.params ?? {},
                riskLevel: decision?.riskLevel ?? 'high',
                verdict: 'block',
                result: 'blocked',
                reasonKeys,
                errorCode,
                approvalId,
                ...(request?.approver !== undefined ? { approver: request.approver } : {}),
                ...(request?.fingerprint !== undefined ? { fingerprint: request.fingerprint } : {}),
            });
            return {
                status: 'blocked',
                action,
                errorCode,
                reasonKeys: [...reasonKeys],
                ...(decision !== undefined ? { decision: cloneDecision(decision) } : {}),
                ...(decision?.redline !== undefined ? { redline: { ...decision.redline } } : {}),
                approvalId,
            };
        };
        if (eStop) {
            // Re-evaluate so the outcome carries a real block decision (verdict 'block', error ESTOP_ACTIVE).
            const stoppedDecision = request ? authorize(request.action, request.params, policyContext(now)) : undefined;
            return refuse('ESTOP_ACTIVE', ['reason.estopActive'], stoppedDecision !== undefined ? { decision: stoppedDecision } : { service: 'unknown', resource: 'unknown' });
        }
        if (!request)
            return refuse('APPR_NOT_FOUND', ['reason.approvalNotFound'], { service: 'unknown', resource: 'unknown' });
        if (request.status === 'pending')
            return refuse('APPR_NOT_APPROVED', ['reason.approvalPending']);
        if (request.status === 'denied')
            return refuse('APPR_DENIED', ['reason.approvalDenied']);
        if (request.status === 'consumed')
            return refuse('APPR_ALREADY_USED', ['reason.approvalConsumed']);
        if (now >= request.expiresAt)
            return refuse('APPR_EXPIRED', ['reason.approvalExpired']);
        // TOCTOU v2: an approval may be bound to a resource-state commitment. If the
        // execute presents a different (or malformed) commitment, nothing runs and
        // the approval is left approved (the host must request a new approval).
        const state = stateDigestOf(context);
        if (!state.ok)
            return refuse('GUARD_INVALID_STATE_DIGEST', ['reason.invalidStateDigest']);
        if (request.stateDigest !== undefined && state.value !== request.stateDigest) {
            return refuse('APPR_STATE_CHANGED', ['reason.approvalStateChanged']);
        }
        let effective;
        if (params !== undefined) {
            try {
                effective = normalizeParams(params);
            }
            catch {
                // Malformed parameters can never match the approved fingerprint.
                return refuse('GUARD_INVALID_PARAMS', ['reason.invalidParams'], { params: {} });
            }
            if (fingerprint(effective) !== request.fingerprint) {
                // TOCTOU guard: the approved parameters and the supplied ones differ. Nothing runs.
                return refuse('APPR_PARAMS_CHANGED', ['reason.approvalParamsChanged'], { params: effective });
            }
        }
        else {
            effective = cloneParams(request.params);
        }
        // Re-evaluate policy at execution time: e-stop, parameters, red lines,
        // sequence/taint, connection, egress, permission and time-based rules may
        // all have changed since approval. A sequence block cannot be lifted here.
        const decision = authorize(request.action, effective, policyContext(now));
        if (decision.verdict === 'block') {
            return refuse(decision.errorCode ?? 'GUARD_BLOCKED', decision.reasonKeys, { params: effective, decision });
        }
        // Single use: consume before the handler runs, so a re-entrant or replayed
        // execute of the same id is refused even while the handler is still pending.
        request.status = 'consumed';
        request.consumedAt = now;
        return runHandler(request.action, effective, handler, request.decision, request.verdict, {
            actor,
            requestId,
            evidenceId,
            approvalId: request.approvalId,
            approver: request.approver,
            fingerprint: request.fingerprint,
        });
    };
    const callWithApproval = async (actionId, rawParams, handler, approver, context) => {
        if (typeof handler !== 'function')
            throw new TypeError('omni-guard: handler must be a function');
        const first = await call(actionId, rawParams, handler, context);
        // Exhaustive positive narrowing: everything except an approval request is final.
        if (first.status === 'success' || first.status === 'failure' || first.status === 'blocked')
            return first;
        // Here `first` is an ApprovalRequiredOutcome; the request was already recorded by `call`.
        let approverId;
        let decide;
        if (typeof approver === 'string') {
            approverId = approver;
        }
        else if (approver && typeof approver === 'object' && typeof approver.approver === 'string') {
            approverId = approver.approver;
            decide = typeof approver.decide === 'function' ? approver.decide : undefined;
        }
        else {
            return {
                status: 'blocked',
                action: first.action,
                errorCode: 'GUARD_APPROVER_INVALID',
                reasonKeys: ['reason.invalidApprover'],
                decision: first.decision,
                approvalId: first.approvalId,
            };
        }
        const pendingView = getApproval(first.approvalId);
        if (!pendingView) {
            return {
                status: 'blocked',
                action: first.action,
                errorCode: 'APPR_NOT_FOUND',
                reasonKeys: ['reason.approvalNotFound'],
                decision: first.decision,
                approvalId: first.approvalId,
            };
        }
        let approved = true;
        if (decide) {
            try {
                approved = (await decide(pendingView)) === true;
            }
            catch {
                approved = false; // a broken approver callback fails closed
            }
        }
        if (!approved) {
            const update = deny(first.approvalId, approverId, 'declined by approver');
            return {
                status: 'blocked',
                action: first.action,
                errorCode: update.ok ? 'APPR_DENIED' : update.errorCode,
                reasonKeys: ['reason.approvalDenied'],
                decision: first.decision,
                approvalId: first.approvalId,
            };
        }
        const update = approve(first.approvalId, approverId);
        if (!update.ok) {
            return {
                status: 'blocked',
                action: first.action,
                errorCode: update.errorCode,
                reasonKeys: ['reason.approvalRefused'],
                decision: first.decision,
                approvalId: first.approvalId,
            };
        }
        return execute(first.approvalId, handler, undefined, context);
    };
    const setEStop = (active) => {
        if (typeof active !== 'boolean')
            throw new TypeError('omni-guard: setEStop expects a boolean');
        eStop = active;
    };
    return {
        catalog,
        get eStop() {
            return eStop;
        },
        taint: tracker,
        evaluate,
        preview,
        call,
        approve,
        deny,
        getApproval,
        execute,
        callWithApproval,
        setEStop,
        audit: () => chain.slice(),
        verifyAudit: () => verifyGuardAudit(chain),
    };
}
