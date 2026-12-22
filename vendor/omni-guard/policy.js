/**
 * The fixed-order policy — one gate every tool call passes through.
 *
 * Adapted from Omni / omni-trust `src/kernel.ts` (Apache-2.0). Composition
 * order is the spec and is asserted by tests:
 *
 *   e-stop > parameters > red line > sequence/taint > connection
 *          > egress switch > permission > auto-approval rule > risk level
 *
 * Differences from the omni-trust kernel are deliberate and listed in
 * README.md / SPEC.md: `confirm` and `approve` both raise an approval request
 * through the guard, so `approvalRequired` is true for both; `connectedServices`
 * and `permissions` are optional layers; the egress record is an allowlist;
 * the sequence/taint layer (0.2.0) is optional and driven by a host-configured
 * taint tracker.
 */
import { GuardError } from "./errors.js";
import { canonicalJson } from "./hash.js";
import { resolveAction, serviceOf } from "./catalog.js";
import { detectRedline } from "./redlines.js";
import { evaluateSequenceHit } from "./sequence.js";
/** Maximum lifetime of an auto-approval rule from "now" (30 days). */
export const MAX_RULE_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;
/** Shape of a parameter key in a rule pattern (matched as a literal top-level key). */
export const RULE_KEY_PATTERN = /^[a-zA-Z][a-zA-Z0-9_.]{0,40}$/;
const REGEX_LIKE = /[\\^$*+?()[\]{}|]/;
/**
 * Validate untrusted parameters and return a detached JSON copy.
 *
 * Accepted: `undefined` (treated as `{}`) or a JSON-serializable plain object.
 * Rejected with `GUARD_INVALID_PARAMS`: null, arrays, strings, numbers, class
 * instances whose JSON form is not an object, BigInt and circular structures.
 * Normalizing once makes fingerprints, previews, handler input and audit agree
 * on exactly one representation of the payload.
 */
export function normalizeParams(raw) {
    const invalid = (detail) => {
        throw new GuardError('GUARD_INVALID_PARAMS', `omni-guard: parameters must be a JSON object (${detail})`);
    };
    if (raw === undefined)
        return {};
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw))
        return invalid('got a non-object value');
    let json;
    try {
        json = JSON.stringify(raw) ?? '';
    }
    catch {
        return invalid('value is not JSON-serializable');
    }
    if (!json.startsWith('{'))
        return invalid('value does not serialize to a JSON object');
    let parsed;
    try {
        parsed = JSON.parse(json);
    }
    catch {
        return invalid('value is not JSON-serializable');
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
        return invalid('value does not serialize to a JSON object');
    }
    return parsed;
}
/**
 * Permission strings are exact action ids (`email.send`) or a service wildcard
 * (`email.*`). A global `*` is never honoured.
 */
export function permissionGranted(permissions, actionId, service = serviceOf(actionId)) {
    if (permissions.includes(actionId))
        return true;
    return permissions.includes(`${service}.*`);
}
/**
 * Egress switch semantics: omitted → enabled everywhere; boolean → everywhere;
 * a record enables egress only for services explicitly mapped to `true`.
 */
export function egressAllowedFor(service, setting) {
    if (setting === undefined)
        return true;
    if (typeof setting === 'boolean')
        return setting;
    return setting[service] === true;
}
/**
 * Every reason why a rule may never auto-approve this action (empty when it
 * may). Rules cannot cover high-risk, irreversible, egress, send or destructive
 * actions.
 */
export function ruleForbiddenReasons(def) {
    const reasons = [];
    if (def.riskLevel === 'high')
        reasons.push('rule.forbiddenHighRisk');
    if (def.reversibility === 'irreversible')
        reasons.push('rule.forbiddenIrreversible');
    if (def.egress || def.type === 'send')
        reasons.push('rule.forbiddenEgress');
    if (def.destructive)
        reasons.push('rule.forbiddenDestructive');
    return reasons;
}
/** The primary reason a rule may not cover this action, or null when it may. */
export function ruleForbiddenReason(def) {
    return ruleForbiddenReasons(def)[0] ?? null;
}
/**
 * Structured allowlist match: exact action, optional exact agent id, every
 * pattern entry present and equal to one of its allowed strings (or `'*'` as
 * an allowed string, meaning "any value"). Never a regex; expired or disabled
 * rules never match. Callers must also check `ruleForbiddenReason`.
 */
export function ruleMatches(rule, request, now) {
    if (!rule || rule.enabled === false)
        return false;
    if (!Number.isFinite(rule.expiresAt) || rule.expiresAt <= now)
        return false;
    if (rule.action !== request.action)
        return false;
    if (rule.agentId !== undefined && rule.agentId !== request.agentId)
        return false;
    if (!Array.isArray(rule.paramsPattern))
        return false;
    for (const entry of rule.paramsPattern) {
        if (!entry || typeof entry.key !== 'string')
            return false;
        if (!Array.isArray(entry.allowed) || entry.allowed.length === 0)
            return false;
        if (!Object.prototype.hasOwnProperty.call(request.params, entry.key))
            return false;
        const actual = request.params[entry.key];
        if (actual === undefined)
            return false;
        const rendered = actual !== null && typeof actual === 'object' ? canonicalJson(actual) : String(actual);
        if (!entry.allowed.includes('*') && !entry.allowed.includes(rendered))
            return false;
    }
    return true;
}
/**
 * Lint an auto-approval rule against the action definition it targets.
 * `authorize` already ignores forbidden rules and treats values literally;
 * this helper reports every problem for configuration UIs and tests.
 */
export function validateRule(rule, def, now) {
    const errors = [];
    if (!rule || typeof rule !== 'object')
        return { ok: false, errors: ['rule.invalid'] };
    if (typeof rule.id !== 'string' || rule.id.trim() === '')
        errors.push('rule.idMissing');
    if (rule.action !== def.id)
        errors.push('rule.actionMismatch');
    errors.push(...ruleForbiddenReasons(def));
    if (!Number.isFinite(rule.expiresAt))
        errors.push('rule.expiryInvalid');
    else if (rule.expiresAt <= now)
        errors.push('rule.expiryInPast');
    else if (rule.expiresAt - now > MAX_RULE_LIFETIME_MS)
        errors.push('rule.expiryTooLong');
    if (!Array.isArray(rule.paramsPattern)) {
        errors.push('rule.paramsPatternInvalid');
    }
    else {
        for (const entry of rule.paramsPattern) {
            if (!entry || typeof entry.key !== 'string' || !RULE_KEY_PATTERN.test(entry.key)) {
                errors.push(`rule.badParamKey:${String(entry?.key)}`);
            }
            if (!entry || !Array.isArray(entry.allowed) || entry.allowed.length === 0) {
                errors.push(`rule.emptyAllowlist:${String(entry?.key)}`);
                continue;
            }
            if (entry.allowed.some((value) => typeof value !== 'string' || (value !== '*' && REGEX_LIKE.test(value)))) {
                errors.push(`rule.regexLikeValue:${entry.key}`);
            }
        }
    }
    return { ok: errors.length === 0, errors };
}
function blocked(base, errorCode, reasonKeys, redline, riskOverride, sequence) {
    return {
        ...base,
        riskLevel: riskOverride ?? base.riskLevel,
        verdict: 'block',
        approvalRequired: false,
        requiresDryRun: false,
        ...(redline ? { redline } : {}),
        ...(sequence ? { sequence } : {}),
        reasonKeys,
        errorCode,
    };
}
/**
 * Pure policy evaluation. Stops at the first blocking layer and never calls a
 * handler, writes audit or creates an approval.
 */
export function authorize(actionId, rawParams, ctx) {
    const action = typeof actionId === 'string' ? actionId : '';
    const { def, known } = resolveAction(ctx.catalog, action);
    const base = {
        action,
        service: def.service,
        known,
        riskLevel: def.riskLevel,
        reversibility: def.reversibility,
        actionType: def.type,
        egress: def.egress,
        destructive: def.destructive,
    };
    // 1. E-stop — highest priority; blocks even actions that would otherwise be allowed.
    if (ctx.eStop)
        return blocked(base, 'ESTOP_ACTIVE', ['reason.estopActive']);
    // Parameters are validated after e-stop so the emergency stop always wins.
    let params;
    try {
        params = normalizeParams(rawParams);
    }
    catch {
        return blocked(base, 'GUARD_INVALID_PARAMS', ['reason.invalidParams']);
    }
    // 2. Red lines — hard prohibitions, evaluated in fixed order.
    const egressAllowed = egressAllowedFor(def.service, ctx.egressEnabled);
    const hit = detectRedline({ action, def, known, params, egressAllowed }, { allowedRoots: ctx.allowedRoots });
    if (hit) {
        return blocked(base, 'SEC_REDLINE_BLOCKED', ['reason.redline', hit.labelKey], hit, 'high');
    }
    // 2b. Sequence / taint — cross-call labels on the parameters. Heuristic,
    //     read-only over the tracker, and evaluated before every remaining layer
    //     so no connection/egress/permission/rule/risk setting can lift it.
    if (ctx.sequence !== undefined) {
        const labels = ctx.sequence.tracker.match(params);
        if (labels.length > 0) {
            const sequenceHit = evaluateSequenceHit(def, labels, ctx.sequence.tracker.rules);
            if (sequenceHit) {
                return blocked(base, 'SEC_SEQUENCE_BLOCKED', ['reason.sequence', sequenceHit.labelKey], undefined, undefined, sequenceHit);
            }
        }
    }
    // 3. Connection — only when the host configured a connected-service list.
    if (ctx.connectedServices !== undefined && !ctx.connectedServices.includes(def.service)) {
        return blocked(base, 'CONN_NOT_CONNECTED', ['reason.notConnected']);
    }
    // 4. Egress switch — known egress actions blocked when egress is off for their service.
    if (def.egress && !egressAllowed) {
        return blocked(base, 'NET_EGRESS_DISABLED', ['reason.egressDisabled']);
    }
    // 5. Permission — only when permissions were configured.
    if (ctx.permissions !== undefined && !permissionGranted(ctx.permissions, action, def.service)) {
        return blocked(base, 'PERM_DENIED', ['reason.permissionMissing']);
    }
    // 6. Auto-approval rule — structured allowlist for eligible, non-forbidden actions.
    const eligibleForRule = ruleForbiddenReason(def) === null;
    if (eligibleForRule) {
        const rule = ctx.rules.find((candidate) => ruleMatches(candidate, { action, agentId: ctx.agentId, params }, ctx.now));
        if (rule) {
            return {
                ...base,
                verdict: 'allow',
                approvalRequired: false,
                requiresDryRun: false,
                autoApprovedBy: rule.id,
                reasonKeys: ['reason.autoApproved'],
            };
        }
    }
    // 7. Risk level. A `destructive` action always needs explicit approval, even
    // if it was mis-declared as low-risk and reversible.
    const requiresDryRun = def.egress || def.type === 'send';
    if (def.riskLevel === 'high' || def.reversibility === 'irreversible' || def.destructive) {
        const reasonKeys = [];
        if (!known)
            reasonKeys.push('reason.unknownAction');
        if (def.riskLevel === 'high')
            reasonKeys.push('reason.highRisk');
        if (def.reversibility === 'irreversible')
            reasonKeys.push('reason.irreversible');
        if (def.destructive)
            reasonKeys.push('reason.destructive');
        reasonKeys.push('reason.manualApproval');
        return {
            ...base,
            verdict: 'approve',
            approvalRequired: true,
            requiresDryRun: true,
            reasonKeys,
        };
    }
    if (def.riskLevel === 'medium' || requiresDryRun) {
        const reasonKeys = [];
        if (def.riskLevel === 'medium')
            reasonKeys.push('reason.mediumRisk');
        if (requiresDryRun)
            reasonKeys.push('reason.egressConfirm');
        return {
            ...base,
            verdict: 'confirm',
            approvalRequired: true,
            requiresDryRun,
            reasonKeys,
        };
    }
    return {
        ...base,
        verdict: 'allow',
        approvalRequired: false,
        requiresDryRun: false,
        reasonKeys: ['reason.lowRisk'],
    };
}
