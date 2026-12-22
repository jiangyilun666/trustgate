/**
 * Action catalog and deny-by-default risk classification.
 *
 * Adapted from Omni / omni-trust `src/risk.ts` (Apache-2.0). Omni stores an
 * explicit `service` per action; here it is derived from the action id
 * (`service.verb`) so a product can wrap existing tool names with one line.
 *
 * The catalog is the only place that decides a risk level. Anything not in it
 * is treated as high risk, irreversible, execute-type, egress and destructive:
 * an unknown action must never inherit the trust of a known one.
 */
import { GuardConfigError } from "./errors.js";
import { ACTION_TYPES, REVERSIBILITIES, RISK_LEVELS } from "./types.js";
const ACTION_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
/** First dot-separated segment of an action id, or the whole id when there is no dot. */
export function serviceOf(actionId) {
    const dot = actionId.indexOf('.');
    return dot > 0 ? actionId.slice(0, dot) : actionId || 'unknown';
}
/**
 * Deny-by-default definition for actions missing from the catalog.
 * `catalog.get(id)` returns a copy with `id` and `service` filled in.
 */
export const UNKNOWN_ACTION = Object.freeze({
    id: 'unknown',
    service: 'unknown',
    type: 'execute',
    riskLevel: 'high',
    reversibility: 'irreversible',
    egress: true,
    destructive: true,
    labelKey: 'action.unknown',
});
function invalidAction(actionId, issue) {
    return new GuardConfigError('ACTION_INVALID', `Invalid action definition "${actionId}": ${issue}`, [issue]);
}
/**
 * Typed declaration helper. Validates the definition, fills defaults
 * (`service`, `destructive: false`, `labelKey: 'action.<id>'`) and forces
 * `egress: true` for `type: 'send'` (a send always leaves the machine).
 */
export function defineAction(def) {
    const id = def?.id;
    if (typeof id !== 'string' || !ACTION_ID_PATTERN.test(id)) {
        throw new GuardConfigError('ACTION_INVALID', `Invalid action id: ${JSON.stringify(id)}`, ['action.id']);
    }
    if (!ACTION_TYPES.includes(def.type))
        throw invalidAction(id, `unknown type ${JSON.stringify(def.type)}`);
    if (!RISK_LEVELS.includes(def.riskLevel)) {
        throw invalidAction(id, `unknown riskLevel ${JSON.stringify(def.riskLevel)}`);
    }
    if (!REVERSIBILITIES.includes(def.reversibility)) {
        throw invalidAction(id, `unknown reversibility ${JSON.stringify(def.reversibility)}`);
    }
    if (typeof def.egress !== 'boolean')
        throw invalidAction(id, 'egress must be a boolean');
    if (def.destructive !== undefined && typeof def.destructive !== 'boolean') {
        throw invalidAction(id, 'destructive must be a boolean when present');
    }
    if (def.labelKey !== undefined && (typeof def.labelKey !== 'string' || def.labelKey.trim() === '')) {
        throw invalidAction(id, 'labelKey must be a non-empty string when present');
    }
    let tags;
    if (def.tags !== undefined) {
        if (!Array.isArray(def.tags) || def.tags.some((tag) => typeof tag !== 'string' || tag.trim() === '')) {
            throw invalidAction(id, 'tags must be an array of non-empty strings when present');
        }
        tags = Object.freeze([...new Set(def.tags.map((tag) => tag.trim()))]);
    }
    return Object.freeze({
        id,
        type: def.type,
        riskLevel: def.riskLevel,
        reversibility: def.reversibility,
        egress: def.type === 'send' ? true : def.egress,
        destructive: def.destructive === true,
        ...(tags !== undefined ? { tags } : {}),
        labelKey: def.labelKey ?? `action.${id}`,
        service: serviceOf(id),
    });
}
/**
 * Build an immutable catalog from an action list (or a record keyed by id).
 * Duplicate ids and malformed definitions are configuration errors.
 */
export function defineCatalog(actions = []) {
    const list = Array.isArray(actions)
        ? [...actions]
        : Object.entries(actions).map(([id, def]) => ({ ...def, id: def.id ?? id }));
    const byId = new Map();
    const issues = [];
    for (const raw of list) {
        const def = defineAction(raw);
        if (byId.has(def.id))
            issues.push(`duplicate action id: ${def.id}`);
        byId.set(def.id, def);
    }
    if (issues.length > 0) {
        throw new GuardConfigError('CATALOG_INVALID', `Invalid action catalog: ${issues.join('; ')}`, issues);
    }
    const ids = Object.freeze([...byId.keys()]);
    const catalog = {
        size: byId.size,
        ids,
        has: (id) => byId.has(id),
        find: (id) => byId.get(id),
        get: (id) => byId.get(id) ?? Object.freeze({ ...UNKNOWN_ACTION, id, service: serviceOf(id) }),
    };
    return Object.freeze(catalog);
}
/** Look an action up, distinguishing declared definitions from the unknown fallback. */
export function resolveAction(catalog, actionId) {
    const found = catalog.find(actionId);
    return found ? { def: found, known: true } : { def: catalog.get(actionId), known: false };
}
/**
 * Built-in EXAMPLE catalog for common agent tools. It is a starting point to
 * copy and replace with your product's real actions; only the fallback for
 * unknown actions is part of the security contract.
 */
export const EXAMPLE_ACTIONS = Object.freeze([
    defineAction({ id: 'http.get', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: true, labelKey: 'action.httpGet' }),
    defineAction({ id: 'http.post', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true, labelKey: 'action.httpPost' }),
    defineAction({ id: 'email.list', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false, labelKey: 'action.emailList' }),
    defineAction({ id: 'email.send', type: 'send', riskLevel: 'high', reversibility: 'irreversible', egress: true, labelKey: 'action.emailSend' }),
    defineAction({ id: 'file.read', type: 'read', riskLevel: 'low', reversibility: 'reversible', egress: false, labelKey: 'action.fileRead' }),
    defineAction({ id: 'file.write', type: 'write', riskLevel: 'medium', reversibility: 'reversible', egress: false, labelKey: 'action.fileWrite' }),
    defineAction({ id: 'file.delete', type: 'write', riskLevel: 'high', reversibility: 'irreversible', egress: false, destructive: true, labelKey: 'action.fileDelete' }),
    defineAction({ id: 'db.query', type: 'read', riskLevel: 'medium', reversibility: 'reversible', egress: false, labelKey: 'action.dbQuery' }),
    defineAction({ id: 'shell.exec', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', egress: false, destructive: true, labelKey: 'action.shellExec' }),
    defineAction({ id: 'calendar.create', type: 'write', riskLevel: 'low', reversibility: 'reversible', egress: false, labelKey: 'action.calendarCreate' }),
    defineAction({ id: 'payment.refund', type: 'execute', riskLevel: 'high', reversibility: 'irreversible', egress: true, destructive: true, labelKey: 'action.paymentRefund' }),
]);
/** The example catalog as an immutable catalog. */
export const EXAMPLE_CATALOG = defineCatalog(EXAMPLE_ACTIONS);
