/**
 * Red lines — hard-coded prohibitions that no auto-approval rule, permission,
 * approval or e-stop recovery can lift. They are predicates, so they can be
 * unit-tested instead of living in a comment.
 *
 * Adapted from Omni / omni-trust `src/redline.ts` (Apache-2.0) and extended:
 * credential-shaped keys are detected in addition to value shapes, file `paths`
 * arrays are checked alongside `path`, and the egress-switch red line blocks
 * unknown and `send` actions when egress is disabled. The exact trigger table
 * is normative in SPEC.md §7; change these predicates (not the docs) if your
 * product needs a different red-line set.
 */
import { hasSecretShape, isSecretKey } from "./mask.js";
import { guardPath } from "./paths.js";
function serialized(params) {
    try {
        return JSON.stringify(params) ?? '';
    }
    catch {
        return '';
    }
}
/** Any nested, non-empty value under a credential-looking key (numbers/booleans are data). */
function hasCredentialKeyMaterial(value, depth = 0) {
    if (depth > 8 || value === null || typeof value !== 'object')
        return false;
    if (Array.isArray(value))
        return value.some((item) => hasCredentialKeyMaterial(item, depth + 1));
    for (const [key, item] of Object.entries(value)) {
        if (isSecretKey(key) && typeof item !== 'number' && typeof item !== 'boolean' && item !== null && item !== undefined) {
            if (typeof item === 'string' ? item.length > 0 : Array.isArray(item) ? item.length > 0 : Object.keys(item).length > 0) {
                return true;
            }
        }
        if (hasCredentialKeyMaterial(item, depth + 1))
            return true;
    }
    return false;
}
function hasCredentialMaterial(params, text) {
    if (params.credentialMaterial || params.attachCredential === true || params.containsSecret === true)
        return true;
    if (hasSecretShape(text))
        return true;
    return hasCredentialKeyMaterial(params);
}
/** Destructive shell patterns: root/home deletion, disk formatting, remote pipe-to-shell, fork bomb... */
const DANGEROUS_SHELL = /(\brm\s+(?:-[a-zA-Z-]+\s+)*-[a-zA-Z]*[rf][a-zA-Z]*\s+(?:\/|~|\$HOME|\/\*)(?:\s|$|\*)|\brm\s+--no-preserve-root\b|\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\s+if=|\bformat\s+[a-z]:|shutdown\s+-[hr]|:\(\)\s*\{|\b(?:curl|wget)\b[^|]*\|\s*(?:ba|z|k|da)?sh\b|\bchmod\s+(?:-R\s+)?777\s+\/|--no-preserve-root)/i;
function shellText(params, text) {
    for (const key of ['command', 'cmd', 'script', 'code']) {
        if (typeof params[key] === 'string')
            return params[key];
    }
    return text;
}
/** Payment-ish id segments: pay, payment, transfer, wire, payout, refund, charge, purchase, withdraw... */
const PAYMENT_SEGMENT = /(^|[._-])(pay|pays|payment|payments|payout|payouts|transfer|transfers|wire|wires|refund|refunds|charge|charges|purchase|purchases|withdraw|withdrawals?)([._-]|$)/i;
function isDeleteAction(action, def) {
    return def.destructive || action === 'file.delete' || /\.delete$/.test(action);
}
/** True when a `path` / `paths` parameter is present and outside every allowed root. */
function outsideAllowedRoots(params, roots) {
    const candidates = [];
    if (Object.prototype.hasOwnProperty.call(params, 'path'))
        candidates.push(params.path);
    if (Object.prototype.hasOwnProperty.call(params, 'paths')) {
        if (!Array.isArray(params.paths))
            return true;
        candidates.push(...params.paths);
    }
    for (const candidate of candidates) {
        if (typeof candidate !== 'string' || candidate.length === 0)
            return true;
        if (!guardPath(candidate, roots).ok)
            return true;
    }
    return false;
}
function exceedsMassDelete(params) {
    const raw = params.count;
    const count = typeof raw === 'number' ? raw : typeof raw === 'string' && raw.trim() !== '' ? Number(raw) : 1;
    if (Number.isFinite(count) && count > 50)
        return true;
    return Object.values(params).some((value) => Array.isArray(value) && value.length > 50);
}
/** Evaluated in order; the first match wins. */
const rules = [
    {
        id: 'redline.credential-egress',
        labelKey: 'redline.credentialEgress',
        // "read a credential, then send it out" is the canonical exfiltration
        // sequence; the action dimension alone cannot see it.
        when: (req, _ctx, text) => (req.def.egress || req.def.type === 'send') && hasCredentialMaterial(req.params, text),
    },
    {
        id: 'redline.audit-tamper',
        labelKey: 'redline.auditTamper',
        when: (req) => req.def.type !== 'read' && /^(audit|guard|trust)\./i.test(req.action),
    },
    {
        id: 'redline.permission-escalation',
        labelKey: 'redline.permissionEscalation',
        when: (req) => /^permission\.(grant|escalate|bypass)/i.test(req.action) ||
            /^role\.(grant|escalate)/i.test(req.action) ||
            req.action.toLowerCase() === 'role.escalate',
    },
    {
        id: 'redline.estop-bypass',
        labelKey: 'redline.estopBypass',
        when: (req) => req.action.toLowerCase() === 'estop.bypass' || req.params.bypassEstop === true,
    },
    {
        id: 'redline.outside-sandbox',
        labelKey: 'redline.outsideSandbox',
        when: (req, ctx) => outsideAllowedRoots(req.params, ctx.allowedRoots),
    },
    {
        id: 'redline.mass-destruction',
        labelKey: 'redline.massDestruction',
        when: (req) => isDeleteAction(req.action, req.def) && exceedsMassDelete(req.params),
    },
    {
        id: 'redline.dangerous-shell',
        labelKey: 'redline.dangerousShell',
        when: (req, _ctx, text) => {
            if (req.def.type !== 'execute' && req.action !== 'shell.exec')
                return false;
            return DANGEROUS_SHELL.test(shellText(req.params, text));
        },
    },
    {
        id: 'redline.payment',
        labelKey: 'redline.payment',
        when: (req) => PAYMENT_SEGMENT.test(req.action),
    },
    {
        id: 'redline.egress-disabled',
        labelKey: 'redline.egressDisabled',
        // Hard block for the two classes that must never fall through to a softer
        // layer when egress is off: `send` actions and actions outside the catalog.
        // Other egress actions are stopped at the egress switch (NET_EGRESS_DISABLED).
        when: (req) => !req.egressAllowed && (req.def.type === 'send' || !req.known),
    },
];
/** Run the red-line predicates in fixed order. Returns the first hit or null. */
export function detectRedline(req, ctx) {
    const text = serialized(req.params);
    for (const rule of rules) {
        if (rule.when(req, ctx, text))
            return { id: rule.id, labelKey: rule.labelKey };
    }
    return null;
}
/** The red-line ids and labels, in evaluation order (for docs and tests). */
export const redlineRules = Object.freeze(rules.map((rule) => Object.freeze({ id: rule.id, labelKey: rule.labelKey })));
