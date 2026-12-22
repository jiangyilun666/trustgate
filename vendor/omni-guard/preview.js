/**
 * Bounded dry-run previews.
 *
 * A preview is a display object: it never executes anything, never writes
 * audit and never contains raw secrets. It is masked with `maskParams`, then
 * structurally bounded (key names, string length, array length, depth, total
 * serialized size) so a hostile or careless parameter object cannot fill a UI
 * or an approval card. It is a summary, not a complete copy of the parameters.
 */
import { resolveAction } from "./catalog.js";
import { canonicalJson, fingerprint } from "./hash.js";
import { maskParams, redactSecretShapes } from "./mask.js";
import { normalizeParams } from "./policy.js";
export const DEFAULT_PREVIEW_MAX_CHARS = 2000;
export const PREVIEW_NOTES = Object.freeze([
    'Dry-run preview only: nothing was executed and this preview is not written to the audit chain.',
    'Values are redacted and length-bounded; this is a summary, not a complete copy of the parameters.',
]);
const MIN_PREVIEW_MAX_CHARS = 200;
const MAX_PREVIEW_MAX_CHARS = 100_000;
const PREVIEW_MAX_STRING = 160;
const PREVIEW_MAX_KEY = 64;
const PREVIEW_MAX_KEYS = 30;
const PREVIEW_MAX_ITEMS = 10;
const PREVIEW_MAX_DEPTH = 4;
const RESOURCE_MAX_CHARS = 120;
/** Parameter keys preferred as the human-facing resource, in order. */
const RESOURCE_KEYS = [
    'resource',
    'url',
    'to',
    'recipient',
    'path',
    'repo',
    'target',
    'name',
    'title',
    'subject',
    'id',
    'command',
    'query',
];
function boundText(value, max) {
    return value.length > max ? `${value.slice(0, max - 1)}…` : value;
}
/**
 * A short, masked, bounded display candidate for the affected resource:
 * the first non-empty string/number among `RESOURCE_KEYS`, else `fallback`.
 */
export function pickResource(params, fallback) {
    for (const key of RESOURCE_KEYS) {
        const value = params[key];
        if (typeof value === 'string' && value.trim() !== '') {
            return boundText(redactSecretShapes(value.trim()), RESOURCE_MAX_CHARS);
        }
        if (typeof value === 'number' && Number.isFinite(value))
            return String(value);
        if (Array.isArray(value) && typeof value[0] === 'string' && value[0].trim() !== '') {
            return boundText(redactSecretShapes(value[0].trim()), RESOURCE_MAX_CHARS);
        }
    }
    return boundText(redactSecretShapes(fallback), RESOURCE_MAX_CHARS);
}
function boundValue(value, depth) {
    if (typeof value === 'string') {
        const redacted = redactSecretShapes(value);
        if (redacted.length > PREVIEW_MAX_STRING) {
            return { value: `${redacted.slice(0, PREVIEW_MAX_STRING - 1)}…`, truncated: true };
        }
        return { value: redacted, truncated: false };
    }
    if (value === null || typeof value !== 'object')
        return { value, truncated: false };
    if (depth >= PREVIEW_MAX_DEPTH) {
        return { value: Array.isArray(value) ? `[array(${value.length})]` : '[object]', truncated: true };
    }
    if (Array.isArray(value)) {
        const items = value.slice(0, PREVIEW_MAX_ITEMS).map((item) => boundValue(item, depth + 1));
        return {
            value: items.map((item) => item.value),
            truncated: value.length > PREVIEW_MAX_ITEMS || items.some((item) => item.truncated),
        };
    }
    const entries = Object.entries(value);
    const out = {};
    let truncated = entries.length > PREVIEW_MAX_KEYS;
    for (const [key, item] of entries.slice(0, PREVIEW_MAX_KEYS)) {
        const keyText = key.length > PREVIEW_MAX_KEY ? `${key.slice(0, PREVIEW_MAX_KEY - 1)}…` : key;
        if (keyText !== key)
            truncated = true;
        const bounded = boundValue(item, depth + 1);
        if (bounded.truncated)
            truncated = true;
        out[keyText] = bounded.value;
    }
    return { value: out, truncated };
}
function clampPreviewLimit(value) {
    if (!Number.isFinite(value))
        return DEFAULT_PREVIEW_MAX_CHARS;
    return Math.max(MIN_PREVIEW_MAX_CHARS, Math.min(MAX_PREVIEW_MAX_CHARS, Math.floor(value)));
}
/** Build the preview for `rawParams`; never throws for malformed parameters. */
export function buildPreview(catalog, actionId, rawParams, maxChars = DEFAULT_PREVIEW_MAX_CHARS) {
    const limit = clampPreviewLimit(maxChars);
    const action = typeof actionId === 'string' ? actionId : '';
    const { def, known } = resolveAction(catalog, action);
    let params;
    try {
        params = normalizeParams(rawParams);
    }
    catch {
        params = undefined;
    }
    let paramsOut;
    let truncated;
    if (!params) {
        paramsOut = {};
        truncated = true;
    }
    else {
        const masked = maskParams(params);
        const bounded = boundValue(masked, 0);
        paramsOut = bounded.value;
        // "truncated" means the preview is not an exact copy: any masking, shortening or omission.
        truncated = bounded.truncated || canonicalJson(masked) !== canonicalJson(params);
        if (JSON.stringify(paramsOut).length > limit) {
            truncated = true;
            const keys = Object.keys(masked)
                .slice(0, 10)
                .map((key) => (key.length > 32 ? `${key.slice(0, 31)}…` : key));
            paramsOut = { _previewTruncated: true, keys };
            if (JSON.stringify(paramsOut).length > limit)
                paramsOut = { _previewTruncated: true };
        }
    }
    return {
        action,
        service: def.service,
        known,
        actionType: def.type,
        riskLevel: def.riskLevel,
        reversibility: def.reversibility,
        egress: def.egress,
        destructive: def.destructive,
        resource: params ? pickResource(params, action) : '(invalid parameters)',
        fingerprint: params ? fingerprint(params) : '',
        params: paramsOut,
        truncated,
        notes: [...PREVIEW_NOTES],
    };
}
