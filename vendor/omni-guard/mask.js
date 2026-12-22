/**
 * Secret masking for audit records and previews.
 *
 * Adapted from Omni / omni-trust `src/audit.ts` (Apache-2.0), extended with a
 * second layer: besides masking values under credential-looking keys, values
 * are scanned for high-confidence credential shapes (provider token prefixes,
 * PEM private keys, Bearer headers, `token=...` assignments) and redacted no
 * matter which key they sit under. Masking is best-effort defense in depth;
 * it is not a guarantee that arbitrary free text contains no secrets.
 */
import { canonicalJson, sha256Hex } from "./hash.js";
/** Keys whose values are treated as credentials. */
const SECRET_KEY_PATTERN = /(token|secret|password|passwd|pwd|api[-_]?key|private[-_]?key|authorization|cookie|credential|bearer|session[-_]?id|refresh)/i;
/** Strings longer than this are truncated (after secret-shape redaction). */
export const MAX_MASKED_STRING = 220;
/** High-confidence credential shapes. Also used by the credential-egress red line. */
const SECRET_VALUE_PATTERN = /(\bgh[pousr]_[A-Za-z0-9]{20,}|\bxox[baprs]-[A-Za-z0-9-]{10,}|\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}|\bAIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/=-]{16,}|(?:^|[?&;\s"'])(?:access[_-]?token|refresh[_-]?token|id[_-]?token|session[_-]?token|token|api[_-]?key|apikey|secret|client[_-]?secret|password|passwd|pwd|credential)\s*=\s*[^\s&"']{3,})/i;
const SECRET_VALUE_PATTERN_GLOBAL = new RegExp(SECRET_VALUE_PATTERN.source, 'gi');
/** True when `key` looks like a credential field name. */
export function isSecretKey(key) {
    return SECRET_KEY_PATTERN.test(key);
}
/** True when `text` contains a value matching a known credential shape. */
export function hasSecretShape(text) {
    return SECRET_VALUE_PATTERN.test(text);
}
/** Replace credential-shaped substrings in `text` with `[redacted-secret]`. */
export function redactSecretShapes(text) {
    return text.replace(SECRET_VALUE_PATTERN_GLOBAL, '[redacted-secret]');
}
/** Correlation-friendly redaction: a stable digest prefix, no recoverable material. */
export function redactValue(value) {
    let digest;
    try {
        digest = sha256Hex(canonicalJson(value)).slice(0, 8);
    }
    catch {
        // Not JSON-shaped in a way canonicalJson can traverse (e.g. BigInt or a cycle).
        digest = sha256Hex('[unserializable]').slice(0, 8);
    }
    return `redacted:${digest}`;
}
function maskString(value) {
    const redacted = redactSecretShapes(value);
    return redacted.length > MAX_MASKED_STRING ? `${redacted.slice(0, MAX_MASKED_STRING)}…` : redacted;
}
const MAX_MASK_DEPTH = 8;
function maskValue(value, depth) {
    if (typeof value === 'string')
        return maskString(value);
    if (value === null || typeof value !== 'object') {
        // Keep the masked output JSON-safe even when the public API is handed non-JSON values.
        if (typeof value === 'bigint')
            return value.toString();
        if (typeof value === 'function' || typeof value === 'symbol')
            return undefined;
        return value; // number, boolean, undefined
    }
    if (depth >= MAX_MASK_DEPTH)
        return '[truncated-depth]';
    if (Array.isArray(value))
        return value.map((item) => maskValue(item, depth + 1));
    const out = {};
    for (const [key, item] of Object.entries(value)) {
        if (item === undefined)
            continue;
        // A key can look like a secret while holding a count (`inputTokens: 120`).
        // Numbers and booleans are never credentials, so they are kept as data.
        if (isSecretKey(key) && typeof item !== 'number' && typeof item !== 'boolean' && item !== null) {
            if (typeof item === 'bigint')
                out[key] = redactValue(item.toString());
            else if (typeof item === 'function' || typeof item === 'symbol')
                continue;
            else
                out[key] = redactValue(item);
            continue;
        }
        const masked = maskValue(item, depth + 1);
        if (masked === undefined)
            continue;
        out[key] = masked;
    }
    return out;
}
/**
 * Return a masked deep copy of `params`:
 * - values under secret-looking keys (strings, objects, arrays) become
 *   `redacted:<8 hex>`, except numbers, booleans and null which are kept;
 * - credential-shaped substrings in any remaining string are replaced;
 * - other strings longer than 220 chars are truncated with `…`;
 * - nested objects and arrays are traversed (to a depth of 8).
 */
export function maskParams(params) {
    if (!params || typeof params !== 'object' || Array.isArray(params))
        return {};
    return maskValue(params, 0);
}
