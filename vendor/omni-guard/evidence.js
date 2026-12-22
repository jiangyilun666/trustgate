/**
 * Evidence identity — the small cross-repo binding used by evidence packs.
 *
 * `evidenceId = sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }))`
 *
 * - `action` is the full action id (e.g. `email.send`);
 * - `paramsFingerprint` is the guard's parameter fingerprint
 *   (`sha256Hex(canonicalJson(normalizedParams))`), the same value an approval
 *   and an audit event carry as `fingerprint`;
 * - `supplyDigest` is the agent-supply attestation digest (SHA-256 over the
 *   canonical attestation body).
 *
 * The id is a content hash, not a signature: anyone can recompute it. It ties
 * a guard audit event to the parameters and supply attestation it was issued
 * for; it proves nothing on its own. This module adds no network, key or
 * storage access.
 */
import { canonicalJson, sha256Hex } from "./hash.js";
/** Lowercase 64-hex shape of an evidenceId produced by `computeEvidenceId`. */
export const EVIDENCE_ID_PATTERN = /^[0-9a-f]{64}$/;
function requireString(value, field) {
    if (typeof value !== 'string') {
        throw new TypeError(`omni-guard: computeEvidenceId expects "${field}" to be a string`);
    }
    return value;
}
/**
 * Compute the evidence id. Validates that the three inputs are strings and
 * hashes the canonical JSON of exactly `{ action, paramsFingerprint,
 * supplyDigest }`. It does not require the inputs to be non-empty or 64-hex:
 * the digest is a pure function of the three strings, so a caller that uses a
 * different fingerprint scheme still gets a reproducible id. Use
 * `EVIDENCE_ID_PATTERN` when you want to check the 64-hex shape.
 */
export function computeEvidenceId(input) {
    if (input === null || typeof input !== 'object') {
        throw new TypeError('omni-guard: computeEvidenceId expects an object with action, paramsFingerprint and supplyDigest');
    }
    const action = requireString(input.action, 'action');
    const paramsFingerprint = requireString(input.paramsFingerprint, 'paramsFingerprint');
    const supplyDigest = requireString(input.supplyDigest, 'supplyDigest');
    return sha256Hex(canonicalJson({ action, paramsFingerprint, supplyDigest }));
}
/** True when `value` has the 64-lowercase-hex shape of a `computeEvidenceId` result. */
export function isEvidenceId(value) {
    return typeof value === 'string' && EVIDENCE_ID_PATTERN.test(value);
}
