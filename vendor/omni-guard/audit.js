/**
 * Append-only audit log with a hash chain.
 *
 * Adapted from Omni / omni-trust `src/audit.ts` (Apache-2.0). Invariants
 * enforced here (and tested):
 *
 *  1. Parameters are masked *before* the record is written, so plaintext
 *     secrets never reach storage, not just the UI.
 *  2. `hash` covers the previous hash, so deleting or editing a record breaks
 *     verification at a known sequence number.
 *  3. Sequence numbers are monotonic, so a replay or reorder is detectable.
 *
 * The chain is tamper-evident, not tamper-proof: it is not signed or anchored
 * outside the process, and anyone who can rewrite the whole chain can
 * recompute a fresh valid one. See SECURITY.md.
 */
import { serviceOf } from "./catalog.js";
import { canonicalJson, sha256Hex } from "./hash.js";
import { maskParams, redactSecretShapes } from "./mask.js";
/** Previous-hash value of the first event. */
export const GENESIS_HASH = '0'.repeat(64);
function cleanLabel(value, max) {
    if (typeof value !== 'string')
        return value === undefined || value === null ? '' : cleanLabel(String(value), max);
    return redactSecretShapes(value.trim()).slice(0, max);
}
function cleanList(values) {
    if (!Array.isArray(values))
        return [];
    return values.slice(0, 20).map((value) => cleanLabel(value, 80));
}
/**
 * Hash over every stored field of an event except `id`, `seq`, `prevHash` and
 * `hash` itself. Optional string fields contribute `''` when absent so the
 * hash of an event and its JSON round-trip agree.
 *
 * `evidenceId` is special: it is appended to the hashed object **only** when
 * the event carries it. Events without `evidenceId` therefore hash exactly as
 * they did in 0.1.0; an event with `evidenceId` hashes differently.
 */
export function guardEventHash(event) {
    const hashed = {
        seq: event.seq,
        prevHash: event.prevHash,
        ts: event.ts,
        type: event.type,
        actor: event.actor,
        agent: event.agent,
        action: event.action,
        service: event.service,
        resource: event.resource,
        riskLevel: event.riskLevel,
        verdict: event.verdict,
        result: event.result,
        paramsMasked: event.paramsMasked,
        reasonKeys: event.reasonKeys,
        requestId: event.requestId ?? '',
        errorCode: event.errorCode ?? '',
        approvalId: event.approvalId ?? '',
        approver: event.approver ?? '',
        fingerprint: event.fingerprint ?? '',
        note: event.note ?? '',
    };
    // Compatibility rule (SPEC §11.1): absent evidenceId means the exact 0.1.0
    // hashed object; present means one extra key. Never hash `evidenceId ?? ''`.
    if (event.evidenceId !== undefined)
        hashed.evidenceId = event.evidenceId;
    return sha256Hex(canonicalJson(hashed));
}
/**
 * Append one event to a chain (pure: returns the new record, never mutates
 * `chain`). Masking, sequence numbering and hash chaining happen here, so a
 * caller cannot accidentally write raw parameters under this API.
 */
export function appendGuardEvent(chain, input) {
    const last = chain.length > 0 ? chain[chain.length - 1] : undefined;
    const seq = (last?.seq ?? 0) + 1;
    const prevHash = last?.hash ?? GENESIS_HASH;
    const action = cleanLabel(input.action, 120);
    const paramsMasked = maskParams(input.params);
    const event = {
        id: `evt-${seq.toString().padStart(6, '0')}`,
        seq,
        prevHash,
        hash: '',
        ts: input.ts ?? Date.now(),
        type: input.type,
        actor: cleanLabel(input.actor, 80) || 'unknown',
        agent: cleanLabel(input.agent, 80) || 'unknown',
        action,
        service: cleanLabel(input.service ?? serviceOf(action), 40) || 'unknown',
        resource: cleanLabel(input.resource ?? action, 200) || action,
        riskLevel: input.riskLevel ?? 'high',
        verdict: input.verdict,
        result: input.result,
        paramsMasked,
        reasonKeys: cleanList(input.reasonKeys),
    };
    if (input.requestId !== undefined)
        event.requestId = cleanLabel(input.requestId, 80);
    if (input.errorCode !== undefined)
        event.errorCode = cleanLabel(input.errorCode, 60);
    if (input.approvalId !== undefined)
        event.approvalId = cleanLabel(input.approvalId, 80);
    if (input.approver !== undefined)
        event.approver = cleanLabel(input.approver, 80);
    if (input.fingerprint !== undefined)
        event.fingerprint = cleanLabel(input.fingerprint, 128);
    if (input.note !== undefined)
        event.note = cleanLabel(input.note, 200);
    if (input.evidenceId !== undefined)
        event.evidenceId = cleanLabel(input.evidenceId, 128);
    event.hash = guardEventHash(event);
    return event;
}
/**
 * Walk a chain in order and verify sequence numbers, event ids, previous
 * hashes and each recomputed hash. A chain must start at seq 1 with the
 * genesis previous hash. `id` must equal `evt-` + seq zero-padded to six
 * digits (0.3.0); a mismatch reports reason `id-mismatch` (the hash does not
 * cover `id`).
 */
export function verifyGuardAudit(chain) {
    if (!Array.isArray(chain))
        return { ok: false, checked: 0, brokenAtSeq: 1, reason: 'hash-mismatch' };
    if (chain.length === 0)
        return { ok: true, checked: 0 };
    let expectedPrev = GENESIS_HASH;
    let expectedSeq = 1;
    for (const event of chain) {
        if (!event || typeof event !== 'object') {
            return { ok: false, checked: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: 'hash-mismatch' };
        }
        if (event.seq !== expectedSeq) {
            return { ok: false, checked: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: 'sequence-gap' };
        }
        // The event id is derived from the sequence number (0.3.0). The hash does
        // not cover `id`, so an edited/renumbered id must be checked explicitly.
        if (event.id !== `evt-${expectedSeq.toString().padStart(6, '0')}`) {
            return { ok: false, checked: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: 'id-mismatch' };
        }
        if (event.prevHash !== expectedPrev) {
            return { ok: false, checked: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: 'prev-mismatch' };
        }
        let recomputed;
        try {
            recomputed = guardEventHash(event);
        }
        catch {
            return { ok: false, checked: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: 'hash-mismatch' };
        }
        if (recomputed !== event.hash) {
            return { ok: false, checked: expectedSeq - 1, brokenAtSeq: expectedSeq, reason: 'hash-mismatch' };
        }
        expectedPrev = event.hash;
        expectedSeq += 1;
    }
    return { ok: true, checked: chain.length };
}
/**
 * The latest hash — a local root a host may publish to a SIEM or WORM store.
 * This package never anchors anything externally and stores nothing itself.
 */
export function auditRoot(chain) {
    return chain.length > 0 ? chain[chain.length - 1].hash : GENESIS_HASH;
}
