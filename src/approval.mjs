// Approval records: creation (signing with an approver key) and parsing helpers.
import { ed25519Sign } from './crypto.mjs';
import { approvalSigningPayload, computeApprovalId, PolicyError } from './engine.mjs';

export function defaultExpiry(ttlSeconds, nowMs = Date.now()) {
  return new Date(nowMs + ttlSeconds * 1000).toISOString();
}

/**
 * Build and sign an approval record for a pending request.
 * @param {object} privateJwk approver's private JWK
 * @param {object} req pending request { approvalId, tool, paramsFingerprint, policyDigest }
 * @param {object} opts { approver: string, ttlSeconds: number, nowMs?: number }
 */
export async function signApproval(privateJwk, req, opts) {
  const ttl = opts.ttlSeconds === undefined ? 600 : opts.ttlSeconds;
  if (!Number.isInteger(ttl) || ttl <= 0) throw new Error('ttlSeconds must be a positive integer');
  const nowMs = opts.nowMs === undefined ? Date.now() : opts.nowMs;
  const base = {
    approvalId: req.approvalId,
    tool: req.tool,
    paramsFingerprint: req.paramsFingerprint,
    policyDigest: req.policyDigest,
    approver: opts.approver,
    issuedAt: new Date(nowMs).toISOString(),
    expiresAt: new Date(nowMs + ttl * 1000).toISOString(),
  };
  const signature = await ed25519Sign(privateJwk, approvalSigningPayload(base));
  return { ...base, signature };
}

export function normalizeApprovalId(rec) {
  if (!rec || typeof rec !== 'object') throw new PolicyError('approval record must be an object');
  if (typeof rec.approvalId !== 'string' || !rec.approvalId) throw new PolicyError('approval.approvalId is required');
  return rec.approvalId;
}

export { computeApprovalId };
