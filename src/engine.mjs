// TrustGate policy engine — deterministic, pure, environment-agnostic.
// Fixed evaluation order (first hit wins):
//   L1 kill switch            -> E_STOP
//   L2 catalog                -> TOOL_NOT_ALLOWED (unknown tools fail closed)
//   L3 argument red lines     -> RED_LINE_DENIED (path globs / regexes / equality)
//   L4 cross-call taint rules -> SEC_SEQUENCE_BLOCKED
//   L5 approval               -> APPROVAL_REQUIRED / APPROVAL_INVALID / APPROVAL_EXPIRED / APPROVAL_UNKNOWN_APPROVER / APPR_PARAMS_CHANGED
//   L6 allow                  -> ALLOW
import { canonical } from './canonical.mjs';
import { sha256Hex } from './crypto.mjs';
import { ed25519Verify } from './crypto.mjs';
import { globMatch } from './glob.mjs';

export const RISKS = ['low', 'high', 'irreversible'];
export const APPROVAL_MODES = ['auto', 'required'];
export const LAYER = { kill: 1, catalog: 2, redline: 3, sequence: 4, approval: 5, allow: 6, plugin: 7 };
export const CODES = {
  allow: 'ALLOW',
  guardBlocked: 'GUARD_BLOCKED',
  pluginBlocked: 'PLUGIN_BLOCKED',
  pluginFailed: 'PLUGIN_FAILED',
  eStop: 'E_STOP',
  unknownTool: 'TOOL_NOT_ALLOWED',
  redLine: 'RED_LINE_DENIED',
  sequence: 'SEC_SEQUENCE_BLOCKED',
  approvalRequired: 'APPROVAL_REQUIRED',
  approvalInvalid: 'APPROVAL_INVALID',
  approvalExpired: 'APPROVAL_EXPIRED',
  approvalUnknownApprover: 'APPROVAL_UNKNOWN_APPROVER',
  approvalParamsChanged: 'APPR_PARAMS_CHANGED',
};

export class PolicyError extends Error {}

function assert(cond, message) {
  if (!cond) throw new PolicyError(message);
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

export function validatePolicy(policy) {
  assert(isPlainObject(policy), 'policy must be a JSON object');
  assert(policy.version === 1, 'policy.version must be 1');
  assert(typeof policy.name === 'string' && policy.name.length > 0, 'policy.name must be a non-empty string');
  assert(isPlainObject(policy.tools), 'policy.tools must be an object');
  for (const [name, def] of Object.entries(policy.tools)) {
    assert(typeof name === 'string' && name.length > 0, 'tool names must be non-empty strings');
    assert(isPlainObject(def), `tools.${name} must be an object`);
    if (def.risk !== undefined) assert(RISKS.includes(def.risk), `tools.${name}.risk must be one of ${RISKS.join(', ')}`);
    if (def.approval !== undefined) assert(APPROVAL_MODES.includes(def.approval), `tools.${name}.approval must be one of ${APPROVAL_MODES.join(', ')}`);
    if (def.tags !== undefined) {
      assert(Array.isArray(def.tags) && def.tags.every((t) => typeof t === 'string' && t), `tools.${name}.tags must be an array of non-empty strings`);
    }
    if (def.deny !== undefined) {
      assert(Array.isArray(def.deny), `tools.${name}.deny must be an array`);
      for (const rule of def.deny) {
        assert(isPlainObject(rule), `tools.${name}.deny[] entries must be objects`);
        assert(typeof rule.arg === 'string' && rule.arg, `tools.${name}.deny[].arg must be a non-empty string`);
        const kinds = ['glob', 'regex', 'equals'].filter((k) => rule[k] !== undefined);
        assert(kinds.length === 1, `tools.${name}.deny[] entries need exactly one of glob / regex / equals`);
        if (rule.regex !== undefined) {
          assert(typeof rule.regex === 'string' && rule.regex.length > 0, `tools.${name}.deny[].regex must be a non-empty string`);
          try { new RegExp(rule.regex); } catch (e) { throw new PolicyError(`tools.${name}.deny[] invalid regex: ${e.message}`); }
        }
        if (rule.glob !== undefined) assert(typeof rule.glob === 'string' && rule.glob.length > 0, `tools.${name}.deny[].glob must be a non-empty string`);
      }
    }
  }
  if (policy.sequence !== undefined) {
    assert(Array.isArray(policy.sequence), 'policy.sequence must be an array');
    for (const rule of policy.sequence) {
      assert(isPlainObject(rule), 'policy.sequence[] entries must be objects');
      assert(Array.isArray(rule.after) && rule.after.length > 0 && rule.after.every((t) => typeof t === 'string' && t), 'sequence[].after must be a non-empty array of strings');
      assert(Array.isArray(rule.denyTags) && rule.denyTags.length > 0 && rule.denyTags.every((t) => typeof t === 'string' && t), 'sequence[].denyTags must be a non-empty array of strings');
    }
  }
  if (policy.approvals !== undefined) {
    assert(isPlainObject(policy.approvals), 'policy.approvals must be an object');
    if (policy.approvals.ttlSeconds !== undefined) {
      assert(Number.isInteger(policy.approvals.ttlSeconds) && policy.approvals.ttlSeconds > 0, 'approvals.ttlSeconds must be a positive integer');
    }
    if (policy.approvals.approvers !== undefined) {
      assert(Array.isArray(policy.approvals.approvers), 'approvals.approvers must be an array');
      for (const a of policy.approvals.approvers) {
        assert(isPlainObject(a) && typeof a.name === 'string' && a.name, 'approvals.approvers[].name must be a non-empty string');
        assert(typeof a.publicKey === 'string' && a.publicKey.length > 0, 'approvals.approvers[].publicKey must be a base64url raw Ed25519 public key');
      }
    }
  }
  if (policy.audit !== undefined) {
    assert(isPlainObject(policy.audit), 'policy.audit must be an object');
    if (policy.audit.maskKeys !== undefined) {
      assert(Array.isArray(policy.audit.maskKeys) && policy.audit.maskKeys.every((k) => typeof k === 'string' && k), 'audit.maskKeys must be an array of non-empty strings');
    }
  }
  return true;
}

export async function policyDigest(policy) {
  validatePolicy(policy);
  return sha256Hex(canonical(policy));
}

/** "apr_" + first 24 hex chars of sha256(tool + "\n" + paramsFingerprint + "\n" + policyDigest). */
export async function computeApprovalId(tool, paramsFingerprint, digest) {
  const h = await sha256Hex(`${tool}\n${paramsFingerprint}\n${digest}`);
  return 'apr_' + h.slice(0, 24);
}

export async function computeFingerprint(args) {
  return sha256Hex(canonical(args === undefined ? {} : args));
}

/** The exact byte string an approver signs. */
export function approvalSigningPayload(rec) {
  return canonical({
    approvalId: rec.approvalId,
    tool: rec.tool,
    paramsFingerprint: rec.paramsFingerprint,
    policyDigest: rec.policyDigest,
    approver: rec.approver,
    issuedAt: rec.issuedAt,
    expiresAt: rec.expiresAt,
  });
}

function getArg(args, path) {
  if (!isPlainObject(args)) return undefined;
  let cur = args;
  for (const part of String(path).split('.')) {
    if (cur === null || cur === undefined) return undefined;
    if (Array.isArray(cur)) {
      cur = /^\d+$/.test(part) ? cur[Number(part)] : undefined;
    } else if (typeof cur === 'object') {
      cur = cur[part];
    } else {
      return undefined;
    }
  }
  return cur;
}

function toolDef(policy, tool) {
  return isPlainObject(policy.tools) ? policy.tools[tool] : undefined;
}

export function requiresApproval(def) {
  if (!def) return true;
  if (def.approval === 'required') return true;
  if (def.approval === 'auto') return false;
  const risk = def.risk || 'high'; // fail closed: omitted risk is treated as high
  return risk !== 'low';
}

export function toolTags(policy, tool) {
  const def = toolDef(policy, tool);
  return def && Array.isArray(def.tags) ? def.tags : [];
}

/** An approval is only visible to calls at or after the moment it was issued (replay-safe). */
export function approvalEligible(rec, nowUnix) {
  if (!isPlainObject(rec)) return false;
  const issued = Date.parse(rec.issuedAt);
  return Number.isFinite(issued) && issued <= nowUnix * 1000;
}

export async function verifyApproval(policy, rec, { tool, paramsFingerprint, digest, nowUnix }) {
  if (!isPlainObject(rec)) return { ok: false, code: CODES.approvalInvalid, reason: 'approval record is malformed' };
  if (rec.tool !== tool || rec.paramsFingerprint !== paramsFingerprint || rec.policyDigest !== digest) {
    return { ok: false, code: CODES.approvalParamsChanged, reason: 'approval is bound to different call arguments or a different policy' };
  }
  const approvers = (policy.approvals && policy.approvals.approvers) || [];
  const approver = approvers.find((a) => a.name === rec.approver);
  if (!approver) return { ok: false, code: CODES.approvalUnknownApprover, reason: `approver "${rec.approver}" is not in the policy trust list` };
  const sigOk = await ed25519Verify(approver.publicKey, rec.signature || '', approvalSigningPayload(rec));
  if (!sigOk) return { ok: false, code: CODES.approvalInvalid, reason: 'approval signature is invalid' };
  const expires = Date.parse(rec.expiresAt);
  if (!Number.isFinite(expires) || nowUnix * 1000 > expires) return { ok: false, code: CODES.approvalExpired, reason: 'approval has expired' };
  const issued = Date.parse(rec.issuedAt);
  if (!Number.isFinite(issued) || issued > nowUnix * 1000 + 5000) return { ok: false, code: CODES.approvalInvalid, reason: 'approval issuedAt is in the future' };
  return { ok: true };
}

/**
 * Evaluate one tool call.
 * @param {object} policy validated policy
 * @param {object} input { tool, args, paramsFingerprint, policyDigest, taints, killSwitch, approvals, nowUnix }
 * @returns {Promise<{decision:'allow'|'deny'|'approval_required', code:string, layer:number, reason:string, approvalId?:string, approval?:object}>}
 */
export async function evaluate(policy, input) {
  const { tool, args = {}, paramsFingerprint, policyDigest: digest, taints = [], killSwitch = false, approvals = [], nowUnix } = input || {};

  if (killSwitch) {
    return { decision: 'deny', code: CODES.eStop, layer: LAYER.kill, reason: 'kill switch is engaged; every tool call is refused' };
  }

  const def = toolDef(policy, tool);
  if (!def) {
    return { decision: 'deny', code: CODES.unknownTool, layer: LAYER.catalog, reason: `tool "${tool}" is not in the policy catalog (fail closed)` };
  }

  // L3 red lines
  for (const rule of def.deny || []) {
    const value = getArg(args, rule.arg);
    if (value === undefined || value === null) continue;
    const text = typeof value === 'string' ? value : canonical(value);
    if (rule.glob !== undefined && globMatch(rule.glob, text)) {
      return { decision: 'deny', code: CODES.redLine, layer: LAYER.redline, reason: `argument "${rule.arg}" matches red-line glob "${rule.glob}"` };
    }
    if (rule.regex !== undefined) {
      let hit = false;
      try { hit = new RegExp(rule.regex).test(text); } catch { hit = false; }
      if (hit) return { decision: 'deny', code: CODES.redLine, layer: LAYER.redline, reason: `argument "${rule.arg}" matches a red-line regex` };
    }
    if (rule.equals !== undefined && value === rule.equals) {
      return { decision: 'deny', code: CODES.redLine, layer: LAYER.redline, reason: `argument "${rule.arg}" equals forbidden value` };
    }
  }

  // L4 cross-call taint / sequence
  const tags = Array.isArray(def.tags) ? def.tags : [];
  for (const rule of policy.sequence || []) {
    const fromTaint = rule.after.some((t) => taints.includes(t));
    const toTool = tags.some((t) => rule.denyTags.includes(t));
    if (fromTaint && toTool) {
      return {
        decision: 'deny',
        code: rule.code || CODES.sequence,
        layer: LAYER.sequence,
        reason: rule.reason || `blocked: tool carries ${tags.filter((t) => rule.denyTags.includes(t)).join(', ')} after ${rule.after.filter((t) => taints.includes(t)).join(', ')} earlier in this session`,
      };
    }
  }

  // L5 approval
  let usedApproval = null;
  if (requiresApproval(def)) {
    const approvalId = await computeApprovalId(tool, paramsFingerprint, digest);
    const matches = (approvals || []).filter((a) => isPlainObject(a) && a.approvalId === approvalId && approvalEligible(a, nowUnix));
    const rec = matches.length ? matches[matches.length - 1] : null; // append-only ledger: last eligible record wins
    if (!rec) {
      return {
        decision: 'approval_required', code: CODES.approvalRequired, layer: LAYER.approval, approvalId,
        reason: 'this call requires a signed approval bound to the exact arguments before it can run',
      };
    }
    const check = await verifyApproval(policy, rec, { tool, paramsFingerprint, digest, nowUnix });
    if (!check.ok) return { decision: 'deny', code: check.code, layer: LAYER.approval, reason: check.reason, approvalId };
    usedApproval = { approvalId, approver: rec.approver, issuedAt: rec.issuedAt, expiresAt: rec.expiresAt };
  }

  // L6 allow
  return {
    decision: 'allow', code: CODES.allow, layer: LAYER.allow,
    reason: usedApproval ? 'approved by a trusted approver and allowed by policy' : 'allowed by policy',
    approval: usedApproval,
  };
}

/** Taints accumulate only after an allowed call (approved calls included). */
/** Compact, deterministic guard summary recorded in receipts and replayable from the call. */
export function summarizeGuardDecision(d) {
  if (!d || typeof d !== 'object') return null;
  return {
    verdict: typeof d.verdict === 'string' ? d.verdict : null,
    code: typeof d.errorCode === 'string' ? d.errorCode : null,
    redline: d.redline && typeof d.redline.id === 'string' ? d.redline.id : null,
    sequence: d.sequence && typeof d.sequence.ruleId === 'string' ? d.sequence.ruleId : null,
  };
}

/**
 * Compose the optional omni-guard verdict with a TrustGate decision (guard is
 * an additional, fail-closed layer; it can only block or require approval):
 * - base deny wins (the earlier TrustGate layer is reported unchanged);
 * - guard `block` turns an allow/approval into deny / GUARD_BLOCKED;
 * - guard `approve`/`confirm` over a base `allow` requires an approval bound to
 *   the exact args+policy; a valid signed approval for that id still allows.
 * The same function is used by the gateway and by offline replay, so guard
 * composition cannot drift from verification.
 */
export async function applyGuardVerdict({ base, guardDecision, tool, paramsFingerprint, digest, policy, approvals, nowUnix }) {
  if (!guardDecision) return base;
  if (!base || base.decision === 'deny') return base;
  if (guardDecision.verdict === 'block') {
    const hit = (guardDecision.redline && guardDecision.redline.id)
      || (guardDecision.sequence && guardDecision.sequence.ruleId)
      || guardDecision.errorCode
      || 'redline';
    return {
      decision: 'deny', code: CODES.guardBlocked, layer: LAYER.redline,
      reason: `omni-guard blocked this call (${hit})`, guardBlocked: hit,
    };
  }
  if ((guardDecision.verdict === 'approve' || guardDecision.verdict === 'confirm') && base.decision === 'allow') {
    const approvalId = await computeApprovalId(tool, paramsFingerprint, digest);
    const matches = (approvals || []).filter((a) => isPlainObject(a) && a.approvalId === approvalId && approvalEligible(a, nowUnix));
    const rec = matches.length ? matches[matches.length - 1] : null;
    if (rec) {
      const chk = await verifyApproval(policy, rec, { tool, paramsFingerprint, digest, nowUnix });
      if (chk.ok) {
        return {
          decision: 'allow', code: CODES.allow, layer: LAYER.allow,
          reason: 'approved by a trusted approver and required by omni-guard',
          approval: { approvalId, approver: rec.approver, issuedAt: rec.issuedAt, expiresAt: rec.expiresAt },
          guardEscalated: true,
        };
      }
    }
    return {
      decision: 'approval_required', code: CODES.approvalRequired, layer: LAYER.approval, approvalId,
      reason: 'omni-guard requires an explicit approval bound to the exact arguments', guardEscalated: true,
    };
  }
  return base;
}

/**
 * Compose recorded external-plugin verdicts with a TrustGate decision.
 *
 * Plugins are additional fail-closed gates AFTER the core six layers and the
 * optional verified guard. They can only tighten:
 *   - base deny wins unchanged;
 *   - any plugin deny -> deny / PLUGIN_BLOCKED (or PLUGIN_FAILED if the plugin
 *     failed/timed out/protocol-error) at layer 7;
 *   - any plugin approval_required over a base allow -> APPROVAL_REQUIRED
 *     unless a valid signed approval for the exact args+policy exists, in which
 *     case allow with that approval used;
 *   - otherwise the base decision is unchanged.
 *
 * The gateway records each plugin verdict in the receipt; the verifier replays
 * this composition from the recorded verdicts (it cannot re-execute arbitrary
 * external plugins). Plugin truth is deployment trust; the signature binds the
 * recorded verdicts and the plugin manifest/config digests.
 */
export async function applyPluginVerdicts({ base, verdicts, tool, paramsFingerprint, digest, policy, approvals, nowUnix }) {
  if (!base || base.decision === 'deny') return base;
  if (!Array.isArray(verdicts) || verdicts.length === 0) return base;
  const denies = verdicts.filter((v) => v && v.decision === 'deny');
  if (denies.length > 0) {
    const failed = denies.some((v) => v.code === CODES.pluginFailed);
    const first = denies.find((v) => (failed ? v.code === CODES.pluginFailed : v.code !== CODES.pluginFailed)) || denies[0];
    const code = failed ? CODES.pluginFailed : CODES.pluginBlocked;
    return {
      decision: 'deny', code, layer: LAYER.plugin,
      reason: `plugin ${first.name} blocked this call${first.reason ? `: ${first.reason}` : ''}`,
      pluginBlocked: first.name, pluginFailed: failed,
    };
  }
  const escalations = verdicts.filter((v) => v && v.decision === 'approval_required');
  if (escalations.length > 0 && base.decision === 'allow') {
    const approvalId = await computeApprovalId(tool, paramsFingerprint, digest);
    const matches = (approvals || []).filter((a) => isPlainObject(a) && a.approvalId === approvalId && approvalEligible(a, nowUnix));
    const rec = matches.length ? matches[matches.length - 1] : null;
    if (rec) {
      const chk = await verifyApproval(policy, rec, { tool, paramsFingerprint, digest, nowUnix });
      if (chk.ok) {
        return {
          decision: 'allow', code: CODES.allow, layer: LAYER.allow,
          reason: `approved by a trusted approver and required by plugin ${escalations[0].name}`,
          approval: { approvalId, approver: rec.approver, issuedAt: rec.issuedAt, expiresAt: rec.expiresAt },
          pluginEscalated: true,
        };
      }
    }
    return {
      decision: 'approval_required', code: CODES.approvalRequired, layer: LAYER.approval, approvalId,
      reason: `plugin ${escalations[0].name} requires an explicit approval bound to the exact arguments`,
      pluginEscalated: true, pluginEscalation: escalations.map((v) => v.name),
    };
  }
  return base;
}

export function nextTaints(taints, policy, tool, decision) {
  if (!decision || decision.decision !== 'allow') return taints;
  const tags = toolTags(policy, tool);
  if (!tags.length) return taints;
  return Array.from(new Set([...(taints || []), ...tags]));
}
