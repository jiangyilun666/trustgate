// TrustGate evidence verifier — shared by Node CLI, the Python-independent port, and the browser.
// No Node-specific APIs: only WebCrypto (globalThis.crypto) and pure JS.
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Verify } from './crypto.mjs';
import { evaluate, policyDigest, verifyApproval, nextTaints, applyGuardVerdict, summarizeGuardDecision, applyPluginVerdicts } from './engine.mjs';
import { validatePluginBinding, validatePluginVerdicts } from './plugin-schema.mjs';
import { createGuard } from '../vendor/omni-guard/guard.js';
import { GUARD_ATTESTATION_PIN } from './guard-attestation.mjs';
import { deriveGuardConfig } from './guard-policy.mjs';

export const EVIDENCE_FORMAT = 'trustgate.evidence/v1';
export const GENESIS_HASH = '0'.repeat(64);

/**
 * Verify a TrustGate evidence bundle end to end:
 *   format -> policy digest -> signature -> receipt hash chain -> call/receipt fingerprints
 *   -> approval records -> deterministic replay of every decision -> counts.
 *
 * @param {object} bundle
 * @param {{ publicKey?: string, requireSignature?: boolean }} [options] pinned raw Ed25519 public key (base64url)
 * @returns {Promise<{ok:boolean, errors:object[], checks:object, replay:object[], summary:object|null}>}
 */
export async function verifyEvidence(bundle, options = {}) {
  const requireSignature = options.requireSignature !== false;
  const errors = [];
  const add = (code, message, extra = {}) => errors.push({ code, message, ...extra });
  const checks = { format: false, policyDigest: false, signature: null, chain: false, fingerprints: false, approvals: false, replay: false, counts: false, guard: null, plugins: null };
  const replay = [];
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    add('E_FORMAT', 'evidence must be a JSON object');
    return { ok: false, errors, checks, replay, summary: null };
  }
  if (bundle.format !== EVIDENCE_FORMAT || bundle.version !== 1) {
    add('E_FORMAT', `unsupported evidence format: ${bundle.format}/${bundle.version} (expected ${EVIDENCE_FORMAT} / 1)`);
  } else {
    checks.format = true;
  }

  // ---- policy snapshot
  const policy = bundle.policy && bundle.policy.raw;
  let digest = null;
  try {
    digest = await policyDigest(policy);
  } catch (e) {
    add('E_POLICY', `invalid policy snapshot: ${e.message}`);
  }
  if (digest && bundle.policy && bundle.policy.digest === digest) checks.policyDigest = true;
  else if (digest) add('E_POLICY_DIGEST', 'bundle.policy.digest does not match sha256(canonical(bundle.policy.raw))');

  // ---- optional verified-guard binding (omni-guard 0.4.0, vendored kernel)
  let guardKernel = null;
  let guardNowMs = 0;
  const guardBlock = bundle.guard;
  if (guardBlock !== undefined && guardBlock !== null) {
    checks.guard = false;
    if (typeof guardBlock !== 'object' || Array.isArray(guardBlock) || guardBlock.format !== 'omni-guard.binding/v1') {
      add('E_GUARD_FORMAT', 'guard binding must use format omni-guard.binding/v1');
    } else if (guardBlock.version !== GUARD_ATTESTATION_PIN.version) {
      add('E_GUARD_VERSION', `guard kernel version ${guardBlock.version} does not match the pinned ${GUARD_ATTESTATION_PIN.version}`);
    } else {
      let configDigest = null;
      try { configDigest = await sha256Hex(canonical(guardBlock.config)); } catch (e) { add('E_GUARD_CONFIG', `guard config is not canonicalizable: ${e.message}`); }
      if (configDigest !== guardBlock.configDigest) add('E_GUARD_CONFIG', 'guard config does not match guard.configDigest');
      const att = guardBlock.attestation && typeof guardBlock.attestation === 'object' ? guardBlock.attestation : {};
      if (att.contentDigest !== GUARD_ATTESTATION_PIN.contentDigest) add('E_GUARD_ATTESTATION', 'guard attestation digest does not match the pinned bounded verification report');
      if (att.bounded !== true || att.overallOk !== true) add('E_GUARD_ATTESTATION', 'guard attestation is not bounded+ok');
      let drift = false;
      if (guardBlock.source === 'policy') {
        try {
          const derived = deriveGuardConfig(policy);
          if (canonical(derived) !== canonical(guardBlock.config)) {
            drift = true;
            add('E_GUARD_POLICY_DRIFT', 'guard config does not match deriveGuardConfig(policy) for source=policy');
          }
        } catch (e) {
          drift = true;
          add('E_GUARD_POLICY_DRIFT', `cannot derive guard config from policy: ${e.message}`);
        }
      } else if (guardBlock.source !== 'file' && guardBlock.source !== undefined) {
        drift = true;
        add('E_GUARD_FORMAT', `unknown guard source: ${String(guardBlock.source)}`);
      }
      if (!drift && configDigest === guardBlock.configDigest && att.contentDigest === GUARD_ATTESTATION_PIN.contentDigest && att.bounded === true && att.overallOk === true) {
        try { guardKernel = createGuard({ ...guardBlock.config, now: () => guardNowMs }); checks.guard = true; } catch (e) { add('E_GUARD_CONFIG', `guard config is invalid: ${e.message}`); }
      }
    }
  }

  // ---- signature
  // ---- optional external plugin binding (API v1). Validation is structural +
  // digest re-computation; external plugin processes are NOT re-executed by the
  // verifier. Recorded verdicts are composed in replay (see below).
  let pluginBinding = null;
  const pluginsBlock = bundle.plugins;
  if (pluginsBlock !== undefined && pluginsBlock !== null) {
    checks.plugins = false;
    const pv = await validatePluginBinding(pluginsBlock);
    for (const e of pv.errors) add(e.code, e.message);
    let toolsListOk = true;
    if (pluginsBlock && pluginsBlock.toolsList !== undefined) {
      if (!Array.isArray(pluginsBlock.toolsList)) {
        toolsListOk = false;
        add('E_PLUGIN_TOOLSLIST', 'plugins.toolsList must be an array');
      } else {
        for (let ti = 0; ti < pluginsBlock.toolsList.length; ti++) {
          const entry = pluginsBlock.toolsList[ti];
          if (!entry || typeof entry !== 'object' || Array.isArray(entry) || !Number.isInteger(entry.seq) || typeof entry.ok !== 'boolean') {
            toolsListOk = false;
            add('E_PLUGIN_TOOLSLIST', `plugins.toolsList[${ti}] is malformed`);
          } else if (entry.ok && (!Array.isArray(entry.blocked) || entry.blocked.some((x) => typeof x !== 'string'))) {
            toolsListOk = false;
            add('E_PLUGIN_TOOLSLIST', `plugins.toolsList[${ti}].blocked must be an array of strings`);
          }
        }
      }
    }
    if (pv.ok && toolsListOk) {
      pluginBinding = pv.plugins;
      checks.plugins = true;
    }
  }

  const sig = bundle.signature;
  if (sig && typeof sig === 'object') {
    if (sig.alg !== 'Ed25519' || typeof sig.value !== 'string' || typeof sig.publicKey !== 'string' || !sig.value || !sig.publicKey) {
      checks.signature = false;
      add('E_SIGNATURE', 'signature block is malformed');
    } else {
      if (options.publicKey && options.publicKey !== sig.publicKey) {
        add('E_KEY_MISMATCH', 'evidence is signed by a different key than the pinned public key');
      }
      const unsigned = { ...bundle };
      delete unsigned.signature;
      let ok = false;
      try {
        ok = await ed25519Verify(sig.publicKey, sig.value, canonical(unsigned));
      } catch (e) {
        add('E_SIGNATURE', `signature check failed: ${e.message}`);
      }
      checks.signature = ok;
      if (!ok) add('E_SIGNATURE', 'evidence signature does not verify');
    }
  } else if (requireSignature) {
    checks.signature = false;
    add('E_UNSIGNED', 'evidence is not signed (and signature verification is required)');
  }

  // ---- calls / receipts / hash chain
  const calls = Array.isArray(bundle.calls) ? bundle.calls : [];
  const receipts = Array.isArray(bundle.receipts) ? bundle.receipts : [];
  if (!Array.isArray(bundle.calls) || !Array.isArray(bundle.receipts)) add('E_FORMAT', 'calls and receipts must be arrays');
  if (calls.length !== receipts.length) add('E_COUNT', `calls (${calls.length}) and receipts (${receipts.length}) length mismatch`);

  let prev = GENESIS_HASH;
  let chainOk = true;
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i] || {};
    const body = { ...r };
    delete body.hash;
    const hash = r.hash;
    if (body.prevHash !== prev) {
      chainOk = false;
      add('E_CHAIN', `receipt ${i + 1}: prevHash does not match the previous receipt hash`, { seq: i + 1 });
    }
    let h = null;
    try {
      h = await sha256Hex(canonical(body));
    } catch (e) {
      chainOk = false;
      add('E_HASH', `receipt ${i + 1}: cannot be canonicalized: ${e.message}`, { seq: i + 1 });
    }
    if (h !== hash) {
      chainOk = false;
      add('E_HASH', `receipt ${i + 1}: hash mismatch (receipt content was changed)`, { seq: i + 1 });
    }
    prev = typeof hash === 'string' ? hash : prev;
  }
  if (bundle.chainHead !== undefined && prev !== bundle.chainHead) {
    chainOk = false;
    add('E_CHAIN_HEAD', 'chainHead does not match the last receipt hash');
  }
  checks.chain = chainOk;

  // ---- fingerprints + call/receipt alignment
  let fpOk = true;
  for (let i = 0; i < calls.length; i++) {
    const c = calls[i] || {};
    const r = receipts[i] || {};
    let fp;
    try {
      fp = await sha256Hex(canonical(c.arguments === undefined ? {} : c.arguments));
    } catch (e) {
      fpOk = false;
      add('E_CANONICAL', `call ${i + 1}: arguments are not canonicalizable: ${e.message}`, { seq: i + 1 });
      continue;
    }
    if (fp !== c.paramsFingerprint) {
      fpOk = false;
      add('E_FINGERPRINT', `call ${i + 1}: arguments do not match paramsFingerprint`, { seq: i + 1 });
    }
    if (r.seq !== i + 1 || r.tool !== c.tool || r.paramsFingerprint !== fp || r.policyDigest !== digest) {
      fpOk = false;
      add('E_CALL_RECEIPT', `call ${i + 1}: does not match its receipt (seq / tool / fingerprint / policyDigest)`, { seq: i + 1 });
    }
  }
  checks.fingerprints = fpOk;

  // ---- approvals used
  const approvalsUsed = Array.isArray(bundle.approvalsUsed) ? bundle.approvalsUsed : [];
  let approvalsOk = true;
  if (digest) {
    const usage = new Map();
    for (const r of receipts) if (r && r.approvalId) usage.set(r.approvalId, r.ts);
    for (const rec of approvalsUsed) {
      const ts = rec && usage.get(rec.approvalId);
      const nowUnix = ts ? Date.parse(ts) / 1000 : Date.parse((rec && rec.issuedAt) || 0) / 1000;
      let chk;
      try {
        chk = await verifyApproval(policy, rec, { tool: rec.tool, paramsFingerprint: rec.paramsFingerprint, digest, nowUnix });
      } catch (e) {
        chk = { ok: false, code: 'APPROVAL_INVALID', reason: e.message };
      }
      if (!chk.ok) {
        approvalsOk = false;
        add(chk.code, `approval ${rec && rec.approvalId}: ${chk.reason}`);
      }
    }
    for (const r of receipts) {
      if (r && r.approvalId && !approvalsUsed.some((a) => a && a.approvalId === r.approvalId)) {
        approvalsOk = false;
        add('E_APPROVAL_MISSING', `receipt ${r.seq}: approval record ${r.approvalId} is missing from approvalsUsed`);
      }
    }
  } else {
    approvalsOk = false;
  }
  checks.approvals = approvalsOk;

  // ---- deterministic replay
  let replayOk = false;
  if (digest && checks.policyDigest) {
    replayOk = true;
    let taints = [];
    for (let i = 0; i < calls.length; i++) {
      const c = calls[i] || {};
      const r = receipts[i] || {};
      let d;
      const argsNow = c.arguments === undefined ? {} : c.arguments;
      try {
        d = await evaluate(policy, {
          tool: c.tool,
          args: argsNow,
          paramsFingerprint: c.paramsFingerprint,
          policyDigest: digest,
          taints,
          killSwitch: c.killSwitch === true,
          approvals: approvalsUsed,
          nowUnix: Date.parse(r.ts) / 1000,
        });
        if (guardKernel) {
          guardNowMs = Date.parse(r.ts);
          if (guardKernel.taint) guardKernel.taint.setSessionLabels(taints);
          const gd = guardKernel.evaluate(c.tool, argsNow);
          const gs = summarizeGuardDecision(gd);
          if (canonical(gs) !== canonical(r.guard === undefined ? null : r.guard)) {
            replayOk = false;
            add('E_GUARD_REPLAY', `call ${i + 1}: omni-guard verdict does not reproduce (recomputed ${gs.verdict}/${gs.code} vs recorded ${r.guard ? `${r.guard.verdict}/${r.guard.code}` : 'missing'})`, { seq: i + 1 });
          }
          d = await applyGuardVerdict({
            base: d, guardDecision: gd, tool: c.tool, paramsFingerprint: c.paramsFingerprint,
            digest, policy, approvals: approvalsUsed, nowUnix: Date.parse(r.ts) / 1000,
          });
        } else if (guardBlock && r.guard !== undefined) {
          replayOk = false;
          add('E_GUARD_REPLAY', `call ${i + 1}: guard binding is present but the guard kernel could not be replayed`, { seq: i + 1 });
        } else if (!guardBlock && r.guard !== undefined) {
          replayOk = false;
          add('E_GUARD_REPLAY', `call ${i + 1}: receipt carries a guard verdict but the bundle has no guard binding`, { seq: i + 1 });
        }
      } catch (e) {
        replayOk = false;
        add('E_REPLAY_ERROR', `call ${i + 1}: replay failed: ${e.message}`, { seq: i + 1 });
        break;
      }
      if (pluginBinding) {
        const names = pluginBinding.map((p) => p.name);
        const rv = r.plugins;
        const baseDeny = d.decision === 'deny';
        const verrs = validatePluginVerdicts(rv, names, { baseDeny });
        if (verrs.length) {
          replayOk = false;
          checks.plugins = false;
          for (const e of verrs) add('E_PLUGIN_REPLAY', `call ${i + 1}: ${e.message}`, { seq: i + 1 });
        } else {
          d = await applyPluginVerdicts({
            base: d, verdicts: rv, tool: c.tool, paramsFingerprint: c.paramsFingerprint,
            digest, policy, approvals: approvalsUsed, nowUnix: Date.parse(r.ts) / 1000,
          });
        }
      } else if (r.plugins !== undefined) {
        replayOk = false;
        checks.plugins = false;
        add('E_PLUGIN_BINDING', `call ${i + 1}: receipt carries plugin verdicts but the bundle has no plugins binding`, { seq: i + 1 });
      }
      const recApproval = (d.approval && d.approval.approvalId) || null;
      const recRequest = d.approvalId || (d.approval && d.approval.approvalId) || null;
      const match = d.decision === r.decision && d.code === r.code && d.layer === r.layer
        && recApproval === (r.approvalId || null) && recRequest === (r.requestId || null);
      if (!match) {
        replayOk = false;
        add('E_REPLAY', `call ${i + 1}: decision does not reproduce — recomputed ${d.code} (layer ${d.layer}) vs recorded ${r.code || 'missing'} (layer ${r.layer === undefined ? '?' : r.layer})`, { seq: i + 1 });
      }
      replay.push({
        seq: i + 1,
        tool: c.tool,
        recomputed: { decision: d.decision, code: d.code, layer: d.layer, approvalId: recApproval, requestId: recRequest },
        recorded: { decision: r.decision || null, code: r.code || null, layer: r.layer === undefined ? null : r.layer, approvalId: r.approvalId || null, requestId: r.requestId || null },
        match,
      });
      taints = nextTaints(taints, policy, c.tool, d);
    }
    if (!replayOk) add('E_REPLAY', 'one or more decisions are not reproducible from the policy snapshot, calls and approvals');
  }
  checks.replay = replayOk;

  // ---- counts
  const expected = { calls: receipts.length, allow: 0, deny: 0, approvalRequired: 0 };
  for (const r of receipts) {
    if (r && r.decision === 'allow') expected.allow++;
    else if (r && r.decision === 'approval_required') expected.approvalRequired++;
    else expected.deny++;
  }
  const counts = bundle.counts;
  if (counts && counts.calls === expected.calls && counts.allow === expected.allow && counts.deny === expected.deny && counts.approvalRequired === expected.approvalRequired) {
    checks.counts = true;
  } else {
    add('E_COUNTS', 'bundle.counts does not match the receipts');
  }

  const summary = {
    calls: calls.length,
    allow: expected.allow,
    deny: expected.deny,
    approvalRequired: expected.approvalRequired,
    signed: checks.signature === true,
    keyId: (sig && sig.keyId) || null,
    chainHead: prev,
    decisions: receipts.map((r) => ({ seq: r.seq, tool: r.tool, code: r.code, decision: r.decision, layer: r.layer })),
  };
  return { ok: errors.length === 0, errors, checks, replay, summary };
}
