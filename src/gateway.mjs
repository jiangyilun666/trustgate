// TrustGate MCP trust gateway: a stdio JSON-RPC proxy between an MCP client and an MCP server.
//
//   client  <--stdio-->  [trustgate wrap policy]  <--stdio-->  MCP server
//
// Only the tools surface is policed: tools/list is filtered to the catalog, tools/call is
// evaluated BEFORE the request is forwarded. Denied / approval-required calls never reach the
// server. Every call yields a receipt (hash-chained) and, with a key, a signed evidence bundle.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { canonical } from './canonical.mjs';
import { sha256Hex, ed25519Sign } from './crypto.mjs';
import { keyIdFor } from './crypto.mjs';
import {
  evaluate, policyDigest, computeFingerprint, nextTaints, validatePolicy, CODES,
  applyGuardVerdict, summarizeGuardDecision, applyPluginVerdicts,
} from './engine.mjs';
import { loadPluginManifests, pluginBindingOf, PluginManager } from './plugins.mjs';
import { createGuard } from '../vendor/omni-guard/guard.js';
import { deriveGuardConfig } from './guard-policy.mjs';
import { OMNI_GUARD_VERSION } from '../vendor/omni-guard/version.js';
import { maskArguments, DEFAULT_MASK_KEYS } from './mask.mjs';
import { loadPrivateKey } from './keys.mjs';
import { ensureParent, appendJsonl, readApprovals, readPending, writeJsonAtomic } from './store.mjs';
import { EVIDENCE_FORMAT, GENESIS_HASH } from './verify.mjs';

const DENY_JSONRPC_CODE = -32050;
const ERROR_JSONRPC_CODE = -32051;
const GUARD_META_TOOL = {
  name: 'trustgate_guard_attestation',
  description: 'Read-only TrustGate meta tool: return the pinned bounded-verification attestation of the omni-guard kernel enforced by this gateway (version, guard source, config digest, report content digest, property/mutant/invariant counts, scope). It never calls the upstream MCP server and never changes policy state. Available only when the verified-guard layer is enabled.',
  inputSchema: { type: 'object', properties: {}, additionalProperties: false },
};

const GUARD_ATTESTATION = (() => {
  try {
    const report = JSON.parse(readFileSync(new URL('../vendor/omni-guard/verification-report.json', import.meta.url), 'utf8'));
    if (!report || report.tool?.name !== 'omni-guard' || typeof report.contentDigest !== 'string') return null;
    return {
      contentDigest: report.contentDigest,
      bounded: report.summary?.bounded === true,
      overallOk: report.summary?.ok === true,
      checkedStates: report.summary?.policyStatesChecked ?? null,
      policyProperties: `${report.summary?.policyPropertiesHolding ?? '?'}/${report.summary?.policyPropertiesTotal ?? '?'}`,
      approvalInvariants: `${report.summary?.approvalInvariantsHolding ?? '?'}/${report.summary?.approvalInvariantsTotal ?? '?'}`,
      approvalSequences: report.summary?.approvalSequencesChecked ?? null,
      sequenceProperties: `${report.summary?.sequencePropertiesHolding ?? '?'}/${report.summary?.sequencePropertiesTotal ?? '?'}`,
      mutants: `${report.summary?.mutantsCaught ?? '?'}/${report.summary?.mutantsTotal ?? '?'}`,
      negativeControls: `${report.summary?.approvalNegativeControlsCaught ?? '?'}/${report.summary?.approvalNegativeControlsTotal ?? '?'}`,
      scope: typeof report.scope?.statement === 'string' ? report.scope.statement : null,
    };
  } catch { return null; }
})();

function isPlainObject(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
function clampReason(v) { return typeof v === 'string' ? v.slice(0, 500) : undefined; }

function randomHex(bytes) {
  const u8 = new Uint8Array(bytes);
  crypto.getRandomValues(u8);
  return Array.from(u8).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function runGateway(opts) {
  const quiet = !!opts.quiet;
  const log = (...args) => { if (!quiet) process.stderr.write('[trustgate] ' + args.join(' ') + '\n'); };

  const policy = JSON.parse(opts.policyText);
  validatePolicy(policy);
  const digest = await policyDigest(policy);
  const maskKeys = (policy.audit && policy.audit.maskKeys) || DEFAULT_MASK_KEYS;
  const exposeOnlyListed = policy.exposeOnlyListed !== false;

  let issuerPrivateJwk = null;
  let issuerPublicKey = null;
  let issuerKeyId = null;
  if (opts.keyFile) {
    issuerPrivateJwk = loadPrivateKey(opts.keyFile);
    issuerPublicKey = issuerPrivateJwk.x;
    issuerKeyId = await keyIdFor(issuerPublicKey);
  }

  for (const f of [opts.auditFile, opts.evidenceFile, opts.approvalsFile, opts.pendingFile]) ensureParent(f);

  // Evidence + audit are per gateway session; approvals/pending ledgers persist across sessions.
  if (opts.auditFile) writeFileSync(opts.auditFile, '');
  let auditPrev = GENESIS_HASH;
  let chainHead = GENESIS_HASH;
  let seq = 0;
  let taints = [];
  let writeChain = Promise.resolve();
  let finalWritten = false;

  // Optional verified-guard layer (omni-guard 0.4.0 vendored kernel). It is an
  // additional fail-closed gate; TrustGate's own six layers still run. When no
  // guard config is supplied, behaviour and evidence shape are unchanged.
  const guardSource = opts.guardSource || (opts.guardConfig ? 'file' : null);
  if (guardSource !== null && guardSource !== 'policy' && guardSource !== 'file') throw new Error('guardSource must be "policy" or "file"');
  const guardConfig = guardSource === 'policy' ? deriveGuardConfig(policy) : (opts.guardConfig || null);
  // Deterministic guard clock: the runtime pins it to the receipt timestamp,
  // and replay does the same, so time-based guard rules reproduce exactly.
  let guardNowMs = Date.now();
  const guard = guardConfig ? createGuard({ ...guardConfig, now: () => guardNowMs }) : null;
  let guardMeta = null;
  if (guard) {
    if (!GUARD_ATTESTATION || !GUARD_ATTESTATION.bounded || !GUARD_ATTESTATION.overallOk) {
      throw new Error('omni-guard verification report is missing or not ok; refusing guarded mode');
    }
    guardMeta = {
      format: 'omni-guard.binding/v1',
      version: OMNI_GUARD_VERSION,
      source: guardSource,
      config: guardConfig,
      configDigest: await sha256Hex(canonical(guardConfig)),
      attestation: {
        contentDigest: GUARD_ATTESTATION.contentDigest,
        bounded: GUARD_ATTESTATION.bounded,
        overallOk: GUARD_ATTESTATION.overallOk,
      },
    };
  }

  // External security plugins (API v1): loaded/validated before the session
  // starts; any manifest/entry-digest error aborts startup (fail-closed).
  const pluginPaths = Array.isArray(opts.pluginPaths) ? opts.pluginPaths : [];
  const pluginLoaded = loadPluginManifests(pluginPaths, opts.pluginConfigFile || null);
  const pluginManager = pluginLoaded.length ? new PluginManager(pluginLoaded) : null;
  const pluginBinding = pluginManager ? pluginBindingOf(pluginLoaded) : null;

  const sessionId = randomHex(16);
  const startedAt = new Date().toISOString();
  const evidence = {
    format: EVIDENCE_FORMAT,
    version: 1,
    issuer: opts.issuer || 'trustgate',
    sessionId,
    startedAt,
    policy: { name: policy.name, digest, raw: policy },
    calls: [],
    receipts: [],
    approvalsUsed: [],
    counts: { calls: 0, allow: 0, deny: 0, approvalRequired: 0 },
    chainHead: GENESIS_HASH,
    signature: null,
  };
  if (guardMeta) evidence.guard = guardMeta;
  if (pluginBinding) evidence.plugins = pluginBinding;

  function countDecisions() {
    const counts = { calls: evidence.receipts.length, allow: 0, deny: 0, approvalRequired: 0 };
    for (const r of evidence.receipts) {
      if (r.decision === 'allow') counts.allow++;
      else if (r.decision === 'approval_required') counts.approvalRequired++;
      else counts.deny++;
    }
    return counts;
  }

  async function snapshot() {
    evidence.chainHead = chainHead;
    evidence.counts = countDecisions();
    const unsigned = { ...evidence };
    delete unsigned.signature;
    if (issuerPrivateJwk) {
      const value = await ed25519Sign(issuerPrivateJwk, canonical(unsigned));
      evidence.signature = { alg: 'Ed25519', keyId: issuerKeyId, publicKey: issuerPublicKey, value, signedAt: new Date().toISOString() };
    } else {
      evidence.signature = null;
    }
    return evidence;
  }

  function persist() {
    writeChain = writeChain.then(async () => {
      const snap = await snapshot();
      if (opts.evidenceFile) writeJsonAtomic(opts.evidenceFile, snap);
    });
    return writeChain;
  }

  ensureParent(opts.evidenceFile);
  ensureParent(opts.auditFile);

  const [cmd, ...args] = opts.serverCmd;
  const child = spawn(cmd, args, { stdio: ['pipe', 'pipe', 'inherit'] });
  child.on('error', (err) => {
    process.stderr.write('[trustgate] failed to start MCP server: ' + err.message + '\n');
    process.exit(1);
  });

  const pendingListIds = new Set();

  function sendToClient(obj) {
    try { process.stdout.write(JSON.stringify(obj) + '\n'); } catch { /* client went away */ }
  }
  function forwardToServer(raw) {
    try { child.stdin.write(raw.replace(/\r$/, '') + '\n'); } catch { /* server went away */ }
  }
  function denyResponse(msg, decision, fingerprint, guardSummary) {
    const data = {
      gateway: 'trustgate',
      code: decision.code,
      decision: decision.decision,
      layer: decision.layer,
      reason: decision.reason,
      tool: msg.params && msg.params.name,
      paramsFingerprint: fingerprint,
      policyDigest: digest,
    };
    if (guardSummary) data.guard = guardSummary;
    if (decision.pluginBlocked) data.pluginBlocked = decision.pluginBlocked;
    if (decision.pluginEscalated) data.pluginEscalated = true;
    if (decision.pluginFailed !== undefined) data.pluginFailed = decision.pluginFailed;
    if (decision.approvalId) {
      data.approvalId = decision.approvalId;
      data.requestId = decision.approvalId;
      data.hint = `approve with: trustgate approve --pending ${opts.pendingFile} --approvals ${opts.approvalsFile} --request ${decision.approvalId} --approver <name> --key <approver.key.json>`;
    }
    return {
      jsonrpc: '2.0',
      id: msg.id === undefined ? null : msg.id,
      error: { code: DENY_JSONRPC_CODE, message: decision.code, data },
    };
  }

  async function handleToolCall(msg, raw) {
    const params = (msg.params && typeof msg.params === 'object') ? msg.params : {};
    const tool = typeof params.name === 'string' ? params.name : '';
    const callArgs = params.arguments === undefined ? {} : params.arguments;
    // Read-only meta tool: exposes the pinned verification attestation over MCP.
    // It is answered by the gateway itself, never forwarded, not a policy call
    // and not counted as an upstream call in evidence.
    if (guard && tool === GUARD_META_TOOL.name) {
      const payload = {
        format: 'trustgate.guard_attestation/v1',
        guardVersion: OMNI_GUARD_VERSION,
        source: guardMeta.source,
        configDigest: guardMeta.configDigest,
        verification: GUARD_ATTESTATION,
      };
      sendToClient({
        jsonrpc: '2.0',
        id: msg.id === undefined ? null : msg.id,
        result: { content: [{ type: 'text', text: JSON.stringify(payload) }], structuredContent: payload },
      });
      return;
    }
    let fingerprint;
    try {
      fingerprint = await computeFingerprint(callArgs);
    } catch (e) {
      sendToClient({ jsonrpc: '2.0', id: msg.id === undefined ? null : msg.id, error: { code: ERROR_JSONRPC_CODE, message: 'TRUSTGATE_ERROR', data: { gateway: 'trustgate', code: 'E_CANONICAL', reason: `arguments are not canonicalizable: ${e.message}` } } });
      return;
    }
    const ts = new Date().toISOString();
    const nowUnix = Date.parse(ts) / 1000;
    guardNowMs = Date.parse(ts);
    const killSwitch = !!(opts.killFile && existsSync(opts.killFile));
    const approvals = readApprovals(opts.approvalsFile);

    let decision;
    let guardSummary = null;
    try {
      decision = await evaluate(policy, {
        tool, args: callArgs, paramsFingerprint: fingerprint, policyDigest: digest,
        taints, killSwitch, approvals, nowUnix,
      });
      if (guard) {
        // Shared tag-taint model: pass TrustGate's current session tags to the
        // guard's tracker; policy-derived tag rules re-evaluate them.
        if (guard.taint) guard.taint.setSessionLabels(taints);
        const guardDecision = guard.evaluate(tool, callArgs);
        guardSummary = summarizeGuardDecision(guardDecision);
        decision = await applyGuardVerdict({
          base: decision, guardDecision, tool, paramsFingerprint: fingerprint,
          digest, policy, approvals, nowUnix,
        });
      }
    } catch (e) {
      sendToClient({ jsonrpc: '2.0', id: msg.id === undefined ? null : msg.id, error: { code: ERROR_JSONRPC_CODE, message: 'TRUSTGATE_ERROR', data: { gateway: 'trustgate', code: 'E_EVALUATE', reason: e.message } } });
      return;
    }

    // External plugin hooks: only after the core+guard decision, and only when
    // the base decision is not already deny (base deny always wins and plugins
    // are not given its arguments). Any plugin failure becomes a deny verdict.
    let pluginVerdicts = [];
    if (pluginManager) {
      if (decision.decision !== 'deny') {
        for (const loadedPlugin of pluginLoaded) {
          const pname = loadedPlugin.manifest.name;
          const params = {
            apiVersion: 1, hook: 'tool.call', policy: { name: policy.name, digest }, session: { id: sessionId },
            config: loadedPlugin.config, tool: { name: tool },
          };
          if (pluginManager.hasCapability(pname, 'args:read')) params.arguments = callArgs;
          try {
            const result = await pluginManager.call(pname, params);
            if (!isPlainObject(result)) throw new Error('result must be a JSON object');
            const decisionValue = result.decision === undefined ? 'allow' : result.decision;
            if (decisionValue === 'allow') {
              pluginVerdicts.push({ name: pname, decision: 'allow', code: null });
            } else if (decisionValue === 'deny') {
              pluginVerdicts.push({ name: pname, decision: 'deny', code: CODES.pluginBlocked, ...(clampReason(result.reason) ? { reason: clampReason(result.reason) } : {}) });
            } else if (decisionValue === 'approval_required') {
              pluginVerdicts.push({ name: pname, decision: 'approval_required', code: CODES.approvalRequired, ...(clampReason(result.reason) ? { reason: clampReason(result.reason) } : {}) });
            } else {
              throw new Error(`invalid decision: ${String(decisionValue)}`);
            }
          } catch (e) {
            pluginVerdicts.push({ name: pname, decision: 'deny', code: CODES.pluginFailed, reason: clampReason(`plugin error: ${e.message}`) });
          }
        }
        decision = await applyPluginVerdicts({
          base: decision, verdicts: pluginVerdicts, tool, paramsFingerprint: fingerprint, digest, policy, approvals, nowUnix,
        });
      }
    }

    seq += 1;
    const receipt = {
      seq, ts, tool, paramsFingerprint: fingerprint,
      decision: decision.decision, code: decision.code, layer: decision.layer, reason: decision.reason,
      approvalId: decision.approval ? decision.approval.approvalId : null,
      requestId: decision.approval ? decision.approval.approvalId : (decision.approvalId || null),
      approver: decision.approval ? decision.approval.approver : null,
      policyDigest: digest,
      ...(guard ? { guard: guardSummary } : {}),
      ...(pluginManager ? { plugins: pluginVerdicts } : {}),
      prevHash: chainHead,
    };
    receipt.hash = await sha256Hex(canonical(receipt));
    chainHead = receipt.hash;

    evidence.calls.push({ seq, ts, tool, arguments: callArgs, paramsFingerprint: fingerprint, killSwitch });
    evidence.receipts.push(receipt);
    if (decision.approval) {
      const used = approvals.filter((a) => a.approvalId === decision.approval.approvalId);
      const rec = used.length ? used[used.length - 1] : null;
      if (rec && !evidence.approvalsUsed.some((a) => a.approvalId === rec.approvalId)) evidence.approvalsUsed.push(rec);
    }
    taints = nextTaints(taints, policy, tool, decision);

    // Masked hash-chained operator audit log (evidence keeps full arguments for replay).
    if (opts.auditFile) {
      const entry = {
        seq, ts, tool,
        arguments: maskArguments(callArgs, maskKeys),
        paramsFingerprint: fingerprint,
        decision: decision.decision, code: decision.code, layer: decision.layer, reason: decision.reason,
        approvalId: receipt.approvalId,
        requestId: receipt.requestId,
        policyDigest: digest,
        prevHash: auditPrev,
      };
      entry.hash = await sha256Hex(canonical(entry));
      auditPrev = entry.hash;
      appendJsonl(opts.auditFile, entry);
    }

    if (decision.decision === 'approval_required' && opts.pendingFile) {
      const already = readPending(opts.pendingFile).some((p) => p.approvalId === decision.approvalId);
      if (!already) {
        appendJsonl(opts.pendingFile, {
          approvalId: decision.approvalId, tool, paramsFingerprint: fingerprint, policyDigest: digest,
          sessionId, createdAt: ts,
        });
      }
    }

    await persist();

    if (decision.decision === 'allow') {
      log(`#${seq} ALLOW ${tool} (layer ${decision.layer}${decision.approval ? ', approval ' + decision.approval.approvalId : ''})`);
      forwardToServer(raw);
    } else {
      log(`#${seq} ${decision.code} ${tool} (layer ${decision.layer}) — not forwarded${guardSummary ? ` (guard ${guardSummary.verdict}${guardSummary.redline ? `:${guardSummary.redline}` : ''}${guardSummary.sequence ? `:${guardSummary.sequence}` : ''})` : ''}`);
      sendToClient(denyResponse(msg, decision, fingerprint, guardSummary));
    }
  }

  let stdinBuf = '';
  let clientQueue = Promise.resolve();
  function enqueueLine(line) {
    clientQueue = clientQueue.then(async () => {
      if (!line.trim()) return;
      let msg;
      try { msg = JSON.parse(line); } catch { forwardToServer(line); return; }
      if (msg && msg.method === 'tools/list') {
        if (msg.id !== undefined) pendingListIds.add(msg.id);
        forwardToServer(line);
        return;
      }
      if (msg && msg.method === 'tools/call') {
        await handleToolCall(msg, line);
        return;
      }
      forwardToServer(line);
    }).catch((e) => {
      process.stderr.write('[trustgate] internal error: ' + (e && e.stack ? e.stack : e) + '\n');
    });
  }
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    stdinBuf += chunk;
    let idx;
    while ((idx = stdinBuf.indexOf('\n')) >= 0) {
      const line = stdinBuf.slice(0, idx).replace(/\r$/, '');
      stdinBuf = stdinBuf.slice(idx + 1);
      enqueueLine(line);
    }
  });
  process.stdin.on('end', () => { if (stdinBuf.trim()) { enqueueLine(stdinBuf); stdinBuf = ''; } clientQueue.then(() => { try { child.stdin.end(); } catch { /* ignore */ } }); });

  async function handlePluginToolsList(msg) {
    const toolsList = msg.result && Array.isArray(msg.result.tools) ? msg.result.tools : null;
    if (!toolsList) { try { process.stdout.write(JSON.stringify(msg) + '\n'); } catch { /* ignore */ } return; }
    const upstreamCount = toolsList.length;
    const seq = ++pluginManager.toolsListSeq;
    const blocked = new Map();
    const verdicts = [];
    let failure = null;
    for (const loadedPlugin of pluginLoaded) {
      const pname = loadedPlugin.manifest.name;
      const params = {
        apiVersion: 1, hook: 'tools.list', policy: { name: policy.name, digest }, session: { id: sessionId },
        config: loadedPlugin.config, tools: pluginManager.hasCapability(pname, 'tools:read') ? toolsList : [],
      };
      try {
        const result = await pluginManager.call(pname, params);
        if (!isPlainObject(result)) throw new Error('result must be a JSON object');
        let blockedTools = result.blockedTools === undefined ? [] : result.blockedTools;
        if (!Array.isArray(blockedTools) || blockedTools.some((x) => typeof x !== 'string' || !x)) {
          throw new Error('blockedTools must be an array of tool-name strings');
        }
        blockedTools = [...new Set(blockedTools)];
        for (const t of blockedTools) if (!blocked.has(t)) blocked.set(t, pname);
        verdicts.push({
          name: pname, decision: blockedTools.length ? 'block' : 'allow', blockedTools,
          ...(clampReason(result.reason) ? { reason: clampReason(result.reason) } : {}),
        });
      } catch (e) {
        failure = { plugin: pname, message: e.message };
        verdicts.push({ name: pname, decision: 'failed', code: CODES.pluginFailed, reason: clampReason(`plugin error: ${e.message}`) });
        break;
      }
    }
    if (failure) {
      evidence.plugins.toolsList.push({ seq, upstreamTools: upstreamCount, ok: false, plugin: failure.plugin, error: clampReason(failure.message) });
      await persist();
      sendToClient({ jsonrpc: '2.0', id: msg.id === undefined ? null : msg.id, error: { code: ERROR_JSONRPC_CODE, message: 'TRUSTGATE_ERROR', data: { gateway: 'trustgate', code: CODES.pluginFailed, plugin: failure.plugin, reason: `plugin tools/list failed: ${failure.message}` } } });
      return;
    }
    evidence.plugins.toolsList.push({ seq, upstreamTools: upstreamCount, ok: true, blocked: [...blocked.keys()], verdicts });
    if (exposeOnlyListed) {
      msg.result.tools = toolsList.filter((t) => t && typeof t.name === 'string' && Object.prototype.hasOwnProperty.call(policy.tools, t.name));
    } else {
      msg.result.tools = toolsList;
    }
    if (blocked.size > 0) msg.result.tools = msg.result.tools.filter((t) => !(t && typeof t.name === 'string' && blocked.has(t.name)));
    if (guard) {
      msg.result.tools = msg.result.tools.filter((t) => t && t.name !== GUARD_META_TOOL.name);
      msg.result.tools.push(GUARD_META_TOOL);
    }
    await persist();
    try { process.stdout.write(JSON.stringify(msg) + '\n'); } catch { /* ignore */ }
  }

  let childBuf = '';
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    childBuf += chunk;
    let idx;
    while ((idx = childBuf.indexOf('\n')) >= 0) {
      const line = childBuf.slice(0, idx).replace(/\r$/, '');
      childBuf = childBuf.slice(idx + 1);
      if (!line.trim()) continue;
      let msg;
      try { msg = JSON.parse(line); } catch { try { process.stdout.write(line + '\n'); } catch { /* ignore */ } continue; }
      if (msg && msg.id !== undefined && pendingListIds.has(msg.id)) {
        pendingListIds.delete(msg.id);
        if (pluginManager) {
          handlePluginToolsList(msg).catch((e) => {
            sendToClient({ jsonrpc: '2.0', id: msg.id === undefined ? null : msg.id, error: { code: ERROR_JSONRPC_CODE, message: 'TRUSTGATE_ERROR', data: { gateway: 'trustgate', code: CODES.pluginFailed, reason: `plugin tools/list failed: ${e.message}` } } });
          });
        } else {
          if (exposeOnlyListed && msg.result && Array.isArray(msg.result.tools)) {
            msg.result.tools = msg.result.tools.filter((t) => t && typeof t.name === 'string' && Object.prototype.hasOwnProperty.call(policy.tools, t.name));
          }
          if (guard && msg.result && Array.isArray(msg.result.tools)) {
            msg.result.tools = msg.result.tools.filter((t) => t && t.name !== GUARD_META_TOOL.name);
            msg.result.tools.push(GUARD_META_TOOL);
          }
          try { process.stdout.write(JSON.stringify(msg) + '\n'); } catch { /* ignore */ }
        }
      } else {
        try { process.stdout.write(line + '\n'); } catch { /* ignore */ }
      }
    }
  });

  async function finalize() {
    if (finalWritten) return;
    finalWritten = true;
    await clientQueue;
    if (pluginManager) pluginManager.close();
    await writeChain;
    await persist();
  }

  child.on('exit', async (code, signal) => {
    await finalize();
    log(`server exited (${signal || code}); session ${sessionId} finalised: ${evidence.counts.calls} calls — ${evidence.counts.allow} allow / ${evidence.counts.deny} deny / ${evidence.counts.approvalRequired} approval_required`);
    process.exit(0);
  });

  const shutdown = () => { try { child.kill('SIGTERM'); } catch { /* ignore */ } };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await persist();
  log(`session ${sessionId} · policy "${policy.name}" (${digest.slice(0, 16)}…) · server: ${[cmd, ...args].join(' ')}`);
  log(`audit=${opts.auditFile} evidence=${opts.evidenceFile}${opts.keyFile ? ' signed' : ' unsigned'}`);
}
