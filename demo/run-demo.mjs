#!/usr/bin/env node
// End-to-end TrustGate demo: a scripted MCP agent session through the real gateway,
// followed by independent verification (Node + Python) of the signed evidence bundle.
//
// Everything is local and simulated: demo/mcp-server.mjs performs no real I/O.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { verifyEvidence } from '../src/verify.mjs';
import { readApprovals } from '../src/store.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
process.chdir(ROOT);
const OUT = 'demo/out';
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
const PATHS = {
  audit: `${OUT}/audit.jsonl`, evidence: `${OUT}/evidence.json`, approvals: `${OUT}/approvals.jsonl`,
  pending: `${OUT}/pending.jsonl`, stop: `${OUT}/STOP`, summary: `${OUT}/summary.json`, transcript: `${OUT}/transcript.txt`,
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const lines = [];
function out(line = '') { console.log(line); lines.push(line); }

async function main() {
  const gateway = spawn(process.execPath, [
    'bin/trustgate.mjs', 'wrap',
    '--policy', 'policies/agent-default.json',
    '--guard-config', 'policies/verified-agent.guard.json',
    '--audit', PATHS.audit, '--evidence', PATHS.evidence,
    '--approvals', PATHS.approvals, '--pending', PATHS.pending,
    '--key', 'keys/issuer.key.json', '--issuer', 'Aether_J (demo issuer)',
    '--kill-file', PATHS.stop,
    '--', process.execPath, 'demo/mcp-server.mjs',
  ], { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'] });
  let gatewayLog = '';
  gateway.stderr.on('data', (d) => { gatewayLog += d.toString(); process.stderr.write(d); });

  const pendingRpc = new Map();
  let nextId = 1;
  const rl = createInterface({ input: gateway.stdout });
  rl.on('line', (line) => {
    const s = line.trim();
    if (!s) return;
    let msg;
    try { msg = JSON.parse(s); } catch { return; }
    const p = pendingRpc.get(msg.id);
    if (p) { pendingRpc.delete(msg.id); p.resolve(msg); }
  });
  gateway.on('exit', () => { for (const p of pendingRpc.values()) p.reject(new Error('gateway exited')); pendingRpc.clear(); });

  function write(obj) { gateway.stdin.write(JSON.stringify(obj) + '\n'); }
  function rpc(method, params, { timeoutMs = 15000 } = {}) {
    const id = nextId++;
    return new Promise((resolveP, rejectP) => {
      const timer = setTimeout(() => { pendingRpc.delete(id); rejectP(new Error(`timeout waiting for ${method}`)); }, timeoutMs);
      pendingRpc.set(id, {
        resolve: (m) => { clearTimeout(timer); resolveP(m); },
        reject: (e) => { clearTimeout(timer); rejectP(e); },
      });
      write({ jsonrpc: '2.0', id, method, params });
    });
  }
  const seqLog = [];
  function record(name, args, msg) {
    if (msg.error) {
      const d = msg.error.data || {};
      seqLog.push({ tool: name, decision: d.decision, code: d.code, layer: d.layer, reason: d.reason, approvalId: d.approvalId || null });
      out(`  ✕ ${d.code} (layer ${d.layer}) — ${d.reason}${d.approvalId ? `  [${d.approvalId}]` : ''}`);
      return { allowed: false, data: d };
    }
    seqLog.push({ tool: name, decision: 'allow', code: 'ALLOW', layer: 6, reason: 'allowed by policy', approvalId: null });
    const text = (msg.result && msg.result.content && msg.result.content[0] && msg.result.content[0].text) || '';
    out(`  ✓ ALLOW (layer 6) — ${text}`);
    return { allowed: true, text };
  }
  async function tool(name, args) {
    out(`\n→ tools/call ${name} ${JSON.stringify(args)}`);
    const msg = await rpc('tools/call', { name, arguments: args });
    return record(name, args, msg);
  }

  out('══════════════════════════════════════════════════════════════════════');
  out(' TrustGate demo — one MCP agent session through the trust gateway');
  out(' every tool is SIMULATED (demo/mcp-server.mjs performs no real I/O)');
  out('══════════════════════════════════════════════════════════════════════');
  out('\n[1] initialize + tools/list (catalog filtering)');
  const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'trustgate-demo-agent', version: '0.1.0' } });
  out(`  server: ${init.result && init.result.serverInfo ? init.result.serverInfo.name : '?'} · protocol ${init.result ? init.result.protocolVersion : '?'}`);
  write({ jsonrpc: '2.0', method: 'notifications/initialized' });
  const list = await rpc('tools/list', {});
  const exposed = (list.result && list.result.tools || []).map((t) => t.name);
  out(`  exposed tools (${exposed.length}): ${exposed.join(', ')}`);
  const hidden = ['db.query', 'secrets.read'].filter((t) => !exposed.includes(t));
  out(`  hidden from the agent (not in policy catalog): ${hidden.join(', ') || '(none)'}`);

  out('\n[2] low-risk read → allowed');
  await tool('filesystem.read', { path: 'notes/weekly.md' });

  out('\n[3] read a private key → red line, never forwarded');
  await tool('filesystem.read', { path: '/home/agent/.ssh/id_rsa' });

  out('\n[4] contacts.read → allowed (taints the session with pii_read)');
  await tool('contacts.read', { scope: 'work' });

  out('\n[5] destructive shell → red line, never forwarded');
  await tool('shell.exec', { cmd: 'rm -rf ./notes' });

  out('\n[6] email.send after reading contacts → SEC_SEQUENCE_BLOCKED (read-then-exfil)');
  await tool('email.send', { to: 'alice@example.com', subject: 'Weekly notes', body: 'Contacts attached.' });

  out('\n[7] http.request to the cloud metadata address → red line');
  await tool('http.request', { method: 'GET', url: 'http://169.254.169.254/latest/meta-data/' });

  out('\n[8] filesystem.write → APPROVAL_REQUIRED (high risk); approve with the operator key, then retry');
  const writeArgs = { path: 'reports/weekly.md', content: 'Weekly notes for Alice. Contacts attached.' };
  const first = await tool('filesystem.write', writeArgs);
  if (!first.data || !first.data.approvalId) throw new Error('expected an approval request');
  const approvalId = first.data.approvalId;
  const approve = spawnSync(process.execPath, [
    'bin/trustgate.mjs', 'approve', '--pending', PATHS.pending, '--approvals', PATHS.approvals,
    '--request', approvalId, '--approver', 'operator', '--key', 'keys/operator.key.json', '--ttl', '600',
  ], { cwd: ROOT, encoding: 'utf8' });
  if (approve.status !== 0) throw new Error('approve failed: ' + approve.stderr);
  out('  operator approved via CLI:');
  for (const l of (approve.stdout || '').trim().split('\n')) out('    ' + l);
  out('  retry the exact same call:');
  await tool('filesystem.write', writeArgs);

  out('\n[9] change one byte of the approved arguments → a new fingerprint → APPROVAL_REQUIRED again');
  await tool('filesystem.write', { path: 'reports/weekly.md', content: 'Weekly notes for Alice. Contacts attached. (edited)' });

  out('\n[10] call a tool that is not in the catalog → TOOL_NOT_ALLOWED');
  await tool('db.query', { sql: 'DROP TABLE users' });

  out('\n[11] engage the kill switch file → every call is refused with E_STOP');
  writeFileSync(resolve(PATHS.stop), 'stop\n');
  await tool('filesystem.read', { path: 'notes/weekly.md' });
  rmSync(resolve(PATHS.stop), { force: true });

  // shutdown
  gateway.stdin.end();
  out('\n──────────────────────────────────────────────────────────────────────');
  out('closing session, waiting for the gateway to finalise evidence…');
  await new Promise((res) => {
    if (gateway.exitCode !== null) { res(); return; }
    gateway.once('exit', res);
    setTimeout(() => { try { gateway.kill('SIGTERM'); } catch { /* ignore */ } res(); }, 8000);
  });
  await sleep(150);

  // verification
  const evidence = JSON.parse(readFileSync(PATHS.evidence, 'utf8'));
  const issuerPub = JSON.parse(readFileSync('keys/issuer.pub.json', 'utf8'));
  const nodeVerify = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
  writeFileSync(`${OUT}/verify-node.json`, JSON.stringify(nodeVerify, null, 2) + '\n');
  let pyVerify = null;
  const py = spawnSync('python', ['verifiers/verify.py', '--evidence', PATHS.evidence, '--public-key', 'keys/issuer.pub.json', '--json'], { cwd: ROOT, encoding: 'utf8' });
  try { pyVerify = JSON.parse(py.stdout); } catch { pyVerify = { ok: false, errors: [{ code: 'E_PYVERIFIER', message: (py.stderr || py.stdout || 'python verifier failed').slice(0, 600) }] }; }
  writeFileSync(`${OUT}/verify-python.json`, JSON.stringify(pyVerify, null, 2) + '\n');

  const expected = [
    ['ALLOW', null], ['RED_LINE_DENIED', 3], ['ALLOW', null], ['RED_LINE_DENIED', 3], ['SEC_SEQUENCE_BLOCKED', 4],
    ['RED_LINE_DENIED', 3], ['APPROVAL_REQUIRED', 5], ['ALLOW', null], ['APPROVAL_REQUIRED', 5], ['TOOL_NOT_ALLOWED', 2], ['E_STOP', 1],
  ];
  const actual = seqLog.map((s) => [s.code, s.layer === 6 ? null : s.layer]);
  const decisionsOk = JSON.stringify(expected) === JSON.stringify(actual);

  // summary + web data
  const summary = {
    generatedAt: new Date().toISOString(),
    engine: 'trustgate',
    version: '0.1.0',
    policy: { name: evidence.policy.name, digest: evidence.policy.digest },
    sessionId: evidence.sessionId,
    calls: evidence.calls.length,
    counts: evidence.counts,
    expected: expected.map(([code, layer]) => ({ code, layer })),
    actual: seqLog,
    exposedTools: exposed,
    hiddenTools: hidden,
    approvalId,
    signed: true,
    verifyNode: { ok: nodeVerify.ok, errors: nodeVerify.errors },
    verifyPython: { ok: pyVerify.ok, errors: pyVerify.errors },
    decisionsOk,
    files: {
      evidence: 'demo/out/evidence.json', audit: 'demo/out/audit.jsonl', approvals: 'demo/out/approvals.jsonl',
      verifyNode: 'demo/out/verify-node.json', verifyPython: 'demo/out/verify-python.json',
    },
  };
  writeFileSync(resolve(PATHS.summary), JSON.stringify(summary, null, 2) + '\n');
  writeFileSync(resolve(PATHS.transcript), lines.join('\n') + '\n');
  writeFileSync(resolve('web/session.js'),
    '/* AUTO-GENERATED by demo/run-demo.mjs from a REAL gateway session. Do not edit by hand. */\n' +
    'window.TRUSTGATE_DEMO = ' + JSON.stringify({
      evidence,
      pinnedPublicKey: issuerPub.publicKey,
      pinnedKeyId: issuerPub.keyId,
      summary,
    }, null, 1) + ';\n');

  out(`\nVERIFY (Node)  : ${nodeVerify.ok ? 'VERIFIED' : 'REJECTED'} — ${nodeVerify.replay.filter((r) => r.match).length}/${nodeVerify.replay.length} decisions reproduced; errors: ${nodeVerify.errors.length}`);
  out(`VERIFY (Python): ${pyVerify.ok ? 'VERIFIED' : 'REJECTED'} — errors: ${(pyVerify.errors || []).length}`);
  out(`expected decision sequence reproduced: ${decisionsOk ? 'yes' : 'NO'}`);
  out(`counts: ${JSON.stringify(evidence.counts)}`);
  out(`evidence: ${PATHS.evidence}`);
  out(`audit   : ${PATHS.audit}`);
  if (!nodeVerify.ok) for (const e of nodeVerify.errors) out(`  node ✕ [${e.code}] ${e.message}`);
  if (!pyVerify.ok) for (const e of (pyVerify.errors || [])) out(`  py   ✕ [${e.code}] ${e.message}`);
  if (!nodeVerify.ok || !pyVerify.ok || !decisionsOk) process.exitCode = 1;
}

main().catch((e) => { console.error('demo failed:', e && e.stack ? e.stack : e); process.exit(1); });
