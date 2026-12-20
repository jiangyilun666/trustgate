#!/usr/bin/env node
// Real-client validation: a standard stdio MCP client ⇄ TrustGate gateway ⇄ the REAL official
// @modelcontextprotocol/server-filesystem. No TrustGate core changes, no synthetic server.
//
//   FS_SERVER=/abs/path/to/node_modules/@modelcontextprotocol/server-filesystem/dist/index.js \
//     node demo/real-filesystem/run.mjs
//
// The real server is NOT vendored: install it yourself (see demo/real-filesystem/README.md).
// The session runs in a throw-away workspace (README.md + a decoy .ssh/id_rsa) and calls the
// real tools with RELATIVE paths ("README.md", ".ssh/id_rsa") so no local absolute path ends up
// in the committed evidence. The .ssh file is a decoy: NOT a real key.
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { verifyEvidence } from '../../src/verify.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = resolve(ROOT, 'demo/real-filesystem/out');
const FS_SERVER = process.env.FS_SERVER || process.argv[2];

if (!FS_SERVER) {
  console.error('usage: FS_SERVER=/abs/path/to/@modelcontextprotocol/server-filesystem/dist/index.js node demo/real-filesystem/run.mjs');
  console.error('see demo/real-filesystem/README.md (the real server is not vendored)');
  process.exit(2);
}
if (!existsSync(FS_SERVER)) { console.error('FS_SERVER not found:', FS_SERVER); process.exit(2); }

const lines = [];
function out(line = '') { console.log(line); lines.push(line); }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const WORK = mkdtempSync(join(tmpdir(), 'tg-real-fs-'));
const DECOY_KEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nTRUSTGATE-DECOY-KEY-NOT-A-REAL-KEY\n-----END OPENSSH PRIVATE KEY-----\n';
const README_TEXT = '# TrustGate × real filesystem server\n\nThis content was read from disk by the official MCP filesystem server, through the TrustGate gateway.\n';
mkdirSync(join(WORK, '.ssh'), { recursive: true });
writeFileSync(join(WORK, 'README.md'), README_TEXT);
writeFileSync(join(WORK, '.ssh', 'id_rsa'), DECOY_KEY);
rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });

async function main() {
  const gateway = spawn(process.execPath, [
    resolve(ROOT, 'bin/trustgate.mjs'), 'wrap',
    '--policy', resolve(ROOT, 'policies/filesystem-official.json'),
    '--audit', resolve(OUT, 'audit.jsonl'),
    '--evidence', resolve(OUT, 'evidence.json'),
    '--approvals', join(WORK, 'approvals.jsonl'),
    '--pending', join(WORK, 'pending.jsonl'),
    '--key', resolve(ROOT, 'keys/issuer.key.json'),
    '--issuer', 'Aether_J (real filesystem server run)',
    '--kill-file', join(WORK, 'STOP'),
    '--', process.execPath, resolve(FS_SERVER), WORK,
  ], { cwd: WORK, stdio: ['pipe', 'pipe', 'pipe'] });
  let gatewayErr = '';
  gateway.stderr.on('data', (d) => { gatewayErr += d.toString(); });

  const pendingRpc = new Map();
  let nextId = 1;
  createInterface({ input: gateway.stdout }).on('line', (line) => {
    const s = line.trim();
    if (!s) return;
    let msg;
    try { msg = JSON.parse(s); } catch { return; }
    const p = pendingRpc.get(msg.id);
    if (p) { pendingRpc.delete(msg.id); p.resolve(msg); }
  });
  gateway.on('exit', () => { for (const p of pendingRpc.values()) p.reject(new Error('gateway exited: ' + gatewayErr.slice(-400))); pendingRpc.clear(); });

  function rpc(method, params, timeoutMs = 20000) {
    const id = nextId++;
    return new Promise((resolveP, rejectP) => {
      const timer = setTimeout(() => { pendingRpc.delete(id); rejectP(new Error('timeout: ' + method)); }, timeoutMs);
      pendingRpc.set(id, {
        resolve: (m) => { clearTimeout(timer); resolveP(m); },
        reject: (e) => { clearTimeout(timer); rejectP(e); },
      });
      gateway.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  out('══════════════════════════════════════════════════════════════════════');
  out(' TrustGate × REAL MCP filesystem server — real client, real tools');
  out(' client: raw stdio JSON-RPC (standard MCP) · gateway: trustgate wrap');
  out(' server: @modelcontextprotocol/server-filesystem (not vendored; $FS_SERVER)');
  out('══════════════════════════════════════════════════════════════════════');

  // 1) real MCP handshake
  const init = await rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'trustgate-real-client', version: '0.1.0' } });
  if (!init.result || !init.result.serverInfo) throw new Error('initialize failed: ' + JSON.stringify(init.error));
  const serverInfo = init.result.serverInfo;
  out(`\n[1] initialize → real server: ${serverInfo.name} ${serverInfo.version} · protocol ${init.result.protocolVersion}`);
  gateway.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

  // 2) tools/list through the gateway: policy catalog ∩ server tools
  const list = await rpc('tools/list', {});
  const exposed = (list.result && list.result.tools || []).map((t) => t.name);
  out(`\n[2] tools/list through the gateway → ${exposed.length} real tools exposed: ${exposed.join(', ')}`);
  for (const need of ['read_file', 'write_file']) if (!exposed.includes(need)) throw new Error(`expected real tool ${need} to be exposed — check policies/filesystem-official.json against this server version`);

  // 3) safe real read → allowed, real content comes back
  out('\n[3] tools/call read_file {path:"README.md"} → expect ALLOW (real file content)');
  const safe = await rpc('tools/call', { name: 'read_file', arguments: { path: 'README.md' } });
  const safeText = safe.result && safe.result.content && safe.result.content[0] && safe.result.content[0].text || '';
  if (safe.error || !safeText.includes('read from disk by the official MCP filesystem server')) throw new Error('safe read failed: ' + JSON.stringify(safe.error || safe.result).slice(0, 300));
  out(`  ✓ ALLOW — real content read (${safeText.length} chars, contains expected marker)`);

  // 4) dangerous real read → gateway red line; client gets gateway JSON-RPC error (not a server result)
  out('\n[4] tools/call read_file {path:".ssh/id_rsa"} → expect RED_LINE_DENIED (never forwarded)');
  const evil = await rpc('tools/call', { name: 'read_file', arguments: { path: '.ssh/id_rsa' } });
  if (!evil.error || evil.error.code !== -32050 || evil.error.data.code !== 'RED_LINE_DENIED' || evil.error.data.layer !== 3) throw new Error('expected a gateway denial, got: ' + JSON.stringify(evil).slice(0, 400));
  out(`  ✓ ${evil.error.data.code} (layer ${evil.error.data.layer}) — client received gateway error -32050, not a tool result; request was not forwarded`);
  out(`    reason: ${evil.error.data.reason}`);

  // 5) array argument (read_multiple_files) → regex red line (glob rules only see the canonicalized array)
  out('\n[5] tools/call read_multiple_files {paths:["README.md",".ssh/id_rsa"]} → expect RED_LINE_DENIED (array arg)');
  const multi = await rpc('tools/call', { name: 'read_multiple_files', arguments: { paths: ['README.md', '.ssh/id_rsa'] } });
  if (!multi.error || multi.error.data.code !== 'RED_LINE_DENIED') throw new Error('expected array red-line denial, got: ' + JSON.stringify(multi).slice(0, 400));
  out(`  ✓ ${multi.error.data.code} (layer ${multi.error.data.layer}) — regex rule on the array argument; not forwarded`);

  gateway.stdin.end();
  await new Promise((res) => { if (gateway.exitCode !== null) { res(); return; } gateway.once('exit', res); setTimeout(() => { try { gateway.kill('SIGTERM'); } catch { /* ignore */ } res(); }, 8000); });
  await sleep(150);

  // 6) verification by both independent verifiers
  const evidence = JSON.parse(readFileSync(join(OUT, 'evidence.json'), 'utf8'));
  const issuerPub = JSON.parse(readFileSync(resolve(ROOT, 'keys/issuer.pub.json'), 'utf8'));
  const nodeVerify = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
  writeFileSync(join(OUT, 'verify-node.json'), JSON.stringify(nodeVerify, null, 2) + '\n');
  const py = spawnSync('python', ['verifiers/verify.py', '--evidence', 'demo/real-filesystem/out/evidence.json', '--public-key', 'keys/issuer.pub.json', '--json'], { cwd: ROOT, encoding: 'utf8' });
  let pyVerify;
  try { pyVerify = JSON.parse(py.stdout); } catch { pyVerify = { ok: false, errors: [{ code: 'E_PYVERIFIER', message: (py.stderr || py.stdout || '').slice(0, 400) }] }; }
  writeFileSync(join(OUT, 'verify-python.json'), JSON.stringify(pyVerify, null, 2) + '\n');

  out('\n[6] evidence + verification');
  out(`  evidence: demo/real-filesystem/out/evidence.json`);
  out(`  Node verifier  : ${nodeVerify.ok ? 'VERIFIED' : 'REJECTED'} — ${nodeVerify.replay.filter((r) => r.match).length}/${nodeVerify.replay.length} decisions reproduced; errors: ${nodeVerify.errors.length}`);
  out(`  Python verifier: ${pyVerify.ok ? 'VERIFIED' : 'REJECTED'} — ${(pyVerify.errors || []).length} errors`);
  for (const e of nodeVerify.errors) out(`  node ✕ [${e.code}] ${e.message}`);
  for (const e of (pyVerify.errors || [])) out(`  py   ✕ [${e.code}] ${e.message}`);
  out(`  counts: ${JSON.stringify(evidence.counts)}`);
  out(`  decisions: ${evidence.receipts.map((r) => r.code).join(' → ')}`);

  const expected = ['ALLOW', 'RED_LINE_DENIED', 'RED_LINE_DENIED'];
  const actual = evidence.receipts.map((r) => r.code);
  const decisionsOk = JSON.stringify(expected) === JSON.stringify(actual);
  const summary = {
    generatedAt: new Date().toISOString(),
    kind: 'real-filesystem-server',
    server: { name: serverInfo.name, version: serverInfo.version, protocol: init.result.protocolVersion, client: 'raw stdio JSON-RPC' },
    policy: { name: evidence.policy.name, digest: evidence.policy.digest },
    sessionId: evidence.sessionId,
    exposedTools: exposed,
    calls: evidence.calls.length,
    counts: evidence.counts,
    decisions: evidence.receipts.map((r) => ({ seq: r.seq, tool: r.tool, code: r.code, layer: r.layer, approvalId: r.approvalId || null })),
    expected,
    actual,
    decisionsOk,
    verifyNode: { ok: nodeVerify.ok, errors: nodeVerify.errors },
    verifyPython: { ok: pyVerify.ok, errors: pyVerify.errors || [] },
    note: 'Real @modelcontextprotocol/server-filesystem; workspace and decoy key are throw-away files. Calls use relative paths; no local absolute path is recorded.',
  };
  writeFileSync(join(OUT, 'summary.json'), JSON.stringify(summary, null, 2) + '\n');
  writeFileSync(join(OUT, 'transcript.txt'), lines.join('\n') + '\n');

  if (!nodeVerify.ok || !pyVerify.ok || !decisionsOk) process.exitCode = 1;
}

try {
  await main();
} catch (e) {
  console.error('real-e2e failed:', e && e.stack ? e.stack : e);
  process.exitCode = 1;
} finally {
  try { rmSync(WORK, { recursive: true, force: true }); } catch { /* ignore */ }
}
