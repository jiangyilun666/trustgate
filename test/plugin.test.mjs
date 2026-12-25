import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { verifyEvidence } from '../src/verify.mjs';
import { canonical } from '../src/canonical.mjs';
import { sha256Hex } from '../src/crypto.mjs';
import { loadPluginManifests } from '../src/plugins.mjs';
import { validatePluginManifest } from '../src/plugin-schema.mjs';
import { applyPluginVerdicts } from '../src/engine.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const issuerPub = JSON.parse(readFileSync(resolve(ROOT, 'keys/issuer.pub.json'), 'utf8'));

const PLUGIN_SOURCE = `import { readFileSync } from 'node:fs';
let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buf += chunk;
  let i;
  while ((i = buf.indexOf('\\n')) >= 0) {
    const line = buf.slice(0, i).replace(/\\r$/, '');
    buf = buf.slice(i + 1);
    if (!line.trim()) continue;
    let msg;
    try { msg = JSON.parse(line); } catch { continue; }
    handle(msg);
  }
});
function send(msg, result) { process.stdout.write(JSON.stringify({ id: msg.id, result }) + '\\n'); }
function handle(msg) {
  const p = msg.params || {};
  const cfg = p.config || {};
  if (cfg.exitImmediately) process.exit(3);
  if (p.hook === 'tools.list') {
    if (cfg.crashOnList) process.exit(4);
    if (cfg.slowOnList) return; // never reply -> host timeout
    send(msg, { blockedTools: cfg.blockTools || [] });
    return;
  }
  if (p.hook === 'tool.call') {
    const name = p.tool && p.tool.name;
    if (cfg.crashTools && cfg.crashTools.includes(name)) process.exit(5);
    if (cfg.slowTools && cfg.slowTools.includes(name)) return; // never reply -> host timeout
    if (cfg.denyIfNoArgs && p.arguments === undefined) { send(msg, { decision: 'deny', reason: 'args capability missing' }); return; }
    if (cfg.invalid) { send(msg, { decision: 'maybe' }); return; }
    if (cfg.denyAll || (cfg.denyTools && cfg.denyTools.includes(name))) { send(msg, { decision: 'deny', reason: cfg.denyReason || 'denied by test plugin' }); return; }
    if (cfg.escalateAll || (cfg.escalateTools && cfg.escalateTools.includes(name))) { send(msg, { decision: 'approval_required', reason: 'approval required by test plugin' }); return; }
    send(msg, { decision: 'allow' });
    return;
  }
  send(msg, { decision: 'allow' });
}
`;

function writePlugin(dir, name, config = {}, extra = {}) {
  const manifest = {
    apiVersion: 1, name, version: '0.1.0', entry: 'plugin.mjs',
    command: [process.execPath, 'plugin.mjs'],
    capabilities: ['tools:read', 'args:read'],
    timeoutMs: 1000,
    failMode: 'closed',
    config,
    ...extra,
  };
  const pluginPath = join(dir, 'plugin.mjs');
  writeFileSync(pluginPath, PLUGIN_SOURCE);
  manifest.entryDigest = createHash('sha256').update(readFileSync(pluginPath)).digest('hex');
  const manifestPath = join(dir, `${name}.manifest.json`);
  writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  return { manifestPath, manifest, dir, pluginPath };
}

function pyVerify(file, extra = []) {
  const r = spawnSync('python', ['verifiers/verify.py', '--evidence', file, '--public-key', 'keys/issuer.pub.json', '--json', ...extra], { cwd: ROOT, encoding: 'utf8' });
  try { return JSON.parse(r.stdout); } catch { return { ok: false, errors: [{ code: 'E_PYVERIFIER', message: (r.stderr || r.stdout || '').slice(0, 400) }] }; }
}

function startGateway(tmp, extra = [], policyFile = 'policies/agent-default.json') {
  const paths = {
    audit: join(tmp, 'audit.jsonl'), evidence: join(tmp, 'evidence.json'), approvals: join(tmp, 'approvals.jsonl'),
    pending: join(tmp, 'pending.jsonl'), stop: join(tmp, 'STOP'),
  };
  const child = spawn(process.execPath, [
    'bin/trustgate.mjs', 'wrap', '--policy', policyFile,
    '--audit', paths.audit, '--evidence', paths.evidence, '--approvals', paths.approvals,
    '--pending', paths.pending, '--key', 'keys/issuer.key.json', '--issuer', 'plugin-test issuer',
    '--kill-file', paths.stop, ...extra, '--', process.execPath, 'demo/mcp-server.mjs',
  ], { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  const pending = new Map();
  let nextId = 1;
  const rl = createInterface({ input: child.stdout });
  rl.on('line', (line) => {
    let msg; try { msg = JSON.parse(line); } catch { return; }
    const p = pending.get(msg.id);
    if (p) { pending.delete(msg.id); p.resolve(msg); }
  });
  child.on('exit', () => { for (const p of pending.values()) p.reject(new Error('gateway exited early: ' + stderr.slice(-500))); pending.clear(); });
  function rpc(method, params, timeoutMs = 10000) {
    const id = nextId++;
    return new Promise((res, rej) => {
      const timer = setTimeout(() => { pending.delete(id); rej(new Error(`timeout: ${method}\n${stderr.slice(-500)}`)); }, timeoutMs);
      pending.set(id, { resolve: (m) => { clearTimeout(timer); res(m); }, reject: (e) => { clearTimeout(timer); rej(e); } });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }
  const tool = (name, args) => rpc('tools/call', { name, arguments: args });
  async function close() {
    child.stdin.end();
    await new Promise((res) => {
      if (child.exitCode !== null) { res(); return; }
      child.once('exit', res);
      setTimeout(() => { try { child.kill('SIGTERM'); } catch { /* ignore */ } res(); }, 6000);
    });
    await new Promise((r) => setTimeout(r, 120));
  }
  return { child, paths, rpc, tool, close, stderr: () => stderr };
}

async function init(gw) {
  await gw.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } });
  gw.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');
}

test('manifest validation: unknown capabilities, fail-open, bad digests and escapes are rejected', () => {
  const base = {
    apiVersion: 1, name: 'demo-plugin', version: '0.1.0', entry: 'plugin.mjs',
    entryDigest: 'a'.repeat(64), command: ['node', 'plugin.mjs'], capabilities: ['tools:read'], timeoutMs: 1000, failMode: 'closed',
  };
  assert.equal(validatePluginManifest(base), true);
  assert.throws(() => validatePluginManifest({ ...base, apiVersion: 2 }), /apiVersion/);
  assert.throws(() => validatePluginManifest({ ...base, capabilities: ['network'] }), /capabilities/);
  assert.throws(() => validatePluginManifest({ ...base, failMode: 'open' }), /fail-open/);
  assert.throws(() => validatePluginManifest({ ...base, entry: '../plugin.mjs' }), /relative path/);
  assert.throws(() => validatePluginManifest({ ...base, entryDigest: 'zz' }), /entryDigest/);
  // entryDigest mismatch must fail loading.
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-plugin-bad-'));
  try {
    const p = writePlugin(tmp, 'bad-digest');
    const m = JSON.parse(readFileSync(p.manifestPath, 'utf8'));
    m.entryDigest = '0'.repeat(64);
    writeFileSync(p.manifestPath, JSON.stringify(m));
    assert.throws(() => loadPluginManifests([p.manifestPath]), /entryDigest does not match/);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('plugin: tools/list quarantine + call deny + recorded composition verified by Node and Python', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-plugin-deny-'));
  const plugin = writePlugin(tmp, 'demo-guard', { blockTools: ['filesystem.write'], denyTools: ['contacts.read'], denyReason: 'not audited' });
  const gw = startGateway(tmp, ['--plugin', plugin.manifestPath]);
  try {
    await init(gw);
    const list = await gw.rpc('tools/list', {});
    assert.equal(list.error, undefined, JSON.stringify(list.error));
    const names = list.result.tools.map((t) => t.name);
    assert.ok(!names.includes('filesystem.write'), 'blocked tool must be filtered from tools/list');
    assert.ok(names.includes('contacts.read'));
    const denied = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(denied.error.data.code, 'PLUGIN_BLOCKED');
    assert.equal(denied.error.data.layer, 7);
    assert.equal(denied.error.data.pluginBlocked, 'demo-guard');
    const allowed = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.equal(allowed.error, undefined);
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.plugins.format, 'trustgate.plugins/v1');
    assert.equal(evidence.plugins.plugins.length, 1);
    assert.equal(evidence.plugins.plugins[0].configDigest.length, 64);
    assert.equal(evidence.plugins.toolsList.length, 1);
    assert.deepEqual(evidence.plugins.toolsList[0].blocked, ['filesystem.write']);
    assert.equal(evidence.receipts.length, 2);
    assert.equal(evidence.receipts[0].code, 'PLUGIN_BLOCKED');
    assert.deepEqual(evidence.receipts[0].plugins.map((v) => [v.name, v.decision, v.code]), [['demo-guard', 'deny', 'PLUGIN_BLOCKED']]);
    assert.deepEqual(evidence.receipts[1].plugins.map((v) => [v.name, v.decision, v.code]), [['demo-guard', 'allow', null]]);
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.plugins, true);
    assert.ok(verified.replay.every((r) => r.match));
    const f = join(tmp, 'evidence.json');
    writeFileSync(f, JSON.stringify(evidence));
    const py = pyVerify(f);
    assert.equal(py.ok, true, JSON.stringify(py.errors));
    assert.equal(py.checks.plugins, true);
    assert.equal(py.summary.chainHead, verified.summary.chainHead);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('plugin: approval escalation is bindable to a signed approval; base deny wins and plugins are not invoked for it', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-plugin-approval-'));
  const plugin = writePlugin(tmp, 'escalate', { escalateTools: ['contacts.read'], blockTools: [] });
  const gw = startGateway(tmp, ['--plugin', plugin.manifestPath]);
  try {
    await init(gw);
    const first = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(first.error.data.code, 'APPROVAL_REQUIRED');
    assert.equal(first.error.data.layer, 5);
    assert.equal(first.error.data.pluginEscalated, true);
    const approvalId = first.error.data.approvalId;
    const approve = spawnSync(process.execPath, [
      'bin/trustgate.mjs', 'approve', '--pending', gw.paths.pending, '--approvals', gw.paths.approvals,
      '--request', approvalId, '--approver', 'operator', '--key', 'keys/operator.key.json', '--ttl', '600', '--json',
    ], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(approve.status, 0, approve.stderr);
    const second = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(second.error, undefined);
    // Base redline: plugin is not called and base deny is preserved.
    const ssh = await gw.tool('filesystem.read', { path: '/home/agent/.ssh/id_rsa' });
    assert.equal(ssh.error.data.code, 'RED_LINE_DENIED');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.receipts[0].decision, 'approval_required');
    assert.equal(evidence.receipts[0].plugins[0].decision, 'approval_required');
    assert.equal(evidence.receipts[1].decision, 'allow');
    assert.equal(evidence.receipts[1].approvalId, approvalId);
    assert.deepEqual(evidence.receipts[2].plugins, [], 'base deny skips plugin invocation');
    assert.equal(evidence.receipts[2].code, 'RED_LINE_DENIED');
    assert.equal(evidence.approvalsUsed.length, 1);
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.plugins, true);
    const f = join(tmp, 'evidence.json');
    writeFileSync(f, JSON.stringify(evidence));
    const py = pyVerify(f);
    assert.equal(py.ok, true, JSON.stringify(py.errors));
    assert.equal(py.checks.plugins, true);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('plugin fail-closed: timeout -> PLUGIN_FAILED deny, crash -> PLUGIN_FAILED, malformed decision -> PLUGIN_FAILED; tools/list crash fails closed', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-plugin-fail-'));
  const slow = writePlugin(tmp, 'slow', { slowTools: ['contacts.read'] }, { timeoutMs: 100 });
  const gw = startGateway(tmp, ['--plugin', slow.manifestPath]);
  try {
    await init(gw);
    const r = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(r.error.data.code, 'PLUGIN_FAILED');
    assert.equal(r.error.data.layer, 7);
    assert.equal(r.error.data.pluginFailed, true);
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.receipts[0].code, 'PLUGIN_FAILED');
    assert.equal(evidence.receipts[0].plugins[0].decision, 'deny');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.plugins, true);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
  const tmp2 = mkdtempSync(join(tmpdir(), 'trustgate-plugin-bad-result-'));
  const bad = writePlugin(tmp2, 'bad', { invalid: true });
  const gw2 = startGateway(tmp2, ['--plugin', bad.manifestPath]);
  try {
    await init(gw2);
    const r = await gw2.tool('contacts.read', { scope: 'work' });
    assert.equal(r.error.data.code, 'PLUGIN_FAILED');
    await gw2.close();
    const evidence = JSON.parse(readFileSync(gw2.paths.evidence, 'utf8'));
    assert.equal(evidence.receipts[0].code, 'PLUGIN_FAILED');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
  } finally {
    try { rmSync(tmp2, { recursive: true, force: true }); } catch { /* ignore */ }
  }
  const tmp3 = mkdtempSync(join(tmpdir(), 'trustgate-plugin-list-crash-'));
  const crash = writePlugin(tmp3, 'list-crash', { crashOnList: true });
  const gw3 = startGateway(tmp3, ['--plugin', crash.manifestPath]);
  try {
    await init(gw3);
    const list = await gw3.rpc('tools/list', {});
    assert.equal(list.error.data.code, 'PLUGIN_FAILED');
    assert.equal(list.error.data.plugin, 'list-crash');
    await gw3.close();
    const evidence = JSON.parse(readFileSync(gw3.paths.evidence, 'utf8'));
    assert.equal(evidence.plugins.toolsList[0].ok, false);
    assert.equal(evidence.plugins.toolsList[0].plugin, 'list-crash');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
  } finally {
    try { rmSync(tmp3, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('plugin capability: args are only passed when args:read is granted', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-plugin-caps-'));
  const noArgs = writePlugin(tmp, 'no-args', { denyIfNoArgs: true }, { capabilities: ['tools:read'] });
  const gw = startGateway(tmp, ['--plugin', noArgs.manifestPath]);
  try {
    await init(gw);
    const denied = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(denied.error.data.code, 'PLUGIN_BLOCKED');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.receipts[0].plugins[0].reason, 'args capability missing');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
  const tmp2 = mkdtempSync(join(tmpdir(), 'trustgate-plugin-caps-ok-'));
  const withArgs = writePlugin(tmp2, 'with-args', { denyIfNoArgs: true }, { capabilities: ['tools:read', 'args:read'] });
  const gw2 = startGateway(tmp2, ['--plugin', withArgs.manifestPath]);
  try {
    await init(gw2);
    const ok = await gw2.tool('contacts.read', { scope: 'work' });
    assert.equal(ok.error, undefined);
    await gw2.close();
  } finally {
    try { rmSync(tmp2, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('tampered recorded plugin verdict is rejected by Node and Python replay (composition cannot drift)', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-plugin-tamper-'));
  const plugin = writePlugin(tmp, 'tamper', { denyTools: ['contacts.read'] });
  const gw = startGateway(tmp, ['--plugin', plugin.manifestPath]);
  try {
    await init(gw);
    const denied = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(denied.error.data.code, 'PLUGIN_BLOCKED');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    const r0 = evidence.receipts[0];
    r0.plugins[0] = { name: 'tamper', decision: 'allow', code: null };
    const body = { ...r0 }; delete body.hash;
    r0.hash = await sha256Hex(canonical(body));
    evidence.chainHead = r0.hash;
    delete evidence.signature;
    const node = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: false });
    assert.equal(node.ok, false);
    assert.ok(node.errors.some((e) => e.code === 'E_PLUGIN_REPLAY' || e.code === 'E_REPLAY'), JSON.stringify(node.errors.map((e) => e.code)));
    const f = join(tmp, 'tampered.json');
    writeFileSync(f, JSON.stringify(evidence));
    const py = pyVerify(f, ['--allow-unsigned']);
    assert.equal(py.ok, false);
    assert.ok(py.errors.some((e) => e.code === 'E_REPLAY' || e.code === 'E_PLUGIN_REPLAY'), JSON.stringify(py.errors.map((e) => e.code)));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});
