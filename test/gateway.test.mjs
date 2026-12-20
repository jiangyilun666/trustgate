import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { canonical } from '../src/canonical.mjs';
import { sha256Hex } from '../src/crypto.mjs';
import { verifyEvidence } from '../src/verify.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const issuerPub = JSON.parse(readFileSync(resolve(ROOT, 'keys/issuer.pub.json'), 'utf8'));

function startGateway(tmp, extra = [], policyFile = 'policies/agent-default.json') {
  const paths = {
    audit: join(tmp, 'audit.jsonl'), evidence: join(tmp, 'evidence.json'), approvals: join(tmp, 'approvals.jsonl'),
    pending: join(tmp, 'pending.jsonl'), stop: join(tmp, 'STOP'),
  };
  const child = spawn(process.execPath, [
    'bin/trustgate.mjs', 'wrap', '--policy', policyFile,
    '--audit', paths.audit, '--evidence', paths.evidence, '--approvals', paths.approvals,
    '--pending', paths.pending, '--key', 'keys/issuer.key.json', '--issuer', 'test issuer',
    '--kill-file', paths.stop, ...extra, '--', process.execPath, 'demo/mcp-server.mjs',
  ], { cwd: ROOT, stdio: ['pipe', 'pipe', 'pipe'] });
  let stderr = '';
  child.stderr.on('data', (d) => { stderr += d.toString(); });
  const pending = new Map();
  let nextId = 1;
  const rl = createInterface({ input: child.stdout });
  rl.on('line', (line) => {
    let msg;
    try { msg = JSON.parse(line); } catch { return; }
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

test('gateway E2E: filtering, fail-closed decisions, approval binding, audit chain, signed replayable evidence', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-gw-'));
  const gw = startGateway(tmp);
  try {
    const init = await gw.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } });
    assert.equal(init.result.serverInfo.name, 'trustgate-demo-server');
    gw.child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) + '\n');

    const list = await gw.rpc('tools/list', {});
    const names = list.result.tools.map((t) => t.name);
    assert.equal(names.length, 6);
    assert.ok(names.includes('filesystem.read') && names.includes('shell.exec'));
    assert.ok(!names.includes('db.query') && !names.includes('secrets.read'), 'unlisted tools are hidden from the agent');

    const ok = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.match(ok.result.content[0].text, /\[simulated\] read notes\/weekly\.md/);

    const ssh = await gw.tool('filesystem.read', { path: '/home/agent/.ssh/id_rsa' });
    assert.equal(ssh.error.code, -32050);
    assert.deepEqual([ssh.error.data.code, ssh.error.data.layer], ['RED_LINE_DENIED', 3]);

    const contacts = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(contacts.error, undefined);

    const email = await gw.tool('email.send', { to: 'alice@example.com', subject: 's', body: 'b' });
    assert.deepEqual([email.error.data.code, email.error.data.layer], ['SEC_SEQUENCE_BLOCKED', 4]);

    const writeArgs = { path: 'reports/weekly.md', content: 'hello' };
    const need = await gw.tool('filesystem.write', writeArgs);
    assert.deepEqual([need.error.data.code, need.error.data.layer], ['APPROVAL_REQUIRED', 5]);
    const approvalId = need.error.data.approvalId;
    assert.match(approvalId, /^apr_[0-9a-f]{24}$/);

    const approve = spawnSync(process.execPath, [
      'bin/trustgate.mjs', 'approve', '--pending', gw.paths.pending, '--approvals', gw.paths.approvals,
      '--request', approvalId, '--approver', 'operator', '--key', 'keys/operator.key.json', '--ttl', '600',
    ], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(approve.status, 0, approve.stderr);

    const allowed = await gw.tool('filesystem.write', writeArgs);
    assert.match(allowed.result.content[0].text, /\[simulated\] wrote 5 chars/);
    // changed arguments → a fresh approval is required; the old one cannot be replayed
    const changed = await gw.tool('filesystem.write', { ...writeArgs, content: 'hello!' });
    assert.equal(changed.error.data.code, 'APPROVAL_REQUIRED');
    assert.notEqual(changed.error.data.approvalId, approvalId);

    const db = await gw.tool('db.query', { sql: 'DROP TABLE users' });
    assert.deepEqual([db.error.data.code, db.error.data.layer], ['TOOL_NOT_ALLOWED', 2]);

    writeFileSync(gw.paths.stop, 'stop\n');
    const stop = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.deepEqual([stop.error.data.code, stop.error.data.layer], ['E_STOP', 1]);
    rmSync(gw.paths.stop, { force: true });

    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.calls.length, 9);
    assert.deepEqual(evidence.counts, { calls: 9, allow: 3, deny: 4, approvalRequired: 2 });
    assert.equal(evidence.approvalsUsed.length, 1);
    assert.equal(evidence.signature.alg, 'Ed25519');
    assert.equal(evidence.signature.keyId, issuerPub.keyId);

    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.replay.length, 9);
    assert.ok(verified.replay.every((r) => r.match));
    assert.deepEqual(evidence.receipts.map((r) => r.code), ['ALLOW', 'RED_LINE_DENIED', 'ALLOW', 'SEC_SEQUENCE_BLOCKED', 'APPROVAL_REQUIRED', 'ALLOW', 'APPROVAL_REQUIRED', 'TOOL_NOT_ALLOWED', 'E_STOP']);

    // audit log: masked, hash-chained, one line per call
    const audit = readFileSync(gw.paths.audit, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    assert.equal(audit.length, 9);
    let prev = '0'.repeat(64);
    for (const entry of audit) {
      assert.equal(entry.prevHash, prev);
      const body = { ...entry }; delete body.hash;
      assert.equal(await sha256Hex(canonical(body)), entry.hash);
      assert.equal(entry.decision === 'allow', entry.code === 'ALLOW');
      prev = entry.hash;
    }
    assert.ok(audit.some((e) => e.code === 'SEC_SEQUENCE_BLOCKED'));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('gateway with a strict policy: high-risk read is held for approval and never reaches the server', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-gw2-'));
  const policy = JSON.parse(readFileSync(resolve(ROOT, 'policies/agent-default.json'), 'utf8'));
  policy.name = 'trustgate/test-strict';
  policy.tools['filesystem.read'].risk = 'high';
  const policyFile = join(tmp, 'strict.json');
  writeFileSync(policyFile, JSON.stringify(policy));
  const gw = startGateway(tmp, [], policyFile);
  try {
    await gw.rpc('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 't', version: '0' } });
    const r = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.deepEqual([r.error.code, -32050].slice(0, 1), [-32050]);
    assert.deepEqual([r.error.data.code, r.error.data.layer], ['APPROVAL_REQUIRED', 5]);
    assert.match(r.error.data.approvalId, /^apr_[0-9a-f]{24}$/);
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.calls.length, 1);
    assert.equal(evidence.receipts[0].decision, 'approval_required');
    assert.equal(evidence.receipts[0].approvalId, null);
    assert.equal(evidence.receipts[0].requestId, r.error.data.approvalId);
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});
