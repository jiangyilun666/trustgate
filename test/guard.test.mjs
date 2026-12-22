import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createInterface } from 'node:readline';
import { verifyEvidence } from '../src/verify.mjs';
import { canonical } from '../src/canonical.mjs';
import { sha256Hex } from '../src/crypto.mjs';
import { GUARD_ATTESTATION_PIN } from '../src/guard-attestation.mjs';
import { OMNI_GUARD_VERSION } from '../vendor/omni-guard/version.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const issuerPub = JSON.parse(readFileSync(resolve(ROOT, 'keys/issuer.pub.json'), 'utf8'));
const GUARD_CONFIG = resolve(ROOT, 'policies/verified-agent.guard.json');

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
    '--pending', paths.pending, '--key', 'keys/issuer.key.json', '--issuer', 'guard-test issuer',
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

test('pinned guard attestation matches the vendored verification report and kernel version', () => {
  const report = JSON.parse(readFileSync(resolve(ROOT, 'vendor/omni-guard/verification-report.json'), 'utf8'));
  assert.equal(report.contentDigest, GUARD_ATTESTATION_PIN.contentDigest);
  assert.equal(report.tool.version, GUARD_ATTESTATION_PIN.version);
  assert.equal(report.summary.ok, true);
  assert.equal(report.summary.bounded, true);
  assert.equal(report.bounded, undefined);
  assert.equal(OMNI_GUARD_VERSION, GUARD_ATTESTATION_PIN.version);
  assert.equal(report.summary.policyStatesChecked, GUARD_ATTESTATION_PIN.checkedStates);
  assert.equal(report.summary.approvalSequencesChecked, GUARD_ATTESTATION_PIN.approvalSequences);
  assert.equal(report.summary.approvalInvariantsTotal, GUARD_ATTESTATION_PIN.approvalInvariants[1]);
  assert.equal(report.summary.approvalNegativeControlsTotal, GUARD_ATTESTATION_PIN.negativeControls[1]);
});

test('verified guard layer: decisions, receipts and evidence bind the vendored omni-guard kernel', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-'));
  const gw = startGateway(tmp, ['--guard-config', GUARD_CONFIG]);
  try {
    await init(gw);
    const read = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.equal(read.error, undefined);
    const writes = await gw.tool('filesystem.write', { path: 'reports/weekly.md', content: 'hello' });
    assert.equal(writes.error.data.code, 'APPROVAL_REQUIRED');
    const contacts = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(contacts.error, undefined);
    // L3 still wins over the guard for the .ssh path (base deny is preserved).
    const ssh = await gw.tool('filesystem.read', { path: '/home/agent/.ssh/id_rsa' });
    assert.equal(ssh.error.data.code, 'RED_LINE_DENIED');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.guard.format, 'omni-guard.binding/v1');
    assert.equal(evidence.guard.version, '0.5.0');
    assert.equal(evidence.guard.attestation.bounded, true);
    assert.equal(evidence.guard.attestation.overallOk, true);
    assert.equal(evidence.guard.attestation.contentDigest, 'b62ab9d25846cf0c07a38f89d915a22b96b21bd902425073059c478f8d45e992');
    assert.equal(evidence.receipts.length, 4);
    assert.ok(evidence.receipts.every((r) => r.guard && typeof r.guard.verdict === 'string'));
    assert.equal(evidence.receipts[0].guard.verdict, 'allow');
    assert.equal(evidence.receipts[1].guard.verdict, 'approve');
    assert.equal(evidence.receipts[2].guard.verdict, 'allow');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.guard, true);
    assert.ok(verified.replay.every((r) => r.match));
    // Independent Python verifier: same decision algebra; guard verdicts are
    // authenticated and composed, not re-executed (documented limitation).
    const pyFile = join(tmp, 'evidence-for-python.json');
    writeFileSync(pyFile, JSON.stringify(evidence));
    const py = pyVerify(pyFile);
    assert.equal(py.ok, true, JSON.stringify(py.errors));
    assert.equal(py.checks.guard, true);
    assert.equal(py.summary.chainHead, verified.summary.chainHead);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('verified guard layer: guard-only block (outside allowedRoots) denies an otherwise-allowed call; replay reproduces it', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-block-'));
  const guardConfig = JSON.parse(readFileSync(GUARD_CONFIG, 'utf8'));
  guardConfig.allowedRoots = ['reports']; // notes/weekly.md is allowed by TrustGate policy but blocked by the guard
  const guardFile = join(tmp, 'guard.json');
  writeFileSync(guardFile, JSON.stringify(guardConfig));
  const gw = startGateway(tmp, ['--guard-config', guardFile]);
  try {
    await init(gw);
    const read = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.equal(read.error.code, -32050);
    assert.equal(read.error.data.code, 'GUARD_BLOCKED');
    assert.equal(read.error.data.layer, 3);
    assert.equal(read.error.data.guard.verdict, 'block');
    assert.equal(read.error.data.guard.redline, 'redline.outside-sandbox');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.receipts[0].decision, 'deny');
    assert.equal(evidence.receipts[0].code, 'GUARD_BLOCKED');
    assert.equal(evidence.receipts[0].guard.verdict, 'block');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.guard, true);
    // tampering with the guard evidence is rejected (signature/hash/attestation)
    const tampered = JSON.parse(JSON.stringify(evidence));
    tampered.guard.attestation.contentDigest = '0'.repeat(64);
    const bad = await verifyEvidence(tampered, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => e.code === 'E_GUARD_ATTESTATION' || e.code === 'E_SIGNATURE'));
    const tamperedFile = join(tmp, 'tampered.json');
    writeFileSync(tamperedFile, JSON.stringify(tampered));
    const pyBad = pyVerify(tamperedFile);
    assert.equal(pyBad.ok, false);
    assert.ok(pyBad.errors.some((e) => e.code === 'E_GUARD_ATTESTATION' || e.code === 'E_SIGNATURE'));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('verified guard layer: guard approval requirement escalates a base allow; signed approval then allows; replay reproduces', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-escalate-'));
  const guardConfig = JSON.parse(readFileSync(GUARD_CONFIG, 'utf8'));
  // Mark contacts.read high-risk in the guard kernel; TrustGate policy still auto-allows it.
  guardConfig.actions = guardConfig.actions.map((a) => a.id === 'contacts.read'
    ? { ...a, riskLevel: 'high', reversibility: 'irreversible', egress: true } : a);
  const guardFile = join(tmp, 'guard.json');
  writeFileSync(guardFile, JSON.stringify(guardConfig));
  const gw = startGateway(tmp, ['--guard-config', guardFile]);
  try {
    await init(gw);
    const first = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(first.error.code, -32050);
    assert.equal(first.error.data.code, 'APPROVAL_REQUIRED');
    assert.equal(first.error.data.guard.verdict, 'approve');
    const approvalId = first.error.data.approvalId;
    assert.match(approvalId, /^apr_[0-9a-f]{24}$/);
    const approve = spawnSync(process.execPath, [
      'bin/trustgate.mjs', 'approve', '--pending', gw.paths.pending, '--approvals', gw.paths.approvals,
      '--request', approvalId, '--approver', 'operator', '--key', 'keys/operator.key.json', '--ttl', '600',
    ], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(approve.status, 0, approve.stderr);
    const second = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(second.error, undefined);
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.deepEqual(evidence.receipts.map((r) => r.code), ['APPROVAL_REQUIRED', 'ALLOW']);
    assert.equal(evidence.receipts[0].guard.verdict, 'approve');
    assert.equal(evidence.receipts[1].guard.verdict, 'approve');
    assert.equal(evidence.approvalsUsed.length, 1);
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.guard, true);
    assert.ok(verified.replay.every((r) => r.match));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('policy-derived guard mode (--guard): one policy snapshot, verifier re-derives and rejects drift', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-policy-'));
  const policy = JSON.parse(readFileSync(resolve(ROOT, 'policies/agent-default.json'), 'utf8'));
  policy.name = 'trustgate/test-guard-policy';
  policy.guard = { allowedRoots: ['notes', 'reports'] };
  const policyFile = join(tmp, 'policy.json');
  writeFileSync(policyFile, JSON.stringify(policy));
  const gw = startGateway(tmp, ['--guard'], policyFile);
  try {
    await init(gw);
    const read = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.equal(read.error, undefined);
    const write = await gw.tool('filesystem.write', { path: 'reports/weekly.md', content: 'hello' });
    assert.equal(write.error.data.code, 'APPROVAL_REQUIRED');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.guard.source, 'policy');
    assert.deepEqual(evidence.guard.config.allowedRoots, ['notes', 'reports']);
    assert.deepEqual(evidence.guard.config.actions.map((a) => a.id), ['filesystem.read', 'filesystem.write', 'contacts.read', 'email.send', 'http.request', 'shell.exec']);
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.guard, true);

    // Drift: edit the recorded guard config + its digest, drop the signature; the
    // verifier must still catch that it no longer matches deriveGuardConfig(policy).
    const drifted = JSON.parse(JSON.stringify(evidence));
    drifted.guard.config.allowedRoots = ['reports'];
    drifted.guard.configDigest = await sha256Hex(canonical(drifted.guard.config));
    delete drifted.signature;
    const bad = await verifyEvidence(drifted, { publicKey: issuerPub.publicKey, requireSignature: false });
    assert.equal(bad.ok, false);
    assert.ok(bad.errors.some((e) => e.code === 'E_GUARD_POLICY_DRIFT'), JSON.stringify(bad.errors.map((e) => e.code)));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('verified guard layer cannot loosen TrustGate L4 taint or e-stop: base deny always wins, guard verdict still recorded', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-base-deny-'));
  const gw = startGateway(tmp, ['--guard']);
  try {
    await init(gw);
    const contacts = await gw.tool('contacts.read', { scope: 'work' });
    assert.equal(contacts.error, undefined);
    // TrustGate L4 blocks read-then-egress; guard would say approve, but base deny wins.
    const email = await gw.tool('email.send', { to: 'alice@example.com', subject: 's', body: 'b' });
    assert.deepEqual([email.error.data.code, email.error.data.layer, email.error.data.guard.verdict], ['SEC_SEQUENCE_BLOCKED', 4, 'block']);
    writeFileSync(gw.paths.stop, 'stop\n');
    const read = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.deepEqual([read.error.data.code, read.error.data.layer, read.error.data.guard.verdict], ['E_STOP', 1, 'allow']);
    rmSync(gw.paths.stop, { force: true });
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.guard.source, 'policy');
    assert.deepEqual(evidence.receipts.map((r) => [r.code, r.layer, r.guard.verdict]), [
      ['ALLOW', 6, 'allow'], ['SEC_SEQUENCE_BLOCKED', 4, 'block'], ['E_STOP', 1, 'allow'],
    ]);
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.guard, true);
    const pyFile = join(tmp, 'evidence.json');
    writeFileSync(pyFile, JSON.stringify(evidence));
    const py = pyVerify(pyFile);
    assert.equal(py.ok, true, JSON.stringify(py.errors));
    assert.equal(py.checks.guard, true);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('Python and Node verifiers recompute the guard verdict: a tampered recorded verdict on a base-deny receipt is rejected', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-recompute-'));
  const gw = startGateway(tmp, ['--guard']);
  try {
    await init(gw);
    const ssh = await gw.tool('filesystem.read', { path: '/home/agent/.ssh/id_rsa' });
    assert.equal(ssh.error.data.code, 'RED_LINE_DENIED');
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    const r0 = evidence.receipts[0];
    assert.equal(r0.guard.verdict, 'block');
    assert.equal(r0.guard.redline, 'redline.outside-sandbox');
    // Tamper only the recorded guard verdict (base deny is unchanged), recompute
    // the receipt hash chain, and drop the signature so only replay can catch it.
    r0.guard = { verdict: 'allow', code: null, redline: null, sequence: null };
    const body = { ...r0 }; delete body.hash;
    r0.hash = await sha256Hex(canonical(body));
    evidence.chainHead = r0.hash;
    delete evidence.signature;
    const node = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: false });
    assert.equal(node.ok, false);
    assert.ok(node.errors.some((e) => e.code === 'E_GUARD_REPLAY'), JSON.stringify(node.errors.map((e) => e.code)));
    const f = join(tmp, 'tampered-guard.json');
    writeFileSync(f, JSON.stringify(evidence));
    const py = pyVerify(f, ['--allow-unsigned']);
    assert.equal(py.ok, false);
    assert.ok(py.errors.some((e) => e.code === 'E_GUARD_REPLAY'), JSON.stringify(py.errors.map((e) => e.code)));
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('MCP meta tool: trustgate_guard_attestation is listed with guard, answered locally, not forwarded or counted in evidence', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-meta-'));
  const gw = startGateway(tmp, ['--guard']);
  try {
    await init(gw);
    const list = await gw.rpc('tools/list', {});
    const names = list.result.tools.map((t) => t.name);
    assert.ok(names.includes('trustgate_guard_attestation'), names.join(','));
    assert.equal(names.filter((n) => n === 'trustgate_guard_attestation').length, 1);
    assert.equal(names.length, 7, '6 policy tools + 1 meta tool');

    const meta = await gw.tool('trustgate_guard_attestation', {});
    assert.equal(meta.error, undefined);
    const payload = JSON.parse(meta.result.content[0].text);
    assert.equal(payload.format, 'trustgate.guard_attestation/v1');
    assert.equal(payload.guardVersion, '0.5.0');
    assert.equal(payload.source, 'policy');
    assert.match(payload.configDigest, /^[0-9a-f]{64}$/);
    assert.equal(payload.verification.contentDigest, GUARD_ATTESTATION_PIN.contentDigest);
    assert.equal(payload.verification.bounded, true);
    assert.equal(payload.verification.overallOk, true);
    assert.equal(payload.verification.checkedStates, 92160);
    assert.equal(payload.verification.approvalInvariants, '9/9');
    assert.equal(payload.verification.negativeControls, '3/3');
    assert.equal(meta.result.structuredContent.verification.contentDigest, GUARD_ATTESTATION_PIN.contentDigest);

    const read = await gw.tool('filesystem.read', { path: 'notes/weekly.md' });
    assert.equal(read.error, undefined);
    await gw.close();
    const evidence = JSON.parse(readFileSync(gw.paths.evidence, 'utf8'));
    assert.equal(evidence.calls.length, 1, 'meta call must not be counted as an upstream call');
    assert.equal(evidence.calls[0].tool, 'filesystem.read');
    const verified = await verifyEvidence(evidence, { publicKey: issuerPub.publicKey, requireSignature: true });
    assert.equal(verified.ok, true, JSON.stringify(verified.errors));
    assert.equal(verified.checks.guard, true);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});

test('MCP meta tool is absent when guard is not enabled', async () => {
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-guard-meta-off-'));
  const gw = startGateway(tmp);
  try {
    await init(gw);
    const list = await gw.rpc('tools/list', {});
    const names = list.result.tools.map((t) => t.name);
    assert.ok(!names.includes('trustgate_guard_attestation'));
    assert.equal(names.length, 6);
    const meta = await gw.tool('trustgate_guard_attestation', {});
    assert.equal(meta.error.data.code, 'TOOL_NOT_ALLOWED');
    await gw.close();
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});
