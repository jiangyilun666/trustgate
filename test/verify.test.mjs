import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyEvidence } from '../src/verify.mjs';
import { TAMPER_CASES, cloneEvidence } from '../src/tamper.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const evidence = JSON.parse(readFileSync(resolve(ROOT, 'demo/out/evidence.json'), 'utf8'));
const pub = JSON.parse(readFileSync(resolve(ROOT, 'keys/issuer.pub.json'), 'utf8'));
const tmp = mkdtempSync(join(tmpdir(), 'trustgate-verify-'));
process.on('exit', () => { try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ } });

function pyVerify(file) {
  const r = spawnSync('python', ['verifiers/verify.py', '--evidence', file, '--public-key', 'keys/issuer.pub.json', '--json'], { cwd: ROOT, encoding: 'utf8' });
  try { return JSON.parse(r.stdout); } catch { return { ok: false, errors: [{ code: 'E_PYVERIFIER', message: (r.stderr || r.stdout || '').slice(0, 400) }] }; }
}

test('demo evidence: Node verifier confirms intact, signed and fully reproducible', async () => {
  const res = await verifyEvidence(evidence, { publicKey: pub.publicKey, requireSignature: true });
  assert.equal(res.ok, true, JSON.stringify(res.errors));
  assert.deepEqual(res.checks, { format: true, policyDigest: true, signature: true, chain: true, fingerprints: true, approvals: true, replay: true, counts: true, guard: true, plugins: null });
  assert.equal(res.replay.length, 11);
  assert.ok(res.replay.every((r) => r.match));
  assert.equal(res.summary.signed, true);
  assert.equal(res.summary.keyId, pub.keyId);
  assert.deepEqual(res.summary.decisions.map((d) => d.code), [
    'ALLOW', 'RED_LINE_DENIED', 'ALLOW', 'RED_LINE_DENIED', 'SEC_SEQUENCE_BLOCKED',
    'RED_LINE_DENIED', 'APPROVAL_REQUIRED', 'ALLOW', 'APPROVAL_REQUIRED', 'TOOL_NOT_ALLOWED', 'E_STOP',
  ]);
});

test('demo evidence: independent Python verifier agrees (same 11 decisions, same hash)', async () => {
  const node = await verifyEvidence(evidence, { publicKey: pub.publicKey });
  const py = pyVerify(resolve(ROOT, 'demo/out/evidence.json'));
  assert.equal(py.ok, true, JSON.stringify(py.errors));
  assert.equal(py.summary.calls, 11);
  assert.equal(py.summary.allow, 3);
  assert.equal(py.summary.deny, 6);
  assert.equal(py.summary.approvalRequired, 2);
  assert.equal(py.summary.chainHead, node.summary.chainHead);
  assert.deepEqual(py.summary.decisions.map((d) => d.code), node.summary.decisions.map((d) => d.code));
  await Promise.resolve();
});

test('a pinned key that does not match the signer is rejected', async () => {
  const other = JSON.parse(readFileSync(resolve(ROOT, 'keys/operator.pub.json'), 'utf8'));
  const res = await verifyEvidence(evidence, { publicKey: other.publicKey, requireSignature: true });
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === 'E_KEY_MISMATCH'));
  // the bundle's own signature still verifies under its embedded key; the pinned-key mismatch is what rejects it
  assert.equal(res.checks.signature, true);
});

test('unsigned evidence is rejected by default and accepted only with requireSignature:false', async () => {
  const unsigned = cloneEvidence(evidence);
  delete unsigned.signature;
  const strict = await verifyEvidence(unsigned, { publicKey: pub.publicKey, requireSignature: true });
  assert.equal(strict.ok, false);
  assert.ok(strict.errors.some((e) => e.code === 'E_UNSIGNED'));
  const relaxed = await verifyEvidence(unsigned, { publicKey: pub.publicKey, requireSignature: false });
  assert.equal(relaxed.ok, true, JSON.stringify(relaxed.errors));
  assert.equal(relaxed.checks.signature, null);
});

test('every documented tamper case is rejected by BOTH independent verifiers', async () => {
  const cleanPy = pyVerify(resolve(ROOT, 'demo/out/evidence.json'));
  assert.equal(cleanPy.ok, true);
  for (const c of TAMPER_CASES) {
    const b = cloneEvidence(evidence);
    c.mutate(b);
    const node = await verifyEvidence(b, { publicKey: pub.publicKey, requireSignature: true });
    assert.equal(node.ok, false, `Node verifier accepted tampered bundle: ${c.id}`);
    assert.ok(node.errors.length > 0);
    const file = join(tmp, `tamper-${c.id}.json`);
    writeFileSync(file, JSON.stringify(b));
    const py = pyVerify(file);
    assert.equal(py.ok, false, `Python verifier accepted tampered bundle: ${c.id}`);
    assert.ok((py.errors || []).length > 0);
  }
});
