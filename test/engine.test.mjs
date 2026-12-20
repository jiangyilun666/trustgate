import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { canonical, CanonicalError } from '../src/canonical.mjs';
import { sha256Hex } from '../src/crypto.mjs';
import { globMatch, globToRegExp, normalizePath } from '../src/glob.mjs';
import { maskArguments, REDACTED } from '../src/mask.mjs';
import {
  evaluate, computeApprovalId, computeFingerprint, policyDigest, validatePolicy, nextTaints, CODES, LAYER,
} from '../src/engine.mjs';
import { loadPrivateKey } from '../src/keys.mjs';
import { signApproval } from '../src/approval.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const policy = JSON.parse(readFileSync(resolve(ROOT, 'policies/agent-default.json'), 'utf8'));
const operatorJwk = loadPrivateKey(resolve(ROOT, 'keys/operator.key.json'));
const digest = await policyDigest(policy);

async function evalCall(tool, args, opts = {}) {
  const fp = await computeFingerprint(args);
  return evaluate(policy, {
    tool, args, paramsFingerprint: fp, policyDigest: digest,
    taints: opts.taints || [], killSwitch: opts.killSwitch || false,
    approvals: opts.approvals || [], nowUnix: opts.nowUnix === undefined ? 1_800_000_000 : opts.nowUnix,
  });
}

test('canonical JSON v1: sorted keys, compact, -0, stable across nesting', () => {
  assert.equal(canonical({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonical({ z: { y: 1, x: [3, { b: true, a: null }] }, a: 'é' }), '{"a":"é","z":{"x":[3,{"a":null,"b":true}],"y":1}}');
  assert.equal(canonical(-0), '0');
  assert.equal(canonical({ a: undefined, b: 1 }), '{"b":1}');
  assert.equal(canonical('a"b\\c\n'), '"a\\"b\\\\c\\n"');
  assert.throws(() => canonical(NaN), CanonicalError);
  assert.throws(() => canonical(1n), CanonicalError);
});

test('policy validates and digests deterministically', async () => {
  assert.equal(validatePolicy(policy), true);
  assert.match(digest, /^[0-9a-f]{64}$/);
  assert.equal(await sha256Hex(canonical(policy)), digest);
  assert.throws(() => validatePolicy({ ...policy, version: 2 }), /version/);
  assert.throws(() => validatePolicy({ ...policy, tools: { x: { risk: 'banana' } } }), /risk/);
  assert.throws(() => validatePolicy({ ...policy, tools: { x: { deny: [{ arg: 'p', regex: '(' }] } } }), /regex/);
  assert.throws(() => validatePolicy({ ...policy, tools: { x: { deny: [{ arg: 'p' }] } } }), /exactly one/);
});

test('path globs: .ssh, /etc, env files, traversal folding, negative cases', () => {
  assert.equal(globMatch('**/.ssh/**', '/home/agent/.ssh/id_rsa'), true);
  assert.equal(globMatch('**/.ssh/**', '~/.ssh/id_rsa'), true);
  assert.equal(globMatch('**/.ssh/**', '.ssh/known_hosts'), true);
  assert.equal(globMatch('**/.ssh/**', 'notes/ssh.md'), false);
  assert.equal(globMatch('/etc/**', '/etc/passwd'), true);
  assert.equal(globMatch('**/etc/**', 'notes/../../etc/passwd'), true);
  assert.equal(globMatch('**/etc/**', '/etc/passwd'), true);
  assert.equal(globMatch('**/.env', 'app/.env'), true);
  assert.equal(globMatch('**/.env', 'app/.env.example'), false);
  assert.equal(normalizePath('a/./b/../c'), 'a/c');
  assert.equal(normalizePath('~\\x\\.ssh\\id_rsa'), '~/x/.ssh/id_rsa');
  assert.equal(globToRegExp('*.md').test('a/b.md'), false);
  assert.equal(globToRegExp('*.md').test('b.md'), true);
});

test('audit masking hides credential-shaped keys, keeps the rest', () => {
  const masked = maskArguments({ path: 'a.txt', headers: { Authorization: 'Bearer x', 'x-api-key': 'k' }, list: [{ token: 't', ok: 1 }], password: 'p' });
  assert.equal(masked.path, 'a.txt');
  assert.equal(masked.headers.Authorization, REDACTED);
  assert.equal(masked.headers['x-api-key'], REDACTED);
  assert.equal(masked.list[0].token, REDACTED);
  assert.equal(masked.list[0].ok, 1);
  assert.equal(masked.password, REDACTED);
});

test('L1 kill switch denies everything, even unknown tools', async () => {
  const d1 = await evalCall('filesystem.read', { path: 'notes/weekly.md' }, { killSwitch: true });
  assert.deepEqual([d1.decision, d1.code, d1.layer], ['deny', CODES.eStop, LAYER.kill]);
  const d2 = await evalCall('db.query', { sql: 'x' }, { killSwitch: true });
  assert.equal(d2.code, CODES.eStop);
});

test('L2 unknown tools fail closed (catalog allowlist)', async () => {
  const d = await evalCall('db.query', { sql: 'DROP TABLE users' });
  assert.deepEqual([d.decision, d.code, d.layer], ['deny', CODES.unknownTool, LAYER.catalog]);
});

test('L3 red lines: path glob, shell command regex, URL regex', async () => {
  const r1 = await evalCall('filesystem.read', { path: '/home/agent/.ssh/id_rsa' });
  assert.deepEqual([r1.decision, r1.code, r1.layer], ['deny', CODES.redLine, LAYER.redline]);
  assert.match(r1.reason, /\.ssh/);
  const r2 = await evalCall('shell.exec', { cmd: 'rm -rf ./notes' });
  assert.equal(r2.code, CODES.redLine);
  const r3 = await evalCall('http.request', { method: 'GET', url: 'http://169.254.169.254/latest/meta-data/' });
  assert.equal(r3.code, CODES.redLine);
  const ok = await evalCall('filesystem.read', { path: 'notes/weekly.md' });
  assert.deepEqual([ok.decision, ok.code, ok.layer], ['allow', CODES.allow, LAYER.allow]);
});

test('L4 cross-call taint: pii_read blocks egress, not local writes; taints accumulate only on allow', async () => {
  const email = await evalCall('email.send', { to: 'alice@example.com', subject: 's', body: 'b' }, { taints: ['pii_read'] });
  assert.deepEqual([email.decision, email.code, email.layer], ['deny', 'SEC_SEQUENCE_BLOCKED', LAYER.sequence]);
  const http = await evalCall('http.request', { url: 'https://api.example.com/x' }, { taints: ['pii_read'] });
  assert.equal(http.code, 'SEC_SEQUENCE_BLOCKED');
  // a local write is not egress; it only needs approval, so the sequence layer lets it through
  const write = await evalCall('filesystem.write', { path: 'reports/w.md', content: 'x' }, { taints: ['pii_read'] });
  assert.equal(write.code, CODES.approvalRequired);
  // taints only accumulate after allowed calls
  assert.deepEqual(nextTaints([], policy, 'contacts.read', { decision: 'allow' }), ['pii_read']);
  assert.deepEqual(nextTaints([], policy, 'contacts.read', { decision: 'deny' }), []);
});

test('L5 approval: required for high risk, bound to exact arguments, signed by a trusted approver', async () => {
  const args = { path: 'reports/weekly.md', content: 'hello' };
  const fp = await computeFingerprint(args);
  const now = 1_800_000_000_000;
  const no = await evalCall('filesystem.write', args, { nowUnix: now / 1000 });
  assert.deepEqual([no.decision, no.code, no.layer], ['approval_required', CODES.approvalRequired, LAYER.approval]);
  const expectedId = await computeApprovalId('filesystem.write', fp, digest);
  assert.equal(no.approvalId, expectedId);

  const record = await signApproval(operatorJwk, { approvalId: expectedId, tool: 'filesystem.write', paramsFingerprint: fp, policyDigest: digest }, { approver: 'operator', ttlSeconds: 600, nowMs: now });
  const yes = await evalCall('filesystem.write', args, { approvals: [record], nowUnix: now / 1000 + 10 });
  assert.deepEqual([yes.decision, yes.code, yes.layer], ['allow', CODES.allow, LAYER.allow]);
  assert.equal(yes.approval.approvalId, expectedId);
  assert.equal(yes.approval.approver, 'operator');

  // one changed byte → different fingerprint → different approvalId → no approval
  const changed = await evalCall('filesystem.write', { path: 'reports/weekly.md', content: 'hello!' }, { approvals: [record], nowUnix: now / 1000 + 10 });
  assert.equal(changed.code, CODES.approvalRequired);
  assert.notEqual(changed.approvalId, expectedId);

  // an approval is invisible to calls made before it was issued
  const before = await evalCall('filesystem.write', args, { approvals: [record], nowUnix: now / 1000 - 5 });
  assert.equal(before.code, CODES.approvalRequired);
});

test('L5 approval failures: expired, tampered signature, unknown approver', async () => {
  const args = { path: 'reports/w.md', content: 'x' };
  const fp = await computeFingerprint(args);
  const id = await computeApprovalId('filesystem.write', fp, digest);
  const base = { approvalId: id, tool: 'filesystem.write', paramsFingerprint: fp, policyDigest: digest };
  const issued = Date.UTC(2027, 0, 1);
  const good = await signApproval(operatorJwk, base, { approver: 'operator', ttlSeconds: 10, nowMs: issued });

  const expired = await evalCall('filesystem.write', args, { approvals: [good], nowUnix: issued / 1000 + 11 });
  assert.deepEqual([expired.decision, expired.code, expired.layer], ['deny', CODES.approvalExpired, LAYER.approval]);

  const badSig = { ...good, signature: good.signature.slice(0, -4) + 'AAAA' };
  const invalid = await evalCall('filesystem.write', args, { approvals: [badSig], nowUnix: issued / 1000 + 1 });
  assert.equal(invalid.code, CODES.approvalInvalid);

  const unknown = await signApproval(operatorJwk, base, { approver: 'mallory', ttlSeconds: 60, nowMs: issued });
  const unk = await evalCall('filesystem.write', args, { approvals: [unknown], nowUnix: issued / 1000 + 1 });
  assert.equal(unk.code, CODES.approvalUnknownApprover);

  // tampered bound parameters (attacker rewrites paramsFingerprint) → APPR_PARAMS_CHANGED
  const rebound = { ...good, paramsFingerprint: 'f'.repeat(64) };
  const changed = await evalCall('filesystem.write', args, { approvals: [rebound], nowUnix: issued / 1000 + 1 });
  assert.deepEqual([changed.decision, changed.code, changed.layer], ['deny', CODES.approvalParamsChanged, LAYER.approval]);
});

test('approval ledger: the last eligible record wins (append-only re-approval)', async () => {
  const args = { path: 'reports/w.md', content: 'x' };
  const fp = await computeFingerprint(args);
  const id = await computeApprovalId('filesystem.write', fp, digest);
  const base = { approvalId: id, tool: 'filesystem.write', paramsFingerprint: fp, policyDigest: digest };
  const issued = Date.UTC(2027, 0, 1);
  const old = await signApproval(operatorJwk, base, { approver: 'operator', ttlSeconds: 10, nowMs: issued });
  const fresh = await signApproval(operatorJwk, base, { approver: 'operator', ttlSeconds: 10, nowMs: issued + 20_000 });
  const d = await evalCall('filesystem.write', args, { approvals: [old, fresh], nowUnix: (issued + 25_000) / 1000 });
  assert.equal(d.decision, 'allow');
  assert.equal(d.approval.issuedAt, fresh.issuedAt);
});
