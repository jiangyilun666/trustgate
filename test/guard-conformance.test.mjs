import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGuard } from '../vendor/omni-guard/guard.js';
import { deriveGuardConfig } from '../src/guard-policy.mjs';
import { canonical } from '../src/canonical.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const vectors = JSON.parse(readFileSync(resolve(ROOT, 'verifiers/guard-vectors.json'), 'utf8'));

function summary(config, action, params, nowMs, omitParams, sessionLabels = []) {
  const guard = createGuard({ ...config, now: () => nowMs });
  if (guard.taint && sessionLabels.length > 0) guard.taint.setSessionLabels(sessionLabels);
  const d = omitParams ? guard.evaluate(action) : guard.evaluate(action, params);
  return { verdict: d.verdict, code: d.errorCode ?? null, redline: d.redline?.id ?? null, sequence: d.sequence?.ruleId ?? null };
}

test('guard conformance vectors: vendored JS kernel matches the committed expectations', () => {
  for (const v of vectors) {
    const got = summary(v.config, v.action, v.params, v.nowMs, !('params' in v), v.sessionLabels || []);
    assert.deepEqual(got, v.expected, v.id);
  }
  assert.ok(vectors.length >= 50);
});

test('guard conformance vectors: independent Python evaluator matches every vector', () => {
  const r = spawnSync('python', ['verifiers/guard_eval.py', '--check-vectors', 'verifiers/guard-vectors.json'], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr || r.stdout);
  const out = JSON.parse(r.stdout);
  assert.equal(out.ok, true);
  assert.equal(out.checked, vectors.length);
});

test('policy -> guard config derivation agrees between JS and Python on the demo policy', () => {
  const policyFile = 'policies/agent-default.json';
  const policy = JSON.parse(readFileSync(resolve(ROOT, policyFile), 'utf8'));
  const js = deriveGuardConfig(policy);
  const r = spawnSync('python', ['verifiers/guard_eval.py', '--print-derive', policyFile], { cwd: ROOT, encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr || r.stdout);
  assert.equal(canonical(JSON.parse(r.stdout)), canonical(js));
  assert.deepEqual(js.allowedRoots, ['notes', 'reports']);
  assert.equal(js.actions.find((a) => a.id === 'filesystem.read').type, 'read');
  assert.equal(js.actions.find((a) => a.id === 'shell.exec').type, 'execute');
  assert.equal(js.actions.find((a) => a.id === 'email.send').egress, true);
});
