import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createGuard } from '../vendor/omni-guard/guard.js';
import { deriveGuardConfig } from '../src/guard-policy.mjs';
import { evaluate } from '../src/engine.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const NOW = 1_700_000_000;
const policy = JSON.parse(readFileSync(resolve(ROOT, 'policies/agent-default.json'), 'utf8'));
const derived = deriveGuardConfig(policy);

test('shared tag-taint: derived guard config carries the policy tags and the policy.sequence rules', () => {
  assert.deepEqual(derived.actions.find((a) => a.id === 'contacts.read').tags, ['pii_read']);
  assert.deepEqual(derived.actions.find((a) => a.id === 'email.send').tags, ['egress', 'irreversible']);
  assert.deepEqual(derived.sequence.rules.map((r) => [r.labels, r.appliesTo.tags]), [
    [['pii_read'], ['egress']],
    [['secret_read'], ['egress']],
  ]);
});

test('shared tag-taint differential (bounded): guard sequence blocks exactly when TrustGate L4 blocks, over tools × taint sets', async () => {
  const taintSets = [[], ['pii_read'], ['secret_read'], ['pii_read', 'secret_read'], ['read'], ['exec'], ['pii_read', 'exec']];
  const tools = Object.keys(policy.tools);
  let checked = 0;
  for (const taints of taintSets) {
    for (const tool of tools) {
      const base = await evaluate(policy, {
        tool, args: {}, paramsFingerprint: 'fp', policyDigest: 'd', taints,
        killSwitch: false, approvals: [], nowUnix: NOW,
      });
      const guard = createGuard(derived);
      if (guard.taint) guard.taint.setSessionLabels(taints);
      const gd = guard.evaluate(tool, {});
      const baseSequence = base.code === 'SEC_SEQUENCE_BLOCKED';
      const guardSequence = gd.errorCode === 'SEC_SEQUENCE_BLOCKED';
      assert.equal(guardSequence, baseSequence, `tool=${tool} taints=${JSON.stringify(taints)} base=${base.code} guard=${gd.verdict}/${gd.errorCode}/${gd.sequence?.ruleId}`);
      if (guardSequence) assert.equal(gd.sequence.ruleId.startsWith('tg.sequence.'), true);
      checked += 1;
    }
  }
  assert.equal(checked, taintSets.length * tools.length);
});

test('shared tag-taint differential: custom after/denyTags sequence rule maps to guard appliesTo.tags', async () => {
  const custom = {
    version: 1, name: 'custom-taint',
    tools: {
      'make.secret': { risk: 'low', tags: ['secret_read'] },
      'do.write': { risk: 'low', tags: ['write'] },
      'do.exec': { risk: 'high', tags: ['exec'] },
      'do.egress': { risk: 'high', tags: ['egress'] },
    },
    sequence: [
      { after: ['secret_read'], denyTags: ['egress', 'exec'], reason: 'secret read then egress/exec' },
    ],
  };
  const derivedCustom = deriveGuardConfig(custom);
  assert.deepEqual(derivedCustom.sequence.rules[0].appliesTo.tags, ['egress', 'exec']);
  for (const taints of [[], ['secret_read'], ['secret_read', 'other']]) {
    for (const tool of Object.keys(custom.tools)) {
      const base = await evaluate(custom, {
        tool, args: {}, paramsFingerprint: 'fp', policyDigest: 'd', taints,
        killSwitch: false, approvals: [], nowUnix: NOW,
      });
      const guard = createGuard(derivedCustom);
      if (guard.taint) guard.taint.setSessionLabels(taints);
      const gd = guard.evaluate(tool, {});
      assert.equal(gd.errorCode === 'SEC_SEQUENCE_BLOCKED', base.code === 'SEC_SEQUENCE_BLOCKED', `${tool} ${taints}`);
    }
  }
});
