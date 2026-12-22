import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { applyGuardVerdict } from '../src/engine.mjs';
import { deriveGuardConfig } from '../src/guard-policy.mjs';
import { canonical } from '../src/canonical.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const policy = { approvals: { approvers: [] } };
const NOW = 1_700_000_000;
const base = {
  allow: { decision: 'allow', code: 'ALLOW', layer: 6, reason: 'base allow' },
  approval: { decision: 'approval_required', code: 'APPROVAL_REQUIRED', layer: 5, approvalId: 'apr_base', reason: 'base approval' },
  deny: { decision: 'deny', code: 'BASE_DENY', layer: 1, reason: 'base deny' },
};
const guardDecisions = {
  allow: { verdict: 'allow', errorCode: undefined },
  confirm: { verdict: 'confirm', errorCode: undefined },
  approve: { verdict: 'approve', errorCode: undefined },
  block: { verdict: 'block', errorCode: 'SEC_REDLINE_BLOCKED', redline: { id: 'redline.outside-sandbox' } },
  sequenceBlock: { verdict: 'block', errorCode: 'SEC_SEQUENCE_BLOCKED', sequence: { ruleId: 'seq.exfiltration' } },
};

test('composition matrix (bounded): guard can only block or escalate; base deny always wins; no guard state leaks into base', async () => {
  const cases = [];
  for (const [bn, b] of Object.entries(base)) {
    for (const [gn, g] of Object.entries(guardDecisions)) {
      const final = await applyGuardVerdict({
        base: b, guardDecision: g, tool: 't', paramsFingerprint: 'fp', digest: 'd', policy, approvals: [], nowUnix: NOW,
      });
      cases.push({ bn, gn, b, g, final });
      if (bn === 'deny') {
        assert.deepEqual(final, b, `base deny must win (${gn})`);
        continue;
      }
      if (gn === 'block' || gn === 'sequenceBlock') {
        assert.equal(final.decision, 'deny', `${bn}+${gn}`);
        assert.equal(final.code, 'GUARD_BLOCKED');
        assert.equal(final.layer, 3);
        assert.equal(final.guardBlocked, gn === 'block' ? 'redline.outside-sandbox' : 'seq.exfiltration');
        continue;
      }
      if ((gn === 'confirm' || gn === 'approve') && bn === 'allow') {
        assert.equal(final.decision, 'approval_required', `${bn}+${gn}`);
        assert.equal(final.layer, 5);
        assert.match(final.approvalId, /^apr_[0-9a-f]{24}$/);
        assert.equal(final.guardEscalated, true);
        continue;
      }
      assert.equal(final.decision, b.decision, `${bn}+${gn} must keep base`);
      assert.equal(final.code, b.code);
      assert.equal(final.layer, b.layer);
    }
  }
  // Non-vacuity: all 3×5 combinations were exercised.
  assert.equal(cases.length, 15);
  // Guard never yields allow from a base deny, and never yields allow after a guard block.
  assert.ok(cases.every(({ bn, gn, final }) => !(bn === 'deny' && final.decision !== 'deny')));
  assert.ok(cases.every(({ gn, final }) => !((gn === 'block' || gn === 'sequenceBlock') && final.decision === 'allow')));
});

test('composition: base allow + guard approve with a malformed/invalid approval still escalates (never trusts a bad record)', async () => {
  const invalid = { approvalId: 'apr_x', tool: 't', paramsFingerprint: 'fp', policyDigest: 'd', approver: 'ghost', issuedAt: '2026-01-01T00:00:00.000Z', expiresAt: '2099-01-01T00:00:00.000Z', signature: 'bad' };
  const final = await applyGuardVerdict({
    base: base.allow, guardDecision: guardDecisions.approve, tool: 't', paramsFingerprint: 'fp', digest: 'd',
    policy, approvals: [invalid], nowUnix: NOW,
  });
  assert.equal(final.decision, 'approval_required');
  assert.equal(final.guardEscalated, true);
});

test('deriveGuardConfig covers all tools and agrees with Python for every shipped policy and an override case', () => {
  const policies = ['policies/agent-default.json', 'policies/filesystem-official.json'];
  const tmp = mkdtempSync(join(tmpdir(), 'trustgate-derive-'));
  try {
    for (const f of policies) {
      const p = JSON.parse(readFileSync(resolve(ROOT, f), 'utf8'));
      const js = deriveGuardConfig(p);
      assert.equal(js.actions.length, Object.keys(p.tools).length, f);
      assert.deepEqual(js.actions.map((a) => a.id).sort(), Object.keys(p.tools).sort(), f);
      const r = spawnSync('python', ['verifiers/guard_eval.py', '--print-derive', f], { cwd: ROOT, encoding: 'utf8' });
      assert.equal(r.status, 0, r.stderr || r.stdout);
      assert.equal(canonical(JSON.parse(r.stdout)), canonical(js), f);
    }
    // Overrides + guard block fields: egressEnabled, permissions, connectedServices, eStop, rules + per-tool override.
    const custom = {
      version: 1, name: 'custom',
      tools: {
        'vault.pay_vendor': { risk: 'irreversible', tags: ['pay', 'egress'], approval: 'required' },
        'notes.write': { risk: 'low', tags: ['write'] },
        'ops.run': { risk: 'high', tags: ['exec'], approval: 'required' },
      },
      guard: {
        allowedRoots: ['/srv/data'], egressEnabled: { vault: true, notes: false },
        permissions: ['vault.pay_vendor', 'notes.*', 'ops.run'], connectedServices: ['vault', 'notes', 'ops'],
        eStop: false,
        rules: [{ id: 'allow:notes', action: 'notes.write', paramsPattern: [], expiresAt: 1_800_000_000_000 }],
        actions: { 'notes.write': { riskLevel: 'medium', reversibility: 'compensable', destructive: true } },
      },
    };
    const pf = join(tmp, 'custom.json'); writeFileSync(pf, JSON.stringify(custom));
    const js = deriveGuardConfig(custom);
    const r = spawnSync('python', ['verifiers/guard_eval.py', '--print-derive', pf], { cwd: ROOT, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr || r.stdout);
    assert.equal(canonical(JSON.parse(r.stdout)), canonical(js));
    const pay = js.actions.find((a) => a.id === 'vault.pay_vendor');
    assert.equal(pay.type, 'send');
    assert.equal(pay.egress, true);
    assert.equal(pay.riskLevel, 'high');
    assert.equal(pay.reversibility, 'irreversible');
    assert.equal(js.actions.find((a) => a.id === 'ops.run').type, 'execute');
    const notes = js.actions.find((a) => a.id === 'notes.write');
    assert.deepEqual([notes.riskLevel, notes.reversibility, notes.destructive], ['medium', 'compensable', true]);
    assert.deepEqual(js.allowedRoots, ['/srv/data']);
    assert.deepEqual(js.egressEnabled, { vault: true, notes: false });
    assert.equal(js.rules.length, 1);
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* ignore */ }
  }
});
