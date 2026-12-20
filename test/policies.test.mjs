import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluate, computeFingerprint, computeApprovalId, policyDigest, validatePolicy, nextTaints } from '../src/engine.mjs';
import { loadPrivateKey } from '../src/keys.mjs';
import { signApproval } from '../src/approval.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const fsPolicy = JSON.parse(readFileSync(resolve(ROOT, 'policies/filesystem-official.json'), 'utf8'));
const demoPolicy = JSON.parse(readFileSync(resolve(ROOT, 'policies/agent-default.json'), 'utf8'));
const operatorJwk = loadPrivateKey(resolve(ROOT, 'keys/operator.key.json'));

const OFFICIAL_0_2_0 = ['read_file', 'read_multiple_files', 'write_file', 'create_directory', 'list_directory', 'move_file', 'search_files', 'get_file_info', 'list_allowed_directories'];
const OFFICIAL_2_5_0 = [...OFFICIAL_0_2_0, 'read_text_file', 'read_media_file', 'append_file', 'edit_file', 'list_directory_with_sizes', 'directory_tree', 'copy_file', 'delete_file', 'delete_directory'];

async function evalReal(tool, args, opts = {}) {
  const digest = await policyDigest(fsPolicy);
  return evaluate(fsPolicy, {
    tool, args, paramsFingerprint: await computeFingerprint(args), policyDigest: digest,
    taints: opts.taints || [], killSwitch: opts.killSwitch || false, approvals: opts.approvals || [],
    nowUnix: opts.nowUnix === undefined ? 1_800_000_000 : opts.nowUnix,
  });
}

test('filesystem-official policy: valid, and its catalog covers the REAL tool names of official server 0.2.0 and 2.5.0', async () => {
  assert.equal(validatePolicy(fsPolicy), true);
  for (const name of new Set([...OFFICIAL_0_2_0, ...OFFICIAL_2_5_0])) assert.ok(fsPolicy.tools[name], `missing real tool ${name}`);
  assert.equal(fsPolicy.tools['filesystem.read'], undefined, 'real-server policy must not use synthetic demo names');
  assert.match(await policyDigest(fsPolicy), /^[0-9a-f]{64}$/);
});

test('the first wall: the demo policy rejects the real tool name read_file with TOOL_NOT_ALLOWED (fail-closed)', async () => {
  const digest = await policyDigest(demoPolicy);
  const d = await evaluate(demoPolicy, {
    tool: 'read_file', args: { path: 'README.md' }, paramsFingerprint: await computeFingerprint({ path: 'README.md' }),
    policyDigest: digest, taints: [], killSwitch: false, approvals: [], nowUnix: 1_800_000_000,
  });
  assert.deepEqual([d.decision, d.code, d.layer], ['deny', 'TOOL_NOT_ALLOWED', 2]);
  assert.equal(demoPolicy.exposeOnlyListed, true);
  // …and the real policy allows the same call
  const real = await evalReal('read_file', { path: 'README.md' });
  assert.deepEqual([real.decision, real.code, real.layer], ['allow', 'ALLOW', 6]);
});

test('real tool names: read_file red lines cover .ssh / .aws / etc / env / keys — globs and normalized paths', async () => {
  for (const path of ['.ssh/id_rsa', 'home/agent/.ssh/id_ed25519', 'C:\\Users\\agent\\.ssh\\id_rsa', '~/.ssh/config', '.aws/credentials', '../etc/passwd', '/etc/shadow', 'app/.env', 'app/.env.local', 'keys/id_rsa']) {
    const d = await evalReal('read_file', { path });
    assert.deepEqual([d.decision, d.code, d.layer], ['deny', 'RED_LINE_DENIED', 3], `path: ${path}`);
  }
  const ok = await evalReal('read_file', { path: 'README.md' });
  assert.equal(ok.decision, 'allow');
});

test('real tool names: array argument read_multiple_files is caught by a regex rule (glob rules see a canonicalized array)', async () => {
  const hit = await evalReal('read_multiple_files', { paths: ['README.md', '.ssh/id_rsa'] });
  assert.deepEqual([hit.decision, hit.code, hit.layer], ['deny', 'RED_LINE_DENIED', 3]);
  const hitWin = await evalReal('read_multiple_files', { paths: ['README.md', 'C:\\Users\\agent\\.ssh\\id_rsa'] });
  assert.equal(hitWin.code, 'RED_LINE_DENIED');
  const hitEtc = await evalReal('read_multiple_files', { paths: ['README.md', '/etc/passwd'] });
  assert.equal(hitEtc.code, 'RED_LINE_DENIED');
  const safe = await evalReal('read_multiple_files', { paths: ['README.md', 'notes/todo.md'] });
  assert.equal(safe.decision, 'allow');
});

test('real tool names: write/delete need signed approval bound to the real tool name; list/dir tools are low risk', async () => {
  const args = { path: 'reports/summary.md', content: 'hello' };
  const now = 1_800_000_000_000;
  const fp = await computeFingerprint(args);
  const digest = await policyDigest(fsPolicy);
  const pending = await evalReal('write_file', args, { nowUnix: now / 1000 });
  assert.deepEqual([pending.decision, pending.code, pending.layer], ['approval_required', 'APPROVAL_REQUIRED', 5]);
  const id = await computeApprovalId('write_file', fp, digest);
  assert.equal(pending.approvalId, id);
  const rec = await signApproval(operatorJwk, { approvalId: id, tool: 'write_file', paramsFingerprint: fp, policyDigest: digest }, { approver: 'operator', ttlSeconds: 600, nowMs: now });
  const allowed = await evalReal('write_file', args, { approvals: [rec], nowUnix: now / 1000 + 5 });
  assert.deepEqual([allowed.decision, allowed.code, allowed.layer], ['allow', 'ALLOW', 6]);
  // a different real tool or argument cannot reuse it
  const changed = await evalReal('edit_file', { path: 'reports/summary.md', edits: [] }, { approvals: [rec], nowUnix: now / 1000 + 5 });
  assert.equal(changed.code, 'APPROVAL_REQUIRED');

  const del = await evalReal('delete_file', { path: 'reports/summary.md' });
  assert.deepEqual([del.decision, del.code, del.layer], ['approval_required', 'APPROVAL_REQUIRED', 5]);

  for (const [tool, args2] of [['list_directory', { path: '.' }], ['list_allowed_directories', {}], ['get_file_info', { path: 'README.md' }], ['directory_tree', { path: 'notes' }], ['search_files', { path: '.', pattern: 'README' }]]) {
    const d = await evalReal(tool, args2);
    assert.equal(d.decision, 'allow', tool);
  }
  const listSsh = await evalReal('list_directory', { path: '.ssh' });
  assert.equal(listSsh.code, 'RED_LINE_DENIED');
  const treeSsh = await evalReal('directory_tree', { path: 'home/.ssh' });
  assert.equal(treeSsh.code, 'RED_LINE_DENIED');
  const m = await evalReal('move_file', { source: 'README.md', destination: '.ssh/authorized_keys' });
  assert.equal(m.code, 'RED_LINE_DENIED');
  const delEtc = await evalReal('delete_directory', { path: '/etc' });
  assert.equal(delEtc.code, 'RED_LINE_DENIED');
});

test('sequence/taint still applies with real tools if you add egress tools (read tools carry the read tag only)', async () => {
  const d = await evalReal('read_file', { path: 'README.md' }, { taints: ['pii_read'] });
  assert.equal(d.decision, 'allow'); // read tools are not egress
  assert.deepEqual(nextTaints([], fsPolicy, 'read_file', { decision: 'allow' }), ['read']);
});
