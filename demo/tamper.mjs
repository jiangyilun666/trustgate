#!/usr/bin/env node
// Tamper-evidence report: take the demo session's real signed evidence, apply each documented
// tamper case, and show that BOTH independent verifiers (Node + Python) reject it.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { verifyEvidence } from '../src/verify.mjs';
import { TAMPER_CASES, cloneEvidence } from '../src/tamper.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
process.chdir(ROOT);
const evidenceFile = 'demo/out/evidence.json';
const pubFile = 'keys/issuer.pub.json';
const evidence = JSON.parse(readFileSync(evidenceFile, 'utf8'));
const pub = JSON.parse(readFileSync(pubFile, 'utf8'));
const tmp = mkdtempSync(join(tmpdir(), 'trustgate-tamper-'));

function pyVerify(file) {
  const r = spawnSync('python', ['verifiers/verify.py', '--evidence', file, '--public-key', pubFile, '--json'], { cwd: ROOT, encoding: 'utf8' });
  try { return JSON.parse(r.stdout); } catch { return { ok: false, errors: [{ code: 'E_PYVERIFIER', message: (r.stderr || r.stdout || '').slice(0, 300) }] }; }
}

const clean = await verifyEvidence(evidence, { publicKey: pub.publicKey, requireSignature: true });
const cleanPy = pyVerify(evidenceFile);
const rows = [];
for (const c of TAMPER_CASES) {
  const b = cloneEvidence(evidence);
  c.mutate(b);
  const file = join(tmp, `tamper-${c.id}.json`);
  writeFileSync(file, JSON.stringify(b));
  const node = await verifyEvidence(b, { publicKey: pub.publicKey, requireSignature: true });
  const py = pyVerify(file);
  rows.push({ id: c.id, title: c.title, nodeRejected: !node.ok, pythonRejected: !py.ok, nodeErrors: node.errors.map((e) => e.code), pythonErrors: (py.errors || []).map((e) => e.code) });
}
rmSync(tmp, { recursive: true, force: true });

const report = {
  generatedAt: new Date().toISOString(),
  evidence: evidenceFile,
  policy: evidence.policy.name,
  clean: { nodeOk: clean.ok, pythonOk: cleanPy.ok, calls: evidence.calls.length },
  tamper: rows,
  rejected: rows.filter((r) => r.nodeRejected && r.pythonRejected).length,
  total: rows.length,
};
writeFileSync('demo/out/tamper-report.json', JSON.stringify(report, null, 2) + '\n');
console.log(`clean evidence: Node ${clean.ok ? 'VERIFIED' : 'REJECTED'} · Python ${cleanPy.ok ? 'VERIFIED' : 'REJECTED'}`);
console.log(`tamper cases rejected by both verifiers: ${report.rejected}/${report.total}`);
for (const r of rows) console.log(`  ${r.nodeRejected && r.pythonRejected ? '✓' : '✗'} ${r.id.padEnd(9)} ${r.title.padEnd(28)} node=[${r.nodeErrors.join(', ')}] python=[${r.pythonErrors.slice(0, 3).join(', ')}]`);
if (!clean.ok || !cleanPy.ok || report.rejected !== report.total) process.exitCode = 1;
