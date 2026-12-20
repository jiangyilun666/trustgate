// Tiny file stores (Node only): JSON, JSONL append-only ledgers, atomic evidence writes.
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';

export function ensureParent(file) {
  if (!file) return;
  mkdirSync(dirname(file), { recursive: true });
}

export function readJson(file) {
  return JSON.parse(readFileSync(file, 'utf8'));
}

export function writeJsonAtomic(file, value) {
  ensureParent(file);
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(value, null, 2) + '\n');
  renameSync(tmp, file);
}

/** Read a JSONL ledger. Malformed lines are skipped (fail-closed: they can only remove approvals). */
export function readJsonl(file) {
  if (!file || !existsSync(file)) return [];
  const out = [];
  for (const line of readFileSync(file, 'utf8').split(/\r?\n/)) {
    const s = line.trim();
    if (!s) continue;
    try {
      const v = JSON.parse(s);
      if (v !== null && typeof v === 'object') out.push(v);
    } catch {
      /* skip malformed line */
    }
  }
  return out;
}

export function appendJsonl(file, value) {
  ensureParent(file);
  appendFileSync(file, JSON.stringify(value) + '\n');
}

export function readApprovals(file) {
  return readJsonl(file).filter((r) => typeof r.approvalId === 'string' && r.approvalId);
}

export function readPending(file) {
  return readJsonl(file).filter((r) => typeof r.approvalId === 'string' && r.approvalId);
}
