#!/usr/bin/env node
// trustgate — the MCP trust plane (CLI)
//
//   trustgate wrap    --policy <file> [--audit f] [--evidence f] [--approvals f] [--pending f] [--key f] -- <server cmd...>
//   trustgate verify  --evidence <file> [--public-key <pub.json>] [--allow-unsigned] [--json]
//   trustgate approve --request <approvalId> --approver <name> --key <approver.key.json> [--ttl 600] [--pending f] [--approvals f] [--json]
//   trustgate pending [--pending f] [--json]
//   trustgate keygen  --out <prefix>
//   trustgate demo
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runGateway } from '../src/gateway.mjs';
import { verifyEvidence } from '../src/verify.mjs';
import { writeKeyPair, loadPrivateKey, loadPublicKey } from '../src/keys.mjs';
import { signApproval } from '../src/approval.mjs';
import { readPending, appendJsonl } from '../src/store.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');
export const VERSION = '0.5.0';
const DEFAULTS = {
  audit: 'trustgate-audit.jsonl',
  evidence: 'trustgate-evidence.json',
  approvals: 'trustgate-approvals.jsonl',
  pending: 'trustgate-pending.jsonl',
};

function parse(argv, booleans) {
  const opts = {};
  const rest = [];
  let after = null;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') { after = argv.slice(i + 1); break; }
    if (a.startsWith('--')) {
      let key = a.slice(2);
      let val;
      const eq = key.indexOf('=');
      if (eq >= 0) { val = key.slice(eq + 1); key = key.slice(0, eq); }
      if (booleans.includes(key)) {
        opts[key] = val === undefined ? true : val !== 'false';
      } else {
        if (val === undefined) val = argv[++i];
        if (key === 'plugin') {
          if (!Array.isArray(opts.plugin)) opts.plugin = [];
          opts.plugin.push(val);
        } else {
          opts[key] = val;
        }
      }
    } else {
      rest.push(a);
    }
  }
  return { opts, rest, after };
}

function usage() {
  process.stdout.write(`trustgate ${VERSION} — every MCP tool call gets a decision, and every decision gets replayable evidence.

USAGE
  trustgate wrap    --policy <file> [--guard | --guard-config <guard-config.json>]
                    [--plugin <manifest.json>]... [--plugin-config <overrides.json>]
                    [--key <issuer.key.json>] [--issuer <name>]
                    [--audit f] [--evidence f] [--approvals f] [--pending f]
                    [--kill-file f] [--quiet] -- <server command...>
  trustgate verify  --evidence <file> [--public-key <issuer.pub.json>] [--allow-unsigned] [--json]
  trustgate approve --request <approvalId> --approver <name> --key <approver.key.json>
                    [--ttl <seconds>] [--pending f] [--approvals f] [--json]
  trustgate pending [--pending f] [--json]
  trustgate keygen  --out <prefix>
  trustgate demo
  trustgate version | help

QUICKSTART
  node bin/trustgate.mjs demo
  node bin/trustgate.mjs verify --evidence demo/out/evidence.json --public-key keys/issuer.pub.json

FILES (defaults, relative to the current directory)
  audit      ${DEFAULTS.audit}       masked, hash-chained operator log
  evidence   ${DEFAULTS.evidence}    full arguments + receipts + policy snapshot + signature
  approvals  ${DEFAULTS.approvals}   append-only signed approvals
  pending    ${DEFAULTS.pending}     calls waiting for a human approval
`);
}

async function cmdWrap(argv) {
  const { opts, after } = parse(argv, ['quiet', 'help', 'guard']);
  if (opts.help) { usage(); return 0; }
  if (!opts.policy) { process.stderr.write('trustgate wrap: --policy <file> is required\n'); return 2; }
  if (!after || !after.length) { process.stderr.write('trustgate wrap: a server command is required after --\n'); return 2; }
  const policyFile = resolve(opts.policy);
  let policyText;
  try { policyText = readFileSync(policyFile, 'utf8'); } catch (e) { process.stderr.write(`trustgate wrap: cannot read policy ${policyFile}: ${e.message}\n`); return 2; }
  if (opts.guard && opts['guard-config']) { process.stderr.write('trustgate wrap: use either --guard (derive from policy) or --guard-config <file>, not both\n'); return 2; }
  let guardConfig = null;
  let guardSource = null;
  if (opts['guard-config']) {
    const guardFile = resolve(opts['guard-config']);
    let parsed;
    try { parsed = JSON.parse(readFileSync(guardFile, 'utf8')); } catch (e) { process.stderr.write(`trustgate wrap: cannot read --guard-config ${guardFile}: ${e.message}\n`); return 2; }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) { process.stderr.write('trustgate wrap: --guard-config must be a JSON object (omni-guard options)\n'); return 2; }
    guardConfig = parsed;
    guardSource = 'file';
  } else if (opts.guard) {
    guardSource = 'policy';
  }
  try {
    await runGateway({
      policyText,
      auditFile: resolve(opts.audit || DEFAULTS.audit),
      evidenceFile: resolve(opts.evidence || DEFAULTS.evidence),
      approvalsFile: resolve(opts.approvals || DEFAULTS.approvals),
      pendingFile: resolve(opts.pending || DEFAULTS.pending),
      killFile: opts['kill-file'] ? resolve(opts['kill-file']) : null,
      keyFile: opts.key ? resolve(opts.key) : null,
      issuer: opts.issuer || 'trustgate',
      quiet: !!opts.quiet,
      guardConfig,
      guardSource,
      pluginPaths: Array.isArray(opts.plugin) ? opts.plugin.map((f) => resolve(f)) : [],
      pluginConfigFile: opts['plugin-config'] ? resolve(opts['plugin-config']) : null,
      serverCmd: after,
    });
  } catch (e) {
    process.stderr.write(`trustgate wrap: ${e.message}\n`);
    return 2;
  }
  return new Promise(() => { /* runGateway owns the process lifetime */ });
}

async function cmdVerify(argv) {
  const { opts } = parse(argv, ['allow-unsigned', 'json', 'help']);
  if (opts.help) { usage(); return 0; }
  if (!opts.evidence) { process.stderr.write('trustgate verify: --evidence <file> is required\n'); return 2; }
  let bundle, pinned = null;
  try { bundle = JSON.parse(readFileSync(resolve(opts.evidence), 'utf8')); } catch (e) { process.stderr.write(`trustgate verify: cannot read evidence: ${e.message}\n`); return 2; }
  if (opts['public-key']) {
    try { pinned = loadPublicKey(resolve(opts['public-key'])); } catch (e) { process.stderr.write(`trustgate verify: ${e.message}\n`); return 2; }
  }
  const result = await verifyEvidence(bundle, { publicKey: pinned ? pinned.publicKey : undefined, requireSignature: !opts['allow-unsigned'] });
  if (opts.json) { process.stdout.write(JSON.stringify(result, null, 2) + '\n'); return result.ok ? 0 : 1; }
  const labels = [
    ['format', 'format'], ['policyDigest', 'policy snapshot digest'], ['signature', 'signature'],
    ['chain', 'receipt hash chain'], ['fingerprints', 'call fingerprints'], ['approvals', 'approval records'],
    ['replay', 'decision replay'], ['counts', 'counts'],
  ];
  if (bundle && bundle.guard) labels.push(['guard', 'omni-guard binding (attestation + replayed kernel)']);
  process.stdout.write(`TrustGate evidence verification\n`);
  process.stdout.write(`  evidence : ${opts.evidence}\n`);
  process.stdout.write(`  policy   : ${bundle?.policy?.name || '?'} · ${String(bundle?.policy?.digest || '').slice(0, 16)}…\n`);
  for (const [key, label] of labels) {
    const v = result.checks[key];
    const mark = v === true ? '✓' : (v === null ? '–' : '✕');
    let extra = '';
    if (key === 'replay') extra = ` (${result.replay.filter((r) => r.match).length}/${result.replay.length} decisions reproduced)`;
    if (key === 'signature' && v === null) extra = ' (not checked: unsigned allowed)';
    if (key === 'counts' && result.summary) extra = ` (${result.summary.calls} calls: ${result.summary.allow} allow / ${result.summary.deny} deny / ${result.summary.approvalRequired} approval_required)`;
    process.stdout.write(`  ${mark} ${label}${extra}\n`);
  }
  if (result.summary && result.summary.signed && !pinned) process.stdout.write('  note: signature verified against the key embedded in the bundle; pin it with --public-key to trust it.\n');
  if (result.errors.length) {
    process.stdout.write(`\n  errors (${result.errors.length}):\n`);
    for (const e of result.errors.slice(0, 20)) process.stdout.write(`    ✕ [${e.code}] ${e.message}\n`);
    if (result.errors.length > 20) process.stdout.write(`    … ${result.errors.length - 20} more\n`);
  }
  process.stdout.write(`\nRESULT: ${result.ok ? 'VERIFIED' : 'REJECTED'}${result.ok ? ' — evidence is intact, signed and every decision reproduces' : ''}\n`);
  return result.ok ? 0 : 1;
}

async function cmdApprove(argv) {
  const { opts } = parse(argv, ['json', 'help']);
  if (opts.help) { usage(); return 0; }
  if (!opts.request || !opts.approver || !opts.key) { process.stderr.write('trustgate approve: --request, --approver and --key are required\n'); return 2; }
  const pendingFile = resolve(opts.pending || DEFAULTS.pending);
  const approvalsFile = resolve(opts.approvals || DEFAULTS.approvals);
  const pending = readPending(pendingFile);
  const req = pending.filter((p) => p.approvalId === opts.request).pop();
  if (!req) { process.stderr.write(`trustgate approve: request ${opts.request} not found in ${pendingFile}\n`); return 2; }
  let privateJwk;
  try { privateJwk = loadPrivateKey(resolve(opts.key)); } catch (e) { process.stderr.write(`trustgate approve: ${e.message}\n`); return 2; }
  const ttl = opts.ttl === undefined ? 600 : Number(opts.ttl);
  if (!Number.isInteger(ttl) || ttl <= 0) { process.stderr.write('trustgate approve: --ttl must be a positive integer (seconds)\n'); return 2; }
  const record = await signApproval(privateJwk, req, { approver: opts.approver, ttlSeconds: ttl });
  appendJsonl(approvalsFile, record);
  if (opts.json) { process.stdout.write(JSON.stringify({ ok: true, approval: record }, null, 2) + '\n'); return 0; }
  process.stdout.write(`approved ${record.approvalId}\n  tool      : ${record.tool}\n  approver  : ${record.approver}\n  fingerprint: ${record.paramsFingerprint}\n  expiresAt : ${record.expiresAt} (${ttl}s)\n  ledger    : ${opts.approvals || DEFAULTS.approvals}\n`);
  return 0;
}

function cmdPending(argv) {
  const { opts } = parse(argv, ['json', 'help']);
  if (opts.help) { usage(); return 0; }
  const pending = readPending(resolve(opts.pending || DEFAULTS.pending));
  if (opts.json) { process.stdout.write(JSON.stringify({ pending }, null, 2) + '\n'); return 0; }
  if (!pending.length) { process.stdout.write('no pending approvals\n'); return 0; }
  for (const p of pending) process.stdout.write(`${p.approvalId}  ${p.tool}  ${String(p.paramsFingerprint).slice(0, 12)}…  ${p.createdAt || ''}\n`);
  return 0;
}

async function cmdKeygen(argv) {
  const { opts } = parse(argv, ['json', 'help']);
  if (opts.help) { usage(); return 0; }
  if (!opts.out) { process.stderr.write('trustgate keygen: --out <prefix> is required\n'); return 2; }
  const res = await writeKeyPair(resolve(opts.out));
  if (opts.json) { process.stdout.write(JSON.stringify(res, null, 2) + '\n'); return 0; }
  process.stdout.write(`wrote ${res.privateFile}\nwrote ${res.publicFile}\nkeyId: ${res.keyId}\n`);
  return 0;
}

function cmdDemo(argv) {
  const r = spawnSync(process.execPath, [resolve(ROOT, 'demo/run-demo.mjs'), ...argv], { stdio: 'inherit', cwd: ROOT });
  return r.status === null ? 1 : r.status;
}

async function main() {
  const argv = process.argv.slice(2);
  const sub = argv[0];
  const rest = argv.slice(1);
  let code = 0;
  if (!sub || sub === 'help' || sub === '--help' || sub === '-h') { usage(); code = 0; }
  else if (sub === 'version' || sub === '--version' || sub === '-v') { process.stdout.write(`trustgate ${VERSION}\n`); code = 0; }
  else if (sub === 'wrap') code = await cmdWrap(rest);
  else if (sub === 'verify') code = await cmdVerify(rest);
  else if (sub === 'approve') code = await cmdApprove(rest);
  else if (sub === 'pending') code = cmdPending(rest);
  else if (sub === 'keygen') code = await cmdKeygen(rest);
  else if (sub === 'demo') code = cmdDemo(rest);
  else { process.stderr.write(`trustgate: unknown command "${sub}"\n\n`); usage(); code = 2; }
  if (sub !== 'wrap') process.exit(code);
}

main().catch((e) => { process.stderr.write('trustgate: ' + (e && e.stack ? e.stack : e) + '\n'); process.exit(1); });
