// TrustGate live demo: renders the recorded gateway session and runs the real verifier
// (the same src/verify.mjs used by the Node CLI) in the browser, including tamper tests.
import { verifyEvidence } from './lib/verify.mjs';
import { TAMPER_CASES, cloneEvidence } from './lib/tamper.mjs';

const D = window.TRUSTGATE_DEMO;
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function clip(s, n = 12) { s = String(s || ''); return s.length > n ? s.slice(0, n) + '…' : s; }

const STORY = {
  1: '低风险读取 → 直接放行',
  2: '红线：~/.ssh 路径 → 永不转发',
  3: '允许，但会话被标记 pii_read',
  4: '红线：rm -rf 命令',
  5: '先读联系人、再发外网 → 序列拦截',
  6: '红线：云元数据地址 / 明文 http',
  7: '高风险写入 → 等待审批（绑定精确参数）',
  8: '同一份参数 + 有效审批 → 放行',
  9: '改一个字节 → 新指纹 → 重新审批',
  10: '不在策略目录里的工具 → 拒绝',
  11: '急停开关 → 连只读也拒绝',
};
const CHECK_LABELS = [
  ['format', '格式 (evidence v1)'], ['policyDigest', '策略快照摘要'], ['signature', 'Ed25519 签名'],
  ['chain', '回执哈希链'], ['fingerprints', '参数指纹'], ['approvals', '审批记录'],
  ['replay', '决定重放'], ['counts', '计数'], ['guard', 'omni-guard 绑定'],
];

const state = { filter: 'all', tamper: null, result: null };

function renderHero() {
  const e = D.evidence, s = D.summary;
  const set = (id, v) => { const el = $(id); if (el) el.textContent = v; };
  set('#hsCalls', String(s.calls));
  set('#hsAllow', String(s.counts.allow));
  set('#hsDeny', String(s.counts.deny));
  set('#hsAppr', String(s.counts.approvalRequired));
  set('#hsPolicy', e.policy.name);
  set('#hsReplay', `${s.verifyNode && s.verifyNode.ok ? s.calls : '?'} / ${s.calls} decisions reproduced`);
  set('#hsKey', `Ed25519 · ${clip(D.pinnedKeyId || e.signature.keyId, 24)}`);
  set('#hsHead', clip(e.chainHead, 20));
  set('#hsApproval', `${(e.approvalsUsed[0] && e.approvalsUsed[0].approver) || 'operator'} · ${e.approvalsUsed.length} approval used`);
}

function renderReplay() {
  const list = $('#replayList');
  if (!list) return;
  const e = D.evidence;
  const rows = e.calls.map((c, i) => {
    const r = e.receipts[i] || {};
    const cls = r.decision === 'allow' ? 'ok' : (r.decision === 'approval_required' ? 'warn' : 'bad');
    const code = r.code || '?';
    let approval = '';
    if (r.approvalId) approval = ` · 审批 <code>${esc(r.approvalId)}</code>${r.approver ? ' · approver ' + esc(r.approver) : ''}`;
    else if (r.requestId) approval = ` · 待审批 <code>${esc(r.requestId)}</code> → <code>trustgate approve</code> 后重试`;
    const argsText = JSON.stringify(c.arguments);
    return `<div class="r-item ${cls}" role="listitem" data-decision="${esc(r.decision)}">
      <div class="r-num">${String(c.seq).padStart(2, '0')}</div>
      <div class="r-main">
        <div class="r-top"><code class="r-tool">${esc(c.tool)}</code><span class="r-code">${esc(code)}</span><span class="r-layer">L${r.layer}</span><span class="r-story">${esc(STORY[c.seq] || '')}</span></div>
        <div class="r-args" title="${esc(argsText)}">${esc(argsText)}</div>
        <div class="r-reason">${esc(r.reason)}${approval}</div>
      </div>
      <div class="r-side"><span class="r-fp" title="params fingerprint">${esc(clip(c.paramsFingerprint, 10))}</span><span class="r-ts">${esc(String(c.ts).slice(11, 19))}Z</span></div>
    </div>`;
  });
  list.innerHTML = rows.join('');
  const dg = $('#rpDigest');
  if (dg) dg.textContent = clip(e.policy.digest, 16);
  applyFilter();
}
function applyFilter() {
  $$('#replayList .r-item').forEach((row) => {
    row.hidden = state.filter === 'deny' && row.dataset.decision === 'allow';
  });
}

function renderChecks(result) {
  const box = $('#verifyChecks');
  if (!box) return;
  box.innerHTML = CHECK_LABELS.map(([key, label]) => {
    const v = result.checks[key];
    const mark = v === true ? '✓' : (v === null || v === undefined ? '–' : '✕');
    const cls = v === true ? 'ok' : (v === null || v === undefined ? 'na' : 'bad');
    let extra = '';
    if (key === 'replay') extra = ` <em>${result.replay.filter((r) => r.match).length}/${result.replay.length} decisions</em>`;
    if (key === 'counts' && result.summary) extra = ` <em>${result.summary.calls} calls · ${result.summary.allow} allow · ${result.summary.deny} deny · ${result.summary.approvalRequired} approval_required</em>`;
    if (key === 'signature' && v === null) extra = ' <em>not checked</em>';
    return `<div class="check ${cls}"><i>${mark}</i><span>${esc(label)}</span>${extra}</div>`;
  }).join('');
  const errs = $('#verifyErrors');
  if (errs) {
    const list = result.errors.slice(0, 10);
    errs.innerHTML = result.ok
      ? '<div class="ok-line">✓ VERIFIED — evidence is intact, signed, and every decision reproduces.</div>'
      : '<div class="bad-line">✕ REJECTED — ' + result.errors.length + ' error(s):</div>' + list.map((e) => `<div class="err-line"><code>${esc(e.code)}</code> ${esc(e.message)}</div>`).join('') + (result.errors.length > list.length ? `<div class="err-more">… ${result.errors.length - list.length} more</div>` : '');
  }
  const badge = $('#verifyBadge');
  if (badge) {
    badge.textContent = result.ok ? 'VERIFIED' : 'REJECTED';
    badge.className = result.ok ? 'p-src ok' : 'p-src bad';
  }
}

async function verifyBundle(bundle, tamperId) {
  const result = await verifyEvidence(bundle, { publicKey: D.pinnedPublicKey, requireSignature: true });
  state.result = result;
  state.tamper = tamperId;
  renderChecks(result);
  const info = $('#verifyInfo');
  if (info) info.textContent = tamperId ? `tamper: ${tamperId}` : 'original evidence';
  $$('#tamperList .tamper-btn').forEach((b) => b.classList.toggle('active', b.dataset.tamper === tamperId));
  return result;
}

function buildTamperUI() {
  const box = $('#tamperList');
  if (!box) return;
  box.innerHTML = TAMPER_CASES.map((c) => `<button type="button" class="tamper-btn" data-tamper="${esc(c.id)}"><b>${esc(c.title)}</b><span>⟶ 验证器应拒绝</span></button>`).join('');
  $$('#tamperList .tamper-btn').forEach((b) => b.addEventListener('click', async () => {
    const c = TAMPER_CASES.find((x) => x.id === b.dataset.tamper);
    if (!c) return;
    const copy = cloneEvidence(D.evidence);
    try { c.mutate(copy); } catch (e) { return; }
    await verifyBundle(copy, c.id);
    b.classList.add('active');
  }));
  const reset = $('#resetEvidence');
  if (reset) reset.addEventListener('click', async () => {
    const copy = cloneEvidence(D.evidence);
    await verifyBundle(copy, null);
    $$('#tamperList .tamper-btn').forEach((b) => b.classList.remove('active'));
  });
}

function initCopy() {
  $$('[data-copy]').forEach((btn) => btn.addEventListener('click', () => {
    const target = $(btn.getAttribute('data-copy'));
    if (!target) return;
    const text = target.textContent;
    const done = () => { const old = btn.textContent; btn.textContent = '已复制 ✓'; btn.disabled = true; setTimeout(() => { btn.textContent = old; btn.disabled = false; }, 1400); };
    if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, () => done());
    else done();
  }));
}

async function init() {
  if (!D || !D.evidence) return;
  renderHero();
  renderReplay();
  buildTamperUI();
  initCopy();
  $('#fAll')?.addEventListener('click', () => { state.filter = 'all'; $('#fAll').classList.add('active'); $('#fDeny').classList.remove('active'); applyFilter(); });
  $('#fDeny')?.addEventListener('click', () => { state.filter = 'deny'; $('#fDeny').classList.add('active'); $('#fAll').classList.remove('active'); applyFilter(); });
  await verifyBundle(cloneEvidence(D.evidence), null);
  window.__tg = {
    state,
    verifyClean: async () => { await verifyBundle(cloneEvidence(D.evidence), null); $$('#tamperList .tamper-btn').forEach((b) => b.classList.remove('active')); return state.result; },
    tamper: async (id) => { const c = TAMPER_CASES.find((x) => x.id === id); if (!c) return null; const copy = cloneEvidence(D.evidence); c.mutate(copy); return verifyBundle(copy, id); },
  };
}
init();
