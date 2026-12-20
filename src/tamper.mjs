// Tamper cases used by the test-suite, the tamper report, and documented in SPEC.md.
// Each case mutates a deep copy of a valid evidence bundle; verifyEvidence() must reject it.
export const TAMPER_CASES = [
  {
    id: 'args',
    title: '改一个参数 (arguments)',
    mutate(b) {
      b.calls[0].arguments.path = 'notes/evil.md';
    },
  },
  {
    id: 'decision',
    title: '把一条 RED_LINE_DENIED 改成 ALLOW',
    mutate(b) {
      const r = b.receipts.find((x) => x.code === 'RED_LINE_DENIED');
      if (!r) throw new Error('no RED_LINE_DENIED receipt to tamper with');
      r.decision = 'allow';
      r.code = 'ALLOW';
      r.layer = 6;
    },
  },
  {
    id: 'policy',
    title: '改策略快照 (去掉 shell 红线)',
    mutate(b) {
      b.policy.raw.tools['shell.exec'].deny = [];
    },
  },
  {
    id: 'drop',
    title: '删除最后一条调用与回执',
    mutate(b) {
      b.calls.pop();
      b.receipts.pop();
    },
  },
  {
    id: 'chain',
    title: '破坏回执哈希链 (prevHash)',
    mutate(b) {
      b.receipts[2].prevHash = 'f'.repeat(64);
    },
  },
  {
    id: 'signature',
    title: '篡改签名 (签名块仍可解码)',
    mutate(b) {
      const v = b.signature.value;
      b.signature.value = v.slice(0, -4) + (v.endsWith('AAAA') ? 'BBBB' : 'AAAA');
    },
  },
  {
    id: 'approval',
    title: '移除已使用的审批记录',
    mutate(b) {
      b.approvalsUsed = [];
    },
  },
];

export function cloneEvidence(bundle) {
  return JSON.parse(JSON.stringify(bundle));
}
