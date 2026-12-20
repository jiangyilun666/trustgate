// Canonical JSON v1 — deterministic serialization used by TrustGate fingerprints, digests and signatures.
//
// Rules (see SPEC.md §Canonical JSON):
//   * object keys sorted by UTF-16 code units (JS default sort; Python sorts by utf-16-be bytes)
//   * no insignificant whitespace
//   * strings / booleans / null per JSON; integers emitted as plain decimal
//   * -0 is emitted as 0
//   * floats are emitted with ECMAScript Number::toString; cross-language verification is only
//     guaranteed for integers. Avoid floats in signed data (the Python verifier rejects them).
//   * undefined object members are omitted; undefined array items / functions / symbols throw
export class CanonicalError extends Error {}

function encString(v) {
  return JSON.stringify(v);
}

function encValue(v) {
  if (v === null) return 'null';
  const t = typeof v;
  if (t === 'string') return encString(v);
  if (t === 'boolean') return v ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(v)) throw new CanonicalError('non-finite number');
    if (Object.is(v, -0)) return '0';
    if (Number.isInteger(v)) return String(v);
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) {
    return '[' + v.map((x) => encValue(x === undefined ? null : x)).join(',') + ']';
  }
  if (t === 'object') {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return '{' + keys.map((k) => encString(k) + ':' + encValue(v[k])).join(',') + '}';
  }
  throw new CanonicalError('unsupported value type: ' + t);
}

export function canonical(value) {
  return encValue(value);
}
