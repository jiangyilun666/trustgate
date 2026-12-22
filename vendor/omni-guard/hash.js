/**
 * Synchronous SHA-256 + canonical JSON.
 *
 * Adapted from Omni / omni-trust `src/hash.ts` (Apache-2.0), where the same
 * primitives hash approval snapshots and audit events. Synchronous so the
 * approval fingerprint and audit chain can be computed inside tests and UI
 * render paths without async plumbing; dependency-free so a bundle stays small
 * and the implementation stays auditable.
 */
const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const rotr = (x, n) => (x >>> n) | (x << (32 - n));
/** UTF-8 encode a string (the byte encoding every hash below is defined over). */
export function utf8Bytes(input) {
    return new TextEncoder().encode(input);
}
/** SHA-256 over raw bytes. Synchronous and dependency-free. */
export function sha256Bytes(data) {
    const H = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]);
    const bitLen = data.length * 8;
    const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
    const msg = new Uint8Array(paddedLen);
    msg.set(data);
    msg[data.length] = 0x80;
    const view = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);
    const w = new Uint32Array(64);
    for (let offset = 0; offset < paddedLen; offset += 64) {
        for (let i = 0; i < 16; i += 1)
            w[i] = view.getUint32(offset + i * 4, false);
        for (let i = 16; i < 64; i += 1) {
            const w15 = w[i - 15];
            const w2 = w[i - 2];
            const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
            const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }
        let a = H[0];
        let b = H[1];
        let c = H[2];
        let d = H[3];
        let e = H[4];
        let f = H[5];
        let g = H[6];
        let h = H[7];
        for (let i = 0; i < 64; i += 1) {
            const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
            const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const t2 = (S0 + maj) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + t1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (t1 + t2) >>> 0;
        }
        H[0] = (H[0] + a) >>> 0;
        H[1] = (H[1] + b) >>> 0;
        H[2] = (H[2] + c) >>> 0;
        H[3] = (H[3] + d) >>> 0;
        H[4] = (H[4] + e) >>> 0;
        H[5] = (H[5] + f) >>> 0;
        H[6] = (H[6] + g) >>> 0;
        H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i += 1)
        outView.setUint32(i * 4, H[i], false);
    return out;
}
/** Lowercase hex encoding of a byte array. */
export function toHex(bytes) {
    let hex = '';
    for (let i = 0; i < bytes.length; i += 1)
        hex += bytes[i].toString(16).padStart(2, '0');
    return hex;
}
/** Lowercase hex SHA-256 of the UTF-8 bytes of a string. */
export function sha256Hex(input) {
    return toHex(sha256Bytes(utf8Bytes(input)));
}
/**
 * Deterministic JSON: object keys sorted recursively, array order preserved.
 *
 * Rules: object properties whose value is `undefined` are omitted; `undefined`
 * anywhere else serializes as `null`; primitives use `JSON.stringify`. Input is
 * expected to be JSON-shaped (plain objects, arrays, primitives); cyclic input
 * overflows the stack.
 */
export function canonicalJson(value) {
    if (value === null || typeof value !== 'object')
        return JSON.stringify(value) ?? 'null';
    if (Array.isArray(value))
        return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
    const record = value;
    const keys = Object.keys(record).sort();
    const body = keys
        .filter((key) => record[key] !== undefined)
        .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
        .join(',');
    return `{${body}}`;
}
/** SHA-256 (hex) of `canonicalJson(value)`. The fingerprint primitive. */
export function fingerprint(value) {
    return sha256Hex(canonicalJson(value));
}
/** Short prefix of a hex digest for display only (never for security decisions). */
export function shortHash(hex, length = 8) {
    return hex.slice(0, length);
}
