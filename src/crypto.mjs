// WebCrypto-only primitives: the same module runs in Node >= 20 (globalThis.crypto) and browsers.
// Ed25519 keys are represented as base64url (unpadded) raw 32-byte public keys / JWK objects for signing.
const te = new TextEncoder();
const td = new TextDecoder();

export function utf8(text) { return te.encode(text); }
export function fromUtf8(bytes) { return td.decode(bytes); }

export function b64urlEncode(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export function b64urlDecode(text) {
  const s = String(text).replace(/-/g, '+').replace(/_/g, '/');
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4));
  const bin = atob(s + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function sha256Hex(data) {
  const bytes = typeof data === 'string' ? te.encode(data) : data;
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function keyIdFor(publicKeyB64url) {
  return 'sha256:' + (await sha256Hex(b64urlDecode(publicKeyB64url)));
}

/** Generate an Ed25519 key pair as JWK. Returns { privateJwk, publicJwk, publicKey, keyId }. */
export async function generateKeyPair() {
  const pair = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const publicJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { privateJwk, publicJwk, publicKey: publicJwk.x, keyId: await keyIdFor(publicJwk.x) };
}

export async function ed25519Sign(privateJwk, message) {
  const key = await crypto.subtle.importKey('jwk', privateJwk, { name: 'Ed25519' }, false, ['sign']);
  const data = typeof message === 'string' ? te.encode(message) : message;
  const sig = await crypto.subtle.sign('Ed25519', key, data);
  return b64urlEncode(new Uint8Array(sig));
}

export async function ed25519Verify(publicKeyB64url, signatureB64url, message) {
  try {
    const key = await crypto.subtle.importKey('raw', b64urlDecode(publicKeyB64url), 'Ed25519', false, ['verify']);
    const sig = b64urlDecode(signatureB64url);
    if (sig.length !== 64) return false;
    const data = typeof message === 'string' ? te.encode(message) : message;
    return (await crypto.subtle.verify('Ed25519', key, sig, data)) === true;
  } catch {
    return false;
  }
}
