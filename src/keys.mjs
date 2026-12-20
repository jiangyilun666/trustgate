// Ed25519 key files (Node only). Public keys are raw base64url; private keys are JWK wrapped in a
// clearly-marked envelope. Demo/test keys are not secrets — production keys belong in an HSM/KMS.
import { mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { dirname } from 'node:path';
import { generateKeyPair, keyIdFor } from './crypto.mjs';

export const PRIVATE_KEY_WARNING = 'PRIVATE KEY — demo/test key; never commit production keys. Prefer an HSM/KMS.';

export async function writeKeyPair(prefix) {
  const kp = await generateKeyPair();
  mkdirSync(dirname(prefix), { recursive: true });
  const privateFile = `${prefix}.key.json`;
  const publicFile = `${prefix}.pub.json`;
  const priv = { type: 'trustgate-ed25519-private', alg: 'Ed25519', warning: PRIVATE_KEY_WARNING, jwk: kp.privateJwk };
  const pub = { type: 'trustgate-ed25519-public', alg: 'Ed25519', keyId: kp.keyId, publicKey: kp.publicKey };
  writeFileSync(privateFile, JSON.stringify(priv, null, 2) + '\n');
  try { chmodSync(privateFile, 0o600); } catch { /* best effort on Windows */ }
  writeFileSync(publicFile, JSON.stringify(pub, null, 2) + '\n');
  return { privateFile, publicFile, keyId: kp.keyId, publicKey: kp.publicKey };
}

export function loadPrivateKey(file) {
  const data = JSON.parse(readFileSync(file, 'utf8'));
  const jwk = data && data.jwk ? data.jwk : data;
  if (!jwk || jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || typeof jwk.d !== 'string' || typeof jwk.x !== 'string') {
    throw new Error(`${file}: not a TrustGate Ed25519 private key (expected JWK with kty=OKP, crv=Ed25519)`);
  }
  return jwk;
}

export function loadPublicKey(file) {
  const data = JSON.parse(readFileSync(file, 'utf8'));
  const key = data && (data.publicKey || (data.jwk && data.jwk.x) || data.x);
  if (typeof key !== 'string' || !key) throw new Error(`${file}: not a TrustGate Ed25519 public key`);
  return { publicKey: key, keyId: data.keyId || (keyIdFor && null) };
}
