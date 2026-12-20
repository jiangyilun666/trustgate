// Key-based masking for audit logs (evidence keeps full arguments for replay; see SPEC.md).
export const DEFAULT_MASK_KEYS = [
  'password', 'passwd', 'secret', 'token', 'apikey', 'api_key', 'authorization',
  'cookie', 'set-cookie', 'credential', 'credentials', 'privatekey', 'private_key',
  'access_token', 'refresh_token', 'session_token', 'x-api-key',
];

export const REDACTED = '[REDACTED]';

function isMasked(key, maskKeys) {
  const k = String(key).toLowerCase();
  return maskKeys.some((m) => k === m || k.includes(m));
}

export function maskValue(value, maskKeys = DEFAULT_MASK_KEYS) {
  if (Array.isArray(value)) return value.map((v) => maskValue(v, maskKeys));
  if (value !== null && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = isMasked(k, maskKeys) ? REDACTED : maskValue(v, maskKeys);
    }
    return out;
  }
  return value;
}

export function maskArguments(args, maskKeys) {
  return maskValue(args === undefined ? {} : args, maskKeys);
}
