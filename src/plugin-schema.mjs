// Pure plugin binding validation + verdict-shape checks (browser-safe: only
// canonical + WebCrypto). The Node-only loader/host lives in plugins.mjs.
import { canonical } from './canonical.mjs';
import { sha256Hex } from './crypto.mjs';

export const PLUGIN_FORMAT = 'trustgate.plugins/v1';
export const PLUGIN_API_VERSION = 1;
export const PLUGIN_LAYER = 7;
export const PLUGIN_CAPABILITIES = ['tools:read', 'args:read'];
export const MAX_PLUGINS = 8;
export const PLUGIN_DECISIONS = ['allow', 'deny', 'approval_required'];
export const MAX_TIMEOUT_MS = 10000;
export const MIN_TIMEOUT_MS = 50;
export const DEFAULT_TIMEOUT_MS = 1500;
export const MAX_REASON_CHARS = 500;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Validate a plugin manifest. Throws Error with a precise message. */
export function validatePluginManifest(manifest) {
  if (!isPlainObject(manifest)) throw new Error('manifest must be a JSON object');
  if (manifest.apiVersion !== PLUGIN_API_VERSION) throw new Error(`manifest.apiVersion must be ${PLUGIN_API_VERSION}`);
  if (typeof manifest.name !== 'string' || !/^[a-z0-9][a-z0-9._-]{1,63}$/.test(manifest.name)) {
    throw new Error('manifest.name must match ^[a-z0-9][a-z0-9._-]{1,63}$');
  }
  if (typeof manifest.version !== 'string' || !manifest.version.trim() || manifest.version.length > 64) {
    throw new Error('manifest.version must be a non-empty string (<= 64 chars)');
  }
  if (manifest.description !== undefined && (typeof manifest.description !== 'string' || manifest.description.length > 500)) {
    throw new Error('manifest.description must be a string (<= 500 chars) when present');
  }
  if (typeof manifest.entry !== 'string' || !manifest.entry.trim()) throw new Error('manifest.entry must be a non-empty relative path');
  const entry = manifest.entry.replace(/\\/g, '/');
  if (entry.startsWith('/') || /^[a-zA-Z]:/.test(entry) || entry.split('/').some((seg) => seg === '..' || seg === '')) {
    throw new Error('manifest.entry must be a relative path without ".." segments');
  }
  if (typeof manifest.entryDigest !== 'string' || !/^[0-9a-f]{64}$/.test(manifest.entryDigest)) {
    throw new Error('manifest.entryDigest must be a 64-char lowercase sha256 hex digest');
  }
  if (!Array.isArray(manifest.command) || manifest.command.length === 0 || manifest.command.some((part) => typeof part !== 'string' || !part)) {
    throw new Error('manifest.command must be a non-empty array of non-empty strings');
  }
  if (manifest.command.length > 32 || manifest.command.some((part) => part.length > 1024)) {
    throw new Error('manifest.command is too long (max 32 parts / 1024 chars each)');
  }
  if (!Array.isArray(manifest.capabilities)) throw new Error('manifest.capabilities must be an array');
  if (manifest.capabilities.some((c) => !PLUGIN_CAPABILITIES.includes(c))) {
    throw new Error(`manifest.capabilities may only contain: ${PLUGIN_CAPABILITIES.join(', ')}`);
  }
  if (new Set(manifest.capabilities).size !== manifest.capabilities.length) throw new Error('manifest.capabilities must not contain duplicates');
  if (manifest.timeoutMs !== undefined) {
    if (!Number.isInteger(manifest.timeoutMs) || manifest.timeoutMs < MIN_TIMEOUT_MS || manifest.timeoutMs > MAX_TIMEOUT_MS) {
      throw new Error(`manifest.timeoutMs must be an integer in [${MIN_TIMEOUT_MS}, ${MAX_TIMEOUT_MS}]`);
    }
  }
  if (manifest.failMode !== undefined && manifest.failMode !== 'closed') {
    throw new Error('manifest.failMode may only be "closed" in plugin API v1 (fail-open is not supported)');
  }
  if (manifest.config !== undefined && !isPlainObject(manifest.config)) throw new Error('manifest.config must be a JSON object when present');
  return true;
}

/** Validate and digest a plugins binding. Returns {ok, errors, plugins}. */
export async function validatePluginBinding(binding) {
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  if (!isPlainObject(binding) || binding.format !== PLUGIN_FORMAT) {
    add('E_PLUGINS_FORMAT', `plugins binding must use format ${PLUGIN_FORMAT}`);
    return { ok: false, errors, plugins: [] };
  }
  if (!Array.isArray(binding.plugins) || binding.plugins.length === 0 || binding.plugins.length > MAX_PLUGINS) {
    add('E_PLUGINS_FORMAT', `plugins.plugins must be an array of 1..${MAX_PLUGINS} entries`);
    return { ok: false, errors, plugins: [] };
  }
  const out = [];
  const names = new Set();
  for (let i = 0; i < binding.plugins.length; i++) {
    const p = binding.plugins[i];
    if (!isPlainObject(p)) { add('E_PLUGIN_ENTRY', `plugins[${i}] must be an object`); continue; }
    try { validatePluginManifest(p.manifest); } catch (e) { add('E_PLUGIN_MANIFEST', `plugins[${i}].manifest: ${e.message}`); continue; }
    if (typeof p.manifestDigest !== 'string' || !/^[0-9a-f]{64}$/.test(p.manifestDigest)) { add('E_PLUGIN_DIGEST', `plugins[${i}].manifestDigest is malformed`); continue; }
    if (typeof p.configDigest !== 'string' || !/^[0-9a-f]{64}$/.test(p.configDigest)) { add('E_PLUGIN_DIGEST', `plugins[${i}].configDigest is malformed`); continue; }
    if (p.entryDigest !== p.manifest.entryDigest) { add('E_PLUGIN_DIGEST', `plugins[${i}].entryDigest must equal manifest.entryDigest`); }
    if (!isPlainObject(p.config)) { add('E_PLUGIN_CONFIG', `plugins[${i}].config must be a JSON object`); continue; }
    let md = null, cd = null;
    try { md = await sha256Hex(canonical(p.manifest)); } catch (e) { add('E_PLUGIN_DIGEST', `plugins[${i}].manifest is not canonicalizable: ${e.message}`); }
    try { cd = await sha256Hex(canonical(p.config)); } catch (e) { add('E_PLUGIN_CONFIG', `plugins[${i}].config is not canonicalizable: ${e.message}`); }
    if (md !== p.manifestDigest) add('E_PLUGIN_DIGEST', `plugins[${i}].manifestDigest does not match sha256(canonical(manifest))`);
    if (cd !== p.configDigest) add('E_PLUGIN_DIGEST', `plugins[${i}].configDigest does not match sha256(canonical(config))`);
    if (names.has(p.manifest.name)) add('E_PLUGIN_DUPLICATE', `duplicate plugin name: ${p.manifest.name}`);
    names.add(p.manifest.name);
    out.push({ name: p.manifest.name, manifest: p.manifest, manifestDigest: p.manifestDigest, entryDigest: p.entryDigest, config: p.config, configDigest: p.configDigest });
  }
  return { ok: errors.length === 0, errors, plugins: out };
}

/** Validate recorded plugin verdicts from one receipt against the binding. */
export function validatePluginVerdicts(verdicts, pluginNames, { baseDeny = false } = {}) {
  const errors = [];
  const add = (code, message) => errors.push({ code, message });
  if (!Array.isArray(verdicts)) { add('E_PLUGIN_VERDICTS', 'receipt.plugins must be an array'); return errors; }
  if (baseDeny) {
    if (verdicts.length !== 0) add('E_PLUGIN_VERDICTS', 'plugin verdicts must be empty when the base decision is deny (plugins are not invoked)');
    return errors;
  }
  if (verdicts.length !== pluginNames.length) {
    add('E_PLUGIN_VERDICTS', `receipt.plugins must record one verdict per plugin (${pluginNames.length}), got ${verdicts.length}`);
  }
  for (let i = 0; i < Math.min(verdicts.length, pluginNames.length); i++) {
    const v = verdicts[i];
    if (!isPlainObject(v)) { add('E_PLUGIN_VERDICTS', `receipt.plugins[${i}] must be an object`); continue; }
    if (v.name !== pluginNames[i]) add('E_PLUGIN_VERDICTS', `receipt.plugins[${i}].name must be ${pluginNames[i]} (manifest order)`);
    if (!PLUGIN_DECISIONS.includes(v.decision)) add('E_PLUGIN_VERDICTS', `receipt.plugins[${i}].decision is invalid`);
  }
  return errors;
}
