// TrustGate external plugin host (plugin API v1, out-of-process, fail-closed).
//
// Trust boundary: a plugin is trusted DEPLOYMENT code (like a local policy file
// or a server command), not untrusted code. This host still enforces:
//   - entry file digest + manifest/config digests;
//   - one process per plugin, no shell, minimal env, cwd = manifest directory;
//   - strict JSON-lines protocol, response size/line caps, per-call timeouts;
//   - any spawn error / crash / timeout / malformed response is a failure the
//     gateway converts into deny (fail-closed);
//   - plugins never receive approval keys or policy raw rules; tools/list args
//     and tool arguments are included only when the manifest grants the scope.
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, resolve, sep } from 'node:path';
import { canonical } from './canonical.mjs';
import {
  validatePluginManifest, MAX_PLUGINS, DEFAULT_TIMEOUT_MS,
} from './plugin-schema.mjs';

const MAX_RESPONSE_LINE = 512 * 1024;

function sha256Bytes(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function loadConfigOverrides(configFile) {
  if (!configFile) return {};
  let parsed;
  try { parsed = JSON.parse(readFileSync(configFile, 'utf8')); } catch (e) {
    throw new Error(`cannot read --plugin-config ${configFile}: ${e.message}`);
  }
  if (!isPlainObject(parsed)) throw new Error('--plugin-config must be a JSON object mapping plugin name -> config object');
  for (const [name, value] of Object.entries(parsed)) {
    if (!isPlainObject(value)) throw new Error(`--plugin-config["${name}"] must be a JSON object`);
  }
  return parsed;
}

/**
 * Load + validate plugin manifests and entry digests. Pure filesystem work;
 * no process is started here. Throws on any invalid plugin (startup fail-closed).
 */
export function loadPluginManifests(paths, configFile) {
  if (!Array.isArray(paths) || paths.length === 0) return [];
  if (paths.length > MAX_PLUGINS) throw new Error(`at most ${MAX_PLUGINS} --plugin manifests are supported`);
  const overrides = loadConfigOverrides(configFile);
  const loaded = [];
  const names = new Set();
  for (const rawPath of paths) {
    const manifestPath = resolve(rawPath);
    let manifest;
    try { manifest = JSON.parse(readFileSync(manifestPath, 'utf8')); } catch (e) {
      throw new Error(`cannot read plugin manifest ${manifestPath}: ${e.message}`);
    }
    try { validatePluginManifest(manifest); } catch (e) {
      throw new Error(`invalid plugin manifest ${manifestPath}: ${e.message}`);
    }
    if (names.has(manifest.name)) throw new Error(`duplicate plugin name: ${manifest.name}`);
    names.add(manifest.name);
    const dir = dirname(manifestPath);
    const entryPath = resolve(dir, manifest.entry);
    if (isAbsolute(manifest.entry) || !entryPath.startsWith(resolve(dir) + sep)) {
      throw new Error(`plugin ${manifest.name}: entry must stay inside the manifest directory`);
    }
    if (!existsSync(entryPath)) throw new Error(`plugin ${manifest.name}: entry file not found: ${manifest.entry}`);
    const entryBytes = readFileSync(entryPath);
    const actualEntryDigest = sha256Bytes(entryBytes);
    if (actualEntryDigest !== manifest.entryDigest) {
      throw new Error(`plugin ${manifest.name}: entryDigest does not match sha256 of ${manifest.entry} (expected ${manifest.entryDigest}, got ${actualEntryDigest})`);
    }
    const effectiveConfig = { ...(isPlainObject(manifest.config) ? manifest.config : {}), ...(overrides[manifest.name] || {}) };
    loaded.push({
      manifest,
      manifestDigest: sha256Bytes(Buffer.from(canonical(manifest), 'utf8')),
      entryDigest: manifest.entryDigest,
      config: effectiveConfig,
      configDigest: sha256Bytes(Buffer.from(canonical(effectiveConfig), 'utf8')),
      dir,
      entryPath,
      timeoutMs: manifest.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    });
  }
  for (const key of Object.keys(overrides)) {
    if (!names.has(key)) throw new Error(`--plugin-config references unknown plugin "${key}"`);
  }
  return loaded;
}

/** Evidence binding for loaded plugins (pure data; verifier can recompute digests). */
export function pluginBindingOf(loaded) {
  return {
    format: 'trustgate.plugins/v1',
    plugins: loaded.map((p) => ({
      manifest: p.manifest,
      manifestDigest: p.manifestDigest,
      entryDigest: p.entryDigest,
      config: p.config,
      configDigest: p.configDigest,
    })),
    toolsList: [],
  };
}

/** A single persistent plugin process speaking JSON-lines on stdin/stdout. */
class PluginRuntime {
  constructor(loaded) {
    this.loaded = loaded;
    this.name = loaded.manifest.name;
    this.child = null;
    this.pending = new Map();
    this.nextId = 1;
    this.dead = false;
    this.buf = '';
    this.stderr = '';
  }

  start() {
    if (this.child) return;
    const [cmd, ...args] = this.loaded.manifest.command;
    // Minimal environment: PATH is needed to find node/python; Windows needs SYSTEMROOT.
    const env = {};
    for (const k of ['PATH', 'Path', 'SYSTEMROOT', 'SystemRoot', 'TEMP', 'TMP', 'HOME', 'USERPROFILE']) {
      if (process.env[k] !== undefined) env[k] = process.env[k];
    }
    this.child = spawn(cmd, args, { cwd: this.loaded.dir, env, stdio: ['pipe', 'pipe', 'pipe'], shell: false, windowsHide: true });
    this.child.on('error', (e) => this.fail(new Error(`plugin process error: ${e.message}`)));
    this.child.on('exit', (code, signal) => this.fail(new Error(`plugin exited (${signal || code})`)));
    this.child.stderr.setEncoding('utf8');
    this.child.stderr.on('data', (chunk) => { if (this.stderr.length < 8192) this.stderr += chunk; });
    this.child.stdout.setEncoding('utf8');
    this.child.stdout.on('data', (chunk) => {
      this.buf += chunk;
      if (this.buf.length > MAX_RESPONSE_LINE) { this.fail(new Error('plugin response exceeded size limit')); return; }
      let idx;
      while ((idx = this.buf.indexOf('\n')) >= 0) {
        const line = this.buf.slice(0, idx).replace(/\r$/, '');
        this.buf = this.buf.slice(idx + 1);
        if (!line.trim()) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { this.fail(new Error('plugin emitted non-JSON output')); return; }
        if (!msg || msg.id === undefined) { this.fail(new Error('plugin emitted a message without id')); return; }
        const p = this.pending.get(msg.id);
        if (!p) continue;
        this.pending.delete(msg.id);
        clearTimeout(p.timer);
        if (msg.error) p.reject(new Error(`plugin error: ${msg.error.message || JSON.stringify(msg.error)}`));
        else if (msg.result === undefined || msg.result === null || typeof msg.result !== 'object' || Array.isArray(msg.result)) p.reject(new Error('plugin result must be a JSON object'));
        else p.resolve(msg.result);
      }
    });
  }

  fail(err) {
    if (this.dead && this.pending.size === 0) return;
    this.dead = true;
    for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(err); }
    this.pending.clear();
    try { if (this.child) this.child.kill(); } catch { /* ignore */ }
  }

  request(params) {
    if (this.dead) return Promise.reject(new Error('plugin is not running'));
    this.start();
    const id = this.nextId++;
    return new Promise((resolvePromise, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`plugin timeout after ${this.loaded.timeoutMs}ms`));
        this.fail(new Error('plugin timeout'));
      }, this.loaded.timeoutMs);
      this.pending.set(id, { resolve: resolvePromise, reject, timer });
      try {
        this.child.stdin.write(JSON.stringify({ id, method: 'evaluate', params }) + '\n');
      } catch (e) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new Error(`plugin stdin write failed: ${e.message}`));
      }
    });
  }

  close() {
    this.dead = true;
    for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error('plugin host closed')); }
    this.pending.clear();
    try { if (this.child) { this.child.stdin.end(); this.child.kill(); } } catch { /* ignore */ }
  }
}

/** Owns all plugin processes for one gateway session. */
export class PluginManager {
  constructor(loaded) {
    this.loaded = loaded;
    this.runtimes = new Map(loaded.map((p) => [p.manifest.name, new PluginRuntime(p)]));
    this.toolsListSeq = 0;
  }

  get names() { return this.loaded.map((p) => p.manifest.name); }

  hasCapability(name, capability) {
    const p = this.loaded.find((x) => x.manifest.name === name);
    return !!p && Array.isArray(p.manifest.capabilities) && p.manifest.capabilities.includes(capability);
  }

  call(name, params) {
    const rt = this.runtimes.get(name);
    if (!rt) return Promise.reject(new Error(`unknown plugin ${name}`));
    return rt.request(params);
  }

  close() {
    for (const rt of this.runtimes.values()) rt.close();
  }
}
