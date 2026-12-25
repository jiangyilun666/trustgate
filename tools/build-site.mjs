#!/usr/bin/env node
// Build the static demo site into _site/ (what GitHub Pages serves).
// The browser imports the SAME verifier/engine modules as the Node CLI.
import { cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
process.chdir(ROOT);
const SITE = '_site';
rmSync(SITE, { recursive: true, force: true });
mkdirSync(`${SITE}/lib`, { recursive: true });

import { readFileSync, writeFileSync as write } from 'node:fs';
// .mjs sources are emitted as .js for the browser (some static servers, e.g. Python's, do not
// map .mjs to a JS MIME type). The only change is the import specifier extension.
const toJs = (text) => text.replace(/\.mjs(['"])/g, '.js$1');
for (const f of ['web/index.html', 'web/style.css', 'web/session.js', 'web/404.html']) {
  if (!existsSync(f)) { console.error('missing', f); process.exit(1); }
  cpSync(f, `${SITE}/${f.split('/').pop()}`);
}
write(`${SITE}/app.js`, toJs(readFileSync('web/app.js', 'utf8')));
for (const m of ['canonical.mjs', 'crypto.mjs', 'glob.mjs', 'engine.mjs', 'verify.mjs', 'guard-attestation.mjs', 'plugin-schema.mjs', 'tamper.mjs']) {
  write(`${SITE}/lib/${m.replace(/\.mjs$/, '.js')}`, toJs(readFileSync(`src/${m}`, 'utf8')));
}
// The browser verifier re-evaluates the vendored omni-guard kernel too (it is
// dependency-free and browser-safe). Keep its copied modules in sync with vendor/.
mkdirSync(`${SITE}/vendor/omni-guard`, { recursive: true });
for (const f of ['guard.js', 'audit.js', 'catalog.js', 'errors.js', 'hash.js', 'mask.js', 'paths.js', 'policy.js', 'preview.js', 'redlines.js', 'sequence.js', 'types.js', 'version.js']) {
  cpSync(`vendor/omni-guard/${f}`, `${SITE}/vendor/omni-guard/${f}`);
}
if (existsSync('ARTICLE.md') && existsSync('tools/build_article.py')) {
  const r = spawnSync('python', ['tools/build_article.py'], { cwd: ROOT, stdio: 'inherit' });
  if (r.status !== 0) process.exit(r.status === null ? 1 : r.status);
}
writeFileSync(`${SITE}/.nojekyll`, '');
console.log('built _site/ (index.html, style.css, app.js, session.js, lib/*, article.html)');
