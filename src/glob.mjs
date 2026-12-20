// Path normalization + glob matching (shared by Node gateway and the in-browser verifier).
//
// Globs:  **  -> any characters (including '/')   *  -> any characters except '/'   ? -> one char except '/'
// Matching is done against a lexically normalized path (backslashes become '/', '.'/'..' folded).
export function normalizePath(input) {
  let s = String(input == null ? '' : input).replace(/\\/g, '/');
  let prefix = '';
  if (s.startsWith('/')) prefix = '/';
  else if (s.startsWith('~/')) { prefix = '~/'; s = s.slice(2); }
  const parts = [];
  for (const part of s.split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      if (parts.length && parts[parts.length - 1] !== '..') parts.pop();
      else if (prefix === '') parts.push('..');
      continue;
    }
    parts.push(part);
  }
  return prefix + parts.join('/');
}

function escapeRe(ch) {
  return ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function globToRegExp(glob) {
  const g = String(glob);
  let out = '^';
  for (let i = 0; i < g.length; i++) {
    const c = g[i];
    if (c === '*') {
      if (g[i + 1] === '*') {
        // '**/' may match zero directories; '**' at end matches everything
        if (g[i + 2] === '/') { out += '(?:.*/)?'; i += 2; }
        else { out += '.*'; i += 1; }
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else {
      out += escapeRe(c);
    }
  }
  out += '$';
  return new RegExp(out);
}

export function globMatch(glob, value) {
  return globToRegExp(glob).test(normalizePath(value));
}
