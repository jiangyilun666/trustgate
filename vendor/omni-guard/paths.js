/**
 * Path safety — lexical normalisation and containment.
 *
 * Adapted from Omni / omni-trust `src/paths.ts` (Apache-2.0). The implementation
 * deliberately refuses to guess: a path is either provably inside an allowed
 * root after full lexical normalisation, or it is rejected. Symlinks, Windows
 * short names, junctions and URL-decoding are NOT resolved here; the caller (or
 * the OS sandbox) must resolve the final real path before use.
 */
export function normalizePath(input) {
    if (input.includes('\0'))
        throw new Error('PATH_INVALID');
    const unified = input.replace(/\\/g, '/');
    const isUnc = unified.startsWith('//');
    const driveMatch = /^([a-zA-Z]):/.exec(unified);
    const drive = driveMatch ? `${driveMatch[1]}:` : '';
    const rooted = unified.startsWith('/') || unified.startsWith('//') || Boolean(drive);
    const rest = drive ? unified.slice(2) : unified;
    const segments = [];
    for (const raw of rest.split('/')) {
        if (raw === '' || raw === '.')
            continue;
        if (raw === '..') {
            if (segments.length === 0) {
                // Escaping above the root: keep the marker so containment fails rather
                // than silently clamping to "/" (clamping is how traversal bugs hide).
                segments.push('..');
                continue;
            }
            const last = segments[segments.length - 1];
            if (last === '..')
                segments.push('..');
            else
                segments.pop();
            continue;
        }
        segments.push(raw);
    }
    const joined = segments.join('/');
    if (drive)
        return `${drive}/${joined}`;
    if (isUnc)
        return `//${joined}`;
    if (rooted)
        return `/${joined}`;
    return joined;
}
const looksWindowsPath = (path) => /^[a-zA-Z]:\//.test(path) || path.startsWith('//');
/** True when `child` is lexically inside `parent` (or equal to it) at a path boundary. */
export function isInside(child, parent) {
    let c;
    let p;
    try {
        c = normalizePath(child);
        p = normalizePath(parent);
    }
    catch {
        return false;
    }
    if (c.split('/').includes('..') || p.split('/').includes('..'))
        return false;
    const windows = looksWindowsPath(c) || looksWindowsPath(p);
    const cc = windows ? c.toLowerCase() : c;
    const pp = windows ? p.toLowerCase() : p;
    const trimmedParent = pp.length > 1 && pp.endsWith('/') ? pp.slice(0, -1) : pp;
    if (cc === trimmedParent)
        return true;
    if (trimmedParent === '/')
        return cc.startsWith('/') && !cc.startsWith('//');
    return cc.startsWith(`${trimmedParent}/`);
}
/**
 * Containment check used by the path red line. With no roots every path is
 * rejected (fail closed). This is a lexical check only.
 */
export function guardPath(requested, roots) {
    if (!requested || requested.includes('\0'))
        return { ok: false, code: 'PATH_INVALID' };
    let resolved;
    try {
        resolved = normalizePath(requested);
    }
    catch {
        return { ok: false, code: 'PATH_INVALID' };
    }
    if (resolved.split('/').includes('..'))
        return { ok: false, code: 'PATH_TRAVERSAL', resolved };
    if (roots.length === 0)
        return { ok: false, code: 'PATH_OUTSIDE_ROOTS', resolved };
    const allowed = roots.some((root) => isInside(resolved, root));
    return allowed ? { ok: true, resolved } : { ok: false, code: 'PATH_OUTSIDE_ROOTS', resolved };
}
