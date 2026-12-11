import { readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import type { ServerOptions, StaticOptions } from './types.js';

export function resolveClientIp(
  peerIp: string,
  headers: Record<string, string | undefined>,
  trustProxy: ServerOptions['trustProxy'],
): string {
  if (!trustProxy) return peerIp;
  if (Array.isArray(trustProxy) && !trustProxy.includes(peerIp)) {
    return peerIp;
  }
  const xff = headers['x-forwarded-for'];
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      if (typeof trustProxy === 'number') {
        const idx = Math.max(0, parts.length - Math.max(1, Math.floor(trustProxy)));
        return parts[idx] ?? peerIp;
      }
      return parts[0]!;
    }
  }
  const realIp = headers['x-real-ip']?.trim();
  if (realIp) return realIp;
  return peerIp;
}

export interface InMemoryRouteMatcher {
  regex: RegExp;
  paramNames: string[];
  priority: number; // Higher = matched first (static > dynamic > wildcard)
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function compileInMemoryMatcher(pattern: string): InMemoryRouteMatcher {
  const paramNames: string[] = [];
  if (pattern === '/') {
    return { regex: /^\/$/, paramNames, priority: 100 };
  }

  const segs = pattern.split('/').filter((s) => s.length > 0);
  let src = '^';
  let hasDynamic = false;
  let hasWildcard = false;
  let anonIdx = 0;

  for (let i = 0; i < segs.length; i++) {
    const seg = segs[i]!;
    if (seg.startsWith('*') || (seg.startsWith('{*') && seg.endsWith('}'))) {
      hasWildcard = true;
      const inner = seg.startsWith('{*') ? seg.slice(2, -1) : seg.slice(1);
      const isOpt = inner.endsWith('?');
      const rawName = isOpt ? inner.slice(0, -1) : inner;
      const name = rawName || (anonIdx === 0 ? '*' : `*${anonIdx}`);
      if (!rawName) anonIdx++;
      paramNames.push(name);
      src += isOpt ? '(?:/(.*))?' : '/(.+)';
      continue;
    }

    // Check full-segment `:name`, `:name{regex}`, `:name?`, `:name{regex}?`
    const fullParam = seg.match(/^:([A-Za-z_][\w]*)(?:\{(.+)\})?(\?)?$/);
    if (fullParam) {
      hasDynamic = true;
      const [, name, constraint, opt] = fullParam;
      paramNames.push(name!);
      const inner = constraint ?? '[^/]+';
      src += opt ? `(?:/(${inner}))?` : `/(${inner})`;
      continue;
    }

    // Affix segment e.g. `:name.json` or `v:ver`
    if (seg.includes(':')) {
      hasDynamic = true;
      let segSrc = '';
      let cursor = 0;
      const re = /:([A-Za-z_][\w]*)(?:\{([^}]+)\})?/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(seg)) !== null) {
        if (m.index > cursor) {
          segSrc += escapeRegExp(seg.slice(cursor, m.index));
        }
        paramNames.push(m[1]!);
        segSrc += `(${m[2] ?? '[^/]+'})`;
        cursor = m.index + m[0].length;
      }
      if (cursor < seg.length) {
        segSrc += escapeRegExp(seg.slice(cursor));
      }
      src += `/${segSrc}`;
      continue;
    }

    src += `/${escapeRegExp(seg)}`;
  }

  src += '$';
  const priority = hasWildcard ? 10 : hasDynamic ? 50 : 100;
  return { regex: new RegExp(src), paramNames, priority };
}

export interface StoredStaticMount {
  prefix: string;
  root: string;
  options: StaticOptions;
}

const MIME_MAP: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.htm': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.ico': 'image/x-icon',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
  '.xml': 'application/xml; charset=utf-8',
  '.pdf': 'application/pdf',
  '.toml': 'application/toml; charset=utf-8',
};

export function tryServeStaticInMemory(
  mounts: readonly StoredStaticMount[],
  method: string,
  path: string,
  reqHeaders: Record<string, string | undefined>,
): Response | null {
  if (mounts.length === 0 || (method !== 'GET' && method !== 'HEAD')) return null;

  for (const mount of mounts) {
    let prefix = mount.prefix.trim();
    if (!prefix.startsWith('/')) prefix = `/${prefix}`;
    while (prefix.length > 1 && prefix.endsWith('/')) prefix = prefix.slice(0, -1);

    let rel: string | null = null;
    if (prefix === '/') {
      rel = path.replace(/^\/+/, '');
    } else if (path === prefix) {
      rel = '';
    } else if (path.startsWith(`${prefix}/`)) {
      rel = path.slice(prefix.length + 1);
    }
    if (rel === null) continue;

    let decoded: string;
    try {
      decoded = decodeURIComponent(rel);
    } catch {
      return new Response('Bad Request', { status: 400 });
    }

    const parts = decoded.split('/').filter((s) => s.length > 0 && s !== '.');
    if (parts.some((s) => s === '..' || s.includes('\0') || s.includes('\\'))) {
      return new Response('Forbidden', { status: 403 });
    }
    const hasDot = parts.some((s) => s.startsWith('.'));
    if (hasDot) {
      const policy = mount.options.dotfiles ?? 'ignore';
      if (policy === 'deny') return new Response('Forbidden', { status: 403 });
      if (policy === 'ignore') continue;
    }

    let rootReal: string;
    try {
      rootReal = realpathSync(mount.root);
    } catch {
      continue;
    }

    let target: string | null = null;
    try {
      let cand = realpathSync(resolve(rootReal, ...parts));
      if (cand !== rootReal && !cand.startsWith(`${rootReal}/`) && !cand.startsWith(`${rootReal}\\`)) {
        return new Response('Forbidden', { status: 403 });
      }
      const st = statSync(cand);
      if (st.isDirectory()) {
        const idx = mount.options.index === false ? null : (mount.options.index ?? 'index.html');
        if (idx) {
          cand = realpathSync(resolve(cand, idx));
          if (statSync(cand).isFile()) target = cand;
        }
      } else if (st.isFile()) {
        target = cand;
      }
    } catch {
      if (mount.options.spaFallback) {
        try {
          const spa = realpathSync(resolve(rootReal, mount.options.spaFallback.replace(/^\/+/, '')));
          if (statSync(spa).isFile()) target = spa;
        } catch {
          // ignore
        }
      }
    }

    if (!target) continue;

    const st = statSync(target);
    const etag = `W/"${st.size.toString(16)}-${Math.floor(st.mtimeMs).toString(16)}"`;
    const lastMod = st.mtime.toUTCString();
    const maxAge = mount.options.maxAge ?? 0;
    const cacheControl = mount.options.immutable
      ? `public, max-age=${maxAge}, immutable`
      : `public, max-age=${maxAge}`;

    const headers = new Headers({
      etag,
      'last-modified': lastMod,
      'cache-control': cacheControl,
      'accept-ranges': 'bytes',
    });

    const inm = reqHeaders['if-none-match'];
    if (inm && (inm.trim() === '*' || inm.split(',').some((t) => t.trim() === etag))) {
      return new Response(null, { status: 304, headers });
    }

    headers.set('content-type', MIME_MAP[extname(target).toLowerCase()] ?? 'application/octet-stream');
    if (method === 'HEAD') {
      headers.set('content-length', String(st.size));
      return new Response(null, { status: 200, headers });
    }

    const buf = readFileSync(target);
    const rangeHdr = reqHeaders['range'];
    if (rangeHdr && rangeHdr.startsWith('bytes=')) {
      const [sStr, eStr] = rangeHdr.slice(6).split('-');
      const start = sStr ? Number(sStr) : Math.max(0, st.size - Number(eStr));
      const end = sStr ? (eStr ? Math.min(Number(eStr), st.size - 1) : st.size - 1) : st.size - 1;
      if (!Number.isFinite(start) || !Number.isFinite(end) || start >= st.size || end < start) {
        return new Response('Range Not Satisfiable', {
          status: 416,
          headers: { 'content-range': `bytes */${st.size}` },
        });
      }
      const slice = buf.subarray(start, end + 1);
      headers.set('content-range', `bytes ${start}-${end}/${st.size}`);
      return new Response(slice, { status: 206, headers });
    }

    return new Response(buf, { status: 200, headers });
  }

  return null;
}
