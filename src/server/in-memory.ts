import { randomUUID } from 'node:crypto';
import { readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { parseCookies } from './cookies.js';
import { loadNativeBinding, type NativeJwtInstance } from './native.js';
import type {
  CorsMiddlewareOptions,
  JwtMiddlewareOptions,
  RateLimitOptions,
  ServerOptions,
  StaticOptions,
} from './types.js';
import { normalizeJwtKey } from '../jwt/index.js';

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

export interface InMemoryNativeMwConfig {
  cors: CorsMiddlewareOptions | null;
  securityHeaders: ReadonlyArray<readonly [string, string]> | null;
  requestIdHeader: string | null;
  rateLimit: RateLimitOptions | null;
  jwt: JwtMiddlewareOptions | null;
}

export interface InMemoryRateLimitBucket {
  count: number;
  resetAt: number;
}

export interface InMemoryNativeState {
  rateBuckets: Map<string, InMemoryRateLimitBucket>;
  jwtEngine: NativeJwtInstance | null;
  jwtSource: JwtMiddlewareOptions | null;
}

export function createInMemoryNativeState(): InMemoryNativeState {
  return {
    rateBuckets: new Map(),
    jwtEngine: null,
    jwtSource: null,
  };
}

function isJwtPathExcluded(path: string, exclude: readonly string[] | undefined): boolean {
  if (!exclude || exclude.length === 0) return false;
  for (const pat of exclude) {
    if (pat.endsWith('*')) {
      if (path.startsWith(pat.slice(0, -1))) return true;
    } else if (path === pat) {
      return true;
    }
  }
  return false;
}

function resolveCorsAllowOrigin(
  cors: CorsMiddlewareOptions,
  reqOrigin: string | undefined,
): { allowOrigin: string | null; varyOrigin: boolean } {
  const origin = cors.origin ?? '*';
  if (origin === '*') {
    if (cors.credentials && reqOrigin) {
      return { allowOrigin: reqOrigin, varyOrigin: true };
    }
    return { allowOrigin: '*', varyOrigin: false };
  }
  if (origin === true) {
    return reqOrigin
      ? { allowOrigin: reqOrigin, varyOrigin: true }
      : { allowOrigin: null, varyOrigin: true };
  }
  const allowed = typeof origin === 'string' ? [origin] : origin;
  if (reqOrigin && allowed.includes(reqOrigin)) {
    return { allowOrigin: reqOrigin, varyOrigin: true };
  }
  return { allowOrigin: null, varyOrigin: true };
}

function getOrBuildInMemoryJwt(
  cfg: JwtMiddlewareOptions,
  state: InMemoryNativeState,
): NativeJwtInstance {
  if (state.jwtEngine && state.jwtSource === cfg) {
    return state.jwtEngine;
  }
  const binding = loadNativeBinding();
  const alg = cfg.alg ?? 'HS256';
  const engine =
    'publicKey' in cfg && cfg.publicKey !== undefined
      ? binding.NativeJwt.asymmetric(
          alg,
          null,
          normalizeJwtKey(cfg.publicKey),
          cfg.iss ?? null,
          cfg.aud ?? null,
          cfg.clockTolerance ?? 0,
        )
      : new binding.NativeJwt(
          (cfg as { secret: string }).secret,
          alg,
          cfg.iss ?? null,
          cfg.aud ?? null,
          cfg.clockTolerance ?? 0,
        );
  state.jwtEngine = engine;
  state.jwtSource = cfg;
  return engine;
}

export interface InMemoryPreCheckResult {
  earlyResponse?: Response;
  jwtClaims?: Record<string, unknown>;
  applyResponseHeaders: (res: Response) => Response;
}

/**
 * Mirrors Rust native core middlewares (`requestId`, `cors`, `helmet`/`securityHeaders`,
 * `rateLimit`, and `jwt`) for `app.request()` and `createClient(app)` in-memory tests.
 */
export function runInMemoryNativeMiddlewares(
  config: InMemoryNativeMwConfig,
  state: InMemoryNativeState,
  method: string,
  path: string,
  headers: Record<string, string | undefined>,
  peerIp: string,
): InMemoryPreCheckResult {
  const extraRespHeaders: Array<[string, string]> = [];

  // 1. Request ID
  if (config.requestIdHeader) {
    const hdrName = config.requestIdHeader.toLowerCase();
    const existing = headers[hdrName]?.trim();
    const rid = existing && existing.length > 0 ? existing : randomUUID();
    extraRespHeaders.push([hdrName, rid]);
    if (!existing) {
      headers[hdrName] = rid;
    }
  }

  // 2. Security headers (Helmet)
  if (config.securityHeaders) {
    for (const [k, v] of config.securityHeaders) {
      extraRespHeaders.push([k, v]);
    }
  }

  // 3. CORS response headers + OPTIONS preflight short-circuit
  const reqOrigin = headers['origin'];
  if (config.cors) {
    const { allowOrigin, varyOrigin } = resolveCorsAllowOrigin(config.cors, reqOrigin);
    if (method === 'OPTIONS' && reqOrigin) {
      const preflightHeaders = new Headers();
      if (allowOrigin) preflightHeaders.set('access-control-allow-origin', allowOrigin);
      if (config.cors.credentials) preflightHeaders.set('access-control-allow-credentials', 'true');
      const methods = config.cors.methods
        ? typeof config.cors.methods === 'string'
          ? config.cors.methods
          : config.cors.methods.join(',')
        : 'GET,HEAD,PUT,PATCH,POST,DELETE';
      preflightHeaders.set('access-control-allow-methods', methods);
      const allowHdrs = config.cors.allowedHeaders
        ? typeof config.cors.allowedHeaders === 'string'
          ? config.cors.allowedHeaders
          : config.cors.allowedHeaders.join(',')
        : headers['access-control-request-headers'];
      if (allowHdrs) preflightHeaders.set('access-control-allow-headers', allowHdrs);
      if (config.cors.maxAge !== undefined) {
        preflightHeaders.set('access-control-max-age', String(config.cors.maxAge));
      }
      if (varyOrigin) preflightHeaders.append('vary', 'Origin');
      for (const [k, v] of extraRespHeaders) {
        preflightHeaders.set(k, v);
      }
      return {
        earlyResponse: new Response(null, { status: 204, headers: preflightHeaders }),
        applyResponseHeaders: (r) => r,
      };
    }

    if (allowOrigin) extraRespHeaders.push(['access-control-allow-origin', allowOrigin]);
    if (config.cors.credentials) extraRespHeaders.push(['access-control-allow-credentials', 'true']);
    if (config.cors.exposedHeaders) {
      const exposed =
        typeof config.cors.exposedHeaders === 'string'
          ? config.cors.exposedHeaders
          : config.cors.exposedHeaders.join(',');
      if (exposed) extraRespHeaders.push(['access-control-expose-headers', exposed]);
    }
    if (varyOrigin) extraRespHeaders.push(['vary', 'Origin']);
  }

  // 4. Native-mode in-memory Rate Limiter (custom store/keyGenerator run as JS middleware instead)
  let rateExceeded = false;
  if (config.rateLimit && !config.rateLimit.store && !config.rateLimit.keyGenerator) {
    const rl = config.rateLimit;
    const keyHdr = rl.keyHeader?.toLowerCase();
    const key = (keyHdr ? headers[keyHdr]?.trim() : undefined) || peerIp || '127.0.0.1';
    const now = Date.now();
    let bucket = state.rateBuckets.get(key);
    if (!bucket || now >= bucket.resetAt) {
      bucket = { count: 1, resetAt: now + rl.windowMs };
      state.rateBuckets.set(key, bucket);
    } else {
      bucket.count += 1;
    }
    const remaining = Math.max(0, rl.max - bucket.count);
    const resetSec = Math.ceil(bucket.resetAt / 1000);
    if (rl.headers !== false) {
      extraRespHeaders.push(['x-ratelimit-limit', String(rl.max)]);
      extraRespHeaders.push(['x-ratelimit-remaining', String(remaining)]);
      extraRespHeaders.push(['x-ratelimit-reset', String(resetSec)]);
    }
    if (bucket.count > rl.max) {
      rateExceeded = true;
    }
  }

  const applyResponseHeaders = (res: Response): Response => {
    if (extraRespHeaders.length === 0) return res;
    const merged = new Headers(res.headers);
    for (const [k, v] of extraRespHeaders) {
      if (k === 'vary') {
        const cur = merged.get('vary');
        if (!cur) merged.set('vary', v);
        else if (!cur.toLowerCase().includes(v.toLowerCase())) merged.set('vary', `${cur}, ${v}`);
      } else if (!merged.has(k)) {
        merged.set(k, v);
      }
    }
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers: merged,
    });
  };

  if (rateExceeded) {
    return {
      earlyResponse: applyResponseHeaders(
        new Response('{"error":"Too Many Requests"}', {
          status: 429,
          headers: { 'content-type': 'application/json; charset=utf-8' },
        }),
      ),
      applyResponseHeaders,
    };
  }

  // 5. Native JWT auth (verifies using the exact same Rust NativeJwt engine!)
  let jwtClaims: Record<string, unknown> | undefined;
  if (config.jwt && !isJwtPathExcluded(path, config.jwt.exclude)) {
    let token: string | undefined;
    const auth = headers['authorization'];
    if (auth && auth.length > 7 && auth.slice(0, 7).toLowerCase() === 'bearer ') {
      token = auth.slice(7).trim();
    } else if (config.jwt.cookie && headers['cookie']) {
      const cookies = parseCookies(headers['cookie']);
      token = cookies[config.jwt.cookie];
    }

    if (!token) {
      if (!config.jwt.optional) {
        return {
          earlyResponse: applyResponseHeaders(
            new Response('{"error":"Missing authentication token"}', {
              status: 401,
              headers: { 'content-type': 'application/json; charset=utf-8' },
            }),
          ),
          applyResponseHeaders,
        };
      }
    } else {
      try {
        const engine = getOrBuildInMemoryJwt(config.jwt, state);
        const payloadJson = engine.verifyJson(token);
        jwtClaims = JSON.parse(payloadJson) as Record<string, unknown>;
      } catch (err) {
        const reason = err instanceof Error ? err.message : 'Invalid token';
        return {
          earlyResponse: applyResponseHeaders(
            new Response(JSON.stringify({ error: reason }), {
              status: 401,
              headers: { 'content-type': 'application/json; charset=utf-8' },
            }),
          ),
          applyResponseHeaders,
        };
      }
    }
  }

  return { jwtClaims, applyResponseHeaders };
}
