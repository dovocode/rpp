import { createHash, timingSafeEqual } from 'node:crypto';
import { RppContext } from './context.js';
import { CT_JSON } from './native.js';
import {
  HttpError,
  RESPONSE_BRAND,
  type BasicAuthOptions,
  type CsrfOptions,
  type EtagOptions,
  type LogEntry,
  type LoggerOptions,
  type Middleware,
  type RateLimitOptions,
  type RateLimitStore,
  type RateLimitStoreResult,
  type RedisLikeClient,
  type TimeoutOptions,
  type TypedResponse,
} from './types.js';

function isTypedResp(v: unknown): v is TypedResponse<any> {
  return typeof v === 'object' && v !== null && RESPONSE_BRAND in v;
}

function safeEqualStrings(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    // Compare against self to keep timing uniform before returning false
    timingSafeEqual(bufA, bufA);
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/**
 * Structured request logger middleware (`app.logger(opts?)`).
 */
export function createLoggerMiddleware(options: LoggerOptions = {}): Middleware<any> {
  const format = options.format ?? 'pretty';
  const sink = options.sink ?? ((line: string) => console.log(line));
  const onLog = options.onLog;
  const skip = options.skip;

  const emit = (entry: LogEntry): void => {
    if (onLog) {
      onLog(entry);
      return;
    }
    if (format === 'json') {
      sink(
        JSON.stringify({
          method: entry.method,
          path: entry.path,
          status: entry.status,
          durationMs: entry.durationMs,
          ip: entry.ip,
          ...(entry.requestId ? { requestId: entry.requestId } : {}),
        }),
      );
    } else {
      const rid = entry.requestId ? ` [${entry.requestId}]` : '';
      sink(`${entry.method} ${entry.path} ${entry.status} ${entry.durationMs.toFixed(2)}ms${rid}`);
    }
  };

  return async (c, next) => {
    if (skip?.(c)) {
      return next();
    }
    const start = performance.now();
    let status = 200;
    let caughtErr: unknown = undefined;
    try {
      const res = await next();
      if (isTypedResp(res)) {
        status = res._status;
      } else if (c instanceof RppContext) {
        status = c._status;
      }
      return res;
    } catch (err) {
      caughtErr = err;
      status = err instanceof HttpError ? err.status : 500;
      throw err;
    } finally {
      const durationMs = Number((performance.now() - start).toFixed(2));
      emit({
        method: c.method,
        path: c.path,
        status,
        durationMs,
        ip: c.ip,
        requestId: c.reqHeader('x-request-id'),
        ...(caughtErr !== undefined ? { error: caughtErr } : {}),
      });
    }
  };
}

function normalizeEtagValue(tag: string): string {
  const trimmed = tag.trim();
  return trimmed.startsWith('W/') ? trimmed.slice(2).trim() : trimmed;
}

function etagMatches(ifNoneMatch: string, etag: string): boolean {
  const raw = ifNoneMatch.trim();
  if (raw === '*') return true;
  const target = normalizeEtagValue(etag);
  for (const part of raw.split(',')) {
    if (normalizeEtagValue(part) === target) return true;
  }
  return false;
}

/**
 * Automatic `ETag` + `If-None-Match` -> `304 Not Modified` middleware (`app.etag(opts?)`).
 */
export function createEtagMiddleware(options: EtagOptions = {}): Middleware<any> {
  const weak = options.weak !== false;

  return async (c, next) => {
    if (c.method !== 'GET' && c.method !== 'HEAD') {
      return next();
    }
    const res = await next();
    const ctx = c instanceof RppContext ? c : null;
    if (ctx && ctx._streamProducer !== null) {
      return res;
    }
    const status = isTypedResp(res) ? res._status : (ctx?._status ?? 200);
    if (status !== 200) {
      return res;
    }

    let payload: string | Uint8Array | null = null;
    if (typeof res === 'string' || res instanceof Uint8Array) {
      payload = res;
    } else if (isTypedResp(res)) {
      payload =
        res._ct === CT_JSON && res._body === null
          ? (JSON.stringify(res._jsonData) ?? 'null')
          : (res._body ?? '');
    } else if (res === undefined && ctx?._responded) {
      payload =
        ctx._ct === CT_JSON && ctx._body === null
          ? (JSON.stringify(ctx._jsonData) ?? 'null')
          : (ctx._body ?? '');
    } else if (res !== undefined) {
      payload = JSON.stringify(res) ?? 'null';
    }

    if (payload === null) {
      return res;
    }

    const digest = createHash('sha256')
      .update(payload)
      .digest('base64url')
      .slice(0, 22);
    const etag = weak ? `W/"${digest}"` : `"${digest}"`;
    c.header('etag', etag);

    const inm = c.reqHeader('if-none-match');
    if (inm && etagMatches(inm, etag)) {
      return c.empty(304);
    }
    return res;
  };
}

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function originMatchesHost(origin: string, host: string | undefined): boolean {
  if (!host) return false;
  try {
    const parsed = new URL(origin);
    return parsed.host.toLowerCase() === host.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Cross-Site Request Forgery (`Origin` + `Sec-Fetch-Site`) protection middleware (`app.csrf(opts?)`).
 */
export function createCsrfMiddleware(options: CsrfOptions = {}): Middleware<any> {
  const allowedOrigin = options.origin;
  const requireOrigin = options.requireOrigin === true;

  const isAllowedOrigin = (origin: string, c: any): boolean => {
    if (allowedOrigin === undefined) {
      return originMatchesHost(origin, c.reqHeader('host'));
    }
    if (typeof allowedOrigin === 'string') {
      return origin === allowedOrigin;
    }
    if (allowedOrigin instanceof RegExp) {
      return allowedOrigin.test(origin);
    }
    if (typeof allowedOrigin === 'function') {
      return allowedOrigin(origin, c);
    }
    return allowedOrigin.includes(origin);
  };

  return (c, next) => {
    if (SAFE_METHODS.has(c.method)) {
      return next();
    }
    const origin = c.reqHeader('origin');
    const secFetchSite = c.reqHeader('sec-fetch-site')?.toLowerCase();

    if (origin) {
      if (!isAllowedOrigin(origin, c)) {
        return c.json({ error: 'CSRF validation failed' }, 403);
      }
      return next();
    }

    if (secFetchSite) {
      if (secFetchSite === 'same-origin' || secFetchSite === 'none') {
        return next();
      }
      return c.json({ error: 'CSRF validation failed' }, 403);
    }

    if (requireOrigin) {
      return c.json({ error: 'Missing Origin header' }, 403);
    }
    return next();
  };
}

/**
 * HTTP Basic Authentication middleware with constant-time credential verification (`app.basicAuth(opts)`).
 */
export function createBasicAuthMiddleware(options: BasicAuthOptions): Middleware<any> {
  const realm = (options.realm ?? 'Restricted').replace(/["\r\n]/g, '');
  const challenge = `Basic realm="${realm}", charset="UTF-8"`;
  const varKey = options.varKey;

  const reject = (c: any) => {
    c.header('www-authenticate', challenge);
    return c.json({ error: 'Unauthorized' }, 401);
  };

  return async (c, next) => {
    const auth = c.reqHeader('authorization');
    if (!auth || auth.length < 7 || auth.slice(0, 6).toLowerCase() !== 'basic ') {
      return reject(c);
    }
    let decoded: string;
    try {
      decoded = Buffer.from(auth.slice(6).trim(), 'base64').toString('utf8');
    } catch {
      return reject(c);
    }
    const sep = decoded.indexOf(':');
    if (sep === -1) {
      return reject(c);
    }
    const user = decoded.slice(0, sep);
    const pass = decoded.slice(sep + 1);

    let ok = false;
    if ('verify' in options) {
      ok = Boolean(await options.verify(user, pass, c));
    } else if ('users' in options) {
      const expected = Object.prototype.hasOwnProperty.call(options.users, user)
        ? options.users[user]
        : undefined;
      ok = expected !== undefined && safeEqualStrings(pass, expected);
    } else {
      const userOk = safeEqualStrings(user, options.username);
      const passOk = safeEqualStrings(pass, options.password);
      ok = userOk && passOk;
    }

    if (!ok) {
      return reject(c);
    }
    if (varKey) {
      c.set(varKey, user);
    }
    return next();
  };
}

/**
 * Request timeout middleware (`app.timeout(ms, opts?)`).
 * Aborts `c.signal` and responds with `504 Gateway Timeout` (configurable) if downstream exceeds `ms`.
 */
export function createTimeoutMiddleware(
  ms: number,
  options: TimeoutOptions = {},
): Middleware<any> {
  const status = options.status ?? 504;
  const message = options.message ?? 'Gateway Timeout';

  return async (c, next) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let timedOut = false;

    const timeoutPromise = new Promise<'__rpp_timeout__'>((resolve) => {
      timer = setTimeout(() => {
        timedOut = true;
        if (c instanceof RppContext) {
          c._abort(new Error(message));
        }
        resolve('__rpp_timeout__');
      }, ms);
    });

    try {
      const result = await Promise.race([Promise.resolve(next()), timeoutPromise]);
      if (timedOut || result === '__rpp_timeout__') {
        return c.json({ error: message }, status);
      }
      return result;
    } finally {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
    }
  };
}

const REDIS_FIXED_WINDOW_LUA = `
local current = redis.call('INCR', KEYS[1])
if current == 1 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  return {current, tonumber(ARGV[1])}
end
local pttl = redis.call('PTTL', KEYS[1])
if pttl < 0 then
  redis.call('PEXPIRE', KEYS[1], ARGV[1])
  pttl = tonumber(ARGV[1])
end
return {current, pttl}
`;

export interface RedisRateLimitStoreOptions {
  /** Key prefix in Redis. Defaults to `'rpp:rl:'`. */
  readonly prefix?: string;
}

/**
 * Creates a distributed `RateLimitStore` backed by any Redis-compatible client
 * (`ioredis`, `node-redis`, Upstash, or custom adapter implementing `eval` or `incr`+`pexpire`/`pttl`).
 * Uses an atomic Lua script when `client.eval` is present.
 */
export function createRedisRateLimitStore(
  client: RedisLikeClient,
  options: RedisRateLimitStoreOptions = {},
): RateLimitStore {
  const prefix = options.prefix ?? 'rpp:rl:';

  return {
    async increment(key: string, windowMs: number): Promise<RateLimitStoreResult> {
      const fullKey = `${prefix}${key}`;
      const now = Date.now();

      if (typeof client.eval === 'function') {
        const res = (await client.eval(REDIS_FIXED_WINDOW_LUA, 1, fullKey, windowMs)) as
          | [number | string, number | string]
          | undefined;
        const count = Number(res?.[0] ?? 1);
        const ttlMs = Math.max(0, Number(res?.[1] ?? windowMs));
        return { count, resetAt: now + ttlMs };
      }

      if (typeof client.incr !== 'function') {
        throw new Error(
          'createRedisRateLimitStore: client must implement either `eval()` or `incr()`',
        );
      }

      const count = Number(await client.incr(fullKey));
      let ttlMs = windowMs;
      if (count === 1) {
        if (typeof client.pexpire === 'function') {
          await client.pexpire(fullKey, windowMs);
        }
      } else if (typeof client.pttl === 'function') {
        const pttl = Number(await client.pttl(fullKey));
        if (pttl < 0) {
          if (typeof client.pexpire === 'function') {
            await client.pexpire(fullKey, windowMs);
          }
          ttlMs = windowMs;
        } else {
          ttlMs = pttl;
        }
      }
      return { count, resetAt: now + ttlMs };
    },

    async reset(key: string): Promise<void> {
      if (typeof client.del === 'function') {
        await client.del(`${prefix}${key}`);
      }
    },
  };
}

/**
 * Creates a distributed / custom-key rate-limiting middleware backed by a `RateLimitStore`
 * (or an in-memory Map fallback when only `keyGenerator` is provided).
 */
export function createRateLimitMiddleware(options: RateLimitOptions): Middleware<any> {
  const max = Math.max(1, options.max);
  const windowMs = Math.max(1, options.windowMs);
  const keyHeader = options.keyHeader?.toLowerCase();
  const includeHeaders = options.headers !== false;
  const message = options.message ?? 'Too Many Requests';
  const keyGenerator = options.keyGenerator;

  let store: RateLimitStore;
  if (options.store) {
    store = options.store;
  } else {
    const buckets = new Map<string, { count: number; resetAt: number }>();
    store = {
      increment(key: string, winMs: number): RateLimitStoreResult {
        const now = Date.now();
        const existing = buckets.get(key);
        if (!existing || now >= existing.resetAt) {
          const entry = { count: 1, resetAt: now + winMs };
          buckets.set(key, entry);
          return entry;
        }
        existing.count += 1;
        return existing;
      },
      reset(key: string): void {
        buckets.delete(key);
      },
    };
  }

  return async (c, next) => {
    const key = keyGenerator
      ? await keyGenerator(c)
      : (keyHeader ? c.reqHeader(keyHeader)?.trim() : undefined) || c.ip || '127.0.0.1';

    const { count, resetAt } = await store.increment(key, windowMs);
    const remaining = Math.max(0, max - count);
    const resetSec = Math.ceil(resetAt / 1000);

    if (includeHeaders) {
      c.header('x-ratelimit-limit', String(max));
      c.header('x-ratelimit-remaining', String(remaining));
      c.header('x-ratelimit-reset', String(resetSec));
    }

    if (count > max) {
      if (includeHeaders) {
        const retryAfterSec = Math.max(1, Math.ceil((resetAt - Date.now()) / 1000));
        c.header('retry-after', String(retryAfterSec));
      }
      return c.json({ error: message }, 429);
    }

    return next();
  };
}
