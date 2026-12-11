import type { Worker } from 'node:worker_threads';
import type { StandardSchemaV1 } from '@standard-schema/spec';
import { isRppSchema } from '../schema/builders.js';
import { compileSchema, FAIL } from '../schema/compiler.js';
import { SchemaError } from '../schema/types.js';
import {
  BodyParseError,
  parseMultipartFormData,
  parseToml,
  serializeMultipartFormData,
} from './body.js';
import {
  attachClusterWorkerLifecycle,
  closeClusterWorkers,
  getClusterWorkerInfo,
  resolvePerWorkerIoThreads,
  resolveWorkerCount,
  serveCluster,
  spawnClusterWorker,
  type SpawnedWorker,
} from './cluster.js';
import { createEmptyObject, RppContext } from './context.js';
import { normalizeJwtKey } from '../jwt/index.js';
import { generateOpenApiDocument, renderDocsHtml } from '../openapi/index.js';
import {
  createBasicAuthMiddleware,
  createCsrfMiddleware,
  createEtagMiddleware,
  createLoggerMiddleware,
  createRateLimitMiddleware,
  createTimeoutMiddleware,
} from './middlewares.js';
import {
  compileInMemoryMatcher,
  createInMemoryNativeState,
  resolveClientIp,
  runInMemoryNativeMiddlewares,
  tryServeStaticInMemory,
  type InMemoryNativeState,
  type StoredStaticMount,
} from './in-memory.js';
import {
  CT_JSON,
  CT_NONE,
  CT_OCTET,
  CT_TEXT,
  FLAG_NEEDS_BODY,
  FLAG_NEEDS_HEADERS,
  FLAG_NEEDS_IP,
  FLAG_NEEDS_PARAMS,
  FLAG_NEEDS_PATH,
  FLAG_NEEDS_QUERY,
  FLAG_STREAM_BODY,
  IN_CT_BINARY,
  IN_CT_FORM_URLENC,
  IN_CT_JSON,
  IN_CT_MULTIPART,
  IN_CT_NONE,
  IN_CT_TEXT,
  IN_CT_TOML,
  loadNativeBinding,
  MAX_BATCH,
  NOT_FOUND_ROUTE_ID,
  REQ_FLAG_BODY_OVERFLOW,
  REQ_FLAG_BODY_STREAM,
  REQ_FLAG_BODY_VALIDATED,
  REQ_META_STRIDE,
  RES_META_STRIDE,
  WS_EVENT_BINARY,
  WS_EVENT_CLOSE,
  WS_EVENT_OPEN,
  WS_EVENT_TEXT,
  type NativeServerInstance,
} from './native.js';
import { parsePackedHeaders, parseQueryString } from './query.js';
import {
  HttpError,
  METHOD_NAMES,
  RESPONSE_BRAND,
  type BasicAuthOptions,
  type CloseOptions,
  type CompressionOptions,
  type Context,
  type CorsMiddlewareOptions,
  type CsrfOptions,
  type DocsOptions,
  type ErrorHandler,
  type EtagOptions,
  type ExtractPathParams,
  type Http3RequestOptions,
  type Http3Response,
  type HttpMethod,
  type HttpProtocol,
  type InferSchemaInputOr,
  type InferSchemaOr,
  type JoinPath,
  type JwtMiddlewareOptions,
  type LifecycleHook,
  type ListenAddress,
  type ListenOptions,
  type LoggerOptions,
  type Middleware,
  type NotFoundHandler,
  type OpenApiOptions,
  type RateLimitOptions,
  type RouteDefRecord,
  type RouteHandler,
  type RouteKey,
  type RouteSchemas,
  type SecurityHeadersOptions,
  type ServerOptions,
  type StaticOptions,
  type StreamWriter,
  type TimeoutOptions,
  type TypedResponse,
  type UnwrapResponse,
  type WebSocketConnection,
  type WebSocketHandlers,
} from './types.js';
import {
  createWasmMiddleware,
  type WasmHandlerFn,
  type WasmMiddlewareExports,
  type WasmMiddlewareOptions,
  type WasmSource,
} from './wasm.js';

const REQ_BYTES_SIZE = 4 * 1024 * 1024;
const RES_BYTES_SIZE = 4 * 1024 * 1024;
const EMPTY_OBJ = createEmptyObject();

type FastBuffer = Buffer & {
  utf8Write(str: string, offset: number, length?: number): number;
  utf8Slice(start: number, end: number): string;
};

interface CompiledValidatorFn {
  isRpp: boolean;
  fastParse?: (v: unknown) => unknown;
  collect?: (v: unknown) => ReadonlyArray<StandardSchemaV1.Issue>;
  standardValidate: (
    v: unknown,
  ) => StandardSchemaV1.Result<any> | Promise<StandardSchemaV1.Result<any>>;
}

interface ScopedMiddlewareEntry {
  prefix: string | null;
  mw: Middleware<any>;
}

function normalizePathPrefix(prefix: string): string {
  if (!prefix || prefix === '/') return '';
  let p = prefix.startsWith('/') ? prefix : `/${prefix}`;
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  return p;
}

function joinRoutePaths(prefix: string, path: string): string {
  const cleanPrefix = normalizePathPrefix(prefix);
  if (!cleanPrefix) return path.startsWith('/') ? path : `/${path}`;
  if (!path || path === '/') return cleanPrefix;
  return path.startsWith('/') ? `${cleanPrefix}${path}` : `${cleanPrefix}/${path}`;
}

function matchesMiddlewareScope(scope: string | null, path: string): boolean {
  if (scope === null || scope === '*' || scope === '/*') return true;
  if (scope.endsWith('/*')) {
    const base = scope.slice(0, -2);
    if (!base) return true;
    return path === base || path.startsWith(`${base}/`);
  }
  if (scope.endsWith('*')) {
    const base = scope.slice(0, -1);
    return path.startsWith(base);
  }
  const clean = normalizePathPrefix(scope);
  if (!clean) return true;
  return path === clean || path.startsWith(`${clean}/`);
}

interface InternalWsRoute {
  id: number;
  pattern: string;
  paramNames: string[];
  hasOptionalParams: boolean;
  makeSingleParam: ((v: string) => Record<string, string>) | null;
  makePackedParams:
    | ((buf: FastBuffer, off: number, readUtf8: (start: number, end: number) => string) => Record<string, string | undefined>)
    | null;
  handlers: WebSocketHandlers<any, any>;
}

interface InternalRoute {
  id: number;
  method: HttpMethod;
  pattern: string;
  flags: number;
  defaultStatus: number;
  rawBody: boolean;
  expectsBinaryBody: boolean;
  paramNames: string[];
  hasOptionalParams: boolean;
  makeSingleParam: ((v: string) => Record<string, string>) | null;
  makePackedParams:
    | ((buf: FastBuffer, off: number, readUtf8: (start: number, end: number) => string) => Record<string, string | undefined>)
    | null;
  zeroArgHandler: boolean;
  hasSchemas: boolean;
  hasNativeBodyValidator: boolean;
  bodySchemaJson: string | null;
  paramsValidator: CompiledValidatorFn | null;
  queryValidator: CompiledValidatorFn | null;
  headersValidator: CompiledValidatorFn | null;
  bodyValidator: CompiledValidatorFn | null;
  stringify: ((v: any) => string) | null;
  handler: RouteHandler<any, any, any, any, any, any>;
  routeMiddlewares: Middleware<any>[];
  effectiveMiddlewares: Middleware<any>[];
  schemasMeta?: RouteSchemas<any, any, any, any, any, any>;
}

function compileValidator(schema: StandardSchemaV1 | undefined): CompiledValidatorFn | null {
  if (!schema) return null;
  if (isRppSchema(schema)) {
    const compiled = compileSchema(schema);
    return {
      isRpp: true,
      fastParse: compiled.fastParse,
      collect: compiled.collect,
      standardValidate: compiled.validate,
    };
  }
  return {
    isRpp: false,
    standardValidate: (v) => schema['~standard'].validate(v),
  };
}

function findMatchingBrace(s: string): number {
  let depth = 0;
  let escaped = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      escaped = true;
      continue;
    }
    if (ch === '{') {
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

interface ParsedRouteParams {
  paramNames: string[];
  hasOptionalParams: boolean;
  optionalFlags: boolean[];
}

function parseRouteParams(pattern: string): ParsedRouteParams {
  const paramNames: string[] = [];
  const optionalFlags: boolean[] = [];
  let hasOptionalParams = false;
  let anonWildIdx = 0;

  for (const seg of pattern.split('/')) {
    if (!seg) continue;

    if (seg.startsWith('*') || (seg.startsWith('{*') && seg.endsWith('}'))) {
      const inner = seg.startsWith('{*') ? seg.slice(2, -1) : seg.slice(1);
      const optional = inner.endsWith('?');
      const base = optional ? inner.slice(0, -1) : inner;
      let name: string;
      if (base.length === 0) {
        name = anonWildIdx === 0 ? '*' : `*${anonWildIdx}`;
        anonWildIdx++;
      } else {
        name = base;
      }
      paramNames.push(name);
      optionalFlags.push(optional);
      if (optional) hasOptionalParams = true;
      continue;
    }

    const colonPos = seg.indexOf(':');
    if (colonPos !== -1) {
      const afterColon = seg.slice(colonPos + 1);
      let nameEnd = 0;
      while (nameEnd < afterColon.length) {
        const code = afterColon.charCodeAt(nameEnd);
        const isIdent =
          (code >= 48 && code <= 57) ||
          (code >= 65 && code <= 90) ||
          (code >= 97 && code <= 122) ||
          code === 95;
        if (!isIdent) break;
        nameEnd++;
      }
      if (nameEnd > 0) {
        const name = afterColon.slice(0, nameEnd);
        let rest = afterColon.slice(nameEnd);
        if (rest.startsWith('{')) {
          const close = findMatchingBrace(rest);
          if (close !== -1) {
            rest = rest.slice(close + 1);
          }
        }
        const optional = rest.startsWith('?');
        paramNames.push(name);
        optionalFlags.push(optional);
        if (optional) hasOptionalParams = true;
      }
      continue;
    }

    if (seg.startsWith('{') && seg.endsWith('}') && seg.length > 2) {
      const inner = seg.slice(1, -1);
      const optional = inner.endsWith('?');
      const name = optional ? inner.slice(0, -1) : inner;
      paramNames.push(name);
      optionalFlags.push(optional);
      if (optional) hasOptionalParams = true;
    }
  }

  return { paramNames, hasOptionalParams, optionalFlags };
}

function formatPropKey(name: string): string {
  return name === '__proto__' ? '["__proto__"]' : JSON.stringify(name);
}

function compilePackedParamsFactory(
  paramNames: string[],
  optionalFlags: boolean[],
): (
  buf: FastBuffer,
  off: number,
  readUtf8: (start: number, end: number) => string,
) => Record<string, string | undefined> {
  const lines: string[] = [];
  const props: string[] = [];
  for (let i = 0; i < paramNames.length; i++) {
    const isLast = i + 1 === paramNames.length;
    lines.push(
      `const l${i} = (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0; off += 4;`,
    );
    if (optionalFlags[i]) {
      lines.push(
        `let v${i}; if (l${i} !== 4294967295) { v${i} = readUtf8(off, off + l${i});${isLast ? '' : ` off += l${i};`} }`,
      );
    } else {
      lines.push(
        `const v${i} = readUtf8(off, off + l${i});${isLast ? '' : ` off += l${i};`}`,
      );
    }
    props.push(`${formatPropKey(paramNames[i]!)}: v${i}`);
  }
  lines.push(`return { ${props.join(', ')} };`);
  return new Function('buf', 'off', 'readUtf8', lines.join('\n')) as (
    buf: FastBuffer,
    off: number,
    readUtf8: (start: number, end: number) => string,
  ) => Record<string, string | undefined>;
}

function detectHandlerFlags(
  method: HttpMethod,
  paramCount: number,
  schemas: RouteSchemas | undefined,
  handler: Function,
  trustProxy?: ServerOptions['trustProxy'],
): number {
  let flags = 0;
  if (paramCount > 0 || schemas?.params) flags |= FLAG_NEEDS_PARAMS;
  if (schemas?.params) flags |= FLAG_NEEDS_PARAMS;
  if (schemas?.query) flags |= FLAG_NEEDS_QUERY;
  if (schemas?.headers) flags |= FLAG_NEEDS_HEADERS;
  if (schemas?.streamBody) {
    flags |= FLAG_STREAM_BODY;
  } else if (schemas?.body) {
    flags |= FLAG_NEEDS_BODY;
  }

  if (handler.length === 0) {
    return flags;
  }

  const src = handler.toString();
  if (/\.\s*ip\b|\{\s*[^}]*\bip\b/.test(src)) {
    flags |= FLAG_NEEDS_IP;
    if (trustProxy) flags |= FLAG_NEEDS_HEADERS;
  }
  if (src.includes('query')) flags |= FLAG_NEEDS_QUERY;
  if (src.includes('headers') || src.includes('reqHeader') || src.includes('cookie')) {
    flags |= FLAG_NEEDS_HEADERS;
  }
  if (src.includes('bodyStream')) {
    flags |= FLAG_STREAM_BODY;
  } else if (src.includes('body')) {
    flags |= FLAG_NEEDS_BODY;
  }
  if (src.includes('path')) flags |= FLAG_NEEDS_PATH;

  // Conservative fallback if handler forwards context to an external function
  const paramMatch = src.match(/^(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*=>)/);
  const ctxName = paramMatch?.[1] ?? paramMatch?.[2];
  if (ctxName) {
    const passThroughRe = new RegExp(`[,(]\\s*${ctxName}\\s*[,)]`);
    if (passThroughRe.test(src)) {
      flags |= FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS | FLAG_NEEDS_PATH | FLAG_NEEDS_IP;
      if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
        flags |= FLAG_NEEDS_BODY;
      }
    }
  }

  return flags;
}

function isThenable(val: unknown): val is Promise<unknown> {
  return (
    val !== null &&
    (typeof val === 'object' || typeof val === 'function') &&
    typeof (val as Promise<unknown>).then === 'function'
  );
}

function formatIssuesJson(issues: ReadonlyArray<StandardSchemaV1.Issue>): string {
  const normalized = issues.map((issue) => {
    if (!issue.path || issue.path.length === 0) {
      return { message: issue.message };
    }
    return {
      message: issue.message,
      path: issue.path.map((seg) =>
        typeof seg === 'object' && seg !== null && 'key' in seg ? seg.key : seg,
      ),
    };
  });
  return JSON.stringify({ error: 'Validation failed', issues: normalized });
}

function isTypedResponse(val: unknown): val is TypedResponse<unknown> {
  return typeof val === 'object' && val !== null && RESPONSE_BRAND in val;
}

export class Rpp<
  TRoutes extends Record<string, RouteDefRecord> = {},
  TVariables extends Record<string, any> = Record<string, any>,
  TPrefix extends string = '',
> {
  readonly _routesType!: TRoutes;
  readonly _variablesType!: TVariables;

  private readonly serverOptions: ServerOptions;
  private readonly routes: InternalRoute[] = [];
  private readonly staticMounts: StoredStaticMount[] = [];
  private readonly wsRoutes: InternalWsRoute[] = [];
  private readonly middlewareEntries: ScopedMiddlewareEntry[] = [];
  private readonly pendingWasmMiddlewares: Array<{
    prefix: string | null;
    source: WasmSource;
    handlerOrOptions?: WasmHandlerFn<any> | WasmMiddlewareOptions<any>;
  }> = [];
  private corsConfigJson: string | null = null;
  private corsOptions: CorsMiddlewareOptions | null = null;
  private securityHeadersJson: string | null = null;
  private securityHeaderPairs: Array<[string, string]> | null = null;
  private rateLimitConfig: RateLimitOptions | null = null;
  private compressionConfig: CompressionOptions | null = null;
  private requestIdHeader: string | null = null;
  private jwtAuthConfigJson: string | null = null;
  private jwtAuthOptions: JwtMiddlewareOptions | null = null;
  private inMemoryNativeState: InMemoryNativeState | null = null;
  private errorHandler: ErrorHandler<TVariables> | null = null;
  private notFoundHandler: NotFoundHandler<TVariables> | null = null;
  private readonly readyHooks: LifecycleHook[] = [];
  private readonly closeHooks: LifecycleHook[] = [];
  private nativeServer: NativeServerInstance | null = null;
  private clusterWorkers: Worker[] = [];
  private denoWakeTimer: ReturnType<typeof setInterval> | null = null;
  private listening = false;
  private prefix = '';

  constructor(options: ServerOptions = {}, prefix = '') {
    this.serverOptions = options;
    this.prefix = normalizePathPrefix(prefix);
  }

  /**
   * Register global middleware (`app.use(mw)`) or path-scoped middleware (`app.use('/admin/*', mw1, mw2)`).
   * Path-scoped middlewares are pre-bound only to matching routes, so unrelated routes keep zero middleware overhead.
   */
  use(...middlewares: Middleware<TVariables>[]): this;
  use(pathPattern: string, ...middlewares: Middleware<TVariables>[]): this;
  use(
    pathOrMw: string | Middleware<TVariables>,
    ...rest: Middleware<TVariables>[]
  ): this {
    if (typeof pathOrMw === 'string') {
      const scoped = this.prefix ? joinRoutePaths(this.prefix, pathOrMw) : pathOrMw;
      for (const mw of rest) {
        this.middlewareEntries.push({ prefix: scoped, mw });
      }
    } else {
      const scope = this.prefix ? `${this.prefix}/*` : null;
      this.middlewareEntries.push({ prefix: scope, mw: pathOrMw });
      for (const mw of rest) {
        this.middlewareEntries.push({ prefix: scope, mw });
      }
    }
    return this;
  }

  /**
   * Adds a WebAssembly middleware module (compiled once when `listen()` starts).
   * Accepts a `.wasm` file path, `Uint8Array`, `ArrayBuffer`, `WebAssembly.Module`, or `WebAssembly.Instance`.
   */
  useWasm<TExports extends Record<string, unknown> = WasmMiddlewareExports>(
    source: WasmSource,
    handlerOrOptions?: WasmHandlerFn<TExports> | WasmMiddlewareOptions<TExports>,
  ): this {
    this.pendingWasmMiddlewares.push({
      prefix: this.prefix ? `${this.prefix}/*` : null,
      source,
      handlerOrOptions,
    });
    return this;
  }

  /** Enables native Rust CORS middleware (preflight OPTIONS handled in Rust without waking V8). */
  cors(options: CorsMiddlewareOptions = {}): this {
    const origin = options.origin ?? '*';
    const payload = {
      any_origin: origin === '*',
      reflect_origin: origin === true,
      origins:
        typeof origin === 'string' && origin !== '*'
          ? [origin]
          : Array.isArray(origin)
            ? [...origin]
            : undefined,
      methods: Array.isArray(options.methods) ? options.methods.join(',') : options.methods,
      allowed_headers: Array.isArray(options.allowedHeaders)
        ? options.allowedHeaders.join(',')
        : options.allowedHeaders,
      exposed_headers: Array.isArray(options.exposedHeaders)
        ? options.exposedHeaders.join(',')
        : options.exposedHeaders,
      credentials: options.credentials ?? false,
      max_age: options.maxAge,
    };
    this.corsOptions = options;
    this.corsConfigJson = JSON.stringify(payload);
    return this;
  }

  /** Enables native Rust security headers (Helmet-style, pre-formatted static bytes in Rust). */
  securityHeaders(options: SecurityHeadersOptions = {}): this {
    const pairs: Array<[string, string]> = [];
    if (options.contentTypeOptions !== false) {
      pairs.push(['x-content-type-options', options.contentTypeOptions ?? 'nosniff']);
    }
    if (options.frameOptions !== false) {
      pairs.push(['x-frame-options', options.frameOptions ?? 'DENY']);
    }
    if (options.xssProtection !== false) {
      pairs.push(['x-xss-protection', options.xssProtection ?? '0']);
    }
    if (options.referrerPolicy !== false) {
      pairs.push(['referrer-policy', options.referrerPolicy ?? 'no-referrer']);
    }
    if (options.crossOriginOpenerPolicy !== false) {
      pairs.push(['cross-origin-opener-policy', options.crossOriginOpenerPolicy ?? 'same-origin']);
    }
    if (options.hsts !== false && options.hsts !== undefined) {
      pairs.push(['strict-transport-security', options.hsts]);
    }
    if (options.contentSecurityPolicy) {
      pairs.push(['content-security-policy', options.contentSecurityPolicy]);
    }
    if (options.extra) {
      for (const [k, v] of Object.entries(options.extra)) {
        pairs.push([k.toLowerCase(), v]);
      }
    }
    this.securityHeaderPairs = pairs;
    this.securityHeadersJson = JSON.stringify(pairs);
    return this;
  }

  /** Alias for `securityHeaders()`. */
  helmet(options?: SecurityHeadersOptions): this {
    return this.securityHeaders(options);
  }

  /**
   * Enables rate limiting:
   * - Default (no custom `store`/`keyGenerator`): zero-JS-wakeup 64-shard native Rust rate limiter.
   * - With `store` (e.g. `createRedisRateLimitStore(redis)`) or `keyGenerator`: distributed JS middleware.
   */
  rateLimit(options: RateLimitOptions): this {
    if (options.store || options.keyGenerator) {
      return this.use(createRateLimitMiddleware(options));
    }
    this.rateLimitConfig = options;
    return this;
  }

  /** Enables native Rust gzip/deflate response compression on Tokio worker threads. */
  /**
   * Enables native Rust response compression (`br`, `zstd`, `gzip`, `deflate`) on Tokio I/O threads.
   */
  compress(options: CompressionOptions = {}): this {
    this.compressionConfig = options;
    return this;
  }

  /**
   * Serves static files directly from Rust (zero JS/V8 wakeup) with ETag, 304, Last-Modified,
   * byte-range 206, MIME detection, directory traversal protection, precompressed `.br`/`.zst`/`.gz`,
   * and optional SPA fallback.
   */
  static(prefix: string, rootDir: string, options: StaticOptions = {}): this {
    if (this.listening) {
      throw new Error('Cannot add static mounts after server has started listening');
    }
    const mountedPrefix = this.prefix ? joinRoutePaths(this.prefix, prefix) : prefix;
    this.staticMounts.push({ prefix: mountedPrefix, root: rootDir, options });
    return this;
  }

  /**
   * Registers a native Rust RFC 6455 WebSocket route with typed path parameters and built-in Rust pub/sub.
   */
  ws<
    Path extends string,
    TData extends Record<string, unknown> = Record<string, unknown>,
  >(
    path: Path,
    handlers: WebSocketHandlers<ExtractPathParams<JoinPath<TPrefix, Path>>, TData>,
  ): this {
    if (this.listening) {
      throw new Error('Cannot register WebSocket routes after server has started listening');
    }
    const fullPattern = joinRoutePaths(this.prefix, path);
    const { paramNames, hasOptionalParams, optionalFlags } = parseRouteParams(fullPattern);
    const makeSingleParam =
      paramNames.length === 1 && !hasOptionalParams
        ? (new Function(
            'v',
            `return { ${formatPropKey(paramNames[0]!)}: v };`,
          ) as (v: string) => Record<string, string>)
        : null;
    const makePackedParams =
      paramNames.length > 1 || (paramNames.length === 1 && hasOptionalParams)
        ? compilePackedParamsFactory(paramNames, optionalFlags)
        : null;
    this.wsRoutes.push({
      id: this.wsRoutes.length,
      pattern: fullPattern,
      paramNames,
      hasOptionalParams,
      makeSingleParam,
      makePackedParams,
      handlers,
    });
    return this;
  }

  /**
   * Publishes a message to all WebSockets subscribed to `topic` directly in Rust.
   * Returns the number of sockets delivered to.
   */
  publish(topic: string, data: string | Uint8Array | ArrayBuffer): number {
    if (!this.nativeServer) return 0;
    if (typeof data === 'string') {
      return this.nativeServer.wsPublish(topic, data, false, null);
    }
    const buf =
      data instanceof Uint8Array
        ? Buffer.from(data.buffer, data.byteOffset, data.byteLength)
        : Buffer.from(new Uint8Array(data));
    return this.nativeServer.wsPublish(topic, buf, true, null);
  }

  /**
   * Generates a complete OpenAPI 3.1.0 specification directly from registered routes and schemas.
   */
  openapi(options: OpenApiOptions = {}): Record<string, unknown> {
    return generateOpenApiDocument(
      this.routes.map((r) => ({
        method: r.method,
        pattern: r.pattern,
        defaultStatus: r.defaultStatus,
        paramNames: r.paramNames,
        hasOptionalParams: r.hasOptionalParams,
        schemas: r.schemasMeta,
      })),
      options,
    );
  }

  /**
   * Registers an OpenAPI 3.1 JSON spec endpoint (default `'/openapi.json'`) and an interactive
   * API reference UI (default `'/docs'`).
   */
  docs(path = '/docs', options: DocsOptions = {}): this {
    const specPath = options.specPath ?? '/openapi.json';
    const title = options.title ?? '@dovocode/rpp API Reference';
    let cachedSpecJson: string | null = null;
    this.registerInternal('GET', specPath, undefined, (c) => {
      if (cachedSpecJson === null) {
        cachedSpecJson = JSON.stringify(this.openapi(options));
      }
      c.header('content-type', 'application/json; charset=utf-8');
      return c.text(cachedSpecJson);
    });
    const fullSpecUrl = joinRoutePaths(this.prefix, specPath);
    const html = renderDocsHtml(fullSpecUrl, title);
    this.registerInternal('GET', path, undefined, (c) => c.html(html));
    return this;
  }

  /** Enables native Rust request ID propagation/generation header. */
  requestId(headerName = 'x-request-id'): this {
    this.requestIdHeader = headerName;
    return this;
  }

  /**
   * Enables native Rust JWT authentication middleware (HS256/384/512, RS256/384/512, ES256/384, EdDSA).
   * Invalid/missing tokens are rejected with `401` directly in Rust; verified claims are exposed on `c.jwt`.
   */
  jwt(options: JwtMiddlewareOptions): this {
    const publicKey = 'publicKey' in options ? normalizeJwtKey(options.publicKey) : undefined;
    this.jwtAuthOptions = options;
    this.jwtAuthConfigJson = JSON.stringify({
      secret: 'secret' in options ? options.secret : undefined,
      public_key: publicKey ?? undefined,
      alg: options.alg ?? 'HS256',
      iss: options.iss,
      aud: options.aud,
      clock_tolerance: options.clockTolerance ?? 0,
      cookie: options.cookie,
      exclude: options.exclude ? [...options.exclude] : [],
      optional: options.optional ?? false,
    });
    return this;
  }

  /** Enables structured request logging middleware (`pretty` or `json` format). */
  logger(options?: LoggerOptions): this {
    return this.use(createLoggerMiddleware(options));
  }

  /** Enables automatic `ETag` + `If-None-Match` -> `304 Not Modified` middleware on GET/HEAD routes. */
  etag(options?: EtagOptions): this {
    return this.use(createEtagMiddleware(options));
  }

  /** Enables CSRF protection (`Origin` / `Sec-Fetch-Site`) on state-changing HTTP methods. */
  csrf(options?: CsrfOptions): this {
    return this.use(createCsrfMiddleware(options));
  }

  /** Enables HTTP Basic Authentication with constant-time credential verification. */
  basicAuth(options: BasicAuthOptions): this {
    return this.use(createBasicAuthMiddleware(options));
  }

  /** Enforces a request timeout in milliseconds; aborts `c.signal` and responds with `504` on expiry. */
  timeout(ms: number, options?: TimeoutOptions): this {
    return this.use(createTimeoutMiddleware(ms, options));
  }

  /** Registers a lifecycle hook invoked right after the server begins listening. */
  onReady(hook: LifecycleHook): this {
    this.readyHooks.push(hook);
    return this;
  }

  /** Registers a lifecycle hook invoked during graceful shutdown (`app.close()`). */
  onClose(hook: LifecycleHook): this {
    this.closeHooks.push(hook);
    return this;
  }

  onError(handler: ErrorHandler<TVariables>): this {
    this.errorHandler = handler;
    return this;
  }

  notFound(handler: NotFoundHandler<TVariables>): this {
    this.notFoundHandler = handler;
    return this;
  }

  /**
   * Returns a new `Rpp` router scoped under `prefix` (e.g. `const api = rpp().basePath('/api/v1')`).
   * All routes and middlewares registered on the returned instance are prefixed and fully typed.
   */
  basePath<Prefix extends string>(
    prefix: Prefix,
  ): Rpp<TRoutes, TVariables, JoinPath<TPrefix, Prefix>> {
    const nextPrefix = joinRoutePaths(this.prefix, prefix);
    const child = new Rpp<TRoutes, TVariables, JoinPath<TPrefix, Prefix>>(
      this.serverOptions,
      nextPrefix,
    );
    for (const r of this.routes) child.routes.push({ ...r });
    for (const s of this.staticMounts) child.staticMounts.push({ ...s });
    for (const ws of this.wsRoutes) child.wsRoutes.push({ ...ws });
    for (const m of this.middlewareEntries) child.middlewareEntries.push({ ...m });
    for (const w of this.pendingWasmMiddlewares) child.pendingWasmMiddlewares.push({ ...w });
    child.corsConfigJson = this.corsConfigJson;
    child.securityHeadersJson = this.securityHeadersJson;
    child.rateLimitConfig = this.rateLimitConfig;
    child.compressionConfig = this.compressionConfig;
    child.requestIdHeader = this.requestIdHeader;
    child.jwtAuthConfigJson = this.jwtAuthConfigJson;
    child.errorHandler = this.errorHandler;
    child.notFoundHandler = this.notFoundHandler;
    for (const h of this.readyHooks) child.readyHooks.push(h);
    for (const h of this.closeHooks) child.closeHooks.push(h);
    return child;
  }

  /**
   * Mounts a sub-router under `prefix`, preserving sub-router middlewares (scoped to `prefix`)
   * and full end-to-end TypeScript route inference for `createClient<typeof app>`.
   */
  route<Prefix extends string, SubRoutes extends Record<string, RouteDefRecord>>(
    prefix: Prefix,
    subApp: Rpp<SubRoutes, any, any>,
  ): Rpp<
    TRoutes & {
      [K in keyof SubRoutes as K extends `${infer M} ${infer P}`
        ? `${M} ${JoinPath<JoinPath<TPrefix, Prefix>, P>}`
        : never]: SubRoutes[K];
    },
    TVariables,
    TPrefix
  > {
    const mountedPrefix = joinRoutePaths(this.prefix, prefix);
    const subScopedMws: ScopedMiddlewareEntry[] = [];
    for (const entry of subApp.middlewareEntries) {
      const combinedScope =
        entry.prefix === null
          ? mountedPrefix
            ? `${mountedPrefix}/*`
            : null
          : joinRoutePaths(mountedPrefix, entry.prefix);
      subScopedMws.push({ prefix: combinedScope, mw: entry.mw });
      this.middlewareEntries.push({ prefix: combinedScope, mw: entry.mw });
    }
    for (const w of subApp.pendingWasmMiddlewares) {
      const combinedScope =
        w.prefix === null
          ? mountedPrefix
            ? `${mountedPrefix}/*`
            : null
          : joinRoutePaths(mountedPrefix, w.prefix);
      this.pendingWasmMiddlewares.push({ ...w, prefix: combinedScope });
    }
    for (const s of subApp.staticMounts) {
      this.staticMounts.push({
        prefix: joinRoutePaths(mountedPrefix, s.prefix),
        root: s.root,
        options: s.options,
      });
    }
    for (const ws of subApp.wsRoutes) {
      this.ws(joinRoutePaths(prefix, ws.pattern) as any, ws.handlers);
    }
    for (const r of subApp.routes) {
      const joinedPath = joinRoutePaths(prefix, r.pattern);
      this.registerInternal(r.method, joinedPath, undefined, r.handler, r);
    }
    for (const h of subApp.readyHooks) this.readyHooks.push(h);
    for (const h of subApp.closeHooks) this.closeHooks.push(h);
    return this as any;
  }

  /**
   * Ergonomic scoped route group builder:
   * ```ts
   * const app = rpp().group('/v1', (v1) => v1.use(auth).get('/me', ...));
   * ```
   */
  group<Prefix extends string, SubRoutes extends Record<string, RouteDefRecord>>(
    prefix: Prefix,
    configure: (sub: Rpp<{}, TVariables, ''>) => Rpp<SubRoutes, any, any>,
  ): Rpp<
    TRoutes & {
      [K in keyof SubRoutes as K extends `${infer M} ${infer P}`
        ? `${M} ${JoinPath<JoinPath<TPrefix, Prefix>, P>}`
        : never]: SubRoutes[K];
    },
    TVariables,
    TPrefix
  > {
    const sub = new Rpp<{}, TVariables, ''>(this.serverOptions);
    const configured = configure(sub);
    return this.route(prefix, configured) as any;
  }

  // Overloads for GET
  get<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<JoinPath<TPrefix, Path>>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown,
        TVariables
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'GET', JoinPath<TPrefix, Path>>,
        {
          params: ExtractPathParams<JoinPath<TPrefix, Path>>;
          query: Record<string, string | undefined>;
          body: never;
          response: UnwrapResponse<TReturn>;
        }
      >,
    TVariables,
    TPrefix
  >;
  get<
    Path extends string,
    TParams extends StandardSchemaV1 | undefined = undefined,
    TQuery extends StandardSchemaV1 | undefined = undefined,
    THeaders extends StandardSchemaV1 | undefined = undefined,
    TResponse extends StandardSchemaV1 | undefined = undefined,
    TReturn = unknown,
  >(
    path: Path,
    schemas: RouteSchemas<TParams, TQuery, THeaders, undefined, TResponse, TVariables>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          undefined,
          StandardSchemaV1.InferOutput<TResponse>,
          TVariables
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            undefined,
            unknown,
            TVariables
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'GET', JoinPath<TPrefix, Path>>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: never;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >,
    TVariables,
    TPrefix
  >;
  get(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('GET', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for POST
  post<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<JoinPath<TPrefix, Path>>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown,
        TVariables
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'POST', JoinPath<TPrefix, Path>>,
        {
          params: ExtractPathParams<JoinPath<TPrefix, Path>>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >,
    TVariables,
    TPrefix
  >;
  post<
    Path extends string,
    TParams extends StandardSchemaV1 | undefined = undefined,
    TQuery extends StandardSchemaV1 | undefined = undefined,
    THeaders extends StandardSchemaV1 | undefined = undefined,
    TBody extends StandardSchemaV1 | undefined = undefined,
    TResponse extends StandardSchemaV1 | undefined = undefined,
    TReturn = unknown,
  >(
    path: Path,
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse, TVariables>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>,
          TVariables
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown,
            TVariables
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'POST', JoinPath<TPrefix, Path>>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >,
    TVariables,
    TPrefix
  >;
  post(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('POST', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for PUT
  put<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<JoinPath<TPrefix, Path>>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown,
        TVariables
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PUT', JoinPath<TPrefix, Path>>,
        {
          params: ExtractPathParams<JoinPath<TPrefix, Path>>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >,
    TVariables,
    TPrefix
  >;
  put<
    Path extends string,
    TParams extends StandardSchemaV1 | undefined = undefined,
    TQuery extends StandardSchemaV1 | undefined = undefined,
    THeaders extends StandardSchemaV1 | undefined = undefined,
    TBody extends StandardSchemaV1 | undefined = undefined,
    TResponse extends StandardSchemaV1 | undefined = undefined,
    TReturn = unknown,
  >(
    path: Path,
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse, TVariables>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>,
          TVariables
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown,
            TVariables
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PUT', JoinPath<TPrefix, Path>>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >,
    TVariables,
    TPrefix
  >;
  put(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('PUT', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for PATCH
  patch<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<JoinPath<TPrefix, Path>>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown,
        TVariables
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PATCH', JoinPath<TPrefix, Path>>,
        {
          params: ExtractPathParams<JoinPath<TPrefix, Path>>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >,
    TVariables,
    TPrefix
  >;
  patch<
    Path extends string,
    TParams extends StandardSchemaV1 | undefined = undefined,
    TQuery extends StandardSchemaV1 | undefined = undefined,
    THeaders extends StandardSchemaV1 | undefined = undefined,
    TBody extends StandardSchemaV1 | undefined = undefined,
    TResponse extends StandardSchemaV1 | undefined = undefined,
    TReturn = unknown,
  >(
    path: Path,
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse, TVariables>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>,
          TVariables
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown,
            TVariables
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PATCH', JoinPath<TPrefix, Path>>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >,
    TVariables,
    TPrefix
  >;
  patch(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('PATCH', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for DELETE
  delete<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<JoinPath<TPrefix, Path>>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown,
        TVariables
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'DELETE', JoinPath<TPrefix, Path>>,
        {
          params: ExtractPathParams<JoinPath<TPrefix, Path>>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >,
    TVariables,
    TPrefix
  >;
  delete<
    Path extends string,
    TParams extends StandardSchemaV1 | undefined = undefined,
    TQuery extends StandardSchemaV1 | undefined = undefined,
    THeaders extends StandardSchemaV1 | undefined = undefined,
    TBody extends StandardSchemaV1 | undefined = undefined,
    TResponse extends StandardSchemaV1 | undefined = undefined,
    TReturn = unknown,
  >(
    path: Path,
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse, TVariables>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>,
          TVariables
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown,
            TVariables
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'DELETE', JoinPath<TPrefix, Path>>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<JoinPath<TPrefix, Path>>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >,
    TVariables,
    TPrefix
  >;
  delete(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('DELETE', path, schemasOrHandler, maybeHandler);
  }

  head(path: string, schemasOrHandler: any, maybeHandler?: any): this {
    return this.addMethodRoute('HEAD', path, schemasOrHandler, maybeHandler);
  }

  options(path: string, schemasOrHandler: any, maybeHandler?: any): this {
    return this.addMethodRoute('OPTIONS', path, schemasOrHandler, maybeHandler);
  }

  optionsRoute(path: string, schemasOrHandler: any, maybeHandler?: any): this {
    return this.addMethodRoute('OPTIONS', path, schemasOrHandler, maybeHandler);
  }

  all(path: string, schemasOrHandler: any, maybeHandler?: any): this {
    for (const m of METHOD_NAMES) {
      this.addMethodRoute(m, path, schemasOrHandler, maybeHandler);
    }
    return this;
  }

  private addMethodRoute(
    method: HttpMethod,
    path: string,
    schemasOrHandler: RouteSchemas | RouteHandler<any, any, any, any, any>,
    maybeHandler?: RouteHandler<any, any, any, any, any>,
  ): this {
    if (this.listening) {
      throw new Error('Cannot register routes after server has started listening');
    }
    if (typeof schemasOrHandler === 'function') {
      this.registerInternal(method, path, undefined, schemasOrHandler);
    } else {
      if (!maybeHandler) {
        throw new Error(`Missing handler for ${method} ${path}`);
      }
      this.registerInternal(method, path, schemasOrHandler, maybeHandler);
    }
    return this;
  }

  private registerInternal(
    method: HttpMethod,
    pattern: string,
    schemas: RouteSchemas | undefined,
    handler: RouteHandler<any, any, any, any, any>,
    clonedFrom?: InternalRoute,
  ): void {
    const id = this.routes.length;
    const fullPattern = joinRoutePaths(this.prefix, pattern);
    const { paramNames, hasOptionalParams, optionalFlags } = parseRouteParams(fullPattern);

    const makeSingleParam =
      paramNames.length === 1 && !hasOptionalParams
        ? (new Function(
            'v',
            `return { ${formatPropKey(paramNames[0]!)}: v };`,
          ) as (v: string) => Record<string, string>)
        : null;

    const makePackedParams =
      paramNames.length > 1 || (paramNames.length === 1 && hasOptionalParams)
        ? compilePackedParamsFactory(paramNames, optionalFlags)
        : null;

    if (clonedFrom) {
      this.routes.push({
        ...clonedFrom,
        id,
        pattern: fullPattern,
        paramNames,
        hasOptionalParams,
        makeSingleParam,
        makePackedParams,
        routeMiddlewares: [...clonedFrom.routeMiddlewares],
        effectiveMiddlewares: [],
      });
      return;
    }

    const paramsValidator = compileValidator(schemas?.params);
    const queryValidator = compileValidator(schemas?.query);
    const headersValidator = compileValidator(schemas?.headers);
    const bodyValidator = compileValidator(schemas?.body);

    let bodySchemaJson: string | null = null;
    const allowNative =
      (schemas?.nativeValidation ?? this.serverOptions.nativeValidation ?? true) === true;
    if (allowNative && !schemas?.streamBody && schemas?.body && isRppSchema(schemas.body)) {
      const ir = schemas.body.toNativeIR();
      if (ir !== null) {
        bodySchemaJson = JSON.stringify(ir);
      }
    }

    let stringify: ((v: any) => string) | null = null;
    if (schemas?.response && isRppSchema(schemas.response)) {
      stringify = compileSchema(schemas.response).stringify;
    }

    const flags =
      schemas?.flags !== undefined
        ? schemas.flags
        : detectHandlerFlags(
            method,
            paramNames.length,
            schemas,
            handler,
            this.serverOptions.trustProxy,
          );

    const expectsBinaryBody = Boolean(
      schemas?.body && isRppSchema(schemas.body) && schemas.body._def.kind === 'binary',
    );

    this.routes.push({
      id,
      method,
      pattern: fullPattern,
      flags,
      defaultStatus: schemas?.status ?? 200,
      rawBody: schemas?.rawBody === true,
      expectsBinaryBody,
      paramNames,
      hasOptionalParams,
      makeSingleParam,
      makePackedParams,
      zeroArgHandler: handler.length === 0,
      hasSchemas: Boolean(
        paramsValidator || queryValidator || headersValidator || bodyValidator,
      ),
      hasNativeBodyValidator: bodySchemaJson !== null,
      bodySchemaJson,
      paramsValidator,
      queryValidator,
      headersValidator,
      bodyValidator,
      stringify,
      handler,
      routeMiddlewares: schemas?.use ? [...schemas.use] : [],
      effectiveMiddlewares: [],
      schemasMeta: schemas,
    });
  }

  listen(port?: number, host?: string): Promise<ListenAddress>;
  listen(options?: ListenOptions): Promise<ListenAddress>;
  async listen(
    portOrOptions?: number | ListenOptions,
    maybeHost?: string,
  ): Promise<ListenAddress> {
    if (this.listening) {
      throw new Error('Server is already listening');
    }
    const listenOpts: ListenOptions | undefined =
      typeof portOrOptions === 'object' && portOrOptions !== null ? portOrOptions : undefined;
    const workerInfo = getClusterWorkerInfo();

    const host = workerInfo
      ? workerInfo.host
      : listenOpts
        ? (listenOpts.host ?? '127.0.0.1')
        : (maybeHost ?? '127.0.0.1');
    const port = workerInfo
      ? workerInfo.port
      : typeof portOrOptions === 'number'
        ? portOrOptions
        : (listenOpts?.port ?? 3000);

    const targetWorkers = workerInfo
      ? workerInfo.totalWorkers
      : resolveWorkerCount(listenOpts?.workers);

    if (!workerInfo && targetWorkers > 1 && process.platform === 'win32') {
      throw new Error(
        'Multi-threaded JS workers require OS SO_REUSEPORT support (Linux/macOS). On Windows, use workers: 1 (Rust I/O remains multi-threaded across all CPU cores).',
      );
    }

    let workerEntry: string | URL | undefined;
    if (!workerInfo && targetWorkers > 1) {
      workerEntry = listenOpts?.workerEntry ?? process.argv[1];
      if (!workerEntry) {
        throw new Error(
          'Cannot determine worker entry file automatically. Pass listen({ workers, workerEntry: import.meta.url }) or use rpp.cluster(entry, options).',
        );
      }
    }

    const reusePort = workerInfo
      ? true
      : targetWorkers > 1
        ? true
        : (listenOpts?.reusePort ?? this.serverOptions.reusePort ?? false);
    const effectiveIoThreads = workerInfo
      ? workerInfo.ioThreads
      : targetWorkers > 1
        ? resolvePerWorkerIoThreads(targetWorkers, this.serverOptions.workerThreads)
        : (this.serverOptions.workerThreads ?? null);

    // Compile & attach any pending WASM middlewares once before binding
    if (this.pendingWasmMiddlewares.length > 0) {
      for (const entry of this.pendingWasmMiddlewares) {
        const mw = await createWasmMiddleware(entry.source, entry.handlerOrOptions);
        this.middlewareEntries.push({ prefix: entry.prefix, mw });
      }
      this.pendingWasmMiddlewares.length = 0;
    }

    const binding = loadNativeBinding();
    const native = new binding.NativeServer(
      this.serverOptions.maxBodyBytes ?? null,
      this.serverOptions.keepAliveTimeoutMs ?? null,
      this.serverOptions.headerTimeoutMs ?? null,
      this.serverOptions.bodyTimeoutMs ?? null,
    );

    if (this.corsConfigJson !== null) {
      native.enableCors(this.corsConfigJson);
    }
    if (this.securityHeadersJson !== null) {
      native.enableSecurityHeaders(this.securityHeadersJson);
    }
    if (this.rateLimitConfig !== null) {
      native.enableRateLimit(
        this.rateLimitConfig.max,
        this.rateLimitConfig.windowMs,
        this.rateLimitConfig.keyHeader ?? null,
        this.rateLimitConfig.headers ?? true,
      );
    }
    if (this.compressionConfig !== null) {
      native.enableCompression(
        this.compressionConfig.threshold ?? 1024,
        this.compressionConfig.level ?? 4,
        this.compressionConfig.encodings ? [...this.compressionConfig.encodings] : null,
      );
    }
    for (const sm of this.staticMounts) {
      native.addStaticMount(
        JSON.stringify({
          prefix: sm.prefix,
          root: sm.root,
          index: sm.options.index === false ? null : (sm.options.index ?? 'index.html'),
          disable_index: sm.options.index === false,
          max_age: sm.options.maxAge ?? 0,
          immutable: sm.options.immutable === true,
          dotfiles: sm.options.dotfiles ?? 'ignore',
          precompressed: sm.options.precompressed ?? true,
          spa_fallback: sm.options.spaFallback ?? null,
        }),
      );
    }
    const trustProxy = this.serverOptions.trustProxy;
    if (this.wsRoutes.length > 0) {
      const wsRoutes = this.wsRoutes;
      for (const wr of wsRoutes) {
        const h = wr.handlers;
        const cfgJson =
          h.maxPayloadBytes !== undefined ||
          h.maxBackpressure !== undefined ||
          h.protocols !== undefined ||
          h.requireJwt !== undefined
            ? JSON.stringify({
                max_payload_bytes: h.maxPayloadBytes,
                max_backpressure_msgs: h.maxBackpressure,
                protocols: h.protocols ? [...h.protocols] : undefined,
                require_jwt: h.requireJwt === true,
              })
            : null;
        native.addWsRoute(wr.pattern, wr.id, cfgJson);
      }
      const activeSockets = new Map<number, WebSocketConnection<any, any>>();
      native.setWsCallback((eventType, wsId, routeId, payloadOrCode, metaOrReason) => {
        const wsRoute = wsRoutes[routeId];
        if (!wsRoute) return;
        if (eventType === WS_EVENT_OPEN) {
          let meta: any = {};
          try {
            meta = metaOrReason ? JSON.parse(metaOrReason) : {};
          } catch {}
          let params: any = EMPTY_OBJ;
          const pCount = Number(meta.paramCount ?? 0);
          if (pCount > 0 && typeof meta.paramsB64 === 'string') {
            const pBuf = Buffer.from(meta.paramsB64, 'base64') as FastBuffer;
            const readP = (s: number, e: number) => pBuf.toString('utf8', s, e);
            if (wsRoute.makeSingleParam) {
              params = wsRoute.makeSingleParam(readP(0, pBuf.length));
            } else if (wsRoute.makePackedParams) {
              params = wsRoute.makePackedParams(pBuf, 0, readP);
            }
          }
          const headers: Record<string, string | undefined> = meta.headers ?? EMPTY_OBJ;
          const query: Record<string, string | undefined> = meta.query
            ? parseQueryString(String(meta.query))
            : EMPTY_OBJ;
          const rawIp = String(meta.ip ?? '');
          const conn: WebSocketConnection<any, any> = {
            id: wsId,
            path: String(meta.path ?? wsRoute.pattern),
            params,
            query,
            headers,
            ip: resolveClientIp(rawIp, headers, trustProxy),
            protocol: typeof meta.protocol === 'string' ? meta.protocol : undefined,
            jwt:
              meta.jwt && typeof meta.jwt === 'object'
                ? (meta.jwt as Record<string, unknown>)
                : undefined,
            data: {},
            send(data: string | Uint8Array | ArrayBuffer): boolean {
              if (typeof data === 'string') {
                return native.wsSend(wsId, data, false);
              }
              const buf =
                data instanceof Uint8Array
                  ? Buffer.from(data.buffer, data.byteOffset, data.byteLength)
                  : Buffer.from(new Uint8Array(data));
              return native.wsSend(wsId, buf, true);
            },
            close(code?: number, reason?: string): void {
              native.wsClose(wsId, code ?? 1000, reason ?? '');
            },
            subscribe(topic: string): void {
              native.wsSubscribe(wsId, topic);
            },
            unsubscribe(topic: string): void {
              native.wsUnsubscribe(wsId, topic);
            },
            publish(
              topic: string,
              data: string | Uint8Array | ArrayBuffer,
              includeSelf = false,
            ): number {
              const excl = includeSelf ? null : wsId;
              if (typeof data === 'string') {
                return native.wsPublish(topic, data, false, excl);
              }
              const buf =
                data instanceof Uint8Array
                  ? Buffer.from(data.buffer, data.byteOffset, data.byteLength)
                  : Buffer.from(new Uint8Array(data));
              return native.wsPublish(topic, buf, true, excl);
            },
          };
          activeSockets.set(wsId, conn);
          if (wsRoute.handlers.open) {
            try {
              const r = wsRoute.handlers.open(conn);
              if (isThenable(r)) {
                r.catch((err) => wsRoute.handlers.error?.(conn, err));
              }
            } catch (err) {
              wsRoute.handlers.error?.(conn, err);
            }
          }
        } else if (eventType === WS_EVENT_TEXT || eventType === WS_EVENT_BINARY) {
          const conn = activeSockets.get(wsId);
          if (!conn || !wsRoute.handlers.message) return;
          const isBin = eventType === WS_EVENT_BINARY;
          const payload = isBin
            ? new Uint8Array(
                (payloadOrCode as Buffer).buffer,
                (payloadOrCode as Buffer).byteOffset,
                (payloadOrCode as Buffer).byteLength,
              )
            : String(payloadOrCode ?? '');
          try {
            const r = wsRoute.handlers.message(conn, payload, isBin);
            if (isThenable(r)) {
              r.catch((err) => wsRoute.handlers.error?.(conn, err));
            }
          } catch (err) {
            wsRoute.handlers.error?.(conn, err);
          }
        } else if (eventType === WS_EVENT_CLOSE) {
          const conn = activeSockets.get(wsId);
          activeSockets.delete(wsId);
          if (!conn || !wsRoute.handlers.close) return;
          const code = typeof payloadOrCode === 'number' ? payloadOrCode : 1000;
          const reason = metaOrReason ?? '';
          try {
            const r = wsRoute.handlers.close(conn, code, reason);
            if (isThenable(r)) {
              r.catch((err) => wsRoute.handlers.error?.(conn, err));
            }
          } catch (err) {
            wsRoute.handlers.error?.(conn, err);
          }
        }
      });
    }
    if (this.requestIdHeader !== null) {
      native.enableRequestId(this.requestIdHeader);
    }
    if (this.jwtAuthConfigJson !== null) {
      native.enableJwtAuth(this.jwtAuthConfigJson);
    }

    const hasAnyGlobalMw = this.middlewareEntries.some((m) => m.prefix === null);
    native.setHasGlobalMiddleware(hasAnyGlobalMw);
    native.setHasCustomNotFound(this.notFoundHandler !== null);

    for (const route of this.routes) {
      const matched: Middleware<any>[] = [];
      for (const entry of this.middlewareEntries) {
        if (matchesMiddlewareScope(entry.prefix, route.pattern)) {
          matched.push(entry.mw);
        }
      }
      for (const rmw of route.routeMiddlewares) {
        matched.push(rmw);
      }
      route.effectiveMiddlewares = matched;
      const effectiveFlags =
        matched.length > 0
          ? route.flags | FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS | FLAG_NEEDS_PATH | FLAG_NEEDS_IP
          : route.flags;
      native.addRoute(
        route.method,
        route.pattern,
        route.id,
        effectiveFlags,
        route.bodySchemaJson,
      );
    }

    // Allocate pinned non-pooled shared buffers for zero-overhead Rust <-> JS batching
    const allocBuf =
      typeof Buffer.allocUnsafeSlow === 'function' ? Buffer.allocUnsafeSlow : Buffer.allocUnsafe;
    const reqMetaBuf = allocBuf(MAX_BATCH * REQ_META_STRIDE * 4);
    const resMetaBuf = allocBuf(MAX_BATCH * RES_META_STRIDE * 4);
    const reqBytesBuf = allocBuf(REQ_BYTES_SIZE) as FastBuffer;
    const resBytesBuf = allocBuf(RES_BYTES_SIZE) as FastBuffer;

    const readReqUtf8 =
      typeof reqBytesBuf.utf8Slice === 'function'
        ? (start: number, end: number) => reqBytesBuf.utf8Slice(start, end)
        : (start: number, end: number) => reqBytesBuf.toString('utf8', start, end);
    const writeResUtf8 =
      typeof resBytesBuf.utf8Write === 'function'
        ? (str: string, off: number) => resBytesBuf.utf8Write(str, off)
        : (str: string, off: number) => resBytesBuf.write(str, off, 'utf8');

    const reqMeta = new Uint32Array(
      reqMetaBuf.buffer,
      reqMetaBuf.byteOffset,
      MAX_BATCH * REQ_META_STRIDE,
    );
    const resMeta = new Uint32Array(
      resMetaBuf.buffer,
      resMetaBuf.byteOffset,
      MAX_BATCH * RES_META_STRIDE,
    );

    const routes = this.routes;
    const middlewareEntries = this.middlewareEntries;
    const errorHandler = this.errorHandler;
    const notFoundHandler = this.notFoundHandler;
    const abortWatchers = new Map<number, RppContext>();

    const attachAbortWatcher = (ctx: RppContext, reqId: number): void => {
      ctx._onWatchAbort = () => {
        abortWatchers.set(reqId, ctx);
        queueMicrotask(() => {
          if (abortWatchers.has(reqId)) {
            if (!native.watchAbort(reqId)) {
              abortWatchers.delete(reqId);
            }
          }
        });
      };
    };

    const cleanupAbortWatcher = (reqId: number): void => {
      if (abortWatchers.size > 0) {
        abortWatchers.delete(reqId);
      }
    };

    let resByteCursor = 0;

    const writeSyncSlot = (
      slotIdx: number,
      reqId: number,
      status: number,
      ct: number,
      body: string | Uint8Array,
      extraHeaders: string,
    ): void => {
      const rbase = slotIdx * RES_META_STRIDE;

      let bodyOff = 0;
      let bodyLen = 0;
      if (typeof body === 'string') {
        if (body.length > 0) {
          const maxBytes = body.length * 3;
          if (resByteCursor + maxBytes > RES_BYTES_SIZE) {
            native.respondAsync(reqId, status, ct, body, extraHeaders || null);
            resMeta[rbase] = 0;
            return;
          }
          bodyOff = resByteCursor;
          bodyLen = writeResUtf8(body, bodyOff);
          resByteCursor += bodyLen;
        }
      } else if (body.byteLength > 0) {
        if (resByteCursor + body.byteLength > RES_BYTES_SIZE) {
          native.respondAsync(
            reqId,
            status,
            ct,
            Buffer.from(body.buffer, body.byteOffset, body.byteLength),
            extraHeaders || null,
          );
          resMeta[rbase] = 0;
          return;
        }
        bodyOff = resByteCursor;
        resBytesBuf.set(body, bodyOff);
        bodyLen = body.byteLength;
        resByteCursor += bodyLen;
      }

      let hdrOff = 0;
      let hdrLen = 0;
      if (extraHeaders.length > 0) {
        const maxHdr = extraHeaders.length * 3;
        if (resByteCursor + maxHdr > RES_BYTES_SIZE) {
          const fullBody =
            typeof body === 'string'
              ? body
              : Buffer.from(body.buffer, body.byteOffset, body.byteLength);
          native.respondAsync(reqId, status, ct, fullBody, extraHeaders);
          resMeta[rbase] = 0;
          return;
        }
        hdrOff = resByteCursor;
        hdrLen = writeResUtf8(extraHeaders, hdrOff);
        resByteCursor += hdrLen;
      }

      resMeta[rbase] = status;
      resMeta[rbase + 1] = ct;
      resMeta[rbase + 2] = bodyOff;
      resMeta[rbase + 3] = bodyLen;
      resMeta[rbase + 4] = hdrOff;
      resMeta[rbase + 5] = hdrLen;
    };

    const writeSerializedSync = (
      slotIdx: number,
      reqId: number,
      result: unknown,
      ctx: RppContext | null,
      stringify: ((v: any) => string) | null,
      defaultStatus = 200,
    ): void => {
      if (typeof result === 'string') {
        writeSyncSlot(
          slotIdx,
          reqId,
          ctx !== null ? ctx._status : defaultStatus,
          ctx !== null && ctx._hasCustomContentType ? CT_NONE : CT_TEXT,
          result,
          ctx !== null ? ctx._extraHeaders : '',
        );
        return;
      }
      if (result instanceof Uint8Array) {
        writeSyncSlot(
          slotIdx,
          reqId,
          ctx !== null ? ctx._status : defaultStatus,
          ctx !== null && ctx._hasCustomContentType ? CT_NONE : CT_OCTET,
          result,
          ctx !== null ? ctx._extraHeaders : '',
        );
        return;
      }
      if (isTypedResponse(result)) {
        const hasCustomCt = result instanceof RppContext && result._hasCustomContentType;
        if (result._ct === CT_JSON && result._body === null) {
          const serialized = stringify
            ? stringify(result._jsonData)
            : JSON.stringify(result._jsonData);
          writeSyncSlot(
            slotIdx,
            reqId,
            result._status,
            hasCustomCt ? CT_NONE : CT_JSON,
            serialized ?? 'null',
            result._extraHeaders,
          );
          return;
        }
        writeSyncSlot(
          slotIdx,
          reqId,
          result._status,
          hasCustomCt ? CT_NONE : result._ct,
          result._body ?? '',
          result._extraHeaders,
        );
        return;
      }
      if (result === undefined && ctx !== null && ctx._responded) {
        if (ctx._ct === CT_JSON && ctx._body === null) {
          const serialized = stringify
            ? stringify(ctx._jsonData)
            : JSON.stringify(ctx._jsonData);
          writeSyncSlot(
            slotIdx,
            reqId,
            ctx._status,
            ctx._hasCustomContentType ? CT_NONE : CT_JSON,
            serialized ?? 'null',
            ctx._extraHeaders,
          );
          return;
        }
        writeSyncSlot(
          slotIdx,
          reqId,
          ctx._status,
          ctx._hasCustomContentType ? CT_NONE : ctx._ct,
          ctx._body ?? '',
          ctx._extraHeaders,
        );
        return;
      }
      const serialized = stringify ? stringify(result) : JSON.stringify(result);
      writeSyncSlot(
        slotIdx,
        reqId,
        ctx !== null ? ctx._status : defaultStatus,
        ctx !== null && ctx._hasCustomContentType ? CT_NONE : CT_JSON,
        serialized ?? 'null',
        ctx !== null ? ctx._extraHeaders : '',
      );
    };

    const serializeResult = (
      result: unknown,
      ctx: RppContext | null,
      stringify: ((v: any) => string) | null,
      defaultStatus = 200,
    ): { status: number; ct: number; body: string | Uint8Array; extraHeaders: string } => {
      if (typeof result === 'string') {
        return {
          status: ctx?._status ?? defaultStatus,
          ct: ctx?._hasCustomContentType ? CT_NONE : CT_TEXT,
          body: result,
          extraHeaders: ctx?._extraHeaders ?? '',
        };
      }
      if (result instanceof Uint8Array) {
        return {
          status: ctx?._status ?? defaultStatus,
          ct: ctx?._hasCustomContentType ? CT_NONE : CT_OCTET,
          body: result,
          extraHeaders: ctx?._extraHeaders ?? '',
        };
      }
      if (isTypedResponse(result)) {
        const hasCustomCt = result instanceof RppContext && result._hasCustomContentType;
        if (result._ct === CT_JSON && result._body === null) {
          const serialized = stringify
            ? stringify(result._jsonData)
            : JSON.stringify(result._jsonData);
          return {
            status: result._status,
            ct: hasCustomCt ? CT_NONE : CT_JSON,
            body: serialized ?? 'null',
            extraHeaders: result._extraHeaders,
          };
        }
        return {
          status: result._status,
          ct: hasCustomCt ? CT_NONE : result._ct,
          body: result._body ?? '',
          extraHeaders: result._extraHeaders,
        };
      }
      if (result === undefined && ctx?._responded) {
        if (ctx._ct === CT_JSON && ctx._body === null) {
          const serialized = stringify
            ? stringify(ctx._jsonData)
            : JSON.stringify(ctx._jsonData);
          return {
            status: ctx._status,
            ct: ctx._hasCustomContentType ? CT_NONE : CT_JSON,
            body: serialized ?? 'null',
            extraHeaders: ctx._extraHeaders,
          };
        }
        return {
          status: ctx._status,
          ct: ctx._hasCustomContentType ? CT_NONE : ctx._ct,
          body: ctx._body ?? '',
          extraHeaders: ctx._extraHeaders,
        };
      }
      // Plain object / array / primitive returned directly -> JSON response
      const serialized = stringify ? stringify(result) : JSON.stringify(result);
      return {
        status: ctx?._status ?? defaultStatus,
        ct: ctx?._hasCustomContentType ? CT_NONE : CT_JSON,
        body: serialized ?? 'null',
        extraHeaders: ctx?._extraHeaders ?? '',
      };
    };

    const startNativeStream = (reqId: number, ctx: RppContext): void => {
      const producer = ctx._streamProducer;
      if (!producer) return;
      const started = native.startStream(
        reqId,
        ctx._status,
        ctx._hasCustomContentType ? CT_NONE : ctx._ct,
        ctx._extraHeaders || null,
      );
      if (!started) return;

      let closed = false;
      const abortCbs: Array<() => void> = [];
      const markClosed = () => {
        if (closed) return;
        closed = true;
        cleanupAbortWatcher(reqId);
        native.streamEnd(reqId);
        for (const cb of abortCbs) {
          try {
            cb();
          } catch {}
        }
      };

      const writer: StreamWriter = {
        write(chunk: string | Uint8Array): boolean {
          if (closed) return false;
          const ok =
            typeof chunk === 'string'
              ? native.streamWrite(reqId, chunk)
              : native.streamWrite(
                  reqId,
                  Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength),
                );
          if (!ok) markClosed();
          return ok;
        },
        writeln(line: string): boolean {
          return this.write(`${line}\n`);
        },
        close() {
          markClosed();
        },
        get closed() {
          return closed;
        },
        onAbort(cb: () => void) {
          if (closed) {
            cb();
          } else {
            abortCbs.push(cb);
          }
        },
      };

      try {
        const res = producer(writer);
        if (isThenable(res)) {
          res.then(
            () => markClosed(),
            () => markClosed(),
          );
        } else {
          markClosed();
        }
      } catch {
        markClosed();
      }
    };

    const sendAsyncSerialized = (
      reqId: number,
      result: unknown,
      ctx: RppContext | null,
      stringify: ((v: any) => string) | null,
      defaultStatus = 200,
    ): void => {
      if (ctx !== null && ctx._streamProducer !== null) {
        startNativeStream(reqId, ctx);
        return;
      }
      cleanupAbortWatcher(reqId);
      const out = serializeResult(result, ctx, stringify, defaultStatus);
      const bodyPayload =
        typeof out.body === 'string'
          ? out.body
          : Buffer.from(out.body.buffer, out.body.byteOffset, out.body.byteLength);
      native.respondAsync(
        reqId,
        out.status,
        out.ct,
        bodyPayload,
        out.extraHeaders || null,
      );
    };

    const handleRouteErrorSync = (
      slotIdx: number,
      reqId: number,
      err: unknown,
      ctx: RppContext,
    ): void => {
      if (err instanceof SchemaError) {
        writeSyncSlot(slotIdx, reqId, 400, CT_JSON, formatIssuesJson(err.issues), '');
        return;
      }
      if (errorHandler) {
        try {
          const res = errorHandler(err, ctx);
          if (isThenable(res)) {
            resMeta[slotIdx * RES_META_STRIDE] = 0;
            res.then(
              (resolved) => sendAsyncSerialized(reqId, resolved, ctx, null),
              () =>
                native.respondAsync(
                  reqId,
                  500,
                  CT_JSON,
                  '{"error":"Internal Server Error"}',
                  null,
                ),
            );
            return;
          }
          const out = serializeResult(res, ctx, null);
          writeSyncSlot(slotIdx, reqId, out.status, out.ct, out.body, out.extraHeaders);
          return;
        } catch {
          // fall through to 500
        }
      }
      if (err instanceof HttpError) {
        const body =
          err.details !== undefined
            ? JSON.stringify({ error: err.message, details: err.details })
            : JSON.stringify({ error: err.message });
        writeSyncSlot(slotIdx, reqId, err.status, CT_JSON, body, ctx._extraHeaders);
        return;
      }
      writeSyncSlot(
        slotIdx,
        reqId,
        500,
        CT_JSON,
        '{"error":"Internal Server Error"}',
        '',
      );
    };

    const handleRouteErrorAsync = (reqId: number, err: unknown, ctx: RppContext): void => {
      cleanupAbortWatcher(reqId);
      if (err instanceof SchemaError) {
        native.respondAsync(reqId, 400, CT_JSON, formatIssuesJson(err.issues), null);
        return;
      }
      if (errorHandler) {
        try {
          const res = errorHandler(err, ctx);
          if (isThenable(res)) {
            res.then(
              (resolved) => sendAsyncSerialized(reqId, resolved, ctx, null),
              () =>
                native.respondAsync(
                  reqId,
                  500,
                  CT_JSON,
                  '{"error":"Internal Server Error"}',
                  null,
                ),
            );
            return;
          }
          sendAsyncSerialized(reqId, res, ctx, null);
          return;
        } catch {
          // fall through
        }
      }
      if (err instanceof HttpError) {
        const body =
          err.details !== undefined
            ? JSON.stringify({ error: err.message, details: err.details })
            : JSON.stringify({ error: err.message });
        native.respondAsync(reqId, err.status, CT_JSON, body, ctx._extraHeaders || null);
        return;
      }
      native.respondAsync(reqId, 500, CT_JSON, '{"error":"Internal Server Error"}', null);
    };

    const runWithMiddleware = (
      mws: readonly Middleware<any>[],
      ctx: RppContext,
      finalFn: (c: RppContext) => unknown,
    ): unknown => {
      let idx = -1;
      const dispatch = (i: number): unknown => {
        if (i <= idx) throw new Error('next() called multiple times');
        idx = i;
        if (i === mws.length) {
          return finalFn(ctx);
        }
        const mw = mws[i]!;
        return mw(ctx, () => dispatch(i + 1) as any);
      };
      return dispatch(0);
    };

    let pooledCtx: RppContext | null = new RppContext(
      'GET',
      '/',
      EMPTY_OBJ,
      EMPTY_OBJ,
      EMPTY_OBJ,
      undefined,
      200,
      undefined,
    );

    const batchCallback = (count: number): void => {
      resByteCursor = 0;

      for (let i = 0; i < count; i++) {
        const base = i * REQ_META_STRIDE;
        const routeId = reqMeta[base]!;
        const reqId = reqMeta[base + 1]!;
        const rflags = reqMeta[base + 2]!;
        const methodCode = (rflags >>> 4) & 0xf;
        const method = METHOD_NAMES[methodCode] ?? 'GET';

        if (routeId === NOT_FOUND_ROUTE_ID) {
          const pathOff = reqMeta[base + 3]!;
          const pathLen = reqMeta[base + 4]!;
          const path = pathLen > 0 ? readReqUtf8(pathOff, pathOff + pathLen) : '/';
          const qOff = reqMeta[base + 7]!;
          const qLen = reqMeta[base + 8]!;
          const query = qLen > 0 ? parseQueryString(readReqUtf8(qOff, qOff + qLen)) : EMPTY_OBJ;
          const hOff = reqMeta[base + 9]!;
          const hLen = reqMeta[base + 10]!;
          const headers = hLen > 0 ? parsePackedHeaders(readReqUtf8(hOff, hOff + hLen)) : EMPTY_OBJ;
          const ctx = new RppContext(method, path, EMPTY_OBJ, query, headers, undefined);
          attachAbortWatcher(ctx, reqId);
          try {
            const nfFn = notFoundHandler
              ? (c: RppContext) => notFoundHandler(c)
              : (c: RppContext) => c.json({ error: 'Not Found' }, 404);
            const matchedNfMws: Middleware<any>[] = [];
            for (let m = 0; m < middlewareEntries.length; m++) {
              const entry = middlewareEntries[m]!;
              if (matchesMiddlewareScope(entry.prefix, path)) {
                matchedNfMws.push(entry.mw);
              }
            }
            const result =
              matchedNfMws.length > 0 ? runWithMiddleware(matchedNfMws, ctx, nfFn) : nfFn(ctx);
            if (isThenable(result)) {
              resMeta[i * RES_META_STRIDE] = 0;
              result.then(
                (resolved) => sendAsyncSerialized(reqId, resolved, ctx, null),
                (err) => handleRouteErrorAsync(reqId, err, ctx),
              );
            } else {
              const out = serializeResult(result, ctx, null);
              writeSyncSlot(i, reqId, out.status, out.ct, out.body, out.extraHeaders);
            }
          } catch (err) {
            handleRouteErrorSync(i, reqId, err, ctx);
          }
          continue;
        }

        const route = routes[routeId]!;
        const routeMws = route.effectiveMiddlewares;
        const hasRouteMw = routeMws.length > 0;

        // Ultra-fast path: zero-arg route with no schemas and no middleware (e.g., () => 'pong')
        if (!hasRouteMw && !route.hasSchemas && route.zeroArgHandler) {
          try {
            const result = (route.handler as () => unknown)();
            if (typeof result === 'string') {
              writeSyncSlot(i, reqId, route.defaultStatus, CT_TEXT, result, '');
              continue;
            }
            if (typeof FormData !== 'undefined' && result instanceof FormData) {
              resMeta[i * RES_META_STRIDE] = 0;
              serializeMultipartFormData(result).then(
                ({ body: mpBody, contentType }) => {
                  native.respondAsync(
                    reqId,
                    route.defaultStatus,
                    CT_NONE,
                    mpBody,
                    `content-type: ${contentType}\r\n`,
                  );
                },
                (err) =>
                  handleRouteErrorAsync(
                    reqId,
                    err,
                    new RppContext(
                      method,
                      route.pattern,
                      EMPTY_OBJ,
                      EMPTY_OBJ,
                      EMPTY_OBJ,
                      undefined,
                      route.defaultStatus,
                    ),
                  ),
              );
              continue;
            }
            if (isThenable(result)) {
              resMeta[i * RES_META_STRIDE] = 0;
              result.then(
                (resolved) =>
                  sendAsyncSerialized(reqId, resolved, null, route.stringify, route.defaultStatus),
                (err) =>
                  handleRouteErrorAsync(
                    reqId,
                    err,
                    new RppContext(
                      method,
                      route.pattern,
                      EMPTY_OBJ,
                      EMPTY_OBJ,
                      EMPTY_OBJ,
                      undefined,
                      route.defaultStatus,
                    ),
                  ),
              );
              continue;
            }
            writeSerializedSync(i, reqId, result, null, route.stringify, route.defaultStatus);
          } catch (err) {
            handleRouteErrorSync(
              i,
              reqId,
              err,
              new RppContext(
                method,
                route.pattern,
                EMPTY_OBJ,
                EMPTY_OBJ,
                EMPTY_OBJ,
                undefined,
                route.defaultStatus,
              ),
            );
          }
          continue;
        }

        // Extract path
        const pathOff = reqMeta[base + 3]!;
        const pathLen = reqMeta[base + 4]!;
        const path =
          pathLen > 0 ? readReqUtf8(pathOff, pathOff + pathLen) : route.pattern;

        // Extract params (JIT fixed-shape monomorphic object factories for 1..N params)
        const paramCount = reqMeta[base + 13]!;
        let params: any = EMPTY_OBJ;
        if (paramCount > 0) {
          const pOff = reqMeta[base + 5]!;
          if (route.makeSingleParam !== null) {
            const pLen = reqMeta[base + 6]!;
            params = route.makeSingleParam(readReqUtf8(pOff, pOff + pLen));
          } else if (route.makePackedParams !== null) {
            params = route.makePackedParams(reqBytesBuf, pOff, readReqUtf8);
          }
        }

        // Extract query
        const qOff = reqMeta[base + 7]!;
        const qLen = reqMeta[base + 8]!;
        let query: any =
          qLen > 0 ? parseQueryString(readReqUtf8(qOff, qOff + qLen)) : EMPTY_OBJ;

        // Extract headers
        const hOff = reqMeta[base + 9]!;
        const hLen = reqMeta[base + 10]!;
        let headers: any =
          hLen > 0 ? parsePackedHeaders(readReqUtf8(hOff, hOff + hLen)) : EMPTY_OBJ;

        // Extract verified JWT claims (if native Rust JWT middleware ran)
        const jwtOff = reqMeta[base + 14]!;
        const jwtLen = reqMeta[base + 15]!;
        const jwtClaims =
          jwtLen > 0
            ? (JSON.parse(readReqUtf8(jwtOff, jwtOff + jwtLen)) as Record<string, unknown>)
            : undefined;

        // Extract direct peer IP (only packed when FLAG_NEEDS_IP is set)
        const ipOff = reqMeta[base + 16]!;
        const ipLen = reqMeta[base + 17]!;
        const rawIp = ipLen > 0 ? readReqUtf8(ipOff, ipOff + ipLen) : '';
        const clientIp =
          rawIp.length > 0 || trustProxy ? resolveClientIp(rawIp, headers, trustProxy) : '';

        // Extract body (supports JSON, TOML, URL-encoded form, multipart/form-data, binary, text, or streaming uploads)
        let body: any = undefined;
        const bodyValidatedInRust = (rflags & REQ_FLAG_BODY_VALIDATED) !== 0;
        const bodyOverflow = (rflags & REQ_FLAG_BODY_OVERFLOW) !== 0;
        const hasBodyStream = (rflags & REQ_FLAG_BODY_STREAM) !== 0;
        const inCt = (rflags >>> 8) & 0xf;
        const bOff = reqMeta[base + 11]!;
        const bLen = reqMeta[base + 12]!;

        const createNativeBodyStream = (id: number): ReadableStream<Uint8Array> =>
          new ReadableStream<Uint8Array>({
            async pull(controller) {
              try {
                const chunk = await native.readBodyChunk(id);
                if (chunk === null) {
                  controller.close();
                } else {
                  controller.enqueue(
                    new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength),
                  );
                }
              } catch (err) {
                controller.error(err);
              }
            },
            cancel() {
              native.cancelBodyStream(id);
            },
          });

        const decodeNonJsonBody = (rawBuf: Buffer): boolean => {
          try {
            if (inCt === IN_CT_BINARY) {
              body = rawBuf;
              return true;
            }
            if (inCt === IN_CT_MULTIPART) {
              body = parseMultipartFormData(rawBuf, headers['content-type'] ?? '');
              return true;
            }
            const str = rawBuf.toString('utf8');
            if (inCt === IN_CT_TOML) {
              body = parseToml(str);
              return true;
            }
            if (inCt === IN_CT_FORM_URLENC) {
              body = parseQueryString(str);
              return true;
            }
            if (inCt === IN_CT_TEXT) {
              body = str;
              return true;
            }
            return false;
          } catch (err) {
            const msg =
              err instanceof BodyParseError || err instanceof Error
                ? err.message
                : 'Invalid request body';
            writeSyncSlot(i, reqId, 400, CT_JSON, formatIssuesJson([{ message: msg }]), '');
            return false;
          }
        };

        if (bodyOverflow) {
          const overflowBuf = native.takeOverflowBody(reqId);
          if (overflowBuf) {
            if (route.rawBody) {
              body = overflowBuf;
            } else if (
              inCt === IN_CT_BINARY ||
              inCt === IN_CT_MULTIPART ||
              inCt === IN_CT_TOML ||
              inCt === IN_CT_FORM_URLENC ||
              inCt === IN_CT_TEXT
            ) {
              if (!decodeNonJsonBody(overflowBuf)) continue;
            } else {
              const rawStr = overflowBuf.toString('utf8');
              if (bodyValidatedInRust || route.bodyValidator) {
                try {
                  body = JSON.parse(rawStr);
                } catch (err) {
                  writeSyncSlot(
                    i,
                    reqId,
                    400,
                    CT_JSON,
                    formatIssuesJson([
                      {
                        message:
                          err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON',
                      },
                    ]),
                    '',
                  );
                  continue;
                }
              } else {
                try {
                  body = JSON.parse(rawStr);
                } catch {
                  body = rawStr;
                }
              }
            }
          }
        } else if (bLen > 0) {
          if (route.rawBody) {
            // Preserve exact binary bytes for binary/multipart content types; fast UTF-8 string otherwise
            if (inCt === IN_CT_BINARY || inCt === IN_CT_MULTIPART) {
              body = Buffer.from(reqBytesBuf.subarray(bOff, bOff + bLen));
            } else {
              body = readReqUtf8(bOff, bOff + bLen);
            }
          } else if (route.expectsBinaryBody) {
            body = Buffer.from(reqBytesBuf.subarray(bOff, bOff + bLen));
          } else if (bodyValidatedInRust) {
            // Already validated (and stripped/coerced if needed) in Rust!
            body = JSON.parse(readReqUtf8(bOff, bOff + bLen));
          } else if (inCt === IN_CT_BINARY || inCt === IN_CT_MULTIPART) {
            // Binary-safe copy out of shared scratch buffer
            const rawCopy = Buffer.from(reqBytesBuf.subarray(bOff, bOff + bLen));
            if (!decodeNonJsonBody(rawCopy)) continue;
          } else if (inCt === IN_CT_TOML || inCt === IN_CT_FORM_URLENC || inCt === IN_CT_TEXT) {
            const rawStr = readReqUtf8(bOff, bOff + bLen);
            try {
              if (inCt === IN_CT_TOML) body = parseToml(rawStr);
              else if (inCt === IN_CT_FORM_URLENC) body = parseQueryString(rawStr);
              else body = rawStr;
            } catch (err) {
              const msg = err instanceof Error ? err.message : 'Invalid request body';
              writeSyncSlot(i, reqId, 400, CT_JSON, formatIssuesJson([{ message: msg }]), '');
              continue;
            }
          } else if (route.bodyValidator) {
            const rawStr = readReqUtf8(bOff, bOff + bLen);
            try {
              body = JSON.parse(rawStr);
            } catch (err) {
              writeSyncSlot(
                i,
                reqId,
                400,
                CT_JSON,
                formatIssuesJson([
                  {
                    message:
                      err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON',
                  },
                ]),
                '',
              );
              continue;
            }
          } else if ((route.flags & FLAG_NEEDS_BODY) !== 0) {
            const rawStr = readReqUtf8(bOff, bOff + bLen);
            if (inCt === IN_CT_JSON) {
              try {
                body = JSON.parse(rawStr);
              } catch (err) {
                writeSyncSlot(
                  i,
                  reqId,
                  400,
                  CT_JSON,
                  formatIssuesJson([
                    {
                      message:
                        err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON',
                    },
                  ]),
                  '',
                );
                continue;
              }
            } else {
              try {
                body = JSON.parse(rawStr);
              } catch {
                body = rawStr;
              }
            }
          }
        } else if (inCt === IN_CT_BINARY || route.expectsBinaryBody) {
          body = new Uint8Array(0);
        } else if (route.bodyValidator && !bodyValidatedInRust) {
          // Empty body when body schema is expected
          body = undefined;
        }

        // Run JS schema validators (supports sync & async Standard Schema v1)
        if (route.hasSchemas) {
          let asyncValidation: Promise<void> | null = null;
          let failedIssues: ReadonlyArray<StandardSchemaV1.Issue> | null = null;

          const runSyncOrQueueAsync = (
            validator: CompiledValidatorFn,
            rawValue: unknown,
            assign: (val: unknown) => void,
          ): void => {
            if (failedIssues) return;
            if (validator.isRpp && validator.fastParse) {
              const parsed = validator.fastParse(rawValue);
              if (parsed !== FAIL) {
                assign(parsed);
              } else {
                failedIssues = validator.collect!(rawValue);
              }
              return;
            }
            const res = validator.standardValidate(rawValue);
            if (isThenable(res)) {
              const prev = asyncValidation;
              asyncValidation = (prev ?? Promise.resolve()).then(async () => {
                if (failedIssues) return;
                const awaited = await res;
                if (awaited.issues) {
                  failedIssues = awaited.issues;
                } else {
                  assign(awaited.value);
                }
              });
            } else if (res.issues) {
              failedIssues = res.issues;
            } else {
              assign(res.value);
            }
          };

          if (route.paramsValidator) {
            runSyncOrQueueAsync(route.paramsValidator, params, (v) => {
              params = v;
            });
          }
          if (route.queryValidator) {
            runSyncOrQueueAsync(route.queryValidator, query, (v) => {
              query = v;
            });
          }
          if (route.headersValidator) {
            runSyncOrQueueAsync(route.headersValidator, headers, (v) => {
              headers = v;
            });
          }
          if (route.bodyValidator && !bodyValidatedInRust) {
            runSyncOrQueueAsync(route.bodyValidator, body, (v) => {
              body = v;
            });
          }

          if (failedIssues) {
            writeSyncSlot(i, reqId, 400, CT_JSON, formatIssuesJson(failedIssues), '');
            continue;
          }

          if (asyncValidation !== null) {
            resMeta[i * RES_META_STRIDE] = 0;
            const pendingValidation: Promise<void> = asyncValidation;
            pendingValidation.then(
              () => {
                if (failedIssues) {
                  native.respondAsync(reqId, 400, CT_JSON, formatIssuesJson(failedIssues), null);
                  return;
                }
                const ctx = new RppContext(
                  method,
                  path,
                  params,
                  query,
                  headers,
                  body,
                  route.defaultStatus,
                  jwtClaims,
                  clientIp,
                );
                attachAbortWatcher(ctx, reqId);
                if (hasBodyStream) {
                  ctx._bodyStreamFactory = () => createNativeBodyStream(reqId);
                }
                try {
                  const res = hasRouteMw
                    ? runWithMiddleware(routeMws, ctx, route.handler)
                    : route.handler(ctx);
                  if (isThenable(res)) {
                    res.then(
                      (resolved) =>
                        sendAsyncSerialized(reqId, resolved, ctx, route.stringify, route.defaultStatus),
                      (err) => handleRouteErrorAsync(reqId, err, ctx),
                    );
                  } else {
                    sendAsyncSerialized(reqId, res, ctx, route.stringify, route.defaultStatus);
                  }
                } catch (err) {
                  handleRouteErrorAsync(reqId, err, ctx);
                }
              },
              (err) => {
                const ctx = new RppContext(
                  method,
                  path,
                  params,
                  query,
                  headers,
                  body,
                  route.defaultStatus,
                  jwtClaims,
                  clientIp,
                );
                handleRouteErrorAsync(reqId, err, ctx);
              },
            );
            continue;
          }
        }

        // Execute route handler (reuse pooled RppContext on sync non-middleware, non-streaming hot path)
        let ctx: RppContext;
        if (!hasRouteMw && !hasBodyStream) {
          if (pooledCtx !== null) {
            ctx = pooledCtx._reset(
              method,
              path,
              params,
              query,
              headers,
              body,
              route.defaultStatus,
              jwtClaims,
              clientIp,
            );
          } else {
            ctx = new RppContext(
              method,
              path,
              params,
              query,
              headers,
              body,
              route.defaultStatus,
              jwtClaims,
              clientIp,
            );
            pooledCtx = ctx;
          }
        } else {
          ctx = new RppContext(
            method,
            path,
            params,
            query,
            headers,
            body,
            route.defaultStatus,
            jwtClaims,
            clientIp,
          );
        }
        attachAbortWatcher(ctx, reqId);
        if (hasBodyStream) {
          ctx._bodyStreamFactory = () => createNativeBodyStream(reqId);
        }
        try {
          const result = hasRouteMw
            ? runWithMiddleware(routeMws, ctx, route.handler)
            : route.handler(ctx);

          if (ctx._streamProducer !== null && !isThenable(result)) {
            if (ctx === pooledCtx) pooledCtx = null;
            resMeta[i * RES_META_STRIDE] = 0;
            const streamCtx = ctx;
            queueMicrotask(() => startNativeStream(reqId, streamCtx));
          } else if (typeof FormData !== 'undefined' && result instanceof FormData) {
            if (ctx === pooledCtx) pooledCtx = null;
            resMeta[i * RES_META_STRIDE] = 0;
            serializeMultipartFormData(result).then(
              ({ body: mpBody, contentType }) => {
                if (!ctx._hasCustomContentType) ctx.header('content-type', contentType);
                native.respondAsync(
                  reqId,
                  ctx._status,
                  CT_NONE,
                  mpBody,
                  ctx._extraHeaders || null,
                );
              },
              (err) => handleRouteErrorAsync(reqId, err, ctx),
            );
          } else if (isThenable(result)) {
            if (ctx === pooledCtx) pooledCtx = null;
            resMeta[i * RES_META_STRIDE] = 0;
            result.then(
              (resolved) => {
                if (typeof FormData !== 'undefined' && resolved instanceof FormData) {
                  serializeMultipartFormData(resolved).then(
                    ({ body: mpBody, contentType }) => {
                      if (!ctx._hasCustomContentType) ctx.header('content-type', contentType);
                      native.respondAsync(
                        reqId,
                        ctx._status,
                        CT_NONE,
                        mpBody,
                        ctx._extraHeaders || null,
                      );
                    },
                    (err) => handleRouteErrorAsync(reqId, err, ctx),
                  );
                } else {
                  sendAsyncSerialized(reqId, resolved, ctx, route.stringify, route.defaultStatus);
                }
              },
              (err) => handleRouteErrorAsync(reqId, err, ctx),
            );
          } else {
            cleanupAbortWatcher(reqId);
            writeSerializedSync(i, reqId, result, ctx, route.stringify, route.defaultStatus);
          }
        } catch (err) {
          cleanupAbortWatcher(reqId);
          if (ctx === pooledCtx) pooledCtx = null;
          handleRouteErrorSync(i, reqId, err, ctx);
        }
      }
    };

    const tlsOpts = listenOpts?.tls ?? this.serverOptions.tls;
    const http2Opt = listenOpts?.http2 ?? this.serverOptions.http2;
    const http3Opt = listenOpts?.http3 ?? this.serverOptions.http3 ?? false;
    const altSvcMaxAge = listenOpts?.altSvcMaxAge ?? this.serverOptions.altSvcMaxAge;

    let protocolConfigJson: string | null = null;
    if (tlsOpts || http2Opt !== undefined || http3Opt) {
      const toPemStr = (v: string | Uint8Array | undefined): string | undefined => {
        if (v === undefined) return undefined;
        return typeof v === 'string' ? v : Buffer.from(v).toString('utf8');
      };
      protocolConfigJson = JSON.stringify({
        tls: Boolean(tlsOpts),
        cert: toPemStr(tlsOpts?.cert),
        key: toPemStr(tlsOpts?.key),
        self_signed: tlsOpts?.selfSigned === true,
        hostnames: tlsOpts?.hostnames ? [...tlsOpts.hostnames] : [],
        http2: http2Opt,
        http3: http3Opt,
        alt_svc_max_age: altSvcMaxAge,
      });
    }

    const listenInfo = native.start(
      host,
      port,
      effectiveIoThreads,
      reqMetaBuf,
      resMetaBuf,
      reqBytesBuf,
      resBytesBuf,
      batchCallback,
      reusePort,
      protocolConfigJson,
    );

    native.setAbortCallback((reqId: number) => {
      const ctx = abortWatchers.get(reqId);
      if (ctx) {
        abortWatchers.delete(reqId);
        ctx._abort(new Error('Client disconnected'));
      }
    });

    this.nativeServer = native;
    this.listening = true;

    // Upstream Deno deno_napi workaround: under high concurrency with no other active JS handles,
    // Deno's event loop can miss a TSFN reactor wakeup until the next tick. A lightweight timer
    // keeps Deno polling cleanly and is cleared in close().
    if (typeof (globalThis as any).Deno !== 'undefined') {
      this.denoWakeTimer = setInterval(() => {}, 5);
    }

    if (workerInfo) {
      attachClusterWorkerLifecycle(listenInfo.host, listenInfo.port, () => this.close());
    } else if (targetWorkers > 1 && workerEntry !== undefined) {
      const timeoutMs = listenOpts?.startupTimeoutMs ?? 30_000;
      const ioThreads = effectiveIoThreads ?? resolvePerWorkerIoThreads(targetWorkers);
      const siblingPromises: Array<Promise<SpawnedWorker>> = [];
      for (let idx = 1; idx < targetWorkers; idx++) {
        siblingPromises.push(
          spawnClusterWorker(
            workerEntry,
            {
              __rppClusterWorker: true,
              workerIndex: idx,
              totalWorkers: targetWorkers,
              host: listenInfo.host,
              port: listenInfo.port,
              ioThreads,
            },
            timeoutMs,
          ),
        );
      }
      const settled = await Promise.allSettled(siblingPromises);
      const startedWorkers: Worker[] = [];
      let firstErr: unknown = null;
      for (const res of settled) {
        if (res.status === 'fulfilled') {
          startedWorkers.push(res.value.worker);
        } else if (firstErr === null) {
          firstErr = res.reason;
        }
      }
      if (firstErr !== null) {
        this.clusterWorkers = startedWorkers;
        await this.close();
        throw firstErr;
      }
      this.clusterWorkers = startedWorkers;
    }

    const protocols: HttpProtocol[] = ['http/1.1'];
    if (listenInfo.http2) protocols.push(listenInfo.tls ? 'h2' : 'h2c');
    if (listenInfo.http3) protocols.push('h3');

    const scheme = listenInfo.tls ? 'https' : 'http';
    const addr: ListenAddress = {
      host: listenInfo.host,
      port: listenInfo.port,
      url: `${scheme}://${listenInfo.host}:${listenInfo.port}`,
      workers: targetWorkers,
      reusePort,
      tls: listenInfo.tls,
      http2: listenInfo.http2,
      http3: listenInfo.http3,
      protocols,
      ...(listenInfo.certPem ? { certPem: listenInfo.certPem } : {}),
    };
    for (const hook of this.readyHooks) {
      await hook();
    }
    return addr;
  }

  /**
   * Gracefully shuts down the server:
   * 1. Stops accepting new TCP/UDP connections, sends HTTP/2 & HTTP/3 GOAWAY, and closes WebSockets with `1001`.
   * 2. Waits up to `timeoutMs` (default `5000`) for in-flight HTTP requests and streams to finish.
   * 3. Runs `onClose()` hooks and releases native resources.
   */
  async close(options: CloseOptions = {}): Promise<void> {
    const timeoutMs = options.timeoutMs ?? 5000;
    if (this.nativeServer && timeoutMs > 0) {
      this.nativeServer.beginShutdown();
      const deadline = Date.now() + timeoutMs;
      while (this.nativeServer.inFlightCount() > 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 10));
      }
    }
    for (const hook of this.closeHooks) {
      await hook();
    }
    if (this.clusterWorkers.length > 0) {
      const workers = this.clusterWorkers;
      this.clusterWorkers = [];
      await closeClusterWorkers(workers);
    }
    if (this.denoWakeTimer !== null) {
      clearInterval(this.denoWakeTimer);
      this.denoWakeTimer = null;
    }
    if (this.nativeServer) {
      this.nativeServer.close();
      this.nativeServer = null;
    }
    this.listening = false;
  }

  /**
   * Executes an in-memory HTTP request directly against this app without binding a TCP/UDP port.
   * Ideal for fast unit/integration tests (`const res = await app.request('/users/42')`).
   */
  async request(
    input: string | URL | Request,
    init?: RequestInit & { remoteAddress?: string },
  ): Promise<Response> {
    // Compile pending WASM middlewares once if needed
    if (this.pendingWasmMiddlewares.length > 0) {
      for (const entry of this.pendingWasmMiddlewares) {
        const mw = await createWasmMiddleware(entry.source, entry.handlerOrOptions);
        this.middlewareEntries.push({ prefix: entry.prefix, mw });
      }
      this.pendingWasmMiddlewares.length = 0;
    }

    const req =
      input instanceof Request
        ? input
        : new Request(
            typeof input === 'string' && input.startsWith('/')
              ? `http://localhost${input}`
              : input instanceof URL
                ? input.toString()
                : input,
            init,
          );

    const url = new URL(req.url);
    const method = (req.method.toUpperCase() || 'GET') as HttpMethod;
    const path = url.pathname;
    const queryStr = url.search.length > 1 ? url.search.slice(1) : '';
    const query: Record<string, string | undefined> = queryStr
      ? parseQueryString(queryStr)
      : {};
    const headers: Record<string, string | undefined> = {};
    req.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const rawIp = init?.remoteAddress ?? '127.0.0.1';
    const clientIp = resolveClientIp(rawIp, headers, this.serverOptions.trustProxy);

    // Run native Rust middleware equivalents (requestId, cors, helmet, rateLimit, jwt) for full parity!
    if (this.inMemoryNativeState === null) {
      this.inMemoryNativeState = createInMemoryNativeState();
    }
    const nativeMw = runInMemoryNativeMiddlewares(
      {
        cors: this.corsOptions,
        securityHeaders: this.securityHeaderPairs,
        requestIdHeader: this.requestIdHeader,
        rateLimit: this.rateLimitConfig,
        jwt: this.jwtAuthOptions,
      },
      this.inMemoryNativeState,
      method,
      path,
      headers,
      clientIp,
    );
    if (nativeMw.earlyResponse) {
      return nativeMw.earlyResponse;
    }
    const finalizeInMemory = nativeMw.applyResponseHeaders;
    const jwtClaims = nativeMw.jwtClaims;

    // Find best matching route (static > dynamic > wildcard, matching Rust radix priority)
    let matchedRoute: InternalRoute | null = null;
    let matchedParams: Record<string, string | undefined> = {};
    let bestPriority = -1;

    for (const r of this.routes) {
      if (r.method !== method) continue;
      const matcher = compileInMemoryMatcher(r.pattern);
      const m = matcher.regex.exec(path);
      if (m && matcher.priority > bestPriority) {
        bestPriority = matcher.priority;
        matchedRoute = r;
        const p: Record<string, string | undefined> = {};
        for (let idx = 0; idx < matcher.paramNames.length; idx++) {
          p[matcher.paramNames[idx]!] = m[idx + 1];
        }
        matchedParams = p;
        if (bestPriority === 100) break;
      }
    }

    // Try static mounts if no API route matched
    if (!matchedRoute && this.staticMounts.length > 0) {
      const staticRes = tryServeStaticInMemory(this.staticMounts, method, path, headers);
      if (staticRes) return finalizeInMemory(staticRes);
    }

    const buildWebResponse = (
      status: number,
      ct: number,
      body: string | Uint8Array,
      extraHeadersRaw: string,
    ): Response => {
      const resHeaders = new Headers();
      if (ct === CT_TEXT) resHeaders.set('content-type', 'text/plain; charset=utf-8');
      else if (ct === CT_JSON) resHeaders.set('content-type', 'application/json; charset=utf-8');
      else if (ct === CT_OCTET) resHeaders.set('content-type', 'application/octet-stream');
      if (extraHeadersRaw) {
        for (const line of extraHeadersRaw.split('\r\n')) {
          if (!line) continue;
          const col = line.indexOf(':');
          if (col > 0) {
            resHeaders.append(line.slice(0, col).trim(), line.slice(col + 1).trim());
          }
        }
      }
      if (status === 204 || status === 304 || method === 'HEAD') {
        return new Response(null, { status, headers: resHeaders });
      }
      const respBody: BodyInit =
        typeof body === 'string'
          ? body
          : new Uint8Array(body.buffer as ArrayBuffer, body.byteOffset, body.byteLength);
      return new Response(respBody, { status, headers: resHeaders });
    };

    const serializeToResponse = async (
      result: unknown,
      ctx: RppContext,
      stringify: ((v: any) => string) | null,
      defaultStatus: number,
    ): Promise<Response> => {
      if (ctx._streamProducer !== null) {
        const producer = ctx._streamProducer;
        const resHeaders = new Headers();
        const ct = ctx._hasCustomContentType ? CT_NONE : ctx._ct;
        if (ct === CT_TEXT) resHeaders.set('content-type', 'text/plain; charset=utf-8');
        else if (ct === CT_JSON) resHeaders.set('content-type', 'application/json; charset=utf-8');
        else if (ct === CT_OCTET) resHeaders.set('content-type', 'application/octet-stream');
        if (ctx._extraHeaders) {
          for (const line of ctx._extraHeaders.split('\r\n')) {
            if (!line) continue;
            const col = line.indexOf(':');
            if (col > 0) resHeaders.append(line.slice(0, col).trim(), line.slice(col + 1).trim());
          }
        }
        const encoder = new TextEncoder();
        const readable = new ReadableStream<Uint8Array>({
          start(controller) {
            let closed = false;
            const abortCbs: Array<() => void> = [];
            const close = () => {
              if (closed) return;
              closed = true;
              try {
                controller.close();
              } catch {}
              for (const cb of abortCbs) {
                try {
                  cb();
                } catch {}
              }
            };
            const writer: StreamWriter = {
              write(chunk: string | Uint8Array): boolean {
                if (closed) return false;
                try {
                  controller.enqueue(typeof chunk === 'string' ? encoder.encode(chunk) : chunk);
                  return true;
                } catch {
                  close();
                  return false;
                }
              },
              writeln(line: string): boolean {
                return this.write(`${line}\n`);
              },
              close,
              get closed() {
                return closed;
              },
              onAbort(cb: () => void) {
                if (closed) cb();
                else abortCbs.push(cb);
              },
            };
            Promise.resolve(producer(writer)).then(close, close);
          },
        });
        return new Response(readable, { status: ctx._status, headers: resHeaders });
      }
      if (typeof FormData !== 'undefined' && result instanceof FormData) {
        const { body: mpBody, contentType } = await serializeMultipartFormData(result);
        if (!ctx._hasCustomContentType) ctx.header('content-type', contentType);
        return buildWebResponse(ctx._status, CT_NONE, mpBody, ctx._extraHeaders);
      }
      if (typeof result === 'string') {
        return buildWebResponse(
          ctx._status,
          ctx._hasCustomContentType ? CT_NONE : CT_TEXT,
          result,
          ctx._extraHeaders,
        );
      }
      if (result instanceof Uint8Array) {
        return buildWebResponse(
          ctx._status,
          ctx._hasCustomContentType ? CT_NONE : CT_OCTET,
          result,
          ctx._extraHeaders,
        );
      }
      if (isTypedResponse(result)) {
        const hasCustomCt = result instanceof RppContext && result._hasCustomContentType;
        if (result._ct === CT_JSON && result._body === null) {
          const s = stringify ? stringify(result._jsonData) : JSON.stringify(result._jsonData);
          return buildWebResponse(
            result._status,
            hasCustomCt ? CT_NONE : CT_JSON,
            s ?? 'null',
            result._extraHeaders,
          );
        }
        return buildWebResponse(
          result._status,
          hasCustomCt ? CT_NONE : result._ct,
          result._body ?? '',
          result._extraHeaders,
        );
      }
      if (result === undefined && ctx._responded) {
        if (ctx._ct === CT_JSON && ctx._body === null) {
          const s = stringify ? stringify(ctx._jsonData) : JSON.stringify(ctx._jsonData);
          return buildWebResponse(
            ctx._status,
            ctx._hasCustomContentType ? CT_NONE : CT_JSON,
            s ?? 'null',
            ctx._extraHeaders,
          );
        }
        return buildWebResponse(
          ctx._status,
          ctx._hasCustomContentType ? CT_NONE : ctx._ct,
          ctx._body ?? '',
          ctx._extraHeaders,
        );
      }
      const s = stringify ? stringify(result) : JSON.stringify(result);
      return buildWebResponse(
        ctx._status ?? defaultStatus,
        ctx._hasCustomContentType ? CT_NONE : CT_JSON,
        s ?? 'null',
        ctx._extraHeaders,
      );
    };

    const runMwChain = async (
      mws: readonly Middleware<any>[],
      ctx: RppContext,
      finalFn: (c: RppContext) => unknown,
    ): Promise<unknown> => {
      let idx = -1;
      const dispatch = async (i: number): Promise<unknown> => {
        if (i <= idx) throw new Error('next() called multiple times');
        idx = i;
        if (i === mws.length) return finalFn(ctx);
        return mws[i]!(ctx, () => dispatch(i + 1) as any);
      };
      return dispatch(0);
    };

    const handleErr = async (err: unknown, ctx: RppContext): Promise<Response> => {
      if (err instanceof SchemaError) {
        return buildWebResponse(400, CT_JSON, formatIssuesJson(err.issues), '');
      }
      if (this.errorHandler) {
        const res = await this.errorHandler(err, ctx);
        return serializeToResponse(res, ctx, null, 500);
      }
      if (err instanceof HttpError) {
        const b =
          err.details !== undefined
            ? JSON.stringify({ error: err.message, details: err.details })
            : JSON.stringify({ error: err.message });
        return buildWebResponse(err.status, CT_JSON, b, ctx._extraHeaders);
      }
      return buildWebResponse(500, CT_JSON, '{"error":"Internal Server Error"}', '');
    };

    if (!matchedRoute) {
      const ctx = new RppContext(method, path, {}, query, headers, undefined, 404, jwtClaims, clientIp);
      const mws = this.middlewareEntries
        .filter((e) => matchesMiddlewareScope(e.prefix, path))
        .map((e) => e.mw);
      try {
        const nf = this.notFoundHandler
          ? (c: RppContext) => this.notFoundHandler!(c)
          : (c: RppContext) => c.json({ error: 'Not Found' }, 404);
        const res = mws.length > 0 ? await runMwChain(mws, ctx, nf) : await nf(ctx);
        return finalizeInMemory(await serializeToResponse(res, ctx, null, 404));
      } catch (err) {
        return finalizeInMemory(await handleErr(err, ctx));
      }
    }

    // Parse body if present (skip buffering for streaming body routes so c.bodyStream() reads req.body directly!)
    const isStreamBodyRoute = (matchedRoute.flags & FLAG_STREAM_BODY) !== 0;
    let body: any = undefined;
    if (!isStreamBodyRoute && method !== 'GET' && method !== 'HEAD') {
      const ab = await req.arrayBuffer();
      const rawBuf = Buffer.from(ab);
      const ctHeader = (headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();
      if (rawBuf.length > 0) {
        if (matchedRoute.rawBody) {
          body = ctHeader.startsWith('application/octet-stream') ? rawBuf : rawBuf.toString('utf8');
        } else if (ctHeader === 'application/toml' || ctHeader === 'text/toml') {
          body = parseToml(rawBuf.toString('utf8'));
        } else if (ctHeader === 'application/x-www-form-urlencoded') {
          body = parseQueryString(rawBuf.toString('utf8'));
        } else if (ctHeader === 'multipart/form-data') {
          body = parseMultipartFormData(rawBuf, headers['content-type'] ?? '');
        } else if (ctHeader === 'application/octet-stream' || matchedRoute.expectsBinaryBody) {
          body = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);
        } else if (ctHeader.startsWith('text/')) {
          body = rawBuf.toString('utf8');
        } else {
          const txt = rawBuf.toString('utf8');
          try {
            body = JSON.parse(txt);
          } catch (err) {
            if (matchedRoute.bodyValidator) {
              return finalizeInMemory(
                buildWebResponse(
                  400,
                  CT_JSON,
                  formatIssuesJson([
                    {
                      message:
                        err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON',
                    },
                  ]),
                  '',
                ),
              );
            }
            body = txt;
          }
        }
      } else if (matchedRoute.expectsBinaryBody) {
        body = new Uint8Array(0);
      }
    }

    // Validate schemas
    let paramsVal: any = matchedParams;
    let queryVal: any = query;
    let headersVal: any = headers;
    let bodyVal: any = body;
    const validateOne = async (
      v: CompiledValidatorFn | null,
      val: unknown,
    ): Promise<{ ok: true; value: unknown } | { ok: false; issues: ReadonlyArray<StandardSchemaV1.Issue> }> => {
      if (!v) return { ok: true, value: val };
      const r = await v.standardValidate(val);
      if (r.issues) return { ok: false, issues: r.issues };
      return { ok: true, value: r.value };
    };
    if (matchedRoute.hasSchemas) {
      for (const [v, raw, assign] of [
        [matchedRoute.paramsValidator, paramsVal, (x: any) => (paramsVal = x)],
        [matchedRoute.queryValidator, queryVal, (x: any) => (queryVal = x)],
        [matchedRoute.headersValidator, headersVal, (x: any) => (headersVal = x)],
        [matchedRoute.bodyValidator, bodyVal, (x: any) => (bodyVal = x)],
      ] as const) {
        const res = await validateOne(v, raw);
        if (!res.ok) {
          return finalizeInMemory(buildWebResponse(400, CT_JSON, formatIssuesJson(res.issues), ''));
        }
        assign(res.value);
      }
    }

    const ctx = new RppContext(
      method,
      path,
      paramsVal,
      queryVal,
      headersVal,
      bodyVal,
      matchedRoute.defaultStatus,
      jwtClaims,
      clientIp,
    );
    if (isStreamBodyRoute) {
      ctx._bodyStreamFactory = () =>
        req.body ??
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.close();
          },
        });
    }
    const reqSignal = init?.signal ?? req.signal;
    if (reqSignal) {
      if (reqSignal.aborted) {
        ctx._abort(reqSignal.reason);
      } else {
        reqSignal.addEventListener('abort', () => ctx._abort(reqSignal.reason), { once: true });
      }
    }
    const mws: Middleware<any>[] = [];
    for (const entry of this.middlewareEntries) {
      if (matchesMiddlewareScope(entry.prefix, matchedRoute.pattern)) {
        mws.push(entry.mw);
      }
    }
    for (const rmw of matchedRoute.routeMiddlewares) {
      mws.push(rmw);
    }

    try {
      const res =
        mws.length > 0
          ? await runMwChain(mws, ctx, matchedRoute.handler)
          : await matchedRoute.handler(ctx);
      return finalizeInMemory(
        await serializeToResponse(res, ctx, matchedRoute.stringify, matchedRoute.defaultStatus),
      );
    } catch (err) {
      return finalizeInMemory(await handleErr(err, ctx));
    }
  }
}

export interface RppFactory {
  <TVariables extends Record<string, any> = Record<string, any>>(
    options?: ServerOptions,
  ): Rpp<{}, TVariables, ''>;
  readonly cluster: typeof serveCluster;
}

export function createServer<TVariables extends Record<string, any> = Record<string, any>>(
  options?: ServerOptions,
): Rpp<{}, TVariables, ''> {
  return new Rpp<{}, TVariables, ''>(options);
}

export const rpp: RppFactory = Object.assign(createServer, {
  cluster: serveCluster,
});

/**
 * Performs a native Rust HTTP/3 (QUIC over UDP) request from Node.js, Bun, or Deno.
 */
export async function fetchHttp3(
  url: string,
  options: Http3RequestOptions = {},
): Promise<Http3Response> {
  const binding = loadNativeBinding();
  const headersJson = options.headers
    ? JSON.stringify(Object.entries(options.headers))
    : null;
  const bodyBuf =
    options.body === undefined
      ? null
      : typeof options.body === 'string'
        ? Buffer.from(options.body, 'utf8')
        : Buffer.from(options.body);
  const caPem =
    options.ca === undefined
      ? null
      : typeof options.ca === 'string'
        ? options.ca
        : Buffer.from(options.ca).toString('utf8');

  const raw = await binding.h3Request(
    url,
    options.method ?? 'GET',
    headersJson,
    bodyBuf,
    caPem,
    options.timeoutMs ?? null,
  );
  const headers: Record<string, string> = {};
  for (const pair of raw.headers) {
    const k = pair[0]?.toLowerCase();
    const v = pair[1] ?? '';
    if (k) {
      headers[k] = k in headers ? `${headers[k]}, ${v}` : v;
    }
  }
  const body = new Uint8Array(raw.body.buffer, raw.body.byteOffset, raw.body.byteLength);
  return {
    status: raw.status,
    ok: raw.status >= 200 && raw.status < 300,
    headers,
    body,
    text: () => Buffer.from(body).toString('utf8'),
    json: <T = unknown>() => JSON.parse(Buffer.from(body).toString('utf8')) as T,
  };
}
