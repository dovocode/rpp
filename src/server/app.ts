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
import {
  CT_JSON,
  CT_NONE,
  CT_OCTET,
  CT_TEXT,
  FLAG_NEEDS_BODY,
  FLAG_NEEDS_HEADERS,
  FLAG_NEEDS_PARAMS,
  FLAG_NEEDS_PATH,
  FLAG_NEEDS_QUERY,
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
  REQ_FLAG_BODY_VALIDATED,
  REQ_META_STRIDE,
  RES_META_STRIDE,
  type NativeServerInstance,
} from './native.js';
import { parsePackedHeaders, parseQueryString } from './query.js';
import {
  HttpError,
  METHOD_NAMES,
  RESPONSE_BRAND,
  type CompressionOptions,
  type Context,
  type CorsMiddlewareOptions,
  type ErrorHandler,
  type ExtractPathParams,
  type Http3RequestOptions,
  type Http3Response,
  type HttpMethod,
  type HttpProtocol,
  type InferSchemaInputOr,
  type InferSchemaOr,
  type JwtMiddlewareOptions,
  type ListenAddress,
  type ListenOptions,
  type Middleware,
  type NotFoundHandler,
  type RateLimitOptions,
  type RouteDefRecord,
  type RouteHandler,
  type RouteKey,
  type RouteSchemas,
  type SecurityHeadersOptions,
  type ServerOptions,
  type TypedResponse,
  type UnwrapResponse,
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
  handler: RouteHandler<any, any, any, any, any>;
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
): number {
  let flags = 0;
  if (paramCount > 0 || schemas?.params) flags |= FLAG_NEEDS_PARAMS;
  if (schemas?.query) flags |= FLAG_NEEDS_QUERY;
  if (schemas?.headers) flags |= FLAG_NEEDS_HEADERS;
  if (schemas?.body) flags |= FLAG_NEEDS_BODY;

  if (handler.length === 0) {
    return flags;
  }

  const src = handler.toString();
  if (src.includes('query')) flags |= FLAG_NEEDS_QUERY;
  if (src.includes('headers') || src.includes('reqHeader') || src.includes('cookie')) {
    flags |= FLAG_NEEDS_HEADERS;
  }
  if (src.includes('body')) flags |= FLAG_NEEDS_BODY;
  if (src.includes('path')) flags |= FLAG_NEEDS_PATH;

  // Conservative fallback if handler forwards context to an external function
  const paramMatch = src.match(/^(?:async\s+)?(?:\(\s*([A-Za-z_$][\w$]*)|([A-Za-z_$][\w$]*)\s*=>)/);
  const ctxName = paramMatch?.[1] ?? paramMatch?.[2];
  if (ctxName) {
    const passThroughRe = new RegExp(`[,(]\\s*${ctxName}\\s*[,)]`);
    if (passThroughRe.test(src)) {
      flags |= FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS | FLAG_NEEDS_PATH;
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

export class Rpp<TRoutes extends Record<string, RouteDefRecord> = {}> {
  readonly _routesType!: TRoutes;

  private readonly options: ServerOptions;
  private readonly routes: InternalRoute[] = [];
  private readonly middlewares: Middleware[] = [];
  private readonly pendingWasmMiddlewares: Array<{
    source: WasmSource;
    handlerOrOptions?: WasmHandlerFn<any> | WasmMiddlewareOptions<any>;
  }> = [];
  private corsConfigJson: string | null = null;
  private securityHeadersJson: string | null = null;
  private rateLimitConfig: RateLimitOptions | null = null;
  private compressionConfig: CompressionOptions | null = null;
  private requestIdHeader: string | null = null;
  private jwtAuthConfigJson: string | null = null;
  private errorHandler: ErrorHandler | null = null;
  private notFoundHandler: NotFoundHandler | null = null;
  private nativeServer: NativeServerInstance | null = null;
  private clusterWorkers: Worker[] = [];
  private denoWakeTimer: ReturnType<typeof setInterval> | null = null;
  private listening = false;
  private prefix = '';

  constructor(options: ServerOptions = {}) {
    this.options = options;
  }

  use(middleware: Middleware): this {
    this.middlewares.push(middleware);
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
    this.pendingWasmMiddlewares.push({ source, handlerOrOptions });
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
    this.securityHeadersJson = JSON.stringify(pairs);
    return this;
  }

  /** Alias for `securityHeaders()`. */
  helmet(options?: SecurityHeadersOptions): this {
    return this.securityHeaders(options);
  }

  /** Enables native Rust sharded rate limiter (`429 Too Many Requests` handled in Rust). */
  rateLimit(options: RateLimitOptions): this {
    this.rateLimitConfig = options;
    return this;
  }

  /** Enables native Rust gzip/deflate response compression on Tokio worker threads. */
  compress(options: CompressionOptions = {}): this {
    this.compressionConfig = options;
    return this;
  }

  /** Enables native Rust request ID propagation/generation header. */
  requestId(headerName = 'x-request-id'): this {
    this.requestIdHeader = headerName;
    return this;
  }

  /**
   * Enables native Rust JWT authentication middleware (HS256/HS384/HS512).
   * Invalid/missing tokens are rejected with `401` directly in Rust; verified claims are exposed on `c.jwt`.
   */
  jwt(options: JwtMiddlewareOptions): this {
    this.jwtAuthConfigJson = JSON.stringify({
      secret: options.secret,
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

  onError(handler: ErrorHandler): this {
    this.errorHandler = handler;
    return this;
  }

  notFound(handler: NotFoundHandler): this {
    this.notFoundHandler = handler;
    return this;
  }

  route<Prefix extends string, SubRoutes extends Record<string, RouteDefRecord>>(
    prefix: Prefix,
    subApp: Rpp<SubRoutes>,
  ): Rpp<
    TRoutes & {
      [K in keyof SubRoutes as K extends `${infer M} ${infer P}`
        ? `${M} ${Prefix}${P extends '/' ? '' : P}`
        : never]: SubRoutes[K];
    }
  > {
    const cleanPrefix = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
    for (const r of subApp.routes) {
      const joinedPath =
        r.pattern === '/' ? (cleanPrefix || '/') : `${cleanPrefix}${r.pattern}`;
      this.registerInternal(
        r.method,
        joinedPath,
        {
          params: undefined,
          query: undefined,
          headers: undefined,
          body: undefined,
          response: undefined,
        },
        r.handler,
        r,
      );
    }
    return this as any;
  }

  // Overloads for GET
  get<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<Path>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'GET', Path>,
        {
          params: ExtractPathParams<Path>;
          query: Record<string, string | undefined>;
          body: never;
          response: UnwrapResponse<TReturn>;
        }
      >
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
    schemas: RouteSchemas<TParams, TQuery, THeaders, undefined, TResponse>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<Path>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          undefined,
          StandardSchemaV1.InferOutput<TResponse>
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<Path>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            undefined,
            unknown
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'GET', Path>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<Path>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: never;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >
  >;
  get(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('GET', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for POST
  post<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<Path>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'POST', Path>,
        {
          params: ExtractPathParams<Path>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >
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
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<Path>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<Path>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'POST', Path>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<Path>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >
  >;
  post(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('POST', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for PUT
  put<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<Path>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PUT', Path>,
        {
          params: ExtractPathParams<Path>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >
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
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<Path>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<Path>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PUT', Path>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<Path>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >
  >;
  put(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('PUT', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for PATCH
  patch<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<Path>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PATCH', Path>,
        {
          params: ExtractPathParams<Path>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >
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
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<Path>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<Path>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'PATCH', Path>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<Path>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >
  >;
  patch(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('PATCH', path, schemasOrHandler, maybeHandler);
  }

  // Overloads for DELETE
  delete<Path extends string, TReturn = unknown>(
    path: Path,
    handler: (
      c: Context<
        ExtractPathParams<Path>,
        Record<string, string | undefined>,
        Record<string, string | undefined>,
        unknown,
        unknown
      >,
    ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'DELETE', Path>,
        {
          params: ExtractPathParams<Path>;
          query: Record<string, string | undefined>;
          body: unknown;
          response: UnwrapResponse<TReturn>;
        }
      >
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
    schemas: RouteSchemas<TParams, TQuery, THeaders, TBody, TResponse>,
    handler: TResponse extends StandardSchemaV1
      ? RouteHandler<
          InferSchemaOr<TParams, ExtractPathParams<Path>>,
          InferSchemaOr<TQuery, Record<string, string | undefined>>,
          InferSchemaOr<THeaders, Record<string, string | undefined>>,
          InferSchemaOr<TBody, unknown>,
          StandardSchemaV1.InferOutput<TResponse>
        >
      : (
          c: Context<
            InferSchemaOr<TParams, ExtractPathParams<Path>>,
            InferSchemaOr<TQuery, Record<string, string | undefined>>,
            InferSchemaOr<THeaders, Record<string, string | undefined>>,
            InferSchemaOr<TBody, unknown>,
            unknown
          >,
        ) => TReturn,
  ): Rpp<
    TRoutes &
      Record<
        RouteKey<'DELETE', Path>,
        {
          params: InferSchemaInputOr<TParams, ExtractPathParams<Path>>;
          query: InferSchemaInputOr<TQuery, Record<string, string | undefined>>;
          body: InferSchemaInputOr<TBody, unknown>;
          response: InferSchemaOr<TResponse, UnwrapResponse<TReturn>>;
        }
      >
  >;
  delete(path: string, schemasOrHandler: any, maybeHandler?: any): any {
    return this.addMethodRoute('DELETE', path, schemasOrHandler, maybeHandler);
  }

  head(path: string, schemasOrHandler: any, maybeHandler?: any): this {
    return this.addMethodRoute('HEAD', path, schemasOrHandler, maybeHandler);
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
    const fullPattern = this.prefix ? `${this.prefix}${pattern}` : pattern;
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
      });
      return;
    }

    const paramsValidator = compileValidator(schemas?.params);
    const queryValidator = compileValidator(schemas?.query);
    const headersValidator = compileValidator(schemas?.headers);
    const bodyValidator = compileValidator(schemas?.body);

    let bodySchemaJson: string | null = null;
    const allowNative =
      (schemas?.nativeValidation ?? this.options.nativeValidation ?? true) === true;
    if (allowNative && schemas?.body && isRppSchema(schemas.body)) {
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
        : detectHandlerFlags(method, paramNames.length, schemas, handler);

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
        : (listenOpts?.reusePort ?? this.options.reusePort ?? false);
    const effectiveIoThreads = workerInfo
      ? workerInfo.ioThreads
      : targetWorkers > 1
        ? resolvePerWorkerIoThreads(targetWorkers, this.options.workerThreads)
        : (this.options.workerThreads ?? null);

    // Compile & attach any pending WASM middlewares once before binding
    if (this.pendingWasmMiddlewares.length > 0) {
      for (const entry of this.pendingWasmMiddlewares) {
        const mw = await createWasmMiddleware(entry.source, entry.handlerOrOptions);
        this.middlewares.push(mw);
      }
      this.pendingWasmMiddlewares.length = 0;
    }

    const binding = loadNativeBinding();
    const native = new binding.NativeServer(
      this.options.maxBodyBytes ?? null,
      this.options.keepAliveTimeoutMs ?? null,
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
      );
    }
    if (this.requestIdHeader !== null) {
      native.enableRequestId(this.requestIdHeader);
    }
    if (this.jwtAuthConfigJson !== null) {
      native.enableJwtAuth(this.jwtAuthConfigJson);
    }

    const hasGlobalMw = this.middlewares.length > 0;
    native.setHasGlobalMiddleware(hasGlobalMw);
    native.setHasCustomNotFound(this.notFoundHandler !== null);

    for (const route of this.routes) {
      const effectiveFlags = hasGlobalMw
        ? route.flags | FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS | FLAG_NEEDS_PATH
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
    const middlewares = this.middlewares;
    const hasMiddleware = middlewares.length > 0;
    const errorHandler = this.errorHandler;
    const notFoundHandler = this.notFoundHandler;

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

    const sendAsyncSerialized = (
      reqId: number,
      result: unknown,
      ctx: RppContext | null,
      stringify: ((v: any) => string) | null,
      defaultStatus = 200,
    ): void => {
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
      ctx: RppContext,
      finalFn: (c: RppContext) => unknown,
    ): unknown => {
      let idx = -1;
      const dispatch = (i: number): unknown => {
        if (i <= idx) throw new Error('next() called multiple times');
        idx = i;
        if (i === middlewares.length) {
          return finalFn(ctx);
        }
        const mw = middlewares[i]!;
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
          try {
            const nfFn = notFoundHandler
              ? (c: RppContext) => notFoundHandler(c)
              : (c: RppContext) => c.json({ error: 'Not Found' }, 404);
            const result = hasMiddleware ? runWithMiddleware(ctx, nfFn) : nfFn(ctx);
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

        // Ultra-fast path: zero-arg route with no schemas and no middleware (e.g., () => 'pong')
        if (!hasMiddleware && !route.hasSchemas && route.zeroArgHandler) {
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

        // Extract body (supports JSON, TOML, URL-encoded form, multipart/form-data, binary, text)
        let body: any = undefined;
        const bodyValidatedInRust = (rflags & REQ_FLAG_BODY_VALIDATED) !== 0;
        const bodyOverflow = (rflags & REQ_FLAG_BODY_OVERFLOW) !== 0;
        const inCt = (rflags >>> 8) & 0xf;
        const bOff = reqMeta[base + 11]!;
        const bLen = reqMeta[base + 12]!;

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
                );
                try {
                  const res = hasMiddleware
                    ? runWithMiddleware(ctx, route.handler)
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
                );
                handleRouteErrorAsync(reqId, err, ctx);
              },
            );
            continue;
          }
        }

        // Execute route handler (reuse pooled RppContext on sync non-middleware hot path)
        let ctx: RppContext;
        if (!hasMiddleware) {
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
          );
        }
        try {
          const result = hasMiddleware
            ? runWithMiddleware(ctx, route.handler)
            : route.handler(ctx);

          if (typeof FormData !== 'undefined' && result instanceof FormData) {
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
            writeSerializedSync(i, reqId, result, ctx, route.stringify, route.defaultStatus);
          }
        } catch (err) {
          if (ctx === pooledCtx) pooledCtx = null;
          handleRouteErrorSync(i, reqId, err, ctx);
        }
      }
    };

    const tlsOpts = listenOpts?.tls ?? this.options.tls;
    const http2Opt = listenOpts?.http2 ?? this.options.http2;
    const http3Opt = listenOpts?.http3 ?? this.options.http3 ?? false;
    const altSvcMaxAge = listenOpts?.altSvcMaxAge ?? this.options.altSvcMaxAge;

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
    return addr;
  }

  async close(): Promise<void> {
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
}

export interface RppFactory {
  (options?: ServerOptions): Rpp;
  readonly cluster: typeof serveCluster;
}

export function createServer(options?: ServerOptions): Rpp {
  return new Rpp(options);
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

  const raw = await binding.h3Request(url, options.method ?? 'GET', headersJson, bodyBuf, caPem);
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
