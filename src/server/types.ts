import type { StandardSchemaV1 } from '@standard-schema/spec';
import type {
  AsymmetricJwtAlgorithm,
  JwtAlgorithm,
  JwtKeyInput,
  SymmetricJwtAlgorithm,
} from '../jwt/index.js';
import type { Prettify } from '../schema/types.js';
import type { CookieOptions } from './cookies.js';

export interface CorsMiddlewareOptions {
  /** Allowed origins: `'*'`, `true` (reflect request origin), single string, or array of origins. Defaults to `'*'`. */
  readonly origin?: '*' | true | string | readonly string[];
  readonly methods?: string | readonly string[];
  readonly allowedHeaders?: string | readonly string[];
  readonly exposedHeaders?: string | readonly string[];
  readonly credentials?: boolean;
  readonly maxAge?: number;
}

export interface SecurityHeadersOptions {
  readonly contentTypeOptions?: string | false;
  readonly frameOptions?: string | false;
  readonly xssProtection?: string | false;
  readonly referrerPolicy?: string | false;
  readonly hsts?: string | false;
  readonly crossOriginOpenerPolicy?: string | false;
  readonly contentSecurityPolicy?: string | false;
  readonly extra?: Record<string, string>;
}

export interface RateLimitStoreResult {
  /** Current request count within the active window (1-based after incrementing). */
  readonly count: number;
  /** Window reset timestamp in Unix milliseconds (`Date.now() + ttlMs`). */
  readonly resetAt: number;
}

export interface RateLimitStore {
  increment(
    key: string,
    windowMs: number,
  ): RateLimitStoreResult | Promise<RateLimitStoreResult>;
  reset?(key: string): void | Promise<void>;
}

export interface RedisLikeClient {
  eval?(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
  incr?(key: string): Promise<number>;
  pexpire?(key: string, ms: number): Promise<unknown>;
  pttl?(key: string): Promise<number>;
  del?(key: string): Promise<unknown>;
}

export interface RateLimitOptions {
  /** Max requests allowed per key within `windowMs`. */
  readonly max: number;
  /** Time window in milliseconds. */
  readonly windowMs: number;
  /** Optional request header used as rate-limit key (e.g. `'x-api-key'`). Defaults to client IP. */
  readonly keyHeader?: string;
  /** Include `x-ratelimit-*` headers in responses. Defaults to true. */
  readonly headers?: boolean;
  /**
   * Optional external distributed store (e.g. `createRedisRateLimitStore(redis)`).
   * When omitted, uses the built-in zero-JS-wakeup 64-shard Rust rate limiter.
   */
  readonly store?: RateLimitStore;
  /** Custom rate-limit key extractor (runs in JS middleware mode). */
  readonly keyGenerator?: (
    c: Context<any, any, any, any, any, any>,
  ) => string | Promise<string>;
  /** Custom error message returned on `429`. Defaults to `'Too Many Requests'`. */
  readonly message?: string;
}

export type CompressionEncoding = 'br' | 'zstd' | 'gzip' | 'deflate';

export interface CompressionOptions {
  /** Minimum response size in bytes before compressing. Defaults to 1024. */
  readonly threshold?: number;
  /** Compression level 1 (fastest) to 9 (smallest). Defaults to 4. */
  readonly level?: number;
  /** Allowed encodings in preference order. Defaults to `['br', 'zstd', 'gzip', 'deflate']`. */
  readonly encodings?: readonly CompressionEncoding[];
}

export interface StaticOptions {
  /** Index file name for directory requests (e.g. `'index.html'`), or `false` to disable. Defaults to `'index.html'`. */
  readonly index?: string | false;
  /** `Cache-Control` `max-age` in seconds. Defaults to `0`. */
  readonly maxAge?: number;
  /** Append `, immutable` to `Cache-Control`. Defaults to `false`. */
  readonly immutable?: boolean;
  /** How to handle dotfiles (`.env`, `.git`). Defaults to `'ignore'` (404). */
  readonly dotfiles?: 'ignore' | 'allow' | 'deny';
  /** Serve pre-compressed `.br`, `.zst`, or `.gz` sibling files when accepted by client. Defaults to `true`. */
  readonly precompressed?: boolean;
  /** Fallback file relative to `rootDir` (e.g. `'index.html'`) for SPA client-side routing. */
  readonly spaFallback?: string;
}

export interface StreamWriter {
  /** Write a UTF-8 string or binary chunk immediately to the client. Returns false if client disconnected. */
  write(chunk: string | Uint8Array): boolean;
  /** Write a line with trailing `\n`. */
  writeln(line: string): boolean;
  /** Close the response stream cleanly. */
  close(): void;
  /** True once the stream has been closed or the client disconnected. */
  readonly closed: boolean;
  /** Register a callback invoked if the stream closes or client disconnects. */
  onAbort(cb: () => void): void;
}

export interface SseEvent {
  readonly data: string | Record<string, unknown> | unknown[];
  readonly event?: string;
  readonly id?: string;
  readonly retry?: number;
}

export interface SseWriter {
  /** Send an SSE event (objects/arrays are JSON-serialized automatically). */
  send(event: SseEvent | string): boolean;
  /** Send an SSE comment/keep-alive line (`: <text>\n\n`). */
  comment(text: string): boolean;
  /** Close the SSE stream. */
  close(): void;
  readonly closed: boolean;
  onAbort(cb: () => void): void;
}

export interface WebSocketConnection<
  TParams = Record<string, string>,
  TData = Record<string, unknown>,
> {
  readonly id: number;
  readonly path: string;
  readonly params: TParams;
  readonly query: Record<string, string | undefined>;
  readonly headers: Record<string, string | undefined>;
  readonly ip: string;
  /** Negotiated `Sec-WebSocket-Protocol` subprotocol, if any. */
  readonly protocol?: string;
  /** Verified JWT claims when `app.jwt(...)` authenticated the upgrade request. */
  readonly jwt?: Record<string, unknown>;
  /** Per-connection user data bag (persists from `open` through `message` and `close`). */
  data: TData;
  /** Send a text or binary WebSocket frame. Returns false if connection is closed or backpressure buffer is full. */
  send(data: string | Uint8Array | ArrayBuffer): boolean;
  /** Close the WebSocket connection with an optional RFC 6455 close code & reason. */
  close(code?: number, reason?: string): void;
  /** Subscribe this socket to a native Rust pub/sub topic. */
  subscribe(topic: string): void;
  /** Unsubscribe this socket from a native Rust pub/sub topic. */
  unsubscribe(topic: string): void;
  /** Broadcast a message to all subscribers of `topic` directly in Rust (excludes self by default). */
  publish(topic: string, data: string | Uint8Array | ArrayBuffer, includeSelf?: boolean): number;
}

export interface WebSocketHandlers<
  TParams = Record<string, string>,
  TData = Record<string, unknown>,
> {
  /** Maximum accepted inbound message / frame size in bytes. Defaults to 16 MB. */
  readonly maxPayloadBytes?: number;
  /** Maximum queued outbound messages per connection before `send()` returns `false` (backpressure). Defaults to 256. */
  readonly maxBackpressure?: number;
  /** Allowed `Sec-WebSocket-Protocol` subprotocols (first client-offered match is selected). */
  readonly protocols?: readonly string[];
  /** Reject WebSocket upgrades with HTTP `401` before `101` unless authenticated by `app.jwt(...)` (supports `Authorization`, cookie, or `?token=`). */
  readonly requireJwt?: boolean;
  open?(ws: WebSocketConnection<TParams, TData>): void | Promise<void>;
  message?(
    ws: WebSocketConnection<TParams, TData>,
    data: string | Uint8Array,
    isBinary: boolean,
  ): void | Promise<void>;
  close?(ws: WebSocketConnection<TParams, TData>, code: number, reason: string): void | Promise<void>;
  error?(ws: WebSocketConnection<TParams, TData>, error: unknown): void;
}

export interface OpenApiServer {
  readonly url: string;
  readonly description?: string;
}

export interface OpenApiResponseSpec {
  readonly description?: string;
  readonly schema?: StandardSchemaV1;
  readonly contentType?: string;
  readonly headers?: Record<string, Record<string, unknown>>;
}

export interface OpenApiOptions {
  readonly title?: string;
  readonly version?: string;
  readonly description?: string;
  readonly servers?: readonly OpenApiServer[];
  readonly securitySchemes?: Record<string, Record<string, unknown>>;
  /** Top-level default OpenAPI security requirements applied across operations unless overridden. */
  readonly security?: ReadonlyArray<Record<string, readonly string[]>>;
}

export interface DocsOptions extends OpenApiOptions {
  /** Path where the OpenAPI 3.1 JSON spec is served. Defaults to `'/openapi.json'`. */
  readonly specPath?: string;
}

export interface JwtMiddlewareBaseOptions {
  readonly iss?: string;
  readonly aud?: string;
  readonly clockTolerance?: number;
  /** Also read JWT from this cookie name when Authorization Bearer header is absent. */
  readonly cookie?: string;
  /** Paths (or `prefix*` patterns) excluded from JWT authentication. */
  readonly exclude?: readonly string[];
  /** When true, missing tokens do not return 401 (`c.jwt` is `undefined`). */
  readonly optional?: boolean;
}

export type JwtMiddlewareOptions =
  | (JwtMiddlewareBaseOptions & {
      readonly secret: string;
      readonly alg?: SymmetricJwtAlgorithm;
      readonly publicKey?: never;
    })
  | (JwtMiddlewareBaseOptions & {
      readonly alg: AsymmetricJwtAlgorithm;
      /** PEM SPKI/PKCS#1 public key string/Buffer or JWK object/JSON string. */
      readonly publicKey: JwtKeyInput;
      readonly secret?: never;
    });

export interface CloseOptions {
  /** Maximum milliseconds to wait for in-flight requests to drain before hard teardown. Defaults to 5000. */
  readonly timeoutMs?: number;
}

export type LifecycleHook = () => void | Promise<void>;

export interface LogEntry {
  readonly method: HttpMethod;
  readonly path: string;
  readonly status: number;
  readonly durationMs: number;
  readonly ip: string;
  readonly requestId?: string;
  readonly error?: unknown;
}

export interface LoggerOptions {
  /** Output format (`'pretty'` or `'json'`). Defaults to `'pretty'`. */
  readonly format?: 'pretty' | 'json';
  /** Custom line sink (defaults to `console.log`). */
  readonly sink?: (line: string) => void;
  /** Structured log callback (overrides `sink` when provided). */
  readonly onLog?: (entry: LogEntry) => void;
  /** Optional predicate to skip logging specific paths/requests (e.g. health checks). */
  readonly skip?: (c: Context<any, any, any, any, any, any>) => boolean;
}

export interface EtagOptions {
  /** Emit weak ETags (`W/"..."`). Defaults to `true`. */
  readonly weak?: boolean;
}

export interface CsrfOptions {
  /** Allowed origin(s) for state-changing requests. Defaults to same-origin matching the `Host` header. */
  readonly origin?: string | readonly string[] | RegExp | ((origin: string, c: Context<any, any, any, any, any, any>) => boolean);
  /** Reject state-changing requests that omit both `Origin` and `Sec-Fetch-Site`. Defaults to `false`. */
  readonly requireOrigin?: boolean;
}

export type BasicAuthOptions =
  | {
      readonly username: string;
      readonly password: string;
      readonly realm?: string;
      readonly varKey?: string;
    }
  | {
      readonly users: Record<string, string>;
      readonly realm?: string;
      readonly varKey?: string;
    }
  | {
      readonly verify: (
        username: string,
        password: string,
        c: Context<any, any, any, any, any, any>,
      ) => boolean | Promise<boolean>;
      readonly realm?: string;
      readonly varKey?: string;
    };

export interface TimeoutOptions {
  /** HTTP status returned on timeout. Defaults to `504`. */
  readonly status?: number;
  /** JSON error message returned on timeout. Defaults to `'Gateway Timeout'`. */
  readonly message?: string;
}

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'DELETE' | 'PATCH' | 'HEAD' | 'OPTIONS';

export const METHOD_NAMES: readonly HttpMethod[] = [
  'GET',
  'POST',
  'PUT',
  'DELETE',
  'PATCH',
  'HEAD',
  'OPTIONS',
] as const;

type IdentChar =
  | 'a' | 'b' | 'c' | 'd' | 'e' | 'f' | 'g' | 'h' | 'i' | 'j' | 'k' | 'l' | 'm'
  | 'n' | 'o' | 'p' | 'q' | 'r' | 's' | 't' | 'u' | 'v' | 'w' | 'x' | 'y' | 'z'
  | 'A' | 'B' | 'C' | 'D' | 'E' | 'F' | 'G' | 'H' | 'I' | 'J' | 'K' | 'L' | 'M'
  | 'N' | 'O' | 'P' | 'Q' | 'R' | 'S' | 'T' | 'U' | 'V' | 'W' | 'X' | 'Y' | 'Z'
  | '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7' | '8' | '9'
  | '_';

type TakeIdent<S extends string, Acc extends string = ''> = S extends `${infer C}${infer Rest}`
  ? C extends IdentChar
    ? TakeIdent<Rest, `${Acc}${C}`>
    : [Acc, S]
  : [Acc, ''];

type IsOptionalParamRest<Rest extends string> = Rest extends `?${string}`
  ? true
  : Rest extends `{${string}}?${infer After}`
    ? After extends `${string}}${string}`
      ? false
      : true
    : false;

type AnonWildKey<Idx extends readonly unknown[]> = Idx['length'] extends 0
  ? '*'
  : `*${Idx['length']}`;

type SplitPathSegments<Path extends string> = Path extends `/${infer Rest}`
  ? SplitPathSegments<Rest>
  : Path extends `${infer Seg}/${infer Rest}`
    ? Seg extends ''
      ? SplitPathSegments<Rest>
      : [Seg, ...SplitPathSegments<Rest>]
    : Path extends ''
      ? []
      : [Path];

type ParseWildcardInner<
  Inner extends string,
  AnonIdx extends readonly unknown[],
> = Inner extends `${infer Base}?`
  ? Base extends ''
    ? [never, AnonWildKey<AnonIdx>, [...AnonIdx, unknown]]
    : [never, Base, AnonIdx]
  : Inner extends ''
    ? [AnonWildKey<AnonIdx>, never, [...AnonIdx, unknown]]
    : [Inner, never, AnonIdx];

type ParseSingleSegment<
  Seg extends string,
  AnonIdx extends readonly unknown[],
> = Seg extends `{*${infer Inner}}`
  ? ParseWildcardInner<Inner, AnonIdx>
  : Seg extends `*${infer Inner}`
    ? ParseWildcardInner<Inner, AnonIdx>
    : Seg extends `${string}:${infer AfterColon}`
      ? TakeIdent<AfterColon> extends [infer Name extends string, infer Rest extends string]
        ? Name extends ''
          ? [never, never, AnonIdx]
          : IsOptionalParamRest<Rest> extends true
            ? [never, Name, AnonIdx]
            : [Name, never, AnonIdx]
        : [never, never, AnonIdx]
      : Seg extends `{${infer Inner}}`
        ? Inner extends ''
          ? [never, never, AnonIdx]
          : Inner extends `${infer Name}?`
            ? [never, Name, AnonIdx]
            : [Inner, never, AnonIdx]
        : [never, never, AnonIdx];

type ExtractFromSegments<
  Segs extends readonly string[],
  Req extends string = never,
  Opt extends string = never,
  AnonIdx extends readonly unknown[] = [],
> = Segs extends readonly [infer Head extends string, ...infer Tail extends readonly string[]]
  ? ParseSingleSegment<Head, AnonIdx> extends [
      infer R extends string,
      infer O extends string,
      infer NextIdx extends readonly unknown[],
    ]
    ? ExtractFromSegments<Tail, Req | R, Opt | O, NextIdx>
    : ExtractFromSegments<Tail, Req, Opt, AnonIdx>
  : [Req | Opt] extends [never]
    ? Record<string, never>
    : Prettify<{ [K in Req]: string } & { [K in Opt]?: string | undefined }>;

export type ExtractPathParams<Path extends string> = string extends Path
  ? Record<string, string | undefined>
  : ExtractFromSegments<SplitPathSegments<Path>>;

export type JoinPath<Prefix extends string, Path extends string> = Prefix extends ''
  ? Path
  : Path extends '/'
    ? Prefix extends `${infer Clean}/`
      ? Clean extends ''
        ? '/'
        : Clean
      : Prefix
    : Prefix extends `${infer Clean}/`
      ? Path extends `/${infer Rest}`
        ? `${Clean}/${Rest}`
        : `${Clean}/${Path}`
      : Path extends `/${infer Rest}`
        ? `${Prefix}/${Rest}`
        : `${Prefix}/${Path}`;

export interface RouteSchemas<
  TParams extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TQuery extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  THeaders extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TBody extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TResponse extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TVariables extends Record<string, any> = Record<string, any>,
> {
  readonly params?: TParams;
  readonly query?: TQuery;
  readonly headers?: THeaders;
  readonly body?: TBody;
  readonly response?: TResponse;
  /** Per-route middlewares executed before this route's handler (no overhead on other routes). */
  readonly use?: readonly Middleware<TVariables>[];
  /** Default HTTP status code returned by this route (defaults to 200). */
  readonly status?: number;
  /** Disable Rust native body pre-validation for this route (defaults to true when supported). */
  readonly nativeValidation?: boolean;
  /** Keep raw body string/Buffer instead of auto-parsing JSON (used by adapters). */
  readonly rawBody?: boolean;
  /**
   * Stream the request body incrementally via `c.bodyStream()` instead of buffering up to `maxBodyBytes`.
   * Automatically enabled when a route handler references `bodyStream`.
   */
  readonly streamBody?: boolean;
  /** Override Rust request-extraction flags bitmask (used by adapters). */
  readonly flags?: number;
  /** OpenAPI 3.1 operation summary. */
  readonly summary?: string;
  /** OpenAPI 3.1 operation description. */
  readonly description?: string;
  /** OpenAPI 3.1 operation tags. */
  readonly tags?: readonly string[];
  /** OpenAPI 3.1 operationId. */
  readonly operationId?: string;
  /** Mark this operation as deprecated in OpenAPI 3.1 output. */
  readonly deprecated?: boolean;
  /** OpenAPI 3.1 multi-status response schemas (e.g. `{ 200: UserSchema, 404: ErrorSchema }`). */
  readonly responses?: Record<number | string, StandardSchemaV1 | OpenApiResponseSpec>;
  /** OpenAPI 3.1 per-operation security requirements (e.g. `[{ bearerAuth: [] }]` or `[]` for public). */
  readonly security?: ReadonlyArray<Record<string, readonly string[]>>;
}

export class HttpError extends Error {
  readonly status: number;
  readonly details?: unknown;

  constructor(status: number, message: string, details?: unknown) {
    super(message);
    this.name = 'HttpError';
    this.status = status;
    this.details = details;
  }
}

export function httpError(status: number, message: string, details?: unknown): HttpError {
  return new HttpError(status, message, details);
}

export type UnwrapResponse<T> = Awaited<T> extends infer U
  ? U extends TypedResponse<infer Data>
    ? Data
    : U
  : never;

export type InferSchemaOr<S, Fallback> = S extends StandardSchemaV1
  ? StandardSchemaV1.InferOutput<S>
  : Fallback;

export type InferSchemaInputOr<S, Fallback> = S extends StandardSchemaV1
  ? StandardSchemaV1.InferInput<S>
  : Fallback;

export const RESPONSE_BRAND: unique symbol = Symbol('rpp.response');

export interface TypedResponse<T = unknown> {
  readonly [RESPONSE_BRAND]: true;
  readonly _type?: T;
  _status: number;
  _ct: number;
  _body: string | Uint8Array | null;
  _jsonData: unknown;
  _extraHeaders: string;
}

export type ResponseInitLike =
  | number
  | {
      readonly status?: number;
      readonly headers?: Record<string, string | readonly string[]>;
    };

export interface Context<
  TParams = Record<string, string>,
  TQuery = Record<string, string | undefined>,
  THeaders = Record<string, string | undefined>,
  TBody = unknown,
  TResponse = unknown,
  TVariables extends Record<string, any> = Record<string, any>,
> {
  readonly params: TParams;
  readonly query: TQuery;
  readonly headers: THeaders;
  readonly body: TBody;
  readonly method: HttpMethod;
  readonly path: string;
  /** Resolved client IP address (respects `trustProxy` server option). */
  readonly ip: string;
  /** Parsed request cookies (lazily parsed from the `Cookie` header). */
  readonly cookies: Record<string, string | undefined>;
  /** Verified JWT claims populated by `app.jwt(...)` native Rust middleware. */
  readonly jwt: Record<string, unknown> | undefined;
  /**
   * Lazily initialized `AbortSignal` that aborts when the client disconnects or `app.timeout()` triggers.
   * Zero overhead on routes that never access `c.signal`.
   */
  readonly signal: AbortSignal;
  /** Read-only view of typed per-request variables populated via `c.set(key, value)`. */
  readonly var: Readonly<TVariables>;

  /** Store a typed per-request variable (accessible downstream via `c.get` / `c.var`). */
  set<K extends keyof TVariables>(key: K, value: TVariables[K]): void;
  /** Read a typed per-request variable set by upstream middleware. */
  get<K extends keyof TVariables>(key: K): TVariables[K];

  /** Case-insensitive lookup for an incoming request header. */
  reqHeader(name: string): string | undefined;
  /**
   * Returns a Web `ReadableStream<Uint8Array>` for streaming large request uploads chunk-by-chunk
   * across HTTP/1.1, HTTP/2, HTTP/3, and `app.request()` without buffering the entire payload in RAM.
   */
  bodyStream(): ReadableStream<Uint8Array>;
  /** Get a request cookie value; pass `secret` to verify an HMAC-SHA256 signed cookie. */
  cookie(name: string, secret?: string): string | undefined;
  /** Append a `Set-Cookie` response header (supports `secret` for HMAC signing). */
  setCookie(name: string, value: string, options?: CookieOptions): this;
  /** Expire a cookie immediately. */
  clearCookie(name: string, options?: Omit<CookieOptions, 'maxAge' | 'expires' | 'secret'>): this;
  /** Set or append a response header (accepts single value or array, e.g. Set-Cookie). */
  header(name: string, value: string | readonly string[]): this;
  /** Set multiple response headers at once. */
  setHeaders(headers: Record<string, string | readonly string[]>): this;
  status(code: number): this;

  json<T extends TResponse = TResponse>(data: T, statusOrInit?: ResponseInitLike): TypedResponse<T>;
  toml<T extends Record<string, unknown> = Record<string, unknown>>(
    data: T,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<T>;
  form<T extends FormData | Record<string, unknown> = Record<string, unknown>>(
    data: T,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<T> | Promise<TypedResponse<T>>;
  text(data: string, statusOrInit?: ResponseInitLike): TypedResponse<string>;
  html(data: string, statusOrInit?: ResponseInitLike): TypedResponse<string>;
  bytes(
    data: Uint8Array | ArrayBuffer,
    statusOrInit?: ResponseInitLike,
    contentType?: string,
  ): TypedResponse<Uint8Array>;
  binary(
    data: Uint8Array | ArrayBuffer,
    contentType?: string,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<Uint8Array>;
  empty(statusOrInit?: ResponseInitLike): TypedResponse<void>;
  redirect(location: string, status?: 301 | 302 | 307 | 308): TypedResponse<void>;
  /** Stream response chunks natively across HTTP/1.1 (chunked), HTTP/2, and HTTP/3 without buffering. */
  stream(
    producer: (writer: StreamWriter) => void | Promise<void>,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<void>;
  /** Stream Server-Sent Events (`text/event-stream`) natively across HTTP/1.1, HTTP/2, and HTTP/3. */
  sse(
    producer: (writer: SseWriter) => void | Promise<void>,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<void>;
}

export type HandlerReturn<TResponse> = unknown extends TResponse
  ? TypedResponse<any> | string | Uint8Array | FormData | Record<string, unknown> | unknown[] | null | void
  : TypedResponse<TResponse> | TResponse;

export type RouteHandler<
  TParams,
  TQuery,
  THeaders,
  TBody,
  TResponse,
  TVariables extends Record<string, any> = Record<string, any>,
> = (
  c: Context<TParams, TQuery, THeaders, TBody, TResponse, TVariables>,
) => HandlerReturn<TResponse> | Promise<HandlerReturn<TResponse>>;

export type Middleware<TVariables extends Record<string, any> = Record<string, any>> = (
  c: Context<any, any, any, any, any, TVariables>,
  next: () => void | TypedResponse<any> | Promise<void | TypedResponse<any>>,
) => void | TypedResponse<any> | Promise<void | TypedResponse<any>>;

export type ErrorHandler<TVariables extends Record<string, any> = Record<string, any>> = (
  err: unknown,
  c: Context<any, any, any, any, any, TVariables>,
) => TypedResponse<any> | string | Promise<TypedResponse<any> | string>;

export type NotFoundHandler<TVariables extends Record<string, any> = Record<string, any>> = (
  c: Context<
    Record<string, never>,
    Record<string, string | undefined>,
    Record<string, string | undefined>,
    unknown,
    unknown,
    TVariables
  >,
) => TypedResponse<any> | string | Promise<TypedResponse<any> | string>;

export interface TlsOptions {
  /** PEM certificate chain string, Buffer/Uint8Array, or path to a `.pem` file. */
  readonly cert?: string | Uint8Array;
  /** PEM private key string, Buffer/Uint8Array, or path to a `.pem` file. */
  readonly key?: string | Uint8Array;
  /** Generate an ephemeral self-signed certificate (`localhost`, `127.0.0.1`, `::1`) for local dev/testing. */
  readonly selfSigned?: boolean;
  /** Extra SAN hostnames included when `selfSigned: true`. */
  readonly hostnames?: readonly string[];
}

export type HttpProtocol = 'http/1.1' | 'h2' | 'h2c' | 'h3';

export interface ServerOptions {
  /** Max allowed buffered HTTP request body size in bytes. Defaults to 10 MB. */
  maxBodyBytes?: number;
  /** Keep-alive idle timeout in milliseconds. Defaults to 60000. */
  keepAliveTimeoutMs?: number;
  /** Max total milliseconds allowed to receive HTTP/1.1 request headers (Slowloris protection). Defaults to 15000. */
  headerTimeoutMs?: number;
  /** Max total milliseconds allowed to receive an HTTP/1.1 request body (Slowloris protection). Defaults to 30000. */
  bodyTimeoutMs?: number;
  /** Number of Rust Tokio I/O worker threads. Defaults to `min(cpuCount, 8)`. */
  workerThreads?: number;
  /** Enable SO_REUSEPORT on Unix so multiple threads/processes can share a port. Defaults to false. */
  reusePort?: boolean;
  /** Enable native Rust JSON body pre-validation for rpp schemas. Defaults to true. */
  nativeValidation?: boolean;
  /** TLS configuration for HTTPS (enables HTTP/2 ALPN by default; required for HTTP/3). */
  tls?: TlsOptions;
  /**
   * Enable HTTP/2.
   * - With `tls`: defaults to `true` (negotiated via TLS ALPN `h2` alongside `http/1.1`).
   * - Without `tls`: defaults to `false`; set `true` to enable cleartext HTTP/2 (`h2c` prior knowledge) on the same TCP port as HTTP/1.1.
   */
  http2?: boolean;
  /** Enable native Rust HTTP/3 (QUIC over UDP on the same port + `Alt-Svc` advertisement). Requires `tls`. */
  http3?: boolean;
  /** `Alt-Svc` header `ma=` lifetime in seconds when HTTP/3 is enabled. Defaults to 86400. */
  altSvcMaxAge?: number;
  /**
   * Trust reverse-proxy forwarding headers (`X-Forwarded-For`, `X-Real-IP`) when resolving `c.ip`.
   * - `false` (default): always use the direct socket peer IP.
   * - `true`: trust the left-most client IP in `X-Forwarded-For` (or `X-Real-IP`).
   * - `number`: trust `N` proxy hops from the right of `X-Forwarded-For`.
   * - `readonly string[]`: trust `X-Forwarded-For` only when the direct peer IP is in this allowlist.
   */
  trustProxy?: boolean | number | readonly string[];
}

export interface ListenOptions {
  port?: number;
  host?: string;
  /** Enable SO_REUSEPORT on Unix (automatically enabled when `workers > 1` or `'auto'`). */
  reusePort?: boolean;
  /**
   * Number of JS worker threads sharing the same port via OS `SO_REUSEPORT` (kernel TCP load balancing on Linux).
   * Defaults to `1` (single JS thread with multi-threaded Rust I/O). Pass `'auto'` for `min(cpus, 8)` or an integer `>= 1`.
   */
  workers?: number | 'auto';
  /** Entry module URL or path for spawned JS workers. Defaults to `process.argv[1]`. */
  workerEntry?: string | URL;
  /** Startup timeout per JS worker thread in milliseconds. Defaults to 30000. */
  startupTimeoutMs?: number;
  /** Override TLS configuration at listen time. */
  tls?: TlsOptions;
  /** Override HTTP/2 setting at listen time. */
  http2?: boolean;
  /** Override HTTP/3 (QUIC) setting at listen time (requires `tls`). */
  http3?: boolean;
  /** Override `Alt-Svc` `ma=` seconds when HTTP/3 is enabled. */
  altSvcMaxAge?: number;
}

export interface ListenAddress {
  host: string;
  port: number;
  url: string;
  /** Number of JS worker threads serving this address (1 in default mode). */
  workers: number;
  /** Whether `SO_REUSEPORT` was enabled on the listening socket. */
  reusePort: boolean;
  /** Whether TLS (HTTPS) is enabled. */
  tls: boolean;
  /** Whether HTTP/2 (`h2` over TLS or `h2c` cleartext) is enabled. */
  http2: boolean;
  /** Whether HTTP/3 (QUIC over UDP) is enabled on this port. */
  http3: boolean;
  /** Active protocols negotiated on this listener. */
  protocols: readonly HttpProtocol[];
  /** Generated PEM certificate when `tls: { selfSigned: true }` is used. */
  certPem?: string;
}

export interface Http3RequestOptions {
  readonly method?: HttpMethod | string;
  readonly headers?: Record<string, string>;
  readonly body?: string | Uint8Array;
  /** PEM CA certificate to trust (e.g. `server.certPem` for self-signed dev servers). */
  readonly ca?: string | Uint8Array;
  /** Optional request timeout in milliseconds (cancels the QUIC stream with `H3_REQUEST_CANCELLED`). */
  readonly timeoutMs?: number;
}

export interface Http3Response {
  readonly status: number;
  readonly ok: boolean;
  readonly headers: Record<string, string>;
  readonly body: Uint8Array;
  text(): string;
  json<T = unknown>(): T;
}

export interface ClusterOptions {
  readonly port?: number;
  readonly host?: string;
  /** Number of JS worker threads (`'auto'` uses `min(cpuCount, 8)`). Defaults to `'auto'`. */
  readonly workers?: number | 'auto';
  /** Rust Tokio I/O threads per JS worker. Defaults to `max(1, floor(cpus / workers))`. */
  readonly workerThreads?: number;
  /** Startup timeout per JS worker in milliseconds. Defaults to 30000. */
  readonly startupTimeoutMs?: number;
  /** Arbitrary structured-cloneable data exposed to workers via `getClusterWorkerInfo()?.data`. */
  readonly data?: unknown;
}

export interface ClusterWorkerInfo {
  readonly workerIndex: number;
  readonly totalWorkers: number;
  readonly threadId: number;
  readonly host: string;
  readonly port: number;
  readonly ioThreads: number;
  readonly data?: unknown;
}

export interface ClusterHandle {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  readonly workers: number;
  readonly threadIds: readonly number[];
  close(): Promise<void>;
}

export interface RouteDefRecord {
  params: unknown;
  query: unknown;
  body: unknown;
  response: unknown;
}

export type RouteKey<M extends HttpMethod, P extends string> = `${M} ${P}`;
