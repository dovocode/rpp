import type { StandardSchemaV1 } from '@standard-schema/spec';
import type { JwtAlgorithm } from '../jwt/index.js';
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

export interface RateLimitOptions {
  /** Max requests allowed per key within `windowMs`. */
  readonly max: number;
  /** Time window in milliseconds. */
  readonly windowMs: number;
  /** Optional request header used as rate-limit key (e.g. `'x-api-key'`). Defaults to client IP. */
  readonly keyHeader?: string;
  /** Include `x-ratelimit-*` headers in responses. Defaults to true. */
  readonly headers?: boolean;
}

export interface CompressionOptions {
  /** Minimum response size in bytes before compressing. Defaults to 1024. */
  readonly threshold?: number;
  /** Compression level 1 (fastest) to 9 (smallest). Defaults to 4. */
  readonly level?: number;
}

export interface JwtMiddlewareOptions {
  readonly secret: string;
  readonly alg?: JwtAlgorithm;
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

export interface RouteSchemas<
  TParams extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TQuery extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  THeaders extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TBody extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
  TResponse extends StandardSchemaV1 | undefined = StandardSchemaV1 | undefined,
> {
  readonly params?: TParams;
  readonly query?: TQuery;
  readonly headers?: THeaders;
  readonly body?: TBody;
  readonly response?: TResponse;
  /** Default HTTP status code returned by this route (defaults to 200). */
  readonly status?: number;
  /** Disable Rust native body pre-validation for this route (defaults to true when supported). */
  readonly nativeValidation?: boolean;
  /** Keep raw body string/Buffer instead of auto-parsing JSON (used by adapters). */
  readonly rawBody?: boolean;
  /** Override Rust request-extraction flags bitmask (used by adapters). */
  readonly flags?: number;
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
> {
  readonly params: TParams;
  readonly query: TQuery;
  readonly headers: THeaders;
  readonly body: TBody;
  readonly method: HttpMethod;
  readonly path: string;
  /** Parsed request cookies (lazily parsed from the `Cookie` header). */
  readonly cookies: Record<string, string | undefined>;
  /** Verified JWT claims populated by `app.jwt(...)` native Rust middleware. */
  readonly jwt: Record<string, unknown> | undefined;

  /** Case-insensitive lookup for an incoming request header. */
  reqHeader(name: string): string | undefined;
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
> = (
  c: Context<TParams, TQuery, THeaders, TBody, TResponse>,
) => HandlerReturn<TResponse> | Promise<HandlerReturn<TResponse>>;

export type Middleware = (
  c: Context<any, any, any, any, any>,
  next: () => void | TypedResponse<any> | Promise<void | TypedResponse<any>>,
) => void | TypedResponse<any> | Promise<void | TypedResponse<any>>;

export type ErrorHandler = (
  err: unknown,
  c: Context<any, any, any, any, any>,
) => TypedResponse<any> | string | Promise<TypedResponse<any> | string>;

export type NotFoundHandler = (
  c: Context<Record<string, never>, Record<string, string | undefined>, Record<string, string | undefined>, unknown, unknown>,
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
  /** Max allowed HTTP request body size in bytes. Defaults to 10 MB. */
  maxBodyBytes?: number;
  /** Keep-alive idle timeout in milliseconds. Defaults to 60000. */
  keepAliveTimeoutMs?: number;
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
