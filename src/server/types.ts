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

type ExtractParamNames<Path extends string> =
  Path extends `${string}:${infer Param}/${infer Rest}`
    ? Param | ExtractParamNames<`/${Rest}`>
    : Path extends `${string}:${infer Param}`
      ? Param
      : Path extends `${string}*${infer Wild}`
        ? Wild extends ''
          ? 'wildcard'
          : Wild
        : never;

export type ExtractPathParams<Path extends string> = [ExtractParamNames<Path>] extends [never]
  ? Record<string, never>
  : Prettify<{ [K in ExtractParamNames<Path>]: string }>;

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

export interface ServerOptions {
  /** Max allowed HTTP request body size in bytes. Defaults to 10 MB. */
  maxBodyBytes?: number;
  /** Keep-alive idle timeout in milliseconds. Defaults to 60000. */
  keepAliveTimeoutMs?: number;
  /** Number of Rust Tokio I/O worker threads. Defaults to min(cpuCount, 4). */
  workerThreads?: number;
  /** Enable native Rust JSON body pre-validation for rpp schemas. Defaults to true. */
  nativeValidation?: boolean;
}

export interface ListenOptions {
  port?: number;
  host?: string;
}

export interface ListenAddress {
  host: string;
  port: number;
  url: string;
}

export interface RouteDefRecord {
  params: unknown;
  query: unknown;
  body: unknown;
  response: unknown;
}

export type RouteKey<M extends HttpMethod, P extends string> = `${M} ${P}`;
