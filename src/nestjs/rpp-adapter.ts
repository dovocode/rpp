import { EventEmitter } from 'node:events';
import type { AddressInfo } from 'node:net';
import {
  BadRequestException,
  RequestMethod,
  StreamableFile,
  VersioningType,
  VERSION_NEUTRAL,
  type NestApplicationOptions,
  type VersioningOptions,
} from '@nestjs/common';
import type {
  RequestHandler,
  RouteInfo,
  SecurityRequestHook,
  VersionValue,
} from '@nestjs/common/internal';
import { AbstractHttpAdapter } from '@nestjs/core';
import { Rpp } from '../server/app.js';
import type { RppContext } from '../server/context.js';
import {
  BodyParseError,
  classifyContentTypeString,
  parseMultipartFormData,
  parseToml,
  serializeMultipartFormData,
} from '../server/body.js';
import {
  CT_NONE,
  FLAG_NEEDS_BODY,
  FLAG_NEEDS_HEADERS,
  FLAG_NEEDS_IP,
  FLAG_NEEDS_PARAMS,
  FLAG_NEEDS_PATH,
  FLAG_NEEDS_QUERY,
  IN_CT_BINARY,
  IN_CT_FORM_URLENC,
  IN_CT_JSON,
  IN_CT_MULTIPART,
  IN_CT_TOML,
} from '../server/native.js';
import { parseQueryString } from '../server/query.js';
import { parseCookies } from '../server/cookies.js';
import type {
  CompressionOptions,
  CorsMiddlewareOptions,
  HttpMethod,
  JwtMiddlewareOptions,
  RateLimitOptions,
  SecurityHeadersOptions,
  ServerOptions,
  StaticOptions,
  TypedResponse,
} from '../server/types.js';
import type {
  WasmHandlerFn,
  WasmMiddlewareExports,
  WasmMiddlewareOptions,
  WasmSource,
} from '../server/wasm.js';

export interface RppNestRequest {
  method: string;
  url: string;
  originalUrl: string;
  path: string;
  params: Record<string, string>;
  query: Record<string, string | undefined>;
  headers: Record<string, string | undefined>;
  body: any;
  rawBody?: Buffer;
  readonly cookies: Record<string, string | undefined>;
  jwt?: Record<string, unknown>;
  readonly hostname: string;
  readonly ip: string;
  [key: string]: any;
}

class FastNestRequest implements RppNestRequest {
  method: string;
  url: string;
  originalUrl: string;
  path: string;
  params: Record<string, string>;
  query: Record<string, string | undefined>;
  headers: Record<string, string | undefined>;
  body: any;
  rawBody?: Buffer;
  jwt?: Record<string, unknown>;
  private readonly _ip: string;
  private _cookies?: Record<string, string | undefined>;
  [key: string]: any;

  constructor(
    method: string,
    path: string,
    params: Record<string, string>,
    query: Record<string, string | undefined>,
    headers: Record<string, string | undefined>,
    body: any,
    rawBody?: Buffer,
    jwt?: Record<string, unknown>,
    ip = '',
  ) {
    this.method = method;
    this.url = path;
    this.originalUrl = path;
    this.path = path;
    this.params = params;
    this.query = query;
    this.headers = headers;
    this.body = body;
    this._ip = ip;
    if (rawBody !== undefined) {
      this.rawBody = rawBody;
    }
    if (jwt !== undefined) {
      this.jwt = jwt;
    }
  }

  get cookies(): Record<string, string | undefined> {
    if (this._cookies === undefined) {
      this._cookies = parseCookies(this.headers['cookie']);
    }
    return this._cookies;
  }

  get hostname(): string {
    const hostHeader = this.headers['host'];
    if (!hostHeader) return 'localhost';
    const colonIdx = hostHeader.indexOf(':');
    return colonIdx === -1 ? hostHeader : hostHeader.slice(0, colonIdx);
  }

  get ip(): string {
    return this._ip || '127.0.0.1';
  }
}

export class RppNestResponse {
  statusCode = 200;
  headersSent = false;
  readonly _ctx: RppContext;
  private _headers: Map<string, string | string[]> | null = null;
  private _hasCustomContentType = false;
  _done = false;
  _result: TypedResponse<any> | null = null;

  constructor(ctx: RppContext) {
    this._ctx = ctx;
  }

  setHeader(name: string, value: string | string[]): this {
    const lower = name.toLowerCase();
    if (lower === 'content-type') this._hasCustomContentType = true;
    if (this._headers === null) this._headers = new Map();
    this._headers.set(lower, value);
    return this;
  }

  getHeader(name: string): string | string[] | undefined {
    return this._headers?.get(name.toLowerCase());
  }

  appendHeader(name: string, value: string): this {
    const lower = name.toLowerCase();
    if (lower === 'content-type') this._hasCustomContentType = true;
    if (this._headers === null) this._headers = new Map();
    const prev = this._headers.get(lower);
    if (prev === undefined) {
      this._headers.set(lower, value);
    } else if (Array.isArray(prev)) {
      prev.push(value);
    } else {
      this._headers.set(lower, [prev, value]);
    }
    return this;
  }

  removeHeader(name: string): this {
    const lower = name.toLowerCase();
    if (lower === 'content-type') this._hasCustomContentType = false;
    this._headers?.delete(lower);
    return this;
  }

  status(code: number): this {
    this.statusCode = code;
    return this;
  }

  _flushHeadersToCtx(): void {
    if (this._headers === null) return;
    for (const [name, val] of this._headers) {
      if (Array.isArray(val)) {
        for (let i = 0; i < val.length; i++) {
          this._ctx.header(name, val[i]!);
        }
      } else {
        this._ctx.header(name, val);
      }
    }
  }

  _applyCustomContentType(): void {
    if (this._hasCustomContentType) {
      this._ctx._ct = CT_NONE;
    }
  }

  _finalize(): TypedResponse<any> {
    if (this._result !== null) return this._result;
    this._flushHeadersToCtx();
    return this._ctx.empty(this.statusCode);
  }
}

export class RppHttpServer extends EventEmitter {
  listening = false;
  private _address: AddressInfo | null = null;
  private readonly closeFn: () => Promise<void>;

  constructor(closeFn: () => Promise<void>) {
    super();
    this.closeFn = closeFn;
  }

  address(): AddressInfo | null {
    return this._address;
  }

  _setAddress(host: string, port: number): void {
    this._address = {
      address: host,
      family: host.includes(':') ? 'IPv6' : 'IPv4',
      port,
    };
    this.listening = true;
  }

  _clearAddress(): void {
    this._address = null;
    this.listening = false;
  }

  close(callback?: (err?: Error) => void): this {
    this.closeFn()
      .then(() => {
        this._clearAddress();
        callback?.();
      })
      .catch((err) => {
        callback?.(err instanceof Error ? err : new Error(String(err)));
      });
    return this;
  }
}

interface MiddlewareEntry {
  path: string | null;
  method: HttpMethod | null;
  handler: Function;
  isErrorMiddleware: boolean;
}

interface CorsConfig {
  origin?: boolean | string | RegExp | Array<string | RegExp>;
  methods?: string | string[];
  allowedHeaders?: string | string[];
  exposedHeaders?: string | string[];
  credentials?: boolean;
  maxAge?: number;
}

const REQUEST_METHOD_MAP: Partial<Record<RequestMethod, HttpMethod>> = {
  [RequestMethod.GET]: 'GET',
  [RequestMethod.POST]: 'POST',
  [RequestMethod.PUT]: 'PUT',
  [RequestMethod.DELETE]: 'DELETE',
  [RequestMethod.PATCH]: 'PATCH',
  [RequestMethod.HEAD]: 'HEAD',
  [RequestMethod.OPTIONS]: 'OPTIONS',
};

const BASE_READ_FLAGS =
  FLAG_NEEDS_PARAMS | FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS | FLAG_NEEDS_PATH | FLAG_NEEDS_IP;
const BASE_BODY_FLAGS = BASE_READ_FLAGS | FLAG_NEEDS_BODY;

function isThenable(val: unknown): val is Promise<unknown> {
  return (
    val !== null &&
    (typeof val === 'object' || typeof val === 'function') &&
    typeof (val as Promise<unknown>).then === 'function'
  );
}

function matchesPrefix(reqPath: string, prefix: string | null): boolean {
  if (prefix === null || prefix === '/' || prefix === '*' || prefix === '/*') {
    return true;
  }
  const clean = prefix.endsWith('/') ? prefix.slice(0, -1) : prefix;
  if (reqPath === clean) return true;
  if (reqPath.startsWith(clean) && reqPath.charCodeAt(clean.length) === 47 /* '/' */) {
    return true;
  }
  // Wildcard suffix e.g. /api/*
  if (clean.endsWith('/*')) {
    const base = clean.slice(0, -2);
    return reqPath === base || reqPath.startsWith(`${base}/`);
  }
  return false;
}

async function readStreamToBuffer(stream: NodeJS.ReadableStream): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

export class RppAdapter extends AbstractHttpAdapter<
  RppHttpServer,
  RppNestRequest,
  RppNestResponse
> {
  private readonly rppInstance: Rpp;
  private readonly middlewares: MiddlewareEntry[] = [];
  private nestErrorHandler: Function | null = null;
  private nestNotFoundHandler: Function | null = null;
  private securityHook: SecurityRequestHook<RppNestRequest> | null = null;
  private parseBodyEnabled = true;
  private rawBodyEnabled = false;
  private corsConfig: CorsConfig | null = null;
  private isClosing = false;
  private return503OnClosing = false;

  constructor(optionsOrInstance?: ServerOptions | Rpp) {
    const instance =
      optionsOrInstance instanceof Rpp ? optionsOrInstance : new Rpp(optionsOrInstance);
    super(instance);
    this.rppInstance = instance;
  }

  public override getType(): string {
    return 'rpp';
  }

  public override initHttpServer(options: NestApplicationOptions): void {
    this.return503OnClosing = Boolean((options as any)?.return503OnClosing);
    this.httpServer = new RppHttpServer(async () => {
      await this.rppInstance.close();
    });
  }

  public override beforeClose(): void {
    this.isClosing = true;
  }

  public override async close(): Promise<void> {
    await this.rppInstance.close();
    this.httpServer?._clearAddress();
  }

  public override normalizePath(path: string): string {
    if (!path || path === '/') return '/';
    // Translate NestJS v12 path-to-regexp v8 `{*name}` / `*` to rpp/matchit syntax
    let normalized = path
      .replace(/\/+/g, '/')
      .replace(/\{\*([^}]+)\}/g, '*$1');
    if (!normalized.startsWith('/')) {
      normalized = `/${normalized}`;
    }
    if (normalized.length > 1 && normalized.endsWith('/')) {
      normalized = normalized.slice(0, -1);
    }
    return normalized;
  }

  public isRouteOrderSensitive(): boolean {
    return false;
  }

  public override use(...args: any[]): any {
    if (args.length === 1 && typeof args[0] === 'function') {
      const fn = args[0] as Function;
      this.middlewares.push({
        path: null,
        method: null,
        handler: fn,
        isErrorMiddleware: fn.length === 4,
      });
      return this;
    }
    if (args.length >= 2 && typeof args[0] === 'string' && typeof args[1] === 'function') {
      const fn = args[1] as Function;
      this.middlewares.push({
        path: this.normalizePath(args[0]),
        method: null,
        handler: fn,
        isErrorMiddleware: fn.length === 4,
      });
      return this;
    }
    return this;
  }

  public override registerParserMiddleware(_prefix?: string, rawBody?: boolean): void {
    this.parseBodyEnabled = true;
    if (rawBody !== undefined) {
      this.rawBodyEnabled = rawBody;
    }
  }

  public override registerSecurityHook(hook: SecurityRequestHook<RppNestRequest>): void {
    this.securityHook = hook;
  }

  public override enableCors(options?: any): void {
    const cfg = typeof options === 'object' && options !== null ? options : { origin: true };
    this.corsConfig = cfg;
    if (
      cfg.origin === undefined ||
      cfg.origin === true ||
      cfg.origin === '*' ||
      typeof cfg.origin === 'string' ||
      (Array.isArray(cfg.origin) && cfg.origin.every((o: unknown) => typeof o === 'string'))
    ) {
      this.rppInstance.cors(cfg as CorsMiddlewareOptions);
      this.corsConfig = null; // Handled directly in Rust core
    }
  }

  public useSecurityHeaders(options?: SecurityHeadersOptions): this {
    this.rppInstance.securityHeaders(options);
    return this;
  }

  public useRateLimit(options: RateLimitOptions): this {
    this.rppInstance.rateLimit(options);
    return this;
  }

  public useCompression(options?: CompressionOptions): this {
    this.rppInstance.compress(options);
    return this;
  }

  public useRequestId(headerName?: string): this {
    this.rppInstance.requestId(headerName);
    return this;
  }

  public useNativeJwt(options: JwtMiddlewareOptions): this {
    this.rppInstance.jwt(options);
    return this;
  }

  public useWasm<TExports extends Record<string, unknown> = WasmMiddlewareExports>(
    source: WasmSource,
    handlerOrOptions?: WasmHandlerFn<TExports> | WasmMiddlewareOptions<TExports>,
  ): this {
    this.rppInstance.useWasm(source, handlerOrOptions);
    return this;
  }

  public override setErrorHandler(handler: Function, _prefix?: string): void {
    this.nestErrorHandler = handler;
  }

  public override setNotFoundHandler(
    handler: Function,
    _prefix?: string,
    _excludedRoutes?: RouteInfo[],
  ): void {
    this.nestNotFoundHandler = handler;
    this.rppInstance.notFound((c) => this.dispatchRoute(c as RppContext, handler, false));
  }

  public override createMiddlewareFactory(
    requestMethod: RequestMethod,
  ): (path: string, callback: Function) => any {
    const method = REQUEST_METHOD_MAP[requestMethod] ?? null;
    return (path: string, callback: Function) => {
      this.middlewares.push({
        path: this.normalizePath(path),
        method,
        handler: callback,
        isErrorMiddleware: callback.length === 4,
      });
    };
  }

  private registerVerb(method: HttpMethod, pathOrHandler: any, maybeHandler?: RequestHandler): this {
    const path = typeof pathOrHandler === 'string' ? this.normalizePath(pathOrHandler) : '/';
    const handler = (typeof pathOrHandler === 'function' ? pathOrHandler : maybeHandler)!;
    const needsBody =
      method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE';
    const flags = needsBody ? BASE_BODY_FLAGS : BASE_READ_FLAGS;
    const routeOpts = { flags, rawBody: needsBody };

    const wrapped = (c: any) => this.dispatchRoute(c as RppContext, handler, needsBody);

    switch (method) {
      case 'GET':
        this.rppInstance.get(path, routeOpts, wrapped);
        break;
      case 'POST':
        this.rppInstance.post(path, routeOpts, wrapped);
        break;
      case 'PUT':
        this.rppInstance.put(path, routeOpts, wrapped);
        break;
      case 'PATCH':
        this.rppInstance.patch(path, routeOpts, wrapped);
        break;
      case 'DELETE':
        this.rppInstance.delete(path, routeOpts, wrapped);
        break;
      case 'HEAD':
        this.rppInstance.head(path, routeOpts, wrapped);
        break;
      case 'OPTIONS':
        this.rppInstance.optionsRoute(path, routeOpts, wrapped);
        break;
    }
    return this;
  }

  public override get(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('GET', pathOrHandler, handler);
  }

  public override post(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('POST', pathOrHandler, handler);
  }

  public override put(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('PUT', pathOrHandler, handler);
  }

  public override patch(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('PATCH', pathOrHandler, handler);
  }

  public override delete(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('DELETE', pathOrHandler, handler);
  }

  public override head(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('HEAD', pathOrHandler, handler);
  }

  public override options(pathOrHandler: any, handler?: RequestHandler): any {
    return this.registerVerb('OPTIONS', pathOrHandler, handler);
  }

  public override all(pathOrHandler: any, handler?: RequestHandler): any {
    for (const verb of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const) {
      this.registerVerb(verb, pathOrHandler, handler);
    }
    return this;
  }

  public override listen(port: string | number, callback?: () => void): any;
  public override listen(port: string | number, hostname: string, callback?: () => void): any;
  public override listen(
    port: string | number,
    hostnameOrCallback?: string | (() => void),
    maybeCallback?: () => void,
  ): any {
    const hostname =
      typeof hostnameOrCallback === 'string' ? hostnameOrCallback : '0.0.0.0';
    const callback =
      typeof hostnameOrCallback === 'function' ? hostnameOrCallback : maybeCallback;
    const numericPort = typeof port === 'string' ? Number(port) : port;

    this.rppInstance
      .listen({ host: hostname, port: numericPort })
      .then((addr) => {
        this.httpServer._setAddress(addr.host, addr.port);
        callback?.();
      })
      .catch((err) => {
        if (callback) {
          (callback as (e?: Error) => void)(err);
        } else {
          this.httpServer.emit('error', err);
        }
      });

    return this.httpServer;
  }

  public override status(response: RppNestResponse, statusCode: number): RppNestResponse {
    response.statusCode = statusCode;
    return response;
  }

  public override reply(
    response: RppNestResponse,
    body: any,
    statusCode?: number,
  ): any {
    if (statusCode !== undefined) {
      response.statusCode = statusCode;
    }

    if (body === null || body === undefined) {
      response._flushHeadersToCtx();
      response._result = response._ctx.empty(response.statusCode);
      response.headersSent = true;
      response._done = true;
      return response._result;
    }

    if (body instanceof StreamableFile) {
      const fileHeaders = body.getHeaders();
      if (fileHeaders.type && !response.getHeader('content-type')) {
        response.setHeader('content-type', fileHeaders.type);
      }
      if (fileHeaders.disposition && !response.getHeader('content-disposition')) {
        response.setHeader('content-disposition', fileHeaders.disposition);
      }
      return readStreamToBuffer(body.getStream()).then((buf) => {
        response._flushHeadersToCtx();
        response._result = response._ctx.bytes(buf, response.statusCode);
        response._applyCustomContentType();
        response.headersSent = true;
        response._done = true;
        return response._result;
      });
    }

    if (typeof FormData !== 'undefined' && body instanceof FormData) {
      return serializeMultipartFormData(body).then(({ body: mpBody, contentType }) => {
        if (!response.getHeader('content-type')) {
          response.setHeader('content-type', contentType);
        }
        response._flushHeadersToCtx();
        response._result = response._ctx.bytes(mpBody, response.statusCode);
        response._applyCustomContentType();
        response.headersSent = true;
        response._done = true;
        return response._result;
      });
    }

    if (body instanceof Uint8Array) {
      response._flushHeadersToCtx();
      response._result = response._ctx.bytes(body, response.statusCode);
      response._applyCustomContentType();
      response.headersSent = true;
      response._done = true;
      return response._result;
    }

    if (typeof body === 'object') {
      response._flushHeadersToCtx();
      response._result = response._ctx.json(body, response.statusCode);
      response._applyCustomContentType();
      response.headersSent = true;
      response._done = true;
      return response._result;
    }

    response._flushHeadersToCtx();
    response._result = response._ctx.text(String(body), response.statusCode);
    response._applyCustomContentType();
    response.headersSent = true;
    response._done = true;
    return response._result;
  }

  public override end(response: RppNestResponse, message?: string): any {
    if (response.headersSent) return response._result;
    response._flushHeadersToCtx();
    response._result =
      message !== undefined
        ? response._ctx.text(message, response.statusCode)
        : response._ctx.empty(response.statusCode);
    response._applyCustomContentType();
    response.headersSent = true;
    response._done = true;
    return response._result;
  }

  public override redirect(
    response: RppNestResponse,
    statusCode: number,
    url: string,
  ): any {
    response._flushHeadersToCtx();
    response._result = response._ctx.redirect(url, statusCode as 301 | 302 | 307 | 308);
    response.headersSent = true;
    response._done = true;
    return response._result;
  }

  public override isHeadersSent(response: RppNestResponse): boolean {
    return response.headersSent;
  }

  public override getHeader(response: RppNestResponse, name: string): any {
    return response.getHeader(name);
  }

  public override setHeader(response: RppNestResponse, name: string, value: string): any {
    response.setHeader(name, value);
    return response;
  }

  public override appendHeader(response: RppNestResponse, name: string, value: string): any {
    response.appendHeader(name, value);
    return response;
  }

  public override getRequestHostname(request: RppNestRequest): string {
    return request.hostname;
  }

  public override getRequestMethod(request: RppNestRequest): string {
    return request.method;
  }

  public override getRequestUrl(request: RppNestRequest): string {
    return request.originalUrl;
  }

  public override useStaticAssets(
    pathOrOptions: string | (StaticOptions & { root: string; prefix?: string }),
    options?: StaticOptions & { prefix?: string },
  ): this {
    if (typeof pathOrOptions === 'string') {
      const prefix = options?.prefix ?? '/';
      this.rppInstance.static(prefix, pathOrOptions, options);
    } else if (pathOrOptions && typeof pathOrOptions === 'object' && pathOrOptions.root) {
      const { root, prefix = '/', ...rest } = pathOrOptions;
      this.rppInstance.static(prefix, root, rest);
    }
    return this;
  }

  public override setViewEngine(_engine: string): this {
    return this;
  }

  public override render(_response: RppNestResponse, _view: string, _options: any): void {
    throw new Error('RppAdapter does not configure a template view engine');
  }

  public override applyVersionFilter(
    handler: Function,
    version: VersionValue,
    versioningOptions: VersioningOptions,
  ): (req: RppNestRequest, res: RppNestResponse, next: () => void) => Function {
    const versionArray = Array.isArray(version) ? version : [version];
    const acceptsNeutral = versionArray.includes(VERSION_NEUTRAL);

    return (req: RppNestRequest, res: RppNestResponse, next: () => void): any => {
      let extracted: string | string[] | typeof VERSION_NEUTRAL | undefined;

      if (versioningOptions.type === VersioningType.HEADER) {
        extracted = req.headers[versioningOptions.header.toLowerCase()];
      } else if (versioningOptions.type === VersioningType.MEDIA_TYPE) {
        const accept = req.headers['accept'];
        if (accept) {
          const idx = accept.indexOf(versioningOptions.key);
          if (idx !== -1) {
            const after = accept.slice(idx + versioningOptions.key.length);
            extracted = after.split(/[;, ]/, 1)[0];
          }
        }
      } else if (versioningOptions.type === VersioningType.CUSTOM) {
        extracted = versioningOptions.extractor(req);
      }

      if (extracted === undefined || extracted === '') {
        if (acceptsNeutral) return handler(req, res, next);
        return next();
      }

      const candidates = Array.isArray(extracted) ? extracted : [extracted];
      for (const candidate of candidates) {
        if (versionArray.includes(candidate as any)) {
          return handler(req, res, next);
        }
      }
      return next();
    };
  }

  private buildNestRequest(ctx: RppContext, parseBody: boolean): RppNestRequest {
    const headers = ctx.headers as Record<string, string | undefined>;
    let body: any = undefined;
    let rawBody: Buffer | undefined;

    if (parseBody && ctx.body !== undefined) {
      const raw = ctx.body as string | Buffer;
      if (this.rawBodyEnabled) {
        rawBody = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, 'utf8');
      }
      if (this.parseBodyEnabled) {
        const ct = headers['content-type'] ?? '';
        const ctCode = classifyContentTypeString(ct);
        if (ctCode === IN_CT_BINARY) {
          body = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, 'utf8');
        } else if (ctCode === IN_CT_MULTIPART) {
          const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw, 'utf8');
          try {
            body = parseMultipartFormData(buf, ct);
          } catch (err) {
            throw new BadRequestException(
              err instanceof BodyParseError ? err.message : 'Invalid multipart/form-data body',
            );
          }
        } else {
          const str = Buffer.isBuffer(raw) ? raw.toString('utf8') : raw;
          if (str.length > 0) {
            if (ctCode === IN_CT_TOML) {
              try {
                body = parseToml(str);
              } catch (err) {
                throw new BadRequestException(
                  err instanceof BodyParseError ? err.message : 'Invalid TOML body',
                );
              }
            } else if (
              ctCode === IN_CT_JSON ||
              (ct === '' && (str.charCodeAt(0) === 123 || str.charCodeAt(0) === 91))
            ) {
              try {
                body = JSON.parse(str);
              } catch {
                throw new BadRequestException('Invalid JSON body');
              }
            } else if (ctCode === IN_CT_FORM_URLENC) {
              body = parseQueryString(str);
            } else {
              body = str;
            }
          }
        }
      } else {
        body = raw;
      }
    }

    return new FastNestRequest(
      ctx.method,
      ctx.path,
      ctx.params as Record<string, string>,
      ctx.query as Record<string, string | undefined>,
      headers,
      body,
      rawBody,
      ctx.jwt,
      ctx.ip,
    );
  }

  private applyCors(req: RppNestRequest, res: RppNestResponse): boolean {
    const cfg = this.corsConfig;
    if (!cfg) return false;
    const reqOrigin = req.headers['origin'];
    if (cfg.origin === true || cfg.origin === undefined) {
      res.setHeader('access-control-allow-origin', reqOrigin ?? '*');
    } else if (typeof cfg.origin === 'string') {
      res.setHeader('access-control-allow-origin', cfg.origin);
    }
    if (cfg.credentials) {
      res.setHeader('access-control-allow-credentials', 'true');
    }
    if (req.method === 'OPTIONS') {
      const methods = Array.isArray(cfg.methods)
        ? cfg.methods.join(',')
        : (cfg.methods ?? 'GET,HEAD,PUT,PATCH,POST,DELETE');
      res.setHeader('access-control-allow-methods', methods);
      if (cfg.allowedHeaders) {
        res.setHeader(
          'access-control-allow-headers',
          Array.isArray(cfg.allowedHeaders) ? cfg.allowedHeaders.join(',') : cfg.allowedHeaders,
        );
      } else if (req.headers['access-control-request-headers']) {
        res.setHeader(
          'access-control-allow-headers',
          req.headers['access-control-request-headers'],
        );
      }
      if (cfg.maxAge !== undefined) {
        res.setHeader('access-control-max-age', String(cfg.maxAge));
      }
      this.reply(res, null, 204);
      return true;
    }
    return false;
  }

  private handleError(err: unknown, req: RppNestRequest, res: RppNestResponse): any {
    if (this.nestErrorHandler) {
      const result = this.nestErrorHandler(err, req, res);
      if (isThenable(result)) {
        return result.then(() => res._finalize());
      }
      return res._finalize();
    }
    if (err instanceof BadRequestException) {
      return this.reply(res, err.getResponse(), err.getStatus());
    }
    return this.reply(res, { statusCode: 500, message: 'Internal server error' }, 500);
  }

  private dispatchRoute(
    ctx: RppContext,
    routeHandler: Function,
    parseBody: boolean,
  ): TypedResponse<any> | Promise<TypedResponse<any>> {
    if (this.isClosing && this.return503OnClosing) {
      return ctx.json({ statusCode: 503, message: 'Service Unavailable' }, 503);
    }

    const res = new RppNestResponse(ctx);
    let req: RppNestRequest;
    try {
      req = this.buildNestRequest(ctx, parseBody);
    } catch (err) {
      const fallbackReq = new FastNestRequest(
        ctx.method,
        ctx.path,
        ctx.params,
        ctx.query,
        ctx.headers,
        undefined,
        undefined,
        ctx.jwt,
        ctx.ip,
      );
      return this.handleError(err, fallbackReq, res);
    }

    if (this.corsConfig && this.applyCors(req, res)) {
      return res._finalize();
    }

    if (this.securityHook) {
      const secErr = this.securityHook(req, res);
      if (secErr) {
        return this.handleError(secErr, req, res);
      }
    }

    // Fast path: no NestJS middleware registered (most common high-throughput case)
    if (this.middlewares.length === 0) {
      const onNext = (err?: unknown) => {
        if (err) return this.handleError(err, req, res);
        if (this.nestNotFoundHandler && routeHandler !== this.nestNotFoundHandler) {
          return this.nestNotFoundHandler(req, res, () => {});
        }
        return undefined;
      };
      try {
        const ret = routeHandler(req, res, onNext);
        if (isThenable(ret)) {
          return ret.then(
            () => res._finalize(),
            (err) => this.handleError(err, req, res),
          );
        }
        return res._finalize();
      } catch (err) {
        return this.handleError(err, req, res);
      }
    }

    // Middleware pipeline path
    return this.runMiddlewareChain(req, res, routeHandler);
  }

  private async runMiddlewareChain(
    req: RppNestRequest,
    res: RppNestResponse,
    routeHandler: Function,
  ): Promise<TypedResponse<any>> {
    const mws = this.middlewares;
    const reqPath = req.path;
    const reqMethod = req.method;

    let idx = 0;
    const step = async (err?: unknown): Promise<void> => {
      if (err) {
        // Find next 4-arg error middleware or fall back to NestJS error handler
        while (idx < mws.length) {
          const entry = mws[idx++]!;
          if (
            entry.isErrorMiddleware &&
            matchesPrefix(reqPath, entry.path) &&
            (entry.method === null || entry.method === reqMethod)
          ) {
            await this.invokeMiddleware(entry.handler, [err, req, res], step);
            return;
          }
        }
        await this.handleError(err, req, res);
        return;
      }

      while (idx < mws.length) {
        const entry = mws[idx++]!;
        if (entry.isErrorMiddleware) continue;
        if (!matchesPrefix(reqPath, entry.path)) continue;
        if (entry.method !== null && entry.method !== reqMethod) continue;

        let nextCalled = false;
        let nextErr: unknown = undefined;
        let nextPromise: Promise<void> | null = null;
        await this.invokeMiddleware(entry.handler, [req, res], (e?: unknown) => {
          nextCalled = true;
          nextErr = e;
          nextPromise = step(e);
        });
        if (nextPromise) {
          await nextPromise;
        }
        if (nextCalled || res.headersSent || nextErr) {
          return;
        }
      }

      // End of middleware chain -> run route handler
      if (!res.headersSent) {
        try {
          const ret = routeHandler(req, res, (e?: unknown) => {
            if (e) return step(e);
            if (this.nestNotFoundHandler && routeHandler !== this.nestNotFoundHandler) {
              return this.nestNotFoundHandler(req, res, () => {});
            }
            return undefined;
          });
          if (isThenable(ret)) {
            await ret;
          }
        } catch (routeErr) {
          await this.handleError(routeErr, req, res);
        }
      }
    };

    await step();
    return res._finalize();
  }

  private invokeMiddleware(
    fn: Function,
    args: unknown[],
    next: (err?: unknown) => void,
  ): Promise<void> {
    return new Promise<void>((resolve) => {
      let settled = false;
      const done = (err?: unknown) => {
        if (settled) return;
        settled = true;
        next(err);
        resolve();
      };
      try {
        const ret = fn(...args, done);
        if (isThenable(ret)) {
          ret.then(
            () => {
              if (!settled) {
                settled = true;
                resolve();
              }
            },
            (err) => done(err),
          );
        } else if (fn.length < args.length + 1) {
          if (!settled) {
            settled = true;
            resolve();
          }
        }
      } catch (err) {
        done(err);
      }
    });
  }
}
