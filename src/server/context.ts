import {
  objectHasBinaryOrFile,
  serializeFormUrlEncoded,
  serializeMultipartFormData,
  stringifyToml,
} from './body.js';
import {
  parseCookies,
  serializeCookie,
  verifyCookieValue,
  type CookieOptions,
} from './cookies.js';
import {
  CT_FORM_URLENC,
  CT_HTML,
  CT_JSON,
  CT_NONE,
  CT_OCTET,
  CT_TEXT,
  CT_TOML,
} from './native.js';
import {
  RESPONSE_BRAND,
  type Context,
  type HttpMethod,
  type ResponseInitLike,
  type SseEvent,
  type SseWriter,
  type StreamWriter,
  type TypedResponse,
} from './types.js';

const EMPTY_OBJ: Record<string, any> = Object.freeze(Object.create(null));

function toUint8Array(data: Uint8Array | ArrayBuffer): Uint8Array {
  return data instanceof Uint8Array ? data : new Uint8Array(data);
}

/**
 * Lightweight per-request context that also acts as its own TypedResponse
 * when c.json() / c.toml() / c.form() / c.bytes() / c.text() is returned —
 * eliminating Response object allocations while remaining isolated across async handlers.
 */
export class RppContext<
    TParams = any,
    TQuery = any,
    THeaders = any,
    TBody = any,
    TResponse = any,
    TVariables extends Record<string, any> = any,
  >
  implements
    Context<TParams, TQuery, THeaders, TBody, TResponse, TVariables>,
    TypedResponse<TResponse>
{
  readonly [RESPONSE_BRAND] = true as const;
  params: TParams;
  query: TQuery;
  headers: THeaders;
  body: TBody;
  method: HttpMethod;
  path: string;
  ip: string;
  jwt: Record<string, unknown> | undefined;

  private _cookiesCache: Record<string, string | undefined> | undefined;
  private _vars: Record<string, any> | undefined;
  private _abortCtrl: AbortController | undefined;
  _onWatchAbort: (() => void) | undefined;
  private _watchAbortAttached = false;
  _bodyStreamFactory: (() => ReadableStream<Uint8Array>) | undefined;
  private _bodyStreamInstance: ReadableStream<Uint8Array> | undefined;

  _status = 200;
  _ct = CT_TEXT;
  _body: string | Uint8Array | null = null;
  _jsonData: unknown = undefined;
  _extraHeaders = '';
  _hasCustomContentType = false;
  _responded = false;
  _streamProducer: ((writer: StreamWriter) => void | Promise<void>) | null = null;

  constructor(
    method: HttpMethod,
    path: string,
    params: TParams,
    query: TQuery,
    headers: THeaders,
    body: TBody,
    defaultStatus = 200,
    jwtClaims?: Record<string, unknown>,
    ip = '',
  ) {
    this.method = method;
    this.path = path;
    this.params = params;
    this.query = query;
    this.headers = headers;
    this.body = body;
    this._status = defaultStatus;
    this.jwt = jwtClaims;
    this.ip = ip;
  }

  /** Re-initializes a pooled context for synchronous handlers to avoid per-request allocations. */
  _reset(
    method: HttpMethod,
    path: string,
    params: TParams,
    query: TQuery,
    headers: THeaders,
    body: TBody,
    defaultStatus: number,
    jwtClaims: Record<string, unknown> | undefined,
    ip = '',
  ): this {
    this.method = method;
    this.path = path;
    this.params = params;
    this.query = query;
    this.headers = headers;
    this.body = body;
    this.jwt = jwtClaims;
    this.ip = ip;
    this._cookiesCache = undefined;
    this._vars = undefined;
    this._abortCtrl = undefined;
    this._onWatchAbort = undefined;
    this._watchAbortAttached = false;
    this._bodyStreamFactory = undefined;
    this._bodyStreamInstance = undefined;
    this._status = defaultStatus;
    this._ct = CT_TEXT;
    this._body = null;
    this._jsonData = undefined;
    this._extraHeaders = '';
    this._hasCustomContentType = false;
    this._responded = false;
    this._streamProducer = null;
    return this;
  }

  get signal(): AbortSignal {
    if (this._abortCtrl === undefined) {
      this._abortCtrl = new AbortController();
    }
    if (!this._watchAbortAttached && this._onWatchAbort !== undefined) {
      this._watchAbortAttached = true;
      this._onWatchAbort();
    }
    return this._abortCtrl.signal;
  }

  _abort(reason?: unknown): void {
    if (this._abortCtrl === undefined) {
      this._abortCtrl = new AbortController();
    }
    if (!this._abortCtrl.signal.aborted) {
      this._abortCtrl.abort(reason);
    }
  }

  get var(): Readonly<TVariables> {
    if (this._vars === undefined) {
      this._vars = Object.create(null);
    }
    return this._vars as Readonly<TVariables>;
  }

  set<K extends keyof TVariables>(key: K, value: TVariables[K]): void {
    if (this._vars === undefined) {
      this._vars = Object.create(null);
    }
    this._vars![key as string] = value;
  }

  get<K extends keyof TVariables>(key: K): TVariables[K] {
    return this._vars !== undefined ? this._vars[key as string] : (undefined as any);
  }

  get cookies(): Record<string, string | undefined> {
    if (this._cookiesCache === undefined) {
      const hdrs = this.headers as Record<string, string | undefined>;
      this._cookiesCache = parseCookies(hdrs['cookie']);
    }
    return this._cookiesCache;
  }

  cookie(name: string, secret?: string): string | undefined {
    const val = this.cookies[name];
    if (val === undefined) return undefined;
    if (secret !== undefined) {
      return verifyCookieValue(val, secret) ?? undefined;
    }
    return val;
  }

  setCookie(name: string, value: string, options?: CookieOptions): this {
    this._appendSingleHeader('set-cookie', serializeCookie(name, value, options));
    return this;
  }

  clearCookie(
    name: string,
    options?: Omit<CookieOptions, 'maxAge' | 'expires' | 'secret'>,
  ): this {
    this._appendSingleHeader(
      'set-cookie',
      serializeCookie(name, '', {
        ...options,
        maxAge: 0,
        expires: new Date(0),
      }),
    );
    return this;
  }

  reqHeader(name: string): string | undefined {
    const hdrs = this.headers as Record<string, string | undefined>;
    return hdrs[name.toLowerCase()];
  }

  bodyStream(): ReadableStream<Uint8Array> {
    if (this._bodyStreamInstance !== undefined) {
      return this._bodyStreamInstance;
    }
    if (this._bodyStreamFactory !== undefined) {
      this._bodyStreamInstance = this._bodyStreamFactory();
      return this._bodyStreamInstance;
    }
    const raw = this.body;
    let bytes: Uint8Array | null = null;
    if (raw instanceof Uint8Array) {
      bytes = raw;
    } else if (typeof raw === 'string') {
      bytes = raw.length > 0 ? Buffer.from(raw, 'utf8') : null;
    } else if (raw !== undefined && raw !== null) {
      bytes = Buffer.from(JSON.stringify(raw), 'utf8');
    }
    this._bodyStreamInstance = new ReadableStream<Uint8Array>({
      start(controller) {
        if (bytes && bytes.byteLength > 0) {
          controller.enqueue(bytes);
        }
        controller.close();
      },
    });
    return this._bodyStreamInstance;
  }

  private _appendSingleHeader(name: string, value: string): void {
    if (
      name.indexOf('\r') !== -1 ||
      name.indexOf('\n') !== -1 ||
      value.indexOf('\r') !== -1 ||
      value.indexOf('\n') !== -1
    ) {
      throw new Error('Invalid header name or value');
    }
    if (name.length === 12 && name.toLowerCase() === 'content-type') {
      this._hasCustomContentType = true;
    }
    this._extraHeaders += `${name}: ${value}\r\n`;
  }

  header(name: string, value: string | readonly string[]): this {
    if (Array.isArray(value)) {
      for (let i = 0; i < value.length; i++) {
        this._appendSingleHeader(name, value[i]!);
      }
    } else {
      this._appendSingleHeader(name, value as string);
    }
    return this;
  }

  setHeaders(headers: Record<string, string | readonly string[]>): this {
    for (const [name, value] of Object.entries(headers)) {
      this.header(name, value);
    }
    return this;
  }

  private _applyInit(statusOrInit?: ResponseInitLike): void {
    if (statusOrInit === undefined) return;
    if (typeof statusOrInit === 'number') {
      this._status = statusOrInit;
    } else {
      if (statusOrInit.status !== undefined) this._status = statusOrInit.status;
      if (statusOrInit.headers) this.setHeaders(statusOrInit.headers);
    }
  }

  status(code: number): this {
    this._status = code;
    return this;
  }

  json<T extends TResponse = TResponse>(
    data: T,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<T> {
    this._applyInit(statusOrInit);
    this._ct = CT_JSON;
    this._jsonData = data;
    this._body = null;
    this._responded = true;
    return this as unknown as TypedResponse<T>;
  }

  toml<T extends Record<string, unknown> = Record<string, unknown>>(
    data: T,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<T> {
    this._applyInit(statusOrInit);
    this._ct = this._hasCustomContentType ? CT_NONE : CT_TOML;
    this._body = stringifyToml(data);
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<T>;
  }

  form<T extends FormData | Record<string, unknown> = Record<string, unknown>>(
    data: T,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<T> | Promise<TypedResponse<T>> {
    this._applyInit(statusOrInit);
    if (
      (typeof FormData !== 'undefined' && data instanceof FormData) ||
      objectHasBinaryOrFile(data as Record<string, unknown>)
    ) {
      return serializeMultipartFormData(data).then(({ body, contentType }) => {
        if (!this._hasCustomContentType) {
          this.header('content-type', contentType);
        }
        this._ct = CT_NONE;
        this._body = body;
        this._jsonData = undefined;
        this._responded = true;
        return this as unknown as TypedResponse<T>;
      });
    }
    this._ct = this._hasCustomContentType ? CT_NONE : CT_FORM_URLENC;
    this._body = serializeFormUrlEncoded(data as Record<string, unknown>);
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<T>;
  }

  text(data: string, statusOrInit?: ResponseInitLike): TypedResponse<string> {
    this._applyInit(statusOrInit);
    this._ct = this._hasCustomContentType ? CT_NONE : CT_TEXT;
    this._body = data;
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<string>;
  }

  html(data: string, statusOrInit?: ResponseInitLike): TypedResponse<string> {
    this._applyInit(statusOrInit);
    this._ct = this._hasCustomContentType ? CT_NONE : CT_HTML;
    this._body = data;
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<string>;
  }

  bytes(
    data: Uint8Array | ArrayBuffer,
    statusOrInit?: ResponseInitLike,
    contentType?: string,
  ): TypedResponse<Uint8Array> {
    this._applyInit(statusOrInit);
    if (contentType !== undefined && !this._hasCustomContentType) {
      this.header('content-type', contentType);
      this._ct = CT_NONE;
    } else {
      this._ct = this._hasCustomContentType ? CT_NONE : CT_OCTET;
    }
    this._body = toUint8Array(data);
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<Uint8Array>;
  }

  binary(
    data: Uint8Array | ArrayBuffer,
    contentType?: string,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<Uint8Array> {
    return this.bytes(data, statusOrInit, contentType);
  }

  empty(statusOrInit: ResponseInitLike = 204): TypedResponse<void> {
    this._applyInit(statusOrInit);
    this._ct = CT_NONE;
    this._body = '';
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<void>;
  }

  redirect(location: string, status: 301 | 302 | 307 | 308 = 302): TypedResponse<void> {
    this._status = status;
    this._ct = CT_NONE;
    this.header('location', location);
    this._body = '';
    this._jsonData = undefined;
    this._responded = true;
    return this as unknown as TypedResponse<void>;
  }

  stream(
    producer: (writer: StreamWriter) => void | Promise<void>,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<void> {
    this._applyInit(statusOrInit);
    this._ct = this._hasCustomContentType ? CT_NONE : CT_OCTET;
    this._body = null;
    this._jsonData = undefined;
    this._streamProducer = producer;
    this._responded = true;
    return this as unknown as TypedResponse<void>;
  }

  sse(
    producer: (writer: SseWriter) => void | Promise<void>,
    statusOrInit?: ResponseInitLike,
  ): TypedResponse<void> {
    this._applyInit(statusOrInit);
    if (!this._hasCustomContentType) {
      this.header('content-type', 'text/event-stream; charset=utf-8');
    }
    this.header('cache-control', 'no-cache');
    this.header('x-accel-buffering', 'no');
    this._ct = CT_NONE;
    this._body = null;
    this._jsonData = undefined;
    this._streamProducer = (rawWriter) => {
      const sseWriter: SseWriter = {
        send(ev: SseEvent | string): boolean {
          if (typeof ev === 'string') {
            return rawWriter.write(formatSseData(ev));
          }
          let payload = '';
          if (ev.id !== undefined) payload += `id: ${ev.id}\n`;
          if (ev.event !== undefined) payload += `event: ${ev.event}\n`;
          if (ev.retry !== undefined) payload += `retry: ${ev.retry}\n`;
          const raw = typeof ev.data === 'string' ? ev.data : JSON.stringify(ev.data);
          payload += formatSseData(raw);
          return rawWriter.write(payload);
        },
        comment(text: string): boolean {
          return rawWriter.write(`: ${text.replace(/\r?\n/g, ' ')}\n\n`);
        },
        close() {
          rawWriter.close();
        },
        get closed() {
          return rawWriter.closed;
        },
        onAbort(cb: () => void) {
          rawWriter.onAbort(cb);
        },
      };
      return producer(sseWriter);
    };
    this._responded = true;
    return this as unknown as TypedResponse<void>;
  }
}

function formatSseData(data: string): string {
  if (data.indexOf('\n') === -1 && data.indexOf('\r') === -1) {
    return `data: ${data}\n\n`;
  }
  const lines = data.replace(/\r\n/g, '\n').split('\n');
  let out = '';
  for (let i = 0; i < lines.length; i++) {
    out += `data: ${lines[i]}\n`;
  }
  return `${out}\n`;
}

export function createEmptyObject(): Record<string, any> {
  return EMPTY_OBJ;
}
