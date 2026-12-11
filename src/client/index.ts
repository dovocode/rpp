import type { Rpp } from '../server/app.js';
import {
  classifyContentTypeString,
  parseMultipartFormData,
  parseToml,
  serializeFormUrlEncoded,
  serializeMultipartFormData,
  stringifyToml,
} from '../server/body.js';
import {
  IN_CT_BINARY,
  IN_CT_FORM_URLENC,
  IN_CT_JSON,
  IN_CT_MULTIPART,
  IN_CT_TOML,
} from '../server/native.js';
import { parseQueryString } from '../server/query.js';
import type { HttpMethod, RouteDefRecord } from '../server/types.js';

type RoutesOf<App> = App extends Rpp<infer R, any, any> ? R : never;

type PathsForMethod<
  TRoutes extends Record<string, RouteDefRecord>,
  M extends HttpMethod,
> = {
  [K in keyof TRoutes & string]: K extends `${M} ${infer P}` ? P : never;
}[keyof TRoutes & string];

type RouteFor<
  TRoutes extends Record<string, RouteDefRecord>,
  M extends HttpMethod,
  P extends string,
> = `${M} ${P}` extends keyof TRoutes ? TRoutes[`${M} ${P}`] : never;

type HasParams<T> = [keyof T] extends [never]
  ? false
  : [T[keyof T]] extends [never]
    ? false
    : true;

type HasRequiredParams<T> = HasParams<T> extends false
  ? false
  : {} extends T
    ? false
    : true;

export type BodyFormat = 'json' | 'toml' | 'form' | 'multipart' | 'binary';

type RequestOptionsFor<Def extends RouteDefRecord> =
  (HasParams<Def['params']> extends false
    ? { params?: never }
    : HasRequiredParams<Def['params']> extends true
      ? { params: Def['params'] }
      : { params?: Def['params'] }) &
    (Def['body'] extends never ? { body?: never } : { body: Def['body'] | FormData }) & {
      query?: Def['query'];
      headers?: Record<string, string>;
      format?: BodyFormat;
    };

type NeedsArg<Def extends RouteDefRecord> = HasRequiredParams<Def['params']> extends true
  ? true
  : Def['body'] extends never
    ? false
    : true;

export interface ClientResponse<T> {
  readonly status: number;
  readonly ok: boolean;
  readonly headers: Headers;
  readonly data: T;
}

type MethodCall<TRoutes extends Record<string, RouteDefRecord>, M extends HttpMethod> = <
  P extends PathsForMethod<TRoutes, M>,
>(
  path: P,
  ...args: NeedsArg<RouteFor<TRoutes, M, P>> extends true
    ? [options: RequestOptionsFor<RouteFor<TRoutes, M, P>>]
    : [options?: RequestOptionsFor<RouteFor<TRoutes, M, P>>]
) => Promise<ClientResponse<RouteFor<TRoutes, M, P>['response']>>;

export interface TypedClient<TRoutes extends Record<string, RouteDefRecord>> {
  request<K extends keyof TRoutes & string>(
    route: K,
    ...args: NeedsArg<TRoutes[K]> extends true
      ? [options: RequestOptionsFor<TRoutes[K]>]
      : [options?: RequestOptionsFor<TRoutes[K]>]
  ): Promise<ClientResponse<TRoutes[K]['response']>>;
  get: MethodCall<TRoutes, 'GET'>;
  post: MethodCall<TRoutes, 'POST'>;
  put: MethodCall<TRoutes, 'PUT'>;
  patch: MethodCall<TRoutes, 'PATCH'>;
  delete: MethodCall<TRoutes, 'DELETE'>;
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
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function encodeWildcardPath(val: string): string {
  return val
    .replace(/^\/+|\/+$/g, '')
    .split('/')
    .map((part) => encodeURIComponent(part))
    .join('/');
}

function interpolatePath(pattern: string, params?: Record<string, unknown>): string {
  if (pattern === '/' || pattern === '') return '/';
  const rawSegs = pattern.split('/').filter(Boolean);
  const out: string[] = [];
  let anonWildIdx = 0;

  for (let idx = 0; idx < rawSegs.length; idx++) {
    const seg = rawSegs[idx]!;
    const isLast = idx + 1 === rawSegs.length;

    if (seg.startsWith('*') || (seg.startsWith('{*') && seg.endsWith('}'))) {
      const inner = seg.startsWith('{*') ? seg.slice(2, -1) : seg.slice(1);
      const optional = inner.endsWith('?');
      const base = optional ? inner.slice(0, -1) : inner;
      let key: string;
      if (base.length === 0) {
        key = anonWildIdx === 0 ? '*' : `*${anonWildIdx}`;
        anonWildIdx++;
      } else {
        key = base;
      }
      const val = params?.[key];
      if (val === undefined) {
        if (optional) continue;
        continue;
      }
      const str = String(val);
      if (str.length === 0 && optional) continue;
      out.push(isLast ? encodeWildcardPath(str) : encodeURIComponent(str));
      continue;
    }

    const colonPos = seg.indexOf(':');
    if (colonPos !== -1) {
      const prefix = seg.slice(0, colonPos);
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
          if (close !== -1) rest = rest.slice(close + 1);
        }
        let optional = false;
        if (rest.startsWith('?')) {
          optional = true;
          rest = rest.slice(1);
        }
        const suffix = rest;
        const val = params?.[name];
        if (val === undefined) {
          if (optional) continue;
        } else {
          out.push(`${prefix}${encodeURIComponent(String(val))}${suffix}`);
          continue;
        }
      }
    }

    if (seg.startsWith('{') && seg.endsWith('}') && seg.length > 2) {
      const inner = seg.slice(1, -1);
      const optional = inner.endsWith('?');
      const name = optional ? inner.slice(0, -1) : inner;
      const val = params?.[name];
      if (val === undefined) {
        if (optional) continue;
      } else {
        out.push(encodeURIComponent(String(val)));
        continue;
      }
    }

    out.push(seg);
  }

  return out.length === 0 ? '/' : `/${out.join('/')}`;
}

export function createClient<App extends Rpp<any, any, any>>(
  baseUrl: string,
): TypedClient<RoutesOf<App>> {
  const cleanBase = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) : baseUrl;

  const request = async (route: string, options?: any): Promise<ClientResponse<any>> => {
    const spaceIdx = route.indexOf(' ');
    const method = route.slice(0, spaceIdx);
    let path = interpolatePath(route.slice(spaceIdx + 1), options?.params);

    if (options?.query) {
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(options.query)) {
        if (v !== undefined) qs.set(k, String(v));
      }
      const qsStr = qs.toString();
      if (qsStr) path += `?${qsStr}`;
    }

    const headers: Record<string, string> = { ...(options?.headers ?? {}) };
    const existingCt = headers['content-type'] ?? headers['Content-Type'];
    const fmt: BodyFormat | undefined = options?.format;
    let body: BodyInit | undefined;

    if (options?.body !== undefined) {
      const rawBody = options.body;
      if (typeof FormData !== 'undefined' && rawBody instanceof FormData) {
        body = rawBody;
      } else if (rawBody instanceof Uint8Array || rawBody instanceof ArrayBuffer || fmt === 'binary') {
        const u8 = rawBody instanceof Uint8Array ? rawBody : new Uint8Array(rawBody);
        body = u8 as unknown as BodyInit;
        if (!existingCt) headers['content-type'] = 'application/octet-stream';
      } else if (fmt === 'toml' || existingCt?.toLowerCase().includes('toml')) {
        body = stringifyToml(rawBody);
        if (!existingCt) headers['content-type'] = 'application/toml; charset=utf-8';
      } else if (
        fmt === 'form' ||
        existingCt?.toLowerCase().includes('application/x-www-form-urlencoded')
      ) {
        body = serializeFormUrlEncoded(rawBody);
        if (!existingCt) headers['content-type'] = 'application/x-www-form-urlencoded';
      } else if (fmt === 'multipart') {
        const mp = await serializeMultipartFormData(rawBody);
        body = mp.body as unknown as BodyInit;
        headers['content-type'] = mp.contentType;
      } else {
        body = JSON.stringify(rawBody);
        if (!existingCt) headers['content-type'] = 'application/json';
      }
    }

    const res = await fetch(`${cleanBase}${path}`, {
      method,
      headers,
      body,
    });

    const contentType = res.headers.get('content-type') ?? '';
    const ctCode = classifyContentTypeString(contentType);
    let data: unknown;
    if (ctCode === IN_CT_JSON) {
      data = await res.json();
    } else if (ctCode === IN_CT_TOML) {
      data = parseToml(await res.text());
    } else if (ctCode === IN_CT_FORM_URLENC) {
      data = parseQueryString(await res.text());
    } else if (ctCode === IN_CT_BINARY) {
      data = new Uint8Array(await res.arrayBuffer());
    } else if (ctCode === IN_CT_MULTIPART) {
      data = parseMultipartFormData(Buffer.from(await res.arrayBuffer()), contentType);
    } else {
      data = await res.text();
    }

    return {
      status: res.status,
      ok: res.ok,
      headers: res.headers,
      data,
    };
  };

  return {
    request,
    get: (path: string, options?: any) => request(`GET ${path}`, options),
    post: (path: string, options?: any) => request(`POST ${path}`, options),
    put: (path: string, options?: any) => request(`PUT ${path}`, options),
    patch: (path: string, options?: any) => request(`PATCH ${path}`, options),
    delete: (path: string, options?: any) => request(`DELETE ${path}`, options),
  } as TypedClient<RoutesOf<App>>;
}
