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

type RoutesOf<App> = App extends Rpp<infer R> ? R : never;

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

export type BodyFormat = 'json' | 'toml' | 'form' | 'multipart' | 'binary';

type RequestOptionsFor<Def extends RouteDefRecord> =
  (HasParams<Def['params']> extends false ? { params?: never } : { params: Def['params'] }) &
    (Def['body'] extends never ? { body?: never } : { body: Def['body'] | FormData }) & {
      query?: Def['query'];
      headers?: Record<string, string>;
      format?: BodyFormat;
    };

type NeedsArg<Def extends RouteDefRecord> = HasParams<Def['params']> extends true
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

export function createClient<App extends Rpp<any>>(
  baseUrl: string,
): TypedClient<RoutesOf<App>> {
  const cleanBase = baseUrl.endsWith('/') ? baseUrl.slice(0, -1) : baseUrl;

  const request = async (route: string, options?: any): Promise<ClientResponse<any>> => {
    const spaceIdx = route.indexOf(' ');
    const method = route.slice(0, spaceIdx);
    let path = route.slice(spaceIdx + 1);

    if (options?.params) {
      for (const [k, v] of Object.entries(options.params)) {
        path = path.replace(`:${k}`, encodeURIComponent(String(v)));
      }
    }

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
