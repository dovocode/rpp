import { readFile } from 'node:fs/promises';
import { METHOD_NAMES, type Context, type Middleware, type TypedResponse } from './types.js';

export type WasmSource =
  | string
  | Uint8Array
  | ArrayBuffer
  | WebAssembly.Module
  | WebAssembly.Instance;

export interface WasmMiddlewareExports {
  memory?: WebAssembly.Memory;
  alloc?: (size: number) => number;
  dealloc?: (ptr: number, size: number) => void;
  handle?: (methodCode: number, pathPtr: number, pathLen: number) => number;
  middleware?: (methodCode: number, pathPtr: number, pathLen: number) => number;
  on_request?: (methodCode: number, pathPtr: number, pathLen: number) => number;
  response_ptr?: () => number;
  response_len?: () => number;
  [key: string]: unknown;
}

export interface WasmMiddlewareOptions<TExports extends Record<string, unknown> = WasmMiddlewareExports> {
  /** Custom WebAssembly import object passed to `WebAssembly.instantiate`. */
  readonly imports?: WebAssembly.Imports;
  /** Offset in WASM linear memory used when the module does not export `alloc`. Defaults to 0. */
  readonly scratchOffset?: number;
  /** Optional custom handler giving full access to compiled WASM exports and request context. */
  readonly handler?: (
    exports: TExports,
    c: Context<any, any, any, any, any>,
    next: () => void | TypedResponse<any> | Promise<void | TypedResponse<any>>,
  ) => void | TypedResponse<any> | Promise<void | TypedResponse<any>>;
}

export type WasmHandlerFn<TExports extends Record<string, unknown> = WasmMiddlewareExports> = (
  exports: TExports,
  c: Context<any, any, any, any, any>,
  next: () => void | TypedResponse<any> | Promise<void | TypedResponse<any>>,
) => void | TypedResponse<any> | Promise<void | TypedResponse<any>>;

async function instantiateWasm(
  source: WasmSource,
  imports: WebAssembly.Imports = {},
): Promise<WebAssembly.Instance> {
  if (source instanceof WebAssembly.Instance) {
    return source;
  }
  if (source instanceof WebAssembly.Module) {
    return WebAssembly.instantiate(source, imports);
  }
  const bytes =
    typeof source === 'string'
      ? await readFile(source)
      : source instanceof ArrayBuffer
        ? new Uint8Array(source)
        : source;
  const compiled = await WebAssembly.compile(bytes as BufferSource);
  return WebAssembly.instantiate(compiled, imports);
}

/**
 * Compiles a WebAssembly module once and returns a fast rpp Middleware.
 *
 * Supports two ergonomic modes:
 * 1. Convention mode: exports `handle(methodCode, pathPtr, pathLen) -> statusCode`
 *    (0 or 200 continues to `next()`; any other HTTP status short-circuits with optional
 *    body from `response_ptr()`/`response_len()`).
 * 2. Custom callback mode: pass `(exports, c, next) => ...` for any WASM module shape.
 */
export async function createWasmMiddleware<
  TExports extends Record<string, unknown> = WasmMiddlewareExports,
>(
  source: WasmSource,
  handlerOrOptions?: WasmHandlerFn<TExports> | WasmMiddlewareOptions<TExports>,
): Promise<Middleware> {
  const opts: WasmMiddlewareOptions<TExports> =
    typeof handlerOrOptions === 'function'
      ? { handler: handlerOrOptions }
      : (handlerOrOptions ?? {});

  const instance = await instantiateWasm(source, opts.imports);
  const exports = instance.exports as unknown as TExports & WasmMiddlewareExports;

  if (opts.handler) {
    const custom = opts.handler;
    return (c, next) => custom(exports, c, next);
  }

  const entryFn = exports.handle ?? exports.middleware ?? exports.on_request;
  if (typeof entryFn !== 'function') {
    throw new Error(
      'WASM middleware must export `handle`, `middleware`, or `on_request`, or supply a custom handler callback',
    );
  }

  const memory = exports.memory;
  const alloc = typeof exports.alloc === 'function' ? exports.alloc : null;
  const dealloc = typeof exports.dealloc === 'function' ? exports.dealloc : null;
  const respPtrFn = typeof exports.response_ptr === 'function' ? exports.response_ptr : null;
  const respLenFn = typeof exports.response_len === 'function' ? exports.response_len : null;
  const scratchOffset = opts.scratchOffset ?? 0;

  return (c, next) => {
    const methodCode = METHOD_NAMES.indexOf(c.method);
    let ptr = scratchOffset;
    let len = 0;

    if (memory) {
      const pathBytes = Buffer.from(c.path, 'utf8');
      len = pathBytes.byteLength;
      if (alloc) {
        ptr = alloc(len);
      }
      new Uint8Array(memory.buffer, ptr, len).set(pathBytes);
    }

    let statusCode: number;
    try {
      statusCode = entryFn(methodCode, ptr, len);
    } finally {
      if (alloc && dealloc && len > 0) {
        dealloc(ptr, len);
      }
    }

    if (statusCode === 0 || statusCode === 200) {
      return next();
    }

    if (memory && respPtrFn && respLenFn) {
      const rPtr = respPtrFn();
      const rLen = respLenFn();
      if (rLen > 0) {
        const msg = Buffer.from(memory.buffer, rPtr, rLen).toString('utf8');
        return c.text(msg, statusCode);
      }
    }

    return c.json({ error: `Blocked by WASM middleware (${statusCode})` }, statusCode);
  };
}
