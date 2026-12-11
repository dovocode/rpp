import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const MAX_BATCH = 2048;
export const REQ_META_STRIDE = 18;
export const RES_META_STRIDE = 6;

export const FLAG_NEEDS_PARAMS = 1 << 0;
export const FLAG_NEEDS_QUERY = 1 << 1;
export const FLAG_NEEDS_HEADERS = 1 << 2;
export const FLAG_NEEDS_BODY = 1 << 3;
export const FLAG_NEEDS_PATH = 1 << 4;
export const FLAG_NEEDS_IP = 1 << 5;
export const FLAG_STREAM_BODY = 1 << 6;

export const WS_EVENT_OPEN = 0;
export const WS_EVENT_TEXT = 1;
export const WS_EVENT_BINARY = 2;
export const WS_EVENT_CLOSE = 3;

export const REQ_FLAG_BODY_VALIDATED = 1 << 0;
export const REQ_FLAG_BODY_OVERFLOW = 1 << 1;
export const REQ_FLAG_BODY_STREAM = 1 << 2;

export const CT_TEXT = 0;
export const CT_JSON = 1;
export const CT_HTML = 2;
export const CT_OCTET = 3;
export const CT_NONE = 4;
export const CT_TOML = 5;
export const CT_FORM_URLENC = 6;

export const IN_CT_NONE = 0;
export const IN_CT_JSON = 1;
export const IN_CT_TOML = 2;
export const IN_CT_FORM_URLENC = 3;
export const IN_CT_MULTIPART = 4;
export const IN_CT_BINARY = 5;
export const IN_CT_TEXT = 6;

export const NOT_FOUND_ROUTE_ID = 0xffffffff;

export interface NativeListenInfo {
  host: string;
  port: number;
  tls: boolean;
  http2: boolean;
  http3: boolean;
  certPem?: string | null;
}

export interface NativeH3Response {
  status: number;
  headers: string[][];
  body: Buffer;
}

export interface NativeJwtInstance {
  signJson(payloadJson: string): string;
  verifyJson(token: string): string;
  verifySafe(token: string): string | null;
}

export interface NativeServerInstance {
  addRoute(
    method: string,
    pattern: string,
    routeId: number,
    flags: number,
    bodySchemaJson?: string | null,
  ): void;
  enableCors(configJson: string): void;
  enableSecurityHeaders(headersJson: string): void;
  enableRateLimit(
    max: number,
    windowMs: number,
    keyHeader?: string | null,
    includeHeaders?: boolean | null,
  ): void;
  enableCompression(
    threshold?: number | null,
    level?: number | null,
    encodings?: string[] | null,
  ): void;
  addStaticMount(configJson: string): void;
  addWsRoute(pattern: string, routeId: number, configJson?: string | null): void;
  setWsCallback(
    cb: (
      eventType: number,
      wsId: number,
      routeId: number,
      payloadOrCode: string | Buffer | number | undefined,
      metaOrReason: string | undefined,
    ) => void,
  ): void;
  enableRequestId(headerName?: string | null): void;
  enableJwtAuth(configJson: string): void;
  setHasCustomNotFound(val: boolean): void;
  setHasGlobalMiddleware(val: boolean): void;
  start(
    host: string,
    port: number,
    workerThreads: number | null | undefined,
    reqMeta: Buffer,
    resMeta: Buffer,
    reqBytes: Buffer,
    resBytes: Buffer,
    batchCallback: (count: number) => void,
    reusePort?: boolean | null,
    protocolConfigJson?: string | null,
  ): NativeListenInfo;
  respondAsync(
    reqId: number,
    status: number,
    contentType: number,
    body: string | Buffer,
    extraHeaders?: string | null,
  ): void;
  startStream(
    reqId: number,
    status: number,
    contentType: number,
    extraHeaders?: string | null,
  ): boolean;
  streamWrite(reqId: number, chunk: string | Buffer): boolean;
  streamEnd(reqId: number): void;
  setAbortCallback(cb: (reqId: number) => void): void;
  watchAbort(reqId: number): boolean;
  beginShutdown(): void;
  inFlightCount(): number;
  wsSend(wsId: number, payload: string | Buffer, isBinary: boolean): boolean;
  wsClose(wsId: number, code?: number | null, reason?: string | null): void;
  wsSubscribe(wsId: number, topic: string): void;
  wsUnsubscribe(wsId: number, topic: string): void;
  wsPublish(
    topic: string,
    payload: string | Buffer,
    isBinary: boolean,
    excludeWsId?: number | null,
  ): number;
  takeOverflowBody(reqId: number): Buffer | null;
  readBodyChunk(reqId: number): Promise<Buffer | null>;
  cancelBodyStream(reqId: number): void;
  close(): void;
}

export interface NativeBinding {
  NativeServer: new (
    maxBodyBytes?: number | null,
    keepAliveTimeoutMs?: number | null,
    headerTimeoutMs?: number | null,
    bodyTimeoutMs?: number | null,
  ) => NativeServerInstance;
  NativeJwt: {
    new (
      secret: string,
      alg?: string | null,
      iss?: string | null,
      aud?: string | null,
      clockTolerance?: number | null,
    ): NativeJwtInstance;
    asymmetric(
      alg: string,
      privateKey?: string | null,
      publicKey?: string | null,
      iss?: string | null,
      aud?: string | null,
      clockTolerance?: number | null,
    ): NativeJwtInstance;
  };
  jwtSignHs(payloadJson: string, secret: string, alg?: string | null): string;
  jwtVerifyHs(
    token: string,
    secret: string,
    alg?: string | null,
    iss?: string | null,
    aud?: string | null,
    clockTolerance?: number | null,
  ): string;
  jwtSignAsymmetric(payloadJson: string, privateKey: string, alg: string): string;
  jwtVerifyAsymmetric(
    token: string,
    publicKey: string,
    alg: string,
    iss?: string | null,
    aud?: string | null,
    clockTolerance?: number | null,
  ): string;
  signCookie(value: string, secret: string): string;
  verifyCookie(signed: string, secret: string): string | null;
  h3Request(
    url: string,
    method?: string | null,
    headersJson?: string | null,
    body?: Buffer | null,
    caPem?: string | null,
    timeoutMs?: number | null,
  ): Promise<NativeH3Response>;
}

export type LinuxLibc = 'gnu' | 'musl';

export interface LibcDetectEnv {
  readonly env?: Record<string, string | undefined>;
  readonly getReport?: () => { header?: { glibcVersionRuntime?: string } } | undefined;
  readonly fileExists?: (path: string) => boolean;
  readonly arch?: string;
}

/**
 * Detects whether the current Linux runtime uses `musl` (e.g. Alpine Docker) or `gnu` (glibc).
 * Works across Node.js, Bun, and Deno, and honors `RPP_LIBC=musl|gnu` override.
 */
export function detectLinuxLibc(overrides: LibcDetectEnv = {}): LinuxLibc {
  const env = overrides.env ?? process.env;
  const forced = env['RPP_LIBC']?.toLowerCase();
  if (forced === 'musl' || forced === 'gnu') {
    return forced;
  }

  const fileExists = overrides.fileExists ?? existsSync;
  const arch = overrides.arch ?? process.arch;

  // 1. Node.js process.report exposes `glibcVersionRuntime` reliably on glibc builds.
  const getReport =
    'getReport' in overrides
      ? overrides.getReport
      : typeof process.report?.getReport === 'function'
        ? () => process.report.getReport() as { header?: { glibcVersionRuntime?: string } }
        : undefined;

  if (getReport) {
    try {
      const report = getReport();
      if (report?.header && typeof report.header === 'object') {
        if (typeof report.header.glibcVersionRuntime === 'string' && report.header.glibcVersionRuntime.length > 0) {
          return 'gnu';
        }
        // Only treat missing glibcVersionRuntime as musl if musl loader or /etc/alpine-release exists
        // (avoids false positives on runtimes that omit the header field).
        if (
          fileExists('/etc/alpine-release') ||
          fileExists(`/lib/ld-musl-${arch === 'arm64' ? 'aarch64' : 'x86_64'}.so.1`)
        ) {
          return 'musl';
        }
      }
    } catch {
      // Fall through to filesystem probes
    }
  }

  // 2. Filesystem markers for Bun / Deno / containers
  const muslLoader =
    arch === 'arm64'
      ? '/lib/ld-musl-aarch64.so.1'
      : arch === 'x64'
        ? '/lib/ld-musl-x86_64.so.1'
        : `/lib/ld-musl-${arch}.so.1`;

  const hasMusl = fileExists(muslLoader) || fileExists('/etc/alpine-release');
  if (!hasMusl) return 'gnu';

  const hasGlibc =
    fileExists('/lib64/ld-linux-x86-64.so.2') ||
    fileExists('/lib/x86_64-linux-gnu/libc.so.6') ||
    fileExists('/lib/aarch64-linux-gnu/libc.so.6') ||
    fileExists('/lib/ld-linux-aarch64.so.1');

  return hasGlibc && !fileExists('/etc/alpine-release') ? 'gnu' : 'musl';
}

let cachedBinding: NativeBinding | undefined;

export function getNativeBinaryName(
  platform: string = process.platform,
  arch: string = process.arch,
  libc?: LinuxLibc,
): string {
  if (platform === 'linux') {
    const resolvedLibc = libc ?? detectLinuxLibc({ arch });
    return `rpp_native.linux-${arch}-${resolvedLibc}.node`;
  }
  if (platform === 'darwin') return `rpp_native.darwin-${arch}.node`;
  if (platform === 'win32') return `rpp_native.win32-${arch}-msvc.node`;
  return `rpp_native.${platform}-${arch}.node`;
}

export function loadNativeBinding(): NativeBinding {
  if (cachedBinding) return cachedBinding;

  const require = createRequire(import.meta.url);
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const binaryName = getNativeBinaryName();

  const candidates = [
    resolve(currentDir, `../../native/${binaryName}`),
    resolve(currentDir, `../../../native/${binaryName}`),
    resolve(process.cwd(), `native/${binaryName}`),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      cachedBinding = require(candidate) as NativeBinding;
      return cachedBinding;
    }
  }

  throw new Error(
    `Failed to load @dovocode/rpp native addon (${binaryName}). Run "pnpm run build:native" first. Searched:\n${candidates.join('\n')}`,
  );
}
