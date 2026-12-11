import { parse as smolTomlParse, stringify as smolTomlStringify } from 'smol-toml';
import type { UploadedFile } from '../schema/types.js';
import {
  IN_CT_BINARY,
  IN_CT_FORM_URLENC,
  IN_CT_JSON,
  IN_CT_MULTIPART,
  IN_CT_NONE,
  IN_CT_TEXT,
  IN_CT_TOML,
} from './native.js';
import { parseQueryString } from './query.js';

export class BodyParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BodyParseError';
  }
}

export function parseToml(raw: string): Record<string, unknown> {
  try {
    return smolTomlParse(raw) as Record<string, unknown>;
  } catch (err) {
    throw new BodyParseError(
      err instanceof Error ? `Invalid TOML: ${err.message}` : 'Invalid TOML',
    );
  }
}

export function stringifyToml(data: Record<string, unknown>): string {
  return smolTomlStringify(data);
}

export function serializeFormUrlEncoded(data: Record<string, unknown>): string {
  const params = new URLSearchParams();
  for (const [key, val] of Object.entries(data)) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item !== undefined) params.append(key, String(item));
      }
    } else {
      params.append(key, String(val));
    }
  }
  return params.toString();
}

function createUploadedFile(
  name: string,
  filename: string,
  contentType: string,
  bytes: Uint8Array,
): UploadedFile {
  return {
    name,
    filename,
    contentType,
    size: bytes.byteLength,
    data: bytes,
    text(): string {
      return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('utf8');
    },
    arrayBuffer(): ArrayBuffer {
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      return copy.buffer;
    },
    toFile(): File {
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      return new File([copy], filename, { type: contentType });
    },
  };
}

function extractBoundary(contentType: string): string | null {
  const match = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  return match?.[1] ?? match?.[2] ?? null;
}

function parseDispositionParams(headerVal: string): { name?: string; filename?: string } {
  const out: { name?: string; filename?: string } = {};
  const nameMatch = headerVal.match(/;\s*name="([^"]*)"/i) ?? headerVal.match(/;\s*name=([^;\s]+)/i);
  if (nameMatch?.[1] !== undefined) {
    out.name = nameMatch[1];
  }
  const fnStar = headerVal.match(/;\s*filename\*=UTF-8''([^;\s]+)/i);
  if (fnStar?.[1] !== undefined) {
    try {
      out.filename = decodeURIComponent(fnStar[1]);
    } catch {
      out.filename = fnStar[1];
    }
  } else {
    const fnMatch =
      headerVal.match(/;\s*filename="([^"]*)"/i) ?? headerVal.match(/;\s*filename=([^;\s]+)/i);
    if (fnMatch?.[1] !== undefined) {
      out.filename = fnMatch[1];
    }
  }
  return out;
}

const HEADER_SEP = Buffer.from('\r\n\r\n');

/**
 * Binary-safe RFC 7578 multipart/form-data parser using Buffer.indexOf (C++ memmem).
 * Preserves exact bytes for uploaded files without UTF-8 decoding corruption.
 */
export function parseMultipartFormData(
  raw: Buffer,
  contentType: string,
): Record<string, unknown> {
  const boundary = extractBoundary(contentType);
  if (!boundary) {
    throw new BodyParseError('Invalid multipart/form-data: missing boundary');
  }

  const delim = Buffer.from(`--${boundary}`);
  const out: Record<string, unknown> = Object.create(null);

  let pos = raw.indexOf(delim, 0);
  if (pos === -1) {
    throw new BodyParseError('Invalid multipart/form-data: boundary not found');
  }

  while (pos !== -1) {
    pos += delim.length;
    // Final boundary "--<boundary>--"
    if (pos + 1 < raw.length && raw[pos] === 45 && raw[pos + 1] === 45) {
      break;
    }
    // Skip CRLF after boundary
    if (pos + 1 < raw.length && raw[pos] === 13 && raw[pos + 1] === 10) {
      pos += 2;
    } else if (pos < raw.length && raw[pos] === 10) {
      pos += 1;
    }

    const nextDelim = raw.indexOf(delim, pos);
    if (nextDelim === -1) break;

    const hdrEnd = raw.indexOf(HEADER_SEP, pos);
    if (hdrEnd === -1 || hdrEnd > nextDelim) {
      pos = nextDelim;
      continue;
    }

    const headerStr = raw.toString('utf8', pos, hdrEnd);
    const bodyStart = hdrEnd + 4;
    let bodyEnd = nextDelim;
    // Trim single trailing CRLF before next boundary
    if (bodyEnd >= bodyStart + 2 && raw[bodyEnd - 2] === 13 && raw[bodyEnd - 1] === 10) {
      bodyEnd -= 2;
    } else if (bodyEnd >= bodyStart + 1 && raw[bodyEnd - 1] === 10) {
      bodyEnd -= 1;
    }

    let disposition = '';
    let partCt = '';
    for (const line of headerStr.split('\r\n')) {
      const colon = line.indexOf(':');
      if (colon === -1) continue;
      const key = line.slice(0, colon).trim().toLowerCase();
      const val = line.slice(colon + 1).trim();
      if (key === 'content-disposition') disposition = val;
      else if (key === 'content-type') partCt = val;
    }

    const { name, filename } = parseDispositionParams(disposition);
    if (name && name !== '__proto__' && name !== 'constructor' && name !== 'prototype') {
      let value: unknown;
      if (filename !== undefined) {
        const bytes = new Uint8Array(bodyEnd - bodyStart);
        raw.copy(bytes, 0, bodyStart, bodyEnd);
        value = createUploadedFile(
          name,
          filename,
          partCt || 'application/octet-stream',
          bytes,
        );
      } else {
        value = raw.toString('utf8', bodyStart, bodyEnd);
      }

      const existing = out[name];
      if (existing === undefined) {
        out[name] = value;
      } else if (Array.isArray(existing)) {
        existing.push(value);
      } else {
        out[name] = [existing, value];
      }
    }

    pos = nextDelim;
  }

  return out;
}

function isUploadedFileLike(v: unknown): v is UploadedFile {
  return (
    typeof v === 'object' &&
    v !== null &&
    'data' in v &&
    (v as any).data instanceof Uint8Array &&
    typeof (v as any).filename === 'string'
  );
}

/**
 * Serializes a Web FormData or plain object with files/binary into multipart/form-data bytes.
 */
export async function serializeMultipartFormData(
  input: FormData | Record<string, unknown>,
): Promise<{ body: Buffer; contentType: string }> {
  const boundary = `----rppBoundary${Date.now().toString(36)}${Math.random().toString(36).slice(2, 10)}`;
  const chunks: Buffer[] = [];

  const appendEntry = async (key: string, val: unknown): Promise<void> => {
    if (val === undefined || val === null) return;
    const safeKey = key.replace(/["\r\n]/g, '_');

    if (typeof Blob !== 'undefined' && val instanceof Blob) {
      const filename = ('name' in val && typeof (val as File).name === 'string'
        ? (val as File).name
        : 'blob'
      ).replace(/["\r\n]/g, '_');
      const ct = val.type || 'application/octet-stream';
      const bytes = Buffer.from(await val.arrayBuffer());
      chunks.push(
        Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="${safeKey}"; filename="${filename}"\r\nContent-Type: ${ct}\r\n\r\n`,
        ),
        bytes,
        Buffer.from('\r\n'),
      );
      return;
    }

    if (isUploadedFileLike(val)) {
      const filename = val.filename.replace(/["\r\n]/g, '_');
      const ct = val.contentType || 'application/octet-stream';
      chunks.push(
        Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="${safeKey}"; filename="${filename}"\r\nContent-Type: ${ct}\r\n\r\n`,
        ),
        Buffer.from(val.data.buffer, val.data.byteOffset, val.data.byteLength),
        Buffer.from('\r\n'),
      );
      return;
    }

    if (val instanceof Uint8Array) {
      chunks.push(
        Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="${safeKey}"; filename="file.bin"\r\nContent-Type: application/octet-stream\r\n\r\n`,
        ),
        Buffer.from(val.buffer, val.byteOffset, val.byteLength),
        Buffer.from('\r\n'),
      );
      return;
    }

    chunks.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${safeKey}"\r\n\r\n${String(val)}\r\n`,
      ),
    );
  };

  if (typeof FormData !== 'undefined' && input instanceof FormData) {
    for (const [k, v] of input.entries()) {
      await appendEntry(k, v);
    }
  } else {
    for (const [k, v] of Object.entries(input)) {
      if (Array.isArray(v)) {
        for (const item of v) await appendEntry(k, item);
      } else {
        await appendEntry(k, v);
      }
    }
  }

  chunks.push(Buffer.from(`--${boundary}--\r\n`));
  return {
    body: Buffer.concat(chunks),
    contentType: `multipart/form-data; boundary=${boundary}`,
  };
}

export function objectHasBinaryOrFile(data: Record<string, unknown>): boolean {
  for (const val of Object.values(data)) {
    if (
      val instanceof Uint8Array ||
      isUploadedFileLike(val) ||
      (typeof Blob !== 'undefined' && val instanceof Blob)
    ) {
      return true;
    }
    if (Array.isArray(val)) {
      for (const item of val) {
        if (
          item instanceof Uint8Array ||
          isUploadedFileLike(item) ||
          (typeof Blob !== 'undefined' && item instanceof Blob)
        ) {
          return true;
        }
      }
    }
  }
  return false;
}

export function classifyContentTypeString(ctHeader: string | undefined): number {
  if (!ctHeader) return IN_CT_NONE;
  const base = ctHeader.split(';', 1)[0]?.trim().toLowerCase() ?? '';
  if (base === 'application/json' || base.endsWith('+json')) return IN_CT_JSON;
  if (base === 'application/toml' || base === 'text/toml') return IN_CT_TOML;
  if (base === 'application/x-www-form-urlencoded') return IN_CT_FORM_URLENC;
  if (base === 'multipart/form-data') return IN_CT_MULTIPART;
  if (
    base === 'application/octet-stream' ||
    base === 'application/pdf' ||
    base === 'application/zip' ||
    base === 'application/gzip' ||
    base.startsWith('image/') ||
    base.startsWith('audio/') ||
    base.startsWith('video/') ||
    base.startsWith('font/')
  ) {
    return IN_CT_BINARY;
  }
  if (base.startsWith('text/')) return IN_CT_TEXT;
  return IN_CT_NONE;
}

export function parseStructuredBody(
  rawBytes: Buffer,
  inCt: number,
  contentTypeHeader: string | undefined,
  strictJsonOnDefault: boolean,
): unknown {
  if (inCt === IN_CT_BINARY) {
    return rawBytes;
  }
  if (inCt === IN_CT_MULTIPART) {
    return parseMultipartFormData(rawBytes, contentTypeHeader ?? '');
  }
  const str = rawBytes.toString('utf8');
  if (inCt === IN_CT_TOML) {
    return parseToml(str);
  }
  if (inCt === IN_CT_FORM_URLENC) {
    return parseQueryString(str);
  }
  if (inCt === IN_CT_TEXT) {
    return str;
  }
  if (inCt === IN_CT_JSON || strictJsonOnDefault) {
    try {
      return JSON.parse(str);
    } catch (err) {
      throw new BodyParseError(
        err instanceof Error ? `Invalid JSON: ${err.message}` : 'Invalid JSON',
      );
    }
  }
  // IN_CT_NONE without schema: try JSON if it looks like JSON, else return string
  try {
    return JSON.parse(str);
  } catch {
    return str;
  }
}
