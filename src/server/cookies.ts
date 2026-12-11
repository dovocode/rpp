import { loadNativeBinding } from './native.js';

export interface CookieOptions {
  readonly maxAge?: number;
  readonly expires?: Date;
  readonly path?: string;
  readonly domain?: string;
  readonly httpOnly?: boolean;
  readonly secure?: boolean;
  readonly sameSite?: 'Strict' | 'Lax' | 'None' | 'strict' | 'lax' | 'none';
  readonly partitioned?: boolean;
  /** Sign cookie value with HMAC-SHA256 using this secret (verified in constant time in Rust). */
  readonly secret?: string;
}

const VALID_COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export function signCookieValue(value: string, secret: string): string {
  return loadNativeBinding().signCookie(value, secret);
}

export function verifyCookieValue(signed: string, secret: string): string | null {
  return loadNativeBinding().verifyCookie(signed, secret);
}

/**
 * Fast RFC 6265 Cookie header parser.
 * Avoids regex/split array overhead and skips decodeURIComponent when `%` is absent.
 */
export function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  if (!cookieHeader) return out;
  const len = cookieHeader.length;
  let pos = 0;

  while (pos < len) {
    while (pos < len && (cookieHeader.charCodeAt(pos) === 32 || cookieHeader.charCodeAt(pos) === 9)) {
      pos++;
    }
    if (pos >= len) break;

    let semi = cookieHeader.indexOf(';', pos);
    if (semi === -1) semi = len;

    const eq = cookieHeader.indexOf('=', pos);
    if (eq !== -1 && eq < semi) {
      let keyEnd = eq;
      while (keyEnd > pos && cookieHeader.charCodeAt(keyEnd - 1) === 32) keyEnd--;
      const key = cookieHeader.slice(pos, keyEnd);

      let valStart = eq + 1;
      while (valStart < semi && cookieHeader.charCodeAt(valStart) === 32) valStart++;
      let valEnd = semi;
      while (valEnd > valStart && cookieHeader.charCodeAt(valEnd - 1) === 32) valEnd--;

      if (
        valEnd - valStart >= 2 &&
        cookieHeader.charCodeAt(valStart) === 34 &&
        cookieHeader.charCodeAt(valEnd - 1) === 34
      ) {
        valStart++;
        valEnd--;
      }

      if (key && key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
        const rawVal = cookieHeader.slice(valStart, valEnd);
        if (rawVal.indexOf('%') !== -1) {
          try {
            out[key] = decodeURIComponent(rawVal);
          } catch {
            out[key] = rawVal;
          }
        } else {
          out[key] = rawVal;
        }
      }
    }

    pos = semi + 1;
  }

  return out;
}

export function serializeCookie(
  name: string,
  value: string,
  options: CookieOptions = {},
): string {
  if (!VALID_COOKIE_NAME_RE.test(name)) {
    throw new TypeError(`Invalid cookie name: ${JSON.stringify(name)}`);
  }

  const finalValue = options.secret ? signCookieValue(value, options.secret) : value;
  const encodedVal = encodeURIComponent(finalValue);
  let header = `${name}=${encodedVal}`;

  if (options.maxAge !== undefined) {
    if (!Number.isFinite(options.maxAge)) {
      throw new TypeError('Cookie maxAge must be a finite number');
    }
    header += `; Max-Age=${Math.floor(options.maxAge)}`;
  }

  if (options.domain) {
    if (/[\r\n;]/.test(options.domain)) throw new TypeError('Invalid cookie domain');
    header += `; Domain=${options.domain}`;
  }

  const path = options.path ?? '/';
  if (/[\r\n;]/.test(path)) throw new TypeError('Invalid cookie path');
  header += `; Path=${path}`;

  if (options.expires) {
    header += `; Expires=${options.expires.toUTCString()}`;
  }

  const sameSite = options.sameSite
    ? options.sameSite.charAt(0).toUpperCase() + options.sameSite.slice(1).toLowerCase()
    : undefined;

  if (sameSite === 'None' && !options.secure) {
    throw new TypeError('Cookie with SameSite=None requires secure: true');
  }
  if (options.partitioned && !options.secure) {
    throw new TypeError('Partitioned cookie requires secure: true');
  }

  if (options.httpOnly) header += '; HttpOnly';
  if (options.secure) header += '; Secure';
  if (sameSite) header += `; SameSite=${sameSite}`;
  if (options.partitioned) header += '; Partitioned';

  return header;
}
