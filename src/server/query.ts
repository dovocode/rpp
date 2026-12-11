/**
 * Fast query string parser avoiding URLSearchParams allocation overhead.
 * Decodes `+` -> space and `%XX` only when present.
 */
export function parseQueryString(raw: string): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  const len = raw.length;
  if (len === 0) return out;

  let start = 0;
  while (start < len) {
    let amp = raw.indexOf('&', start);
    if (amp === -1) amp = len;

    if (amp > start) {
      const eq = raw.indexOf('=', start);
      let key: string;
      let val: string;
      if (eq === -1 || eq > amp) {
        key = decodeQueryPart(raw.slice(start, amp));
        val = '';
      } else {
        key = decodeQueryPart(raw.slice(start, eq));
        val = decodeQueryPart(raw.slice(eq + 1, amp));
      }
      if (key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
        out[key] = val;
      }
    }
    start = amp + 1;
  }
  return out;
}

function decodeQueryPart(str: string): string {
  if (str.indexOf('%') === -1 && str.indexOf('+') === -1) {
    return str;
  }
  const spaced = str.indexOf('+') !== -1 ? str.replace(/\+/g, ' ') : str;
  if (spaced.indexOf('%') === -1) return spaced;
  try {
    return decodeURIComponent(spaced);
  } catch {
    return spaced;
  }
}

/**
 * Unpacks NUL-delimited lowercase header pairs packed by Rust:
 * "name\0value\0name2\0value2\0"
 */
export function parsePackedHeaders(raw: string): Record<string, string> {
  const out: Record<string, string> = Object.create(null);
  const len = raw.length;
  let pos = 0;
  while (pos < len) {
    const kEnd = raw.indexOf('\0', pos);
    if (kEnd === -1) break;
    const key = raw.slice(pos, kEnd);
    const vStart = kEnd + 1;
    const vEnd = raw.indexOf('\0', vStart);
    if (vEnd === -1) break;
    const val = raw.slice(vStart, vEnd);
    if (key !== '__proto__' && key !== 'constructor' && key !== 'prototype') {
      const existing = out[key];
      if (existing !== undefined) {
        out[key] = key === 'cookie' ? `${existing}; ${val}` : `${existing}, ${val}`;
      } else {
        out[key] = val;
      }
    }
    pos = vEnd + 1;
  }
  return out;
}
