//! Zero-allocation native RFC 9114 (HTTP/3) + RFC 9204 (QPACK stateless) server directly on `quinn`.
//!
//! Why direct on `quinn`:
//! - Eliminates `h3` + `h3-quinn` per-stream heap allocations (`ReusableBoxFuture`, `FrameStream`,
//!   `Arc<RequestEnd>`, `HeaderMap`, `Uri`, `Bytes::copy_from_slice`, `BytesMut` QPACK scratch).
//! - Skips decoding unused request headers when the matched route does not need them (matching
//!   our HTTP/1.1 hot path).
//! - Encodes the entire HTTP/3 response (`HEADERS` frame with static QPACK indices + cached `Date`
//!   + `DATA` frame) into a single contiguous buffer and flushes `HEADERS + DATA + FIN` in ONE
//!   `quinn::SendStream::write_all` + `finish()` call (1 QUIC connection lock instead of 5).
//!
//! Advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` and `SETTINGS_QPACK_BLOCKED_STREAMS = 0`
//! on the HTTP/3 control stream (identical to `h3` 0.0.9 stateless QPACK), ensuring 100%
//! interoperability with browsers, curl, `h3`, `quiche`, and `nghttp3`.

use crate::http::{
    classify_content_type, BodyStreamRx, DateCache, HttpResponse, InFlightIoGuard, PendingRequest,
    RequestDispatcher, ResponseSink, ServerConfig, SmallBytes, CT_FORM_URLENC, CT_HTML, CT_JSON,
    CT_NONE, CT_OCTET, CT_TEXT, CT_TOML, IN_CT_JSON, IN_CT_MULTIPART, IN_CT_NONE,
};
use crate::middleware::{
    encoding_header_value, NativeMiddlewareStack, RateLimitDecision, ENC_NONE,
};
use crate::router::{
    method_to_index, AppRouter, PackedParams, FLAG_NEEDS_BODY, FLAG_NEEDS_HEADERS, FLAG_NEEDS_IP,
    FLAG_NEEDS_PATH, FLAG_NEEDS_QUERY, FLAG_STREAM_BODY, METHOD_GET, METHOD_HEAD, METHOD_OPTIONS,
    NOT_FOUND_ROUTE_ID,
};
use std::sync::{Arc, OnceLock};
use tokio::sync::{mpsc, oneshot, watch};

// HTTP/3 Control stream payload:
// Stream type 0x00 (Control) + Frame type 0x04 (SETTINGS) + Len 0x04
// + SETTINGS_QPACK_MAX_TABLE_CAPACITY (0x01) = 0 + SETTINGS_QPACK_BLOCKED_STREAMS (0x07) = 0
const SERVER_CONTROL_PREFIX: &[u8] = &[0x00, 0x04, 0x04, 0x01, 0x00, 0x07, 0x00];
const SERVER_GOAWAY_FRAME: &[u8] = &[0x07, 0x01, 0x00];

// Pre-encoded QPACK field lines for common Content-Type values
// Static table index 44 = ("content-type", "application/dns-message") -> name ref: 0x5f, 44-15=29
const QPACK_CT_TEXT: &[u8] =
    b"\x5f\x1d\x19text/plain; charset=utf-8";
const QPACK_CT_JSON: &[u8] =
    b"\x5f\x1d\x1fapplication/json; charset=utf-8";
const QPACK_CT_HTML: &[u8] = &[0xf4]; // Static index 52: text/html; charset=utf-8 (1 byte!)
const QPACK_CT_OCTET: &[u8] =
    b"\x5f\x1d\x18application/octet-stream";
const QPACK_CT_TOML: &[u8] =
    b"\x5f\x1d\x1fapplication/toml; charset=utf-8";
const QPACK_CT_FORM: &[u8] =
    b"\x5f\x1d\x30application/x-www-form-urlencoded; charset=utf-8";

// RFC 9204 Appendix A: Static Table (99 entries, 0..=98)
const QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),                                                    // 0
    (b":path", b"/"),                                                        // 1
    (b"age", b"0"),                                                          // 2
    (b"content-disposition", b""),                                           // 3
    (b"content-length", b"0"),                                               // 4
    (b"cookie", b""),                                                        // 5
    (b"date", b""),                                                          // 6
    (b"etag", b""),                                                          // 7
    (b"if-modified-since", b""),                                             // 8
    (b"if-none-match", b""),                                                 // 9
    (b"last-modified", b""),                                                 // 10
    (b"link", b""),                                                          // 11
    (b"location", b""),                                                      // 12
    (b"referer", b""),                                                       // 13
    (b"set-cookie", b""),                                                    // 14
    (b":method", b"CONNECT"),                                                // 15
    (b":method", b"DELETE"),                                                 // 16
    (b":method", b"GET"),                                                    // 17
    (b":method", b"HEAD"),                                                   // 18
    (b":method", b"OPTIONS"),                                                // 19
    (b":method", b"POST"),                                                   // 20
    (b":method", b"PUT"),                                                    // 21
    (b":scheme", b"http"),                                                   // 22
    (b":scheme", b"https"),                                                  // 23
    (b":status", b"103"),                                                    // 24
    (b":status", b"200"),                                                    // 25
    (b":status", b"304"),                                                    // 26
    (b":status", b"404"),                                                    // 27
    (b":status", b"503"),                                                    // 28
    (b"accept", b"*/*"),                                                     // 29
    (b"accept", b"application/dns-message"),                                 // 30
    (b"accept-encoding", b"gzip, deflate, br"),                              // 31
    (b"accept-ranges", b"bytes"),                                            // 32
    (b"access-control-allow-headers", b"cache-control"),                     // 33
    (b"access-control-allow-headers", b"content-type"),                      // 34
    (b"access-control-allow-origin", b"*"),                                  // 35
    (b"cache-control", b"max-age=0"),                                        // 36
    (b"cache-control", b"max-age=2592000"),                                  // 37
    (b"cache-control", b"max-age=604800"),                                   // 38
    (b"cache-control", b"no-cache"),                                         // 39
    (b"cache-control", b"no-store"),                                         // 40
    (b"cache-control", b"public, max-age=31536000"),                         // 41
    (b"content-encoding", b"br"),                                            // 42
    (b"content-encoding", b"gzip"),                                          // 43
    (b"content-type", b"application/dns-message"),                           // 44
    (b"content-type", b"application/javascript"),                            // 45
    (b"content-type", b"application/json"),                                  // 46
    (b"content-type", b"application/x-www-form-urlencoded"),                 // 47
    (b"content-type", b"image/gif"),                                         // 48
    (b"content-type", b"image/jpeg"),                                        // 49
    (b"content-type", b"image/png"),                                         // 50
    (b"content-type", b"text/css"),                                          // 51
    (b"content-type", b"text/html; charset=utf-8"),                          // 52
    (b"content-type", b"text/plain"),                                        // 53
    (b"content-type", b"text/plain;charset=utf-8"),                          // 54
    (b"range", b"bytes=0-"),                                                 // 55
    (b"strict-transport-security", b"max-age=31536000"),                     // 56
    (b"strict-transport-security", b"max-age=31536000; includesubdomains"),  // 57
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),                                                                       // 58
    (b"vary", b"accept-encoding"),                                           // 59
    (b"vary", b"origin"),                                                    // 60
    (b"x-content-type-options", b"nosniff"),                                 // 61
    (b"x-xss-protection", b"1; mode=block"),                                 // 62
    (b":status", b"100"),                                                    // 63
    (b":status", b"204"),                                                    // 64
    (b":status", b"206"),                                                    // 65
    (b":status", b"302"),                                                    // 66
    (b":status", b"400"),                                                    // 67
    (b":status", b"403"),                                                    // 68
    (b":status", b"421"),                                                    // 69
    (b":status", b"425"),                                                    // 70
    (b":status", b"500"),                                                    // 71
    (b"accept-language", b""),                                               // 72
    (b"access-control-allow-credentials", b"FALSE"),                         // 73
    (b"access-control-allow-credentials", b"TRUE"),                          // 74
    (b"access-control-allow-headers", b"*"),                                 // 75
    (b"access-control-allow-methods", b"get"),                               // 76
    (b"access-control-allow-methods", b"get, post, options"),                // 77
    (b"access-control-allow-methods", b"options"),                           // 78
    (b"access-control-expose-headers", b"content-length"),                   // 79
    (b"access-control-request-headers", b"content-type"),                    // 80
    (b"access-control-request-method", b"get"),                              // 81
    (b"access-control-request-method", b"post"),                             // 82
    (b"alt-svc", b"clear"),                                                  // 83
    (b"authorization", b""),                                                 // 84
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),                                                                       // 85
    (b"early-data", b"1"),                                                   // 86
    (b"expect-ct", b""),                                                     // 87
    (b"forwarded", b""),                                                     // 88
    (b"if-range", b""),                                                      // 89
    (b"origin", b""),                                                        // 90
    (b"purpose", b"prefetch"),                                               // 91
    (b"server", b""),                                                        // 92
    (b"timing-allow-origin", b"*"),                                          // 93
    (b"upgrade-insecure-requests", b"1"),                                    // 94
    (b"user-agent", b""),                                                    // 95
    (b"x-forwarded-for", b""),                                               // 96
    (b"x-frame-options", b"deny"),                                           // 97
    (b"x-frame-options", b"sameorigin"),                                     // 98
];

// RFC 7541 Appendix B: Canonical Huffman codes (256 byte symbols)
const HUFFMAN_CODES: [u32; 256] = [
    0x1ff8, 0x7fffd8, 0xfffffe2, 0xfffffe3, 0xfffffe4, 0xfffffe5, 0xfffffe6, 0xfffffe7, 0xfffffe8,
    0xffffea, 0x3ffffffc, 0xfffffe9, 0xfffffea, 0x3ffffffd, 0xfffffeb, 0xfffffec, 0xfffffed,
    0xfffffee, 0xfffffef, 0xffffff0, 0xffffff1, 0xffffff2, 0x3ffffffe, 0xffffff3, 0xffffff4,
    0xffffff5, 0xffffff6, 0xffffff7, 0xffffff8, 0xffffff9, 0xffffffa, 0xffffffb, 0x14, 0x3f8,
    0x3f9, 0xffa, 0x1ff9, 0x15, 0xf8, 0x7fa, 0x3fa, 0x3fb, 0xf9, 0x7fb, 0xfa, 0x16, 0x17, 0x18,
    0x0, 0x1, 0x2, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x5c, 0xfb, 0x7ffc, 0x20, 0xffb,
    0x3fc, 0x1ffa, 0x21, 0x5d, 0x5e, 0x5f, 0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xfc, 0x73, 0xfd, 0x1ffb, 0x7fff0,
    0x1ffc, 0x3ffc, 0x22, 0x7ffd, 0x3, 0x23, 0x4, 0x24, 0x5, 0x25, 0x26, 0x27, 0x6, 0x74, 0x75,
    0x28, 0x29, 0x2a, 0x7, 0x2b, 0x76, 0x2c, 0x8, 0x9, 0x2d, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7ffe,
    0x7fc, 0x3ffd, 0x1ffd, 0xffffffc, 0xfffe6, 0x3fffd2, 0xfffe7, 0xfffe8, 0x3fffd3, 0x3fffd4,
    0x3fffd5, 0x7fffd9, 0x3fffd6, 0x7fffda, 0x7fffdb, 0x7fffdc, 0x7fffdd, 0x7fffde, 0xffffeb,
    0x7fffdf, 0xffffec, 0xffffed, 0x3fffd7, 0x7fffe0, 0xffffee, 0x7fffe1, 0x7fffe2, 0x7fffe3,
    0x7fffe4, 0x1fffdc, 0x3fffd8, 0x7fffe5, 0x3fffd9, 0x7fffe6, 0x7fffe7, 0xffffef, 0x3fffda,
    0x1fffdd, 0xfffe9, 0x3fffdb, 0x3fffdc, 0x7fffe8, 0x7fffe9, 0x1fffde, 0x7fffea, 0x3fffdd,
    0x3fffde, 0xfffff0, 0x1fffdf, 0x3fffdf, 0x7fffeb, 0x7fffec, 0x1fffe0, 0x1fffe1, 0x3fffe0,
    0x1fffe2, 0x7fffed, 0x3fffe1, 0x7fffee, 0x7fffef, 0xfffea, 0x3fffe2, 0x3fffe3, 0x3fffe4,
    0x7ffff0, 0x3fffe5, 0x3fffe6, 0x7ffff1, 0x3ffffe0, 0x3ffffe1, 0xfffeb, 0x7fff1, 0x3fffe7,
    0x7ffff2, 0x3fffe8, 0x1ffffec, 0x3ffffe2, 0x3ffffe3, 0x3ffffe4, 0x7ffffde, 0x7ffffdf,
    0x3ffffe5, 0xfffff1, 0x1ffffed, 0x7fff2, 0x1fffe3, 0x3ffffe6, 0x7ffffe0, 0x7ffffe1, 0x3ffffe7,
    0x7ffffe2, 0xfffff2, 0x1fffe4, 0x1fffe5, 0x3ffffe8, 0x3ffffe9, 0xffffffd, 0x7ffffe3, 0x7ffffe4,
    0x7ffffe5, 0xfffec, 0xfffff3, 0xfffed, 0x1fffe6, 0x3fffe9, 0x1fffe7, 0x1fffe8, 0x7ffff3,
    0x3fffea, 0x3fffeb, 0x1ffffee, 0x1ffffef, 0xfffff4, 0xfffff5, 0x3ffffea, 0x7ffff4, 0x3ffffeb,
    0x7ffffe6, 0x3ffffec, 0x3ffffed, 0x7ffffe7, 0x7ffffe8, 0x7ffffe9, 0x7ffffea, 0x7ffffeb,
    0xffffffe, 0x7ffffec, 0x7ffffed, 0x7ffffee, 0x7ffffef, 0x7fffff0, 0x3ffffee,
];

const HUFFMAN_LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];

#[derive(Clone, Copy)]
struct HuffNode {
    children: [u16; 2], // 0 = unset
    symbol: i16,        // -1 = internal node, 0..=255 = decoded byte
}

static HUFF_TRIE: OnceLock<Vec<HuffNode>> = OnceLock::new();

fn huffman_trie() -> &'static [HuffNode] {
    HUFF_TRIE.get_or_init(|| {
        let mut nodes = vec![HuffNode {
            children: [0, 0],
            symbol: -1,
        }];
        for sym in 0..256usize {
            let code = HUFFMAN_CODES[sym];
            let len = HUFFMAN_LENS[sym];
            let mut cur = 0usize;
            for bit_pos in (0..len).rev() {
                let bit = ((code >> bit_pos) & 1) as usize;
                let next = nodes[cur].children[bit] as usize;
                if next == 0 {
                    let idx = nodes.len() as u16;
                    nodes.push(HuffNode {
                        children: [0, 0],
                        symbol: -1,
                    });
                    nodes[cur].children[bit] = idx;
                    cur = idx as usize;
                } else {
                    cur = next;
                }
            }
            nodes[cur].symbol = sym as i16;
        }
        nodes
    })
}

fn decode_huffman(input: &[u8], out: &mut Vec<u8>) -> Result<(), ()> {
    let trie = huffman_trie();
    let mut node = 0usize;
    let mut bits_in_partial = 0u32;
    let mut partial_all_ones = true;

    for &byte in input {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            let next = trie[node].children[bit] as usize;
            if next == 0 {
                // Only valid if remaining bits are EOS (all 1s)
                if bit == 0 || !partial_all_ones {
                    return Err(());
                }
                bits_in_partial += 1;
                if bits_in_partial > 7 {
                    return Err(());
                }
                continue;
            }
            bits_in_partial += 1;
            if bit == 0 {
                partial_all_ones = false;
            }
            let sym = trie[next].symbol;
            if sym >= 0 {
                out.push(sym as u8);
                node = 0;
                bits_in_partial = 0;
                partial_all_ones = true;
            } else {
                node = next;
            }
        }
    }

    if bits_in_partial > 7 || (bits_in_partial > 0 && !partial_all_ones) {
        return Err(());
    }
    Ok(())
}

/// Decodes a QUIC variable-length integer (RFC 9000 §16).
/// Returns `Ok(Some((value, bytes_consumed)))`, `Ok(None)` if incomplete, `Err(())` if invalid.
#[inline]
fn decode_quic_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

#[inline]
fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16384 {
        out.push(((val >> 8) as u8) | 0x40);
        out.push((val & 0xff) as u8);
    } else if val < 1_073_741_824 {
        out.push(((val >> 24) as u8) | 0x80);
        out.push(((val >> 16) & 0xff) as u8);
        out.push(((val >> 8) & 0xff) as u8);
        out.push((val & 0xff) as u8);
    } else {
        out.push(((val >> 56) as u8) | 0xc0);
        out.push(((val >> 48) & 0xff) as u8);
        out.push(((val >> 40) & 0xff) as u8);
        out.push(((val >> 32) & 0xff) as u8);
        out.push(((val >> 24) & 0xff) as u8);
        out.push(((val >> 16) & 0xff) as u8);
        out.push(((val >> 8) & 0xff) as u8);
        out.push((val & 0xff) as u8);
    }
}

/// Decodes an HPACK/QPACK N-bit prefixed integer (RFC 7541 §5.1).
#[inline]
fn decode_prefix_int(buf: &[u8], prefix_bits: u8) -> Result<(usize, usize), ()> {
    if buf.is_empty() {
        return Err(());
    }
    let max_prefix = ((1u16 << prefix_bits) - 1) as u8;
    let first = buf[0] & max_prefix;
    if first < max_prefix {
        return Ok((first as usize, 1));
    }
    let mut val = first as usize;
    let mut m = 0u32;
    let mut pos = 1usize;
    while pos < buf.len() {
        let b = buf[pos];
        pos += 1;
        if m >= 28 {
            return Err(());
        }
        val = val.checked_add(((b & 0x7f) as usize) << m).ok_or(())?;
        if (b & 0x80) == 0 {
            return Ok((val, pos));
        }
        m += 7;
    }
    Err(())
}

#[inline]
fn encode_prefix_int(mut val: usize, prefix_bits: u8, first_byte_mask: u8, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_byte_mask | (val as u8));
    } else {
        out.push(first_byte_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

/// Decodes a QPACK string literal (plain or Huffman) with an N-bit length prefix.
/// Returns `(slice_or_decoded_offset, bytes_consumed)`.
enum DecodedStr<'a> {
    Borrowed(&'a [u8]),
    Owned(usize, usize), // (start, end) in scratch Vec
}

impl<'a> DecodedStr<'a> {
    #[inline]
    fn as_bytes<'b>(&'b self, scratch: &'b [u8]) -> &'b [u8]
    where
        'a: 'b,
    {
        match *self {
            DecodedStr::Borrowed(s) => s,
            DecodedStr::Owned(start, end) => &scratch[start..end],
        }
    }
}

#[inline]
fn decode_qpack_string<'a>(
    buf: &'a [u8],
    len_prefix_bits: u8,
    huff_bit_mask: u8,
    scratch: &mut Vec<u8>,
) -> Result<(DecodedStr<'a>, usize), ()> {
    if buf.is_empty() {
        return Err(());
    }
    let is_huff = (buf[0] & huff_bit_mask) != 0;
    let (slen, consumed) = decode_prefix_int(buf, len_prefix_bits)?;
    let end = consumed.checked_add(slen).ok_or(())?;
    if end > buf.len() {
        return Err(());
    }
    let raw = &buf[consumed..end];
    if !is_huff {
        Ok((DecodedStr::Borrowed(raw), end))
    } else {
        let start = scratch.len();
        decode_huffman(raw, scratch)?;
        let finish = scratch.len();
        Ok((DecodedStr::Owned(start, finish), end))
    }
}

struct ParsedH3Headers<'a> {
    method_idx: Option<usize>,
    path_raw: DecodedStr<'a>,
    has_path: bool,
    content_type: Option<DecodedStr<'a>>,
    headers: Vec<(DecodedStr<'a>, DecodedStr<'a>)>,
}

fn decode_qpack_request_headers<'a>(
    block: &'a [u8],
    collect_all_headers: bool,
    scratch: &mut Vec<u8>,
) -> Result<ParsedH3Headers<'a>, ()> {
    // Field Section Prefix (RFC 9204 §4.5.1):
    // Required Insert Count (8-bit prefix) + Delta Base (7-bit prefix)
    let (ric, n1) = decode_prefix_int(block, 8)?;
    if ric != 0 {
        // Dynamic table capacity was advertised as 0
        return Err(());
    }
    let (_delta_base, n2) = decode_prefix_int(&block[n1..], 7)?;
    let mut pos = n1 + n2;

    let mut method_idx: Option<usize> = None;
    let mut path_raw = DecodedStr::Borrowed(b"/");
    let mut has_path = false;
    let mut content_type: Option<DecodedStr<'a>> = None;
    let mut headers = if collect_all_headers {
        Vec::with_capacity(8)
    } else {
        Vec::new()
    };

    while pos < block.len() {
        let b = block[pos];
        if (b & 0xc0) == 0xc0 {
            // 11xxxxxx: Indexed Field Line (Static Table, 6-bit prefix)
            let (idx, c) = decode_prefix_int(&block[pos..], 6)?;
            pos += c;
            if idx >= QPACK_STATIC_TABLE.len() {
                return Err(());
            }
            match idx {
                17 => method_idx = Some(METHOD_GET),
                20 => method_idx = Some(crate::router::METHOD_POST),
                21 => method_idx = Some(crate::router::METHOD_PUT),
                16 => method_idx = Some(crate::router::METHOD_DELETE),
                18 => method_idx = Some(METHOD_HEAD),
                19 => method_idx = Some(METHOD_OPTIONS),
                1 => {
                    path_raw = DecodedStr::Borrowed(b"/");
                    has_path = true;
                }
                0 | 22 | 23 => {} // :authority, :scheme
                44..=54 => {
                    let (n, v) = QPACK_STATIC_TABLE[idx];
                    content_type = Some(DecodedStr::Borrowed(v));
                    if collect_all_headers {
                        headers.push((DecodedStr::Borrowed(n), DecodedStr::Borrowed(v)));
                    }
                }
                _ => {
                    let (n, v) = QPACK_STATIC_TABLE[idx];
                    if n == b":method" {
                        if let Ok(ms) = std::str::from_utf8(v) {
                            method_idx = method_to_index(ms);
                        }
                    } else if collect_all_headers && !n.starts_with(b":") {
                        headers.push((DecodedStr::Borrowed(n), DecodedStr::Borrowed(v)));
                    }
                }
            }
        } else if (b & 0xd0) == 0x50 {
            // 01NTxxxx with T=1 (Static Name Reference, 4-bit prefix)
            let (idx, c) = decode_prefix_int(&block[pos..], 4)?;
            pos += c;
            if idx >= QPACK_STATIC_TABLE.len() {
                return Err(());
            }
            let (val, vc) = decode_qpack_string(&block[pos..], 7, 0x80, scratch)?;
            pos += vc;
            match idx {
                1 => {
                    path_raw = val;
                    has_path = true;
                }
                15..=21 => {
                    if let Ok(ms) = std::str::from_utf8(val.as_bytes(scratch)) {
                        method_idx = method_to_index(ms);
                    }
                }
                0 | 22 | 23 => {} // :authority, :scheme
                44..=54 => {
                    if collect_all_headers {
                        let name = DecodedStr::Borrowed(QPACK_STATIC_TABLE[idx].0);
                        let val_copy = match val {
                            DecodedStr::Borrowed(s) => DecodedStr::Borrowed(s),
                            DecodedStr::Owned(a, b) => DecodedStr::Owned(a, b),
                        };
                        headers.push((name, val_copy));
                    }
                    content_type = Some(val);
                }
                _ => {
                    if collect_all_headers {
                        let name_bytes = QPACK_STATIC_TABLE[idx].0;
                        if !name_bytes.starts_with(b":") {
                            headers.push((DecodedStr::Borrowed(name_bytes), val));
                        }
                    }
                }
            }
        } else if (b & 0xe0) == 0x20 {
            // 001NHxxx: Literal Field Line With Literal Name (3-bit name len prefix, H = 0x08)
            let (name, nc) = decode_qpack_string(&block[pos..], 3, 0x08, scratch)?;
            pos += nc;
            let (val, vc) = decode_qpack_string(&block[pos..], 7, 0x80, scratch)?;
            pos += vc;
            let nb = name.as_bytes(scratch);
            if nb == b":method" {
                if let Ok(ms) = std::str::from_utf8(val.as_bytes(scratch)) {
                    method_idx = method_to_index(ms);
                }
            } else if nb == b":path" {
                path_raw = val;
                has_path = true;
            } else if nb.starts_with(b":") {
                // Skip other pseudo-headers
            } else {
                if nb.eq_ignore_ascii_case(b"content-type") {
                    content_type = Some(match val {
                        DecodedStr::Borrowed(s) => DecodedStr::Borrowed(s),
                        DecodedStr::Owned(a, b) => DecodedStr::Owned(a, b),
                    });
                }
                if collect_all_headers {
                    headers.push((name, val));
                }
            }
        } else {
            // Dynamic table reference (not allowed when MAX_TABLE_CAPACITY == 0)
            return Err(());
        }
    }

    Ok(ParsedH3Headers {
        method_idx,
        path_raw,
        has_path,
        content_type,
        headers,
    })
}

#[inline]
fn encode_qpack_status(status: u16, out: &mut Vec<u8>) {
    match status {
        200 => out.push(0xd9),
        204 => out.extend_from_slice(&[0xff, 0x01]),
        304 => out.push(0xda),
        400 => out.extend_from_slice(&[0xff, 0x04]),
        403 => out.extend_from_slice(&[0xff, 0x05]),
        404 => out.push(0xdb),
        500 => out.extend_from_slice(&[0xff, 0x08]),
        503 => out.push(0xdc),
        other => {
            // Literal with static name ref index 24 (:status -> 0x5f, 24-15=9)
            out.push(0x5f);
            out.push(9);
            out.push(3);
            let mut itoa_buf = itoa::Buffer::new();
            out.extend_from_slice(itoa_buf.format(other).as_bytes());
        }
    }
}

#[inline]
fn encode_qpack_literal_header(name_lower: &[u8], val: &[u8], out: &mut Vec<u8>) {
    // 0010_0xxx: Literal name (H=0), 3-bit length prefix
    encode_prefix_int(name_lower.len(), 3, 0x20, out);
    out.extend_from_slice(name_lower);
    // 0xxx_xxxx: Literal value (H=0), 7-bit length prefix
    encode_prefix_int(val.len(), 7, 0x00, out);
    out.extend_from_slice(val);
}

#[inline]
fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

fn encode_raw_header_lines_qpack(raw: &[u8], out: &mut Vec<u8>) {
    if raw.is_empty() {
        return;
    }
    let mut lower_buf = Vec::with_capacity(64);
    for line in raw.split(|&b| b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        if let Some(colon) = memchr::memchr(b':', line) {
            let name_raw = trim_ascii_ws(&line[..colon]);
            let val_raw = trim_ascii_ws(&line[colon + 1..]);
            if name_raw.is_empty()
                || name_raw.eq_ignore_ascii_case(b"connection")
                || name_raw.eq_ignore_ascii_case(b"keep-alive")
                || name_raw.eq_ignore_ascii_case(b"transfer-encoding")
                || name_raw.eq_ignore_ascii_case(b"upgrade")
            {
                continue;
            }
            lower_buf.clear();
            for &b in name_raw {
                lower_buf.push(b.to_ascii_lowercase());
            }
            encode_qpack_literal_header(&lower_buf, val_raw, out);
        }
    }
}

/// Encodes a complete HTTP/3 response (`HEADERS` frame + `DATA` frame) into a SINGLE
/// heap buffer (`(buf, start_offset)`) ready for ONE `quinn::SendStream::write_all(&buf[start..])`!
#[allow(clippy::too_many_arguments)]
fn encode_h3_response_frame(
    resp: &HttpResponse,
    date_cache: &DateCache,
    is_head: bool,
    middlewares: Option<&NativeMiddlewareStack>,
    origin: Option<&[u8]>,
    rate_decision: Option<&RateLimitDecision>,
    req_id_header: Option<&[u8]>,
    accept_enc: u8,
) -> (Vec<u8>, usize) {
    let body_allowed = !is_head && resp.status != 204 && resp.status != 304;
    let raw_body = resp.body.as_slice();

    let mut compressed: Option<Vec<u8>> = None;
    let mut enc_val: Option<&'static str> = None;

    let extra_has_encoding = !resp.extra_headers.is_empty()
        && resp
            .extra_headers
            .windows(17)
            .any(|w| w.eq_ignore_ascii_case(b"content-encoding:"));

    if body_allowed && resp.content_type != CT_OCTET && accept_enc != ENC_NONE && !extra_has_encoding
    {
        if let Some(mws) = middlewares {
            if let Some(ref comp) = mws.compression {
                if let Some(encoded) = comp.compress(accept_enc, raw_body) {
                    if encoded.len() < raw_body.len() {
                        compressed = Some(encoded);
                        enc_val = encoding_header_value(accept_enc);
                    }
                }
            }
        }
    }

    let final_body: &[u8] = if !body_allowed {
        &[]
    } else if let Some(ref c) = compressed {
        c.as_slice()
    } else {
        raw_body
    };

    // Reserve 9 bytes of leading slack for `[0x01, varint(hdr_len)]` so we NEVER allocate a second Vec!
    const PREFIX_SLACK: usize = 9;
    let has_extra = middlewares.is_some() || !resp.extra_headers.is_empty();
    let est_cap = PREFIX_SLACK + (if has_extra { 384 } else { 112 }) + final_body.len() + 10;
    let mut wire = Vec::with_capacity(est_cap);
    wire.resize(PREFIX_SLACK, 0);

    // QPACK Field Section Prefix: Required Insert Count = 0, Delta Base = 0
    wire.push(0x00);
    wire.push(0x00);

    encode_qpack_status(resp.status, &mut wire);

    match resp.content_type {
        CT_TEXT => wire.extend_from_slice(QPACK_CT_TEXT),
        CT_JSON => wire.extend_from_slice(QPACK_CT_JSON),
        CT_HTML => wire.extend_from_slice(QPACK_CT_HTML),
        CT_OCTET => wire.extend_from_slice(QPACK_CT_OCTET),
        CT_TOML => wire.extend_from_slice(QPACK_CT_TOML),
        CT_FORM_URLENC => wire.extend_from_slice(QPACK_CT_FORM),
        _ => {}
    }

    if let Some(enc) = enc_val {
        match enc {
            "br" => wire.push(0xea),   // Static index 42: content-encoding: br
            "gzip" => wire.push(0xeb), // Static index 43: content-encoding: gzip
            other => encode_qpack_literal_header(b"content-encoding", other.as_bytes(), &mut wire),
        }
        wire.push(0xfb); // Static index 59: vary: accept-encoding
    }

    let extra_has_cl = !resp.extra_headers.is_empty()
        && resp
            .extra_headers
            .windows(15)
            .any(|w| w.eq_ignore_ascii_case(b"content-length:"));

    if resp.status != 204 && resp.status != 304 && !extra_has_cl {
        if final_body.is_empty() {
            wire.push(0xc4); // Static index 4: content-length: 0
        } else {
            let mut itoa_buf = itoa::Buffer::new();
            let cl_bytes = itoa_buf.format(final_body.len()).as_bytes();
            wire.push(0x54); // Static name ref index 4 (content-length)
            wire.push(cl_bytes.len() as u8);
            wire.extend_from_slice(cl_bytes);
        }
    }

    // Static name ref index 6 (date) + 29-byte cached IMF-fixdate
    let date_bytes = date_cache.current_date_bytes();
    wire.push(0x56);
    wire.push(29);
    wire.extend_from_slice(&date_bytes);

    if let Some(mws) = middlewares {
        let mut mw_buf = Vec::with_capacity(256);
        if let Some(ref cors) = mws.cors {
            cors.write_response_headers(origin, &mut mw_buf);
        }
        if let Some(ref sec) = mws.security_headers {
            sec.write_headers(&mut mw_buf);
        }
        if let (Some(ref rl), Some(dec)) = (&mws.rate_limiter, rate_decision) {
            rl.write_headers(dec, &mut mw_buf);
        }
        if let Some(ref rid) = mws.request_id {
            rid.write_header(req_id_header, &mut mw_buf);
        }
        encode_raw_header_lines_qpack(&mw_buf, &mut wire);
    }

    if !resp.extra_headers.is_empty() {
        encode_raw_header_lines_qpack(&resp.extra_headers, &mut wire);
    }

    // Write minimal `[0x01, varint(hdr_len)]` right before `PREFIX_SLACK`
    let hdr_len = (wire.len() - PREFIX_SLACK) as u64;
    let mut frame_hdr = [0u8; 9];
    frame_hdr[0] = 0x01; // Frame Type: HEADERS
    let fh_len = if hdr_len < 64 {
        frame_hdr[1] = hdr_len as u8;
        2
    } else if hdr_len < 16384 {
        frame_hdr[1] = ((hdr_len >> 8) as u8) | 0x40;
        frame_hdr[2] = (hdr_len & 0xff) as u8;
        3
    } else {
        frame_hdr[1] = ((hdr_len >> 24) as u8) | 0x80;
        frame_hdr[2] = ((hdr_len >> 16) & 0xff) as u8;
        frame_hdr[3] = ((hdr_len >> 8) & 0xff) as u8;
        frame_hdr[4] = (hdr_len & 0xff) as u8;
        5
    };
    let start_off = PREFIX_SLACK - fh_len;
    wire[start_off..PREFIX_SLACK].copy_from_slice(&frame_hdr[..fh_len]);

    if !final_body.is_empty() {
        wire.push(0x00); // Frame Type: DATA
        encode_quic_varint(final_body.len() as u64, &mut wire);
        wire.extend_from_slice(final_body);
    }

    (wire, start_off)
}

struct H3ConnCtx<D: RequestDispatcher> {
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
}

#[inline]
fn find_header<'a>(
    headers: &'a [(DecodedStr<'a>, DecodedStr<'a>)],
    scratch: &'a [u8],
    name_lower: &[u8],
) -> Option<&'a [u8]> {
    for (k, v) in headers {
        if k.as_bytes(scratch).eq_ignore_ascii_case(name_lower) {
            return Some(v.as_bytes(scratch));
        }
    }
    None
}

async fn write_h3_and_finish(send: &mut quinn::SendStream, wire: &[u8]) {
    if send.write_all(wire).await.is_ok() {
        let _ = send.finish();
    }
}

async fn handle_h3_bidi_stream<D: RequestDispatcher>(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    ctx: Arc<H3ConnCtx<D>>,
) {
    // Compact inline read buffer (256B keeps the spawned future tiny & L1-resident;
    // transparently spills to Vec<u8> for larger headers/bodies).
    let mut stack_buf = [0u8; 256];
    let mut filled = 0usize;
    let mut heap_buf: Option<Vec<u8>> = None;
    let mut eof = false;

    // Step 1: Read until we have the complete initial HEADERS frame
    let (hdr_start, hdr_end, after_hdr_pos) = loop {
        let cur: &[u8] = match heap_buf.as_deref() {
            Some(v) => v,
            None => &stack_buf[..filled],
        };

        // Parse frames until we see Frame Type 0x01 (HEADERS)
        let mut scan = 0usize;
        let mut found = None;
        while scan < cur.len() {
            let Some((ftype, c1)) = decode_quic_varint(&cur[scan..]) else {
                break;
            };
            let Some((flen, c2)) = decode_quic_varint(&cur[scan + c1..]) else {
                break;
            };
            let payload_start = scan + c1 + c2;
            let payload_end = match payload_start.checked_add(flen as usize) {
                Some(e) => e,
                None => return,
            };
            if payload_end > cur.len() {
                break;
            }
            if ftype == 0x01 {
                found = Some((payload_start, payload_end, payload_end));
                break;
            }
            // Skip unknown/GREASE frames before HEADERS
            scan = payload_end;
        }

        if let Some(f) = found {
            break f;
        }
        if eof {
            return;
        }

        if let Some(ref mut v) = heap_buf {
            let old_len = v.len();
            if old_len > ctx.config.max_body_bytes.saturating_add(65536) {
                let (wire, off) = encode_h3_response_frame(
                    &HttpResponse::simple_slice(413, CT_TEXT, b"Payload Too Large"),
                    &ctx.date_cache,
                    false,
                    None,
                    None,
                    None,
                    None,
                    ENC_NONE,
                );
                write_h3_and_finish(&mut send, &wire[off..]).await;
                return;
            }
            v.resize(old_len + 4096, 0);
            match recv.read(&mut v[old_len..]).await {
                Ok(Some(n)) => v.truncate(old_len + n),
                Ok(None) => {
                    v.truncate(old_len);
                    eof = true;
                }
                Err(_) => return,
            }
        } else if filled < stack_buf.len() {
            match recv.read(&mut stack_buf[filled..]).await {
                Ok(Some(n)) => filled += n,
                Ok(None) => eof = true,
                Err(_) => return,
            }
        } else {
            let mut v = Vec::with_capacity(4096);
            v.extend_from_slice(&stack_buf[..filled]);
            heap_buf = Some(v);
        }
    };

    // Step 2: Decode QPACK HEADERS frame
    let has_native_mw = !ctx.middlewares.is_empty();
    let has_static = !ctx.middlewares.static_files.is_empty();
    let collect_all_headers = has_native_mw || has_static || ctx.router.has_global_middleware;
    let mut scratch = Vec::new();
    let hdr_slice: &[u8] = match heap_buf.as_deref() {
        Some(v) => &v[hdr_start..hdr_end],
        None => &stack_buf[hdr_start..hdr_end],
    };

    let parsed = match decode_qpack_request_headers(hdr_slice, collect_all_headers, &mut scratch) {
        Ok(p) => p,
        Err(_) => {
            let (wire, off) = encode_h3_response_frame(
                &HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"),
                &ctx.date_cache,
                false,
                None,
                None,
                None,
                None,
                ENC_NONE,
            );
            write_h3_and_finish(&mut send, &wire[off..]).await;
            return;
        }
    };

    let Some(method_idx) = parsed.method_idx else {
        let (wire, off) = encode_h3_response_frame(
            &HttpResponse::simple_slice(405, CT_TEXT, b"Method Not Allowed"),
            &ctx.date_cache,
            false,
            None,
            None,
            None,
            None,
            ENC_NONE,
        );
        write_h3_and_finish(&mut send, &wire[off..]).await;
        return;
    };

    if !parsed.has_path {
        let (wire, off) = encode_h3_response_frame(
            &HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"),
            &ctx.date_cache,
            false,
            None,
            None,
            None,
            None,
            ENC_NONE,
        );
        write_h3_and_finish(&mut send, &wire[off..]).await;
        return;
    }

    let is_head = method_idx == METHOD_HEAD;
    let full_path_bytes = parsed.path_raw.as_bytes(&scratch);
    let Ok(full_path_str) = std::str::from_utf8(full_path_bytes) else {
        let (wire, off) = encode_h3_response_frame(
            &HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"),
            &ctx.date_cache,
            false,
            None,
            None,
            None,
            None,
            ENC_NONE,
        );
        write_h3_and_finish(&mut send, &wire[off..]).await;
        return;
    };

    let (path_str, query_opt) = match memchr::memchr(b'?', full_path_bytes) {
        Some(qpos) => (&full_path_str[..qpos], Some(&full_path_str[qpos + 1..])),
        None => (full_path_str, None),
    };

    // Step 3: Native Rust core middlewares (CORS, Rate Limit, JWT, Compression, Request-ID)
    let mut origin_owned: Option<Vec<u8>> = None;
    let mut rate_decision: Option<RateLimitDecision> = None;
    let mut req_id_owned: Option<Vec<u8>> = None;
    let mut accept_enc = ENC_NONE;
    let mut jwt_payload: Option<Vec<u8>> = None;

    if has_native_mw {
        let origin = if ctx.middlewares.cors.is_some() {
            find_header(&parsed.headers, &scratch, b"origin")
        } else {
            None
        };
        let ac_req_headers = if ctx.middlewares.cors.is_some() {
            find_header(&parsed.headers, &scratch, b"access-control-request-headers")
        } else {
            None
        };
        let auth_header = if ctx.middlewares.jwt_auth.is_some() {
            find_header(&parsed.headers, &scratch, b"authorization")
        } else {
            None
        };
        let cookie_joined: Option<Vec<u8>> = if ctx
            .middlewares
            .jwt_auth
            .as_ref()
            .and_then(|j| j.cookie_name())
            .is_some()
        {
            let mut joined: Option<Vec<u8>> = None;
            for (k, v) in &parsed.headers {
                if k.as_bytes(&scratch).eq_ignore_ascii_case(b"cookie") {
                    if let Some(ref mut buf) = joined {
                        buf.extend_from_slice(b"; ");
                        buf.extend_from_slice(v.as_bytes(&scratch));
                    } else {
                        joined = Some(v.as_bytes(&scratch).to_vec());
                    }
                }
            }
            joined
        } else {
            None
        };
        let cookie_header = cookie_joined.as_deref();
        if let Some(ref comp) = ctx.middlewares.compression {
            accept_enc = find_header(&parsed.headers, &scratch, b"accept-encoding")
                .map(|v| comp.negotiate(v))
                .unwrap_or(ENC_NONE);
        }
        let req_id_header = ctx.middlewares.request_id.as_ref().and_then(|r| {
            find_header(&parsed.headers, &scratch, r.header_name().as_bytes())
        });

        // 1. CORS Preflight -> 204
        if method_idx == METHOD_OPTIONS {
            if let Some(ref cors) = ctx.middlewares.cors {
                if origin.is_some() {
                    let mut extra = Vec::with_capacity(256);
                    cors.write_preflight_headers(origin, ac_req_headers, &mut extra);
                    if let Some(ref sec) = ctx.middlewares.security_headers {
                        sec.write_headers(&mut extra);
                    }
                    if let Some(ref rid) = ctx.middlewares.request_id {
                        rid.write_header(req_id_header, &mut extra);
                    }
                    let resp = HttpResponse {
                        status: 204,
                        content_type: CT_NONE,
                        body: SmallBytes::Empty,
                        extra_headers: extra,
                        stream_rx: None,
                    };
                    let (wire, off) = encode_h3_response_frame(
                        &resp,
                        &ctx.date_cache,
                        false,
                        None,
                        None,
                        None,
                        None,
                        ENC_NONE,
                    );
                    write_h3_and_finish(&mut send, &wire[off..]).await;
                    return;
                }
            }
        }

        // 2. Native Rate Limiter -> 429
        if let Some(ref rl) = ctx.middlewares.rate_limiter {
            let key_owned = rl
                .key_header_name()
                .and_then(|k| find_header(&parsed.headers, &scratch, k.as_bytes()))
                .and_then(|v| std::str::from_utf8(v).ok())
                .map(|s| s.trim().to_string());
            let key = key_owned.as_deref().unwrap_or(&ctx.peer_ip);
            let dec = rl.check(key);
            let allowed = dec.allowed;
            rate_decision = Some(dec);
            if !allowed {
                let (wire, off) = encode_h3_response_frame(
                    &HttpResponse::simple_slice(429, CT_JSON, b"{\"error\":\"Too Many Requests\"}"),
                    &ctx.date_cache,
                    is_head,
                    Some(&ctx.middlewares),
                    origin,
                    rate_decision.as_ref(),
                    req_id_header,
                    accept_enc,
                );
                write_h3_and_finish(&mut send, &wire[off..]).await;
                return;
            }
        }

        // 3. Native JWT Auth -> 401
        if let Some(ref jwt_mw) = ctx.middlewares.jwt_auth {
            if !jwt_mw.is_excluded(path_str) {
                match jwt_mw.authenticate(auth_header, cookie_header) {
                    Ok(payload) => jwt_payload = payload,
                    Err(reason) => {
                        let err_body = format!("{{\"error\":\"{reason}\"}}").into_bytes();
                        let (wire, off) = encode_h3_response_frame(
                            &HttpResponse::simple(401, CT_JSON, err_body),
                            &ctx.date_cache,
                            is_head,
                            Some(&ctx.middlewares),
                            origin,
                            rate_decision.as_ref(),
                            req_id_header,
                            accept_enc,
                        );
                        write_h3_and_finish(&mut send, &wire[off..]).await;
                        return;
                    }
                }
            }
        }

        origin_owned = origin.map(|o| o.to_vec());
        req_id_owned = req_id_header.map(|r| r.to_vec());
    }

    // Step 4: Radix-tree route lookup
    let matched = ctx.router.lookup(method_idx, path_str);

    // Native Rust static file serving on HTTP/3 (zero JS/V8 wakeup!)
    if matched.is_none() && has_static {
        let inm = find_header(&parsed.headers, &scratch, b"if-none-match");
        let ims = find_header(&parsed.headers, &scratch, b"if-modified-since");
        let rng = find_header(&parsed.headers, &scratch, b"range");
        let ae = find_header(&parsed.headers, &scratch, b"accept-encoding");
        if let Some(mut static_resp) = ctx
            .middlewares
            .static_files
            .try_serve(method_idx, path_str, inm, ims, rng, ae)
        {
            if let Some(mut stream_rx) = static_resp.stream_rx.take() {
                let (wire, off) = encode_h3_stream_headers_frame(
                    &static_resp,
                    &ctx.date_cache,
                    if has_native_mw { Some(&ctx.middlewares) } else { None },
                    origin_owned.as_deref(),
                    rate_decision.as_ref(),
                    req_id_owned.as_deref(),
                );
                if send.write_all(&wire[off..]).await.is_err() {
                    return;
                }
                if !is_head && static_resp.status != 204 && static_resp.status != 304 {
                    let mut frame_buf = Vec::with_capacity(4096);
                    while let Some(maybe_chunk) = stream_rx.recv().await {
                        let Some(chunk) = maybe_chunk else {
                            break;
                        };
                        if chunk.is_empty() {
                            continue;
                        }
                        frame_buf.clear();
                        frame_buf.push(0x00); // H3 DATA frame type
                        encode_quic_varint(chunk.len() as u64, &mut frame_buf);
                        frame_buf.extend_from_slice(&chunk);
                        if send.write_all(&frame_buf).await.is_err() {
                            return;
                        }
                    }
                }
                let _ = send.finish();
                return;
            }
            let (wire, off) = encode_h3_response_frame(
                &static_resp,
                &ctx.date_cache,
                is_head,
                if has_native_mw { Some(&ctx.middlewares) } else { None },
                origin_owned.as_deref(),
                rate_decision.as_ref(),
                req_id_owned.as_deref(),
                accept_enc,
            );
            write_h3_and_finish(&mut send, &wire[off..]).await;
            return;
        }
    }

    let (route_id, flags, params, body_validator) = match matched {
        None if !ctx.router.has_custom_not_found && !ctx.router.has_global_middleware => {
            let (wire, off) = encode_h3_response_frame(
                &HttpResponse::simple_slice(404, CT_JSON, b"{\"error\":\"Not Found\"}"),
                &ctx.date_cache,
                is_head,
                if has_native_mw { Some(&ctx.middlewares) } else { None },
                origin_owned.as_deref(),
                rate_decision.as_ref(),
                req_id_owned.as_deref(),
                accept_enc,
            );
            write_h3_and_finish(&mut send, &wire[off..]).await;
            return;
        }
        Some(m) => (
            m.entry.id,
            m.entry.flags,
            m.params,
            m.entry.body_validator.as_ref(),
        ),
        None => (
            NOT_FOUND_ROUTE_ID,
            FLAG_NEEDS_PATH | FLAG_NEEDS_QUERY | FLAG_NEEDS_HEADERS,
            PackedParams::Empty,
            None,
        ),
    };

    let owned_path = if (flags & FLAG_NEEDS_PATH) != 0 {
        Some(path_str.as_bytes().to_vec())
    } else {
        None
    };
    let owned_query = if (flags & FLAG_NEEDS_QUERY) != 0 {
        query_opt.map(|q| q.as_bytes().to_vec())
    } else {
        None
    };

    let in_ct = parsed
        .content_type
        .as_ref()
        .map(|ct| classify_content_type(ct.as_bytes(&scratch)))
        .unwrap_or(IN_CT_NONE);

    let needs_headers = (flags & FLAG_NEEDS_HEADERS) != 0
        || (in_ct == IN_CT_MULTIPART && (flags & FLAG_NEEDS_BODY) != 0);

    let packed_headers = if needs_headers {
        let mut hdrs_buf = Vec::with_capacity(256);
        if collect_all_headers {
            for (k, v) in &parsed.headers {
                hdrs_buf.extend_from_slice(k.as_bytes(&scratch));
                hdrs_buf.push(0);
                hdrs_buf.extend_from_slice(v.as_bytes(&scratch));
                hdrs_buf.push(0);
            }
        } else {
            let mut full_scratch = Vec::new();
            if let Ok(full_parsed) = decode_qpack_request_headers(hdr_slice, true, &mut full_scratch) {
                for (k, v) in &full_parsed.headers {
                    hdrs_buf.extend_from_slice(k.as_bytes(&full_scratch));
                    hdrs_buf.push(0);
                    hdrs_buf.extend_from_slice(v.as_bytes(&full_scratch));
                    hdrs_buf.push(0);
                }
            }
        }
        Some(hdrs_buf)
    } else {
        None
    };

    // Step 5: Read or stream request body DATA frames
    let is_stream_body = (flags & FLAG_STREAM_BODY) != 0;
    let mut body_stream_rx: Option<BodyStreamRx> = None;
    let mut body_pump_handle: Option<tokio::task::JoinHandle<()>> = None;

    let mut body_bytes: Option<Vec<u8>> = if is_stream_body {
        let (body_tx, body_rx) = mpsc::channel::<Result<Vec<u8>, String>>(16);
        body_stream_rx = Some(body_rx);
        let initial_data: Vec<u8> = match heap_buf {
            Some(mut v) => {
                if after_hdr_pos > 0 {
                    v.drain(..after_hdr_pos);
                }
                v
            }
            None => stack_buf[after_hdr_pos..filled].to_vec(),
        };
        let initial_eof = eof;
        body_pump_handle = Some(tokio::spawn(async move {
            let mut stream_data = initial_data;
            let mut is_eof = initial_eof;
            let mut parse_pos = 0usize;
            let mut active_data_rem: usize = 0;

            loop {
                while parse_pos < stream_data.len() {
                    if active_data_rem > 0 {
                        let avail = stream_data.len() - parse_pos;
                        let take = active_data_rem.min(avail).min(65536);
                        let chunk = stream_data[parse_pos..parse_pos + take].to_vec();
                        parse_pos += take;
                        active_data_rem -= take;
                        if body_tx.send(Ok(chunk)).await.is_err() {
                            return;
                        }
                        continue;
                    }
                    let Some((ftype, c1)) = decode_quic_varint(&stream_data[parse_pos..]) else {
                        break;
                    };
                    let Some((flen, c2)) = decode_quic_varint(&stream_data[parse_pos + c1..]) else {
                        break;
                    };
                    let pstart = parse_pos + c1 + c2;
                    if ftype == 0x00 {
                        parse_pos = pstart;
                        active_data_rem = flen as usize;
                    } else {
                        let Some(pend) = pstart.checked_add(flen as usize) else {
                            return;
                        };
                        if pend > stream_data.len() {
                            break;
                        }
                        parse_pos = pend;
                    }
                }
                if is_eof {
                    break;
                }
                if parse_pos > 0 {
                    stream_data.drain(..parse_pos);
                    parse_pos = 0;
                }
                let old_len = stream_data.len();
                stream_data.resize(old_len + 16384, 0);
                match recv.read(&mut stream_data[old_len..]).await {
                    Ok(Some(n)) => stream_data.truncate(old_len + n),
                    Ok(None) => {
                        stream_data.truncate(old_len);
                        is_eof = true;
                    }
                    Err(e) => {
                        let _ = body_tx.send(Err(format!("QUIC read error: {e}"))).await;
                        return;
                    }
                }
            }
        }));
        None
    } else if (flags & FLAG_NEEDS_BODY) != 0
        && !matches!(method_idx, METHOD_GET | METHOD_HEAD | METHOD_OPTIONS)
    {
        let mut body_buf = Vec::new();
        let mut stream_data: Vec<u8> = match heap_buf {
            Some(mut v) => {
                if after_hdr_pos > 0 {
                    v.drain(..after_hdr_pos);
                }
                v
            }
            None => stack_buf[after_hdr_pos..filled].to_vec(),
        };

        let mut too_large = false;
        let max_body = ctx.config.max_body_bytes;
        let mut parse_pos = 0usize;

        loop {
            while parse_pos < stream_data.len() {
                let Some((ftype, c1)) = decode_quic_varint(&stream_data[parse_pos..]) else {
                    break;
                };
                let Some((flen, c2)) = decode_quic_varint(&stream_data[parse_pos + c1..]) else {
                    break;
                };
                let pstart = parse_pos + c1 + c2;
                let Some(pend) = pstart.checked_add(flen as usize) else {
                    too_large = true;
                    break;
                };
                if ftype == 0x00 && body_buf.len().saturating_add(flen as usize) > max_body {
                    too_large = true;
                    break;
                }
                if pend > stream_data.len() {
                    break;
                }
                if ftype == 0x00 {
                    body_buf.extend_from_slice(&stream_data[pstart..pend]);
                }
                parse_pos = pend;
            }

            if too_large || eof {
                break;
            }

            if parse_pos > 0 {
                stream_data.drain(..parse_pos);
                parse_pos = 0;
            }
            let old_len = stream_data.len();
            stream_data.resize(old_len + 4096, 0);
            match recv.read(&mut stream_data[old_len..]).await {
                Ok(Some(n)) => stream_data.truncate(old_len + n),
                Ok(None) => {
                    stream_data.truncate(old_len);
                    eof = true;
                }
                Err(_) => return,
            }
        }

        if too_large {
            let (wire, off) = encode_h3_response_frame(
                &HttpResponse::simple_slice(413, CT_TEXT, b"Payload Too Large"),
                &ctx.date_cache,
                false,
                None,
                None,
                None,
                None,
                ENC_NONE,
            );
            write_h3_and_finish(&mut send, &wire[off..]).await;
            return;
        }

        Some(body_buf)
    } else {
        None
    };

    // Step 6: Native Rust JSON schema pre-validation
    let mut body_validated = false;
    if !is_stream_body {
        if let Some(validator) = body_validator {
            if in_ct == IN_CT_NONE || in_ct == IN_CT_JSON {
                let raw_slice = body_bytes.as_deref().unwrap_or(&[]);
                match validator.validate_json_bytes(raw_slice) {
                    Ok(maybe_canonical) => {
                        if let Some(canonical) = maybe_canonical {
                            body_bytes = Some(canonical);
                        }
                        body_validated = true;
                    }
                    Err(err_json) => {
                        let (wire, off) = encode_h3_response_frame(
                            &HttpResponse::simple(400, CT_JSON, err_json),
                            &ctx.date_cache,
                            is_head,
                            if has_native_mw { Some(&ctx.middlewares) } else { None },
                            origin_owned.as_deref(),
                            rate_decision.as_ref(),
                            req_id_owned.as_deref(),
                            accept_enc,
                        );
                        write_h3_and_finish(&mut send, &wire[off..]).await;
                        return;
                    }
                }
            }
        }
    }

    let owned_peer_ip = if (flags & FLAG_NEEDS_IP) != 0 {
        Some(ctx.peer_ip.as_bytes().to_vec())
    } else {
        None
    };

    // Step 7: Dispatch to JS batch bridge
    let _io_guard = InFlightIoGuard::new(ctx.dispatcher.as_ref());
    let (resp_tx, mut resp_rx) = oneshot::channel();
    let pending = PendingRequest {
        route_id,
        method_code: method_idx as u8,
        in_ct,
        body_validated,
        path: owned_path,
        params,
        query: owned_query,
        headers: packed_headers,
        body: body_bytes,
        body_stream: body_stream_rx,
        jwt_payload,
        peer_ip: owned_peer_ip,
        resp_tx: ResponseSink::Oneshot(resp_tx),
    };
    ctx.dispatcher.enqueue(pending);

    let mut response = tokio::select! {
        biased;
        res = &mut resp_rx => match res {
            Ok(r) => r,
            Err(_) => HttpResponse::simple_slice(500, CT_JSON, b"{\"error\":\"Internal Server Error\"}"),
        },
        _ = send.stopped() => {
            if let Some(h) = body_pump_handle {
                h.abort();
            }
            return;
        }
    };
    if let Some(h) = body_pump_handle {
        h.abort();
    }

    if let Some(mut stream_rx) = response.stream_rx.take() {
        // Streaming HTTP/3 response: send HEADERS frame (no content-length), then DATA frame per chunk!
        let mut head_resp = HttpResponse {
            status: response.status,
            content_type: response.content_type,
            body: SmallBytes::Empty,
            extra_headers: response.extra_headers,
            stream_rx: None,
        };
        let (wire, off) = encode_h3_stream_headers_frame(
            &head_resp,
            &ctx.date_cache,
            if has_native_mw { Some(&ctx.middlewares) } else { None },
            origin_owned.as_deref(),
            rate_decision.as_ref(),
            req_id_owned.as_deref(),
        );
        head_resp.extra_headers.clear();
        if send.write_all(&wire[off..]).await.is_err() {
            return;
        }
        if !is_head && head_resp.status != 204 && head_resp.status != 304 {
            let mut frame_buf = Vec::with_capacity(1024);
            loop {
                tokio::select! {
                    biased;
                    maybe_item = stream_rx.recv() => {
                        let Some(maybe_chunk) = maybe_item else {
                            break;
                        };
                        let Some(chunk) = maybe_chunk else {
                            break;
                        };
                        if chunk.is_empty() {
                            continue;
                        }
                        frame_buf.clear();
                        frame_buf.push(0x00); // DATA frame
                        encode_quic_varint(chunk.len() as u64, &mut frame_buf);
                        frame_buf.extend_from_slice(&chunk);
                        if send.write_all(&frame_buf).await.is_err() {
                            return;
                        }
                    }
                    _ = send.stopped() => {
                        // Client stopped QUIC stream: drop `stream_rx` so `c.signal` aborts!
                        return;
                    }
                }
            }
        }
        let _ = send.finish();
        return;
    }

    // Step 8: Single-write HTTP/3 response (HEADERS + DATA + FIN in ONE QUIC stream write!)
    let (wire, off) = encode_h3_response_frame(
        &response,
        &ctx.date_cache,
        is_head,
        if has_native_mw { Some(&ctx.middlewares) } else { None },
        origin_owned.as_deref(),
        rate_decision.as_ref(),
        req_id_owned.as_deref(),
        accept_enc,
    );
    write_h3_and_finish(&mut send, &wire[off..]).await;
}

#[allow(clippy::too_many_arguments)]
fn encode_h3_stream_headers_frame(
    resp: &HttpResponse,
    date_cache: &DateCache,
    middlewares: Option<&NativeMiddlewareStack>,
    origin: Option<&[u8]>,
    rate_decision: Option<&RateLimitDecision>,
    req_id_header: Option<&[u8]>,
) -> (Vec<u8>, usize) {
    const PREFIX_SLACK: usize = 9;
    let mut wire = Vec::with_capacity(256);
    wire.resize(PREFIX_SLACK, 0);
    wire.push(0x00);
    wire.push(0x00);
    encode_qpack_status(resp.status, &mut wire);
    match resp.content_type {
        CT_TEXT => wire.extend_from_slice(QPACK_CT_TEXT),
        CT_JSON => wire.extend_from_slice(QPACK_CT_JSON),
        CT_HTML => wire.extend_from_slice(QPACK_CT_HTML),
        CT_OCTET => wire.extend_from_slice(QPACK_CT_OCTET),
        CT_TOML => wire.extend_from_slice(QPACK_CT_TOML),
        CT_FORM_URLENC => wire.extend_from_slice(QPACK_CT_FORM),
        _ => {}
    }
    let date_bytes = date_cache.current_date_bytes();
    wire.push(0x56);
    wire.push(29);
    wire.extend_from_slice(&date_bytes);
    if let Some(mws) = middlewares {
        let mut mw_buf = Vec::with_capacity(256);
        if let Some(ref cors) = mws.cors {
            cors.write_response_headers(origin, &mut mw_buf);
        }
        if let Some(ref sec) = mws.security_headers {
            sec.write_headers(&mut mw_buf);
        }
        if let (Some(ref rl), Some(dec)) = (&mws.rate_limiter, rate_decision) {
            rl.write_headers(dec, &mut mw_buf);
        }
        if let Some(ref rid) = mws.request_id {
            rid.write_header(req_id_header, &mut mw_buf);
        }
        encode_raw_header_lines_qpack(&mw_buf, &mut wire);
    }
    if !resp.extra_headers.is_empty() {
        encode_raw_header_lines_qpack(&resp.extra_headers, &mut wire);
    }
    let hdr_len = (wire.len() - PREFIX_SLACK) as u64;
    let mut frame_hdr = [0u8; 9];
    frame_hdr[0] = 0x01;
    let fh_len = if hdr_len < 64 {
        frame_hdr[1] = hdr_len as u8;
        2
    } else if hdr_len < 16384 {
        frame_hdr[1] = ((hdr_len >> 8) as u8) | 0x40;
        frame_hdr[2] = (hdr_len & 0xff) as u8;
        3
    } else {
        frame_hdr[1] = ((hdr_len >> 24) as u8) | 0x80;
        frame_hdr[2] = ((hdr_len >> 16) & 0xff) as u8;
        frame_hdr[3] = ((hdr_len >> 8) & 0xff) as u8;
        frame_hdr[4] = (hdr_len & 0xff) as u8;
        5
    };
    let start_off = PREFIX_SLACK - fh_len;
    wire[start_off..PREFIX_SLACK].copy_from_slice(&frame_hdr[..fh_len]);
    (wire, start_off)
}

/// Runs a native RFC 9114 + RFC 9204 HTTP/3 (QUIC) server directly over `quinn`.
#[allow(clippy::too_many_arguments)]
pub async fn run_native_h3_server<D: RequestDispatcher>(
    udp_socket: std::net::UdpSocket,
    quic_config: quinn::ServerConfig,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let endpoint = match quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic_config),
        udp_socket,
        Arc::new(quinn::TokioRuntime),
    ) {
        Ok(ep) => ep,
        Err(_) => return,
    };

    loop {
        let incoming = tokio::select! {
            inc = endpoint.accept() => inc,
            _ = shutdown.changed() => {
                endpoint.close(0u32.into(), b"shutdown");
                break;
            }
        };

        let Some(connecting) = incoming else {
            break;
        };

        let router = Arc::clone(&router);
        let middlewares = Arc::clone(&middlewares);
        let dispatcher = Arc::clone(&dispatcher);
        let date_cache = Arc::clone(&date_cache);
        let config = Arc::clone(&config);
        let mut conn_shutdown = shutdown.clone();

        tokio::spawn(async move {
            let conn = match connecting.await {
                Ok(c) => c,
                Err(_) => return,
            };

            // Open server HTTP/3 Control Stream (uni stream 0x00 + SETTINGS) and keep it open!
            let mut ctrl_stream = match conn.open_uni().await {
                Ok(mut s) => {
                    if s.write_all(SERVER_CONTROL_PREFIX).await.is_err() {
                        return;
                    }
                    s
                }
                Err(_) => return,
            };

            // Drain client unidirectional streams (Control, QPACK encoder/decoder, GREASE)
            let uni_conn = conn.clone();
            tokio::spawn(async move {
                while let Ok(mut uni_recv) = uni_conn.accept_uni().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 512];
                        while let Ok(Some(_)) = uni_recv.read(&mut buf).await {}
                    });
                }
            });

            let ctx = Arc::new(H3ConnCtx {
                peer_ip: conn.remote_address().ip().to_string(),
                router,
                middlewares,
                dispatcher,
                date_cache,
                config,
            });

            loop {
                let bi_res = tokio::select! {
                    res = conn.accept_bi() => res,
                    _ = conn_shutdown.changed() => {
                        let _ = ctrl_stream.write_all(SERVER_GOAWAY_FRAME).await;
                        conn.close(0u32.into(), b"shutdown");
                        break;
                    }
                };

                let Ok((send, recv)) = bi_res else {
                    break;
                };

                let task_ctx = Arc::clone(&ctx);
                tokio::spawn(handle_h3_bidi_stream(send, recv, task_ctx));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn huffman_encode_for_test(input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut acc: u64 = 0;
        let mut bits: u32 = 0;
        for &b in input {
            let code = HUFFMAN_CODES[b as usize] as u64;
            let len = HUFFMAN_LENS[b as usize] as u32;
            acc = (acc << len) | code;
            bits += len;
            while bits >= 8 {
                bits -= 8;
                out.push(((acc >> bits) & 0xff) as u8);
            }
        }
        if bits > 0 {
            let pad = 8 - bits;
            out.push((((acc << pad) | ((1u64 << pad) - 1)) & 0xff) as u8);
        }
        out
    }

    #[test]
    fn huffman_roundtrip_all_256_bytes_and_urls() {
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let encoded = huffman_encode_for_test(&all_bytes);
        let mut decoded = Vec::new();
        decode_huffman(&encoded, &mut decoded).expect("decode all 256 bytes");
        assert_eq!(decoded, all_bytes);

        for sample in [
            b"/ping".as_slice(),
            b"/users/42?role=admin&active=true",
            b"application/json; charset=utf-8",
            b"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
            b"",
        ] {
            let enc = huffman_encode_for_test(sample);
            let mut dec = Vec::new();
            decode_huffman(&enc, &mut dec).expect("decode sample");
            assert_eq!(dec, sample);
        }
    }

    #[test]
    fn quic_varint_roundtrip() {
        for &v in &[0u64, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, 9_999_999_999] {
            let mut buf = Vec::new();
            encode_quic_varint(v, &mut buf);
            let (dec, consumed) = decode_quic_varint(&buf).expect("decode varint");
            assert_eq!(dec, v);
            assert_eq!(consumed, buf.len());
        }
    }

    #[test]
    fn qpack_decodes_static_and_huffman_request() {
        // Prefix: [0x00, 0x00]
        // :method = GET -> 0xd1 (index 17)
        // :path = /ping (literal with static name ref index 1: 0x51, H=1, huffman("/ping"))
        let mut block = vec![0x00, 0x00, 0xd1, 0x51];
        let huff_path = huffman_encode_for_test(b"/ping");
        block.push(0x80 | (huff_path.len() as u8));
        block.extend_from_slice(&huff_path);

        let mut scratch = Vec::new();
        let parsed = decode_qpack_request_headers(&block, false, &mut scratch).expect("decode");
        assert_eq!(parsed.method_idx, Some(METHOD_GET));
        assert_eq!(parsed.path_raw.as_bytes(&scratch), b"/ping");
    }
}
