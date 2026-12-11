use crate::jwt::{JwtAlg, JwtEngine};
use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use parking_lot::Mutex;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

// ============================================================================
// Native CORS Middleware
// ============================================================================

#[derive(Deserialize)]
pub struct CorsConfigJson {
    pub origins: Option<Vec<String>>,
    pub any_origin: Option<bool>,
    pub reflect_origin: Option<bool>,
    pub methods: Option<String>,
    pub allowed_headers: Option<String>,
    pub exposed_headers: Option<String>,
    pub credentials: Option<bool>,
    pub max_age: Option<u32>,
}

pub struct CorsMiddleware {
    any_origin: bool,
    reflect_origin: bool,
    exact_origins: Vec<String>,
    methods_hdr: Vec<u8>,
    allowed_headers_hdr: Option<Vec<u8>>,
    exposed_headers_hdr: Option<Vec<u8>>,
    credentials: bool,
    max_age_hdr: Option<Vec<u8>>,
}

impl CorsMiddleware {
    pub fn from_json(json: &str) -> Result<Self, String> {
        let cfg: CorsConfigJson =
            serde_json::from_str(json).map_err(|e| format!("Invalid CORS config: {e}"))?;
        let methods = cfg
            .methods
            .unwrap_or_else(|| "GET,HEAD,PUT,PATCH,POST,DELETE".to_string());
        let methods_hdr = format!("access-control-allow-methods: {methods}\r\n").into_bytes();
        let allowed_headers_hdr = cfg
            .allowed_headers
            .map(|h| format!("access-control-allow-headers: {h}\r\n").into_bytes());
        let exposed_headers_hdr = cfg
            .exposed_headers
            .map(|h| format!("access-control-expose-headers: {h}\r\n").into_bytes());
        let max_age_hdr = cfg
            .max_age
            .map(|s| format!("access-control-max-age: {s}\r\n").into_bytes());

        Ok(Self {
            any_origin: cfg.any_origin.unwrap_or(false),
            reflect_origin: cfg.reflect_origin.unwrap_or(false),
            exact_origins: cfg.origins.unwrap_or_default(),
            methods_hdr,
            allowed_headers_hdr,
            exposed_headers_hdr,
            credentials: cfg.credentials.unwrap_or(false),
            max_age_hdr,
        })
    }

    #[inline]
    pub fn write_response_headers(&self, req_origin: Option<&[u8]>, out: &mut Vec<u8>) {
        if self.any_origin && !self.credentials {
            out.extend_from_slice(b"access-control-allow-origin: *\r\n");
        } else if let Some(origin) = req_origin {
            let allowed = if self.reflect_origin || self.any_origin {
                true
            } else if let Ok(s) = std::str::from_utf8(origin) {
                self.exact_origins.iter().any(|o| o == s)
            } else {
                false
            };
            if allowed {
                out.extend_from_slice(b"access-control-allow-origin: ");
                out.extend_from_slice(origin);
                out.extend_from_slice(b"\r\nvary: origin\r\n");
            }
        }
        if self.credentials {
            out.extend_from_slice(b"access-control-allow-credentials: true\r\n");
        }
        if let Some(ref exp) = self.exposed_headers_hdr {
            out.extend_from_slice(exp);
        }
    }

    #[inline]
    pub fn write_preflight_headers(
        &self,
        req_origin: Option<&[u8]>,
        req_headers: Option<&[u8]>,
        out: &mut Vec<u8>,
    ) {
        self.write_response_headers(req_origin, out);
        out.extend_from_slice(&self.methods_hdr);
        if let Some(ref allowed) = self.allowed_headers_hdr {
            out.extend_from_slice(allowed);
        } else if let Some(rh) = req_headers {
            out.extend_from_slice(b"access-control-allow-headers: ");
            out.extend_from_slice(rh);
            out.extend_from_slice(b"\r\n");
        }
        if let Some(ref max_age) = self.max_age_hdr {
            out.extend_from_slice(max_age);
        }
    }
}

// ============================================================================
// Native Security Headers (Helmet) Middleware
// ============================================================================

pub struct SecurityHeadersMiddleware {
    preformatted: Vec<u8>,
}

impl SecurityHeadersMiddleware {
    pub fn from_headers_json(json: &str) -> Result<Self, String> {
        let pairs: Vec<(String, String)> =
            serde_json::from_str(json).map_err(|e| format!("Invalid security headers: {e}"))?;
        let mut buf = Vec::with_capacity(256);
        for (k, v) in pairs {
            if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
                return Err("Invalid CR/LF in security header".to_string());
            }
            buf.extend_from_slice(k.as_bytes());
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(v.as_bytes());
            buf.extend_from_slice(b"\r\n");
        }
        Ok(Self { preformatted: buf })
    }

    #[inline]
    pub fn write_headers(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.preformatted);
    }
}

// ============================================================================
// Native Sharded Rate Limiter Middleware
// ============================================================================

const RATE_LIMIT_SHARDS: usize = 64;

struct RateEntry {
    count: u32,
    window_start_ms: u64,
}

pub struct RateLimitDecision {
    pub allowed: bool,
    pub limit: u32,
    pub remaining: u32,
    pub reset_secs: u64,
}

pub struct RateLimiterMiddleware {
    max: u32,
    window_ms: u64,
    key_header: Option<String>,
    include_headers: bool,
    epoch: Instant,
    shards: Vec<Mutex<HashMap<String, RateEntry>>>,
}

impl RateLimiterMiddleware {
    pub fn new(max: u32, window_ms: u64, key_header: Option<String>, include_headers: bool) -> Self {
        let mut shards = Vec::with_capacity(RATE_LIMIT_SHARDS);
        for _ in 0..RATE_LIMIT_SHARDS {
            shards.push(Mutex::new(HashMap::with_capacity(64)));
        }
        Self {
            max,
            window_ms: window_ms.max(100),
            key_header: key_header.map(|h| h.to_ascii_lowercase()),
            include_headers,
            epoch: Instant::now(),
            shards,
        }
    }

    #[inline]
    pub fn key_header_name(&self) -> Option<&str> {
        self.key_header.as_deref()
    }

    pub fn check(&self, key: &str) -> RateLimitDecision {
        let now_ms = self.epoch.elapsed().as_millis() as u64;
        let shard_idx = fnv1a(key.as_bytes()) as usize & (RATE_LIMIT_SHARDS - 1);
        let mut map = self.shards[shard_idx].lock();

        // Opportunistic bounded cleanup if shard grows large
        if map.len() > 2048 {
            let win = self.window_ms;
            map.retain(|_, v| now_ms.saturating_sub(v.window_start_ms) < win);
        }

        let entry = map.entry(key.to_string()).or_insert(RateEntry {
            count: 0,
            window_start_ms: now_ms,
        });

        let elapsed = now_ms.saturating_sub(entry.window_start_ms);
        if elapsed >= self.window_ms {
            entry.count = 1;
            entry.window_start_ms = now_ms;
            return RateLimitDecision {
                allowed: true,
                limit: self.max,
                remaining: self.max.saturating_sub(1),
                reset_secs: (self.window_ms + 999) / 1000,
            };
        }

        let remaining_ms = self.window_ms.saturating_sub(elapsed);
        let reset_secs = (remaining_ms + 999) / 1000;

        if entry.count >= self.max {
            RateLimitDecision {
                allowed: false,
                limit: self.max,
                remaining: 0,
                reset_secs,
            }
        } else {
            entry.count += 1;
            RateLimitDecision {
                allowed: true,
                limit: self.max,
                remaining: self.max.saturating_sub(entry.count),
                reset_secs,
            }
        }
    }

    #[inline]
    pub fn write_headers(&self, dec: &RateLimitDecision, out: &mut Vec<u8>) {
        if !self.include_headers {
            return;
        }
        let mut buf = itoa::Buffer::new();
        out.extend_from_slice(b"x-ratelimit-limit: ");
        out.extend_from_slice(buf.format(dec.limit).as_bytes());
        out.extend_from_slice(b"\r\nx-ratelimit-remaining: ");
        out.extend_from_slice(buf.format(dec.remaining).as_bytes());
        out.extend_from_slice(b"\r\nx-ratelimit-reset: ");
        out.extend_from_slice(buf.format(dec.reset_secs).as_bytes());
        out.extend_from_slice(b"\r\n");
        if !dec.allowed {
            out.extend_from_slice(b"retry-after: ");
            out.extend_from_slice(buf.format(dec.reset_secs.max(1)).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
}

#[inline]
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

// ============================================================================
// Native Compression (br / zstd / gzip / deflate) Middleware
// ============================================================================

pub const ENC_NONE: u8 = 0;
pub const ENC_GZIP: u8 = 1;
pub const ENC_DEFLATE: u8 = 2;
pub const ENC_BR: u8 = 3;
pub const ENC_ZSTD: u8 = 4;

#[inline]
pub fn encoding_header_value(enc: u8) -> Option<&'static str> {
    match enc {
        ENC_BR => Some("br"),
        ENC_ZSTD => Some("zstd"),
        ENC_GZIP => Some("gzip"),
        ENC_DEFLATE => Some("deflate"),
        _ => None,
    }
}

pub struct CompressionMiddleware {
    pub threshold: usize,
    pub level: u32,
    pub order: Vec<u8>,
}

impl CompressionMiddleware {
    pub fn new(threshold: usize, level: u32, encodings: Option<&[String]>) -> Self {
        let mut order = Vec::with_capacity(4);
        if let Some(list) = encodings {
            for name in list {
                let code = match name.trim().to_ascii_lowercase().as_str() {
                    "br" | "brotli" => ENC_BR,
                    "zstd" | "zst" => ENC_ZSTD,
                    "gzip" => ENC_GZIP,
                    "deflate" => ENC_DEFLATE,
                    _ => ENC_NONE,
                };
                if code != ENC_NONE && !order.contains(&code) {
                    order.push(code);
                }
            }
        }
        if order.is_empty() {
            order.extend_from_slice(&[ENC_BR, ENC_ZSTD, ENC_GZIP, ENC_DEFLATE]);
        }
        Self {
            threshold,
            level: level.clamp(1, 9),
            order,
        }
    }

    #[inline]
    pub fn negotiate(&self, accept_encoding: &[u8]) -> u8 {
        let Ok(s) = std::str::from_utf8(accept_encoding) else {
            return ENC_NONE;
        };
        let mut allows_br = false;
        let mut allows_zstd = false;
        let mut allows_gzip = false;
        let mut allows_deflate = false;

        for part in s.split(',') {
            let mut segs = part.split(';');
            let token = segs.next().unwrap_or("").trim();
            if token.is_empty() {
                continue;
            }
            let mut rejected = false;
            for param in segs {
                let p = param.trim();
                if let Some(qval) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                    if let Ok(q) = qval.trim().parse::<f32>() {
                        if q <= 0.0 {
                            rejected = true;
                        }
                    }
                }
            }
            if rejected {
                continue;
            }
            if token.eq_ignore_ascii_case("br") {
                allows_br = true;
            } else if token.eq_ignore_ascii_case("zstd") {
                allows_zstd = true;
            } else if token.eq_ignore_ascii_case("gzip") || token.eq_ignore_ascii_case("x-gzip") {
                allows_gzip = true;
            } else if token.eq_ignore_ascii_case("deflate") {
                allows_deflate = true;
            }
        }

        for &enc in &self.order {
            match enc {
                ENC_BR if allows_br => return ENC_BR,
                ENC_ZSTD if allows_zstd => return ENC_ZSTD,
                ENC_GZIP if allows_gzip => return ENC_GZIP,
                ENC_DEFLATE if allows_deflate => return ENC_DEFLATE,
                _ => {}
            }
        }
        ENC_NONE
    }

    pub fn compress(&self, encoding: u8, input: &[u8]) -> Option<Vec<u8>> {
        if input.len() < self.threshold {
            return None;
        }
        match encoding {
            ENC_BR => {
                let mut out = Vec::with_capacity(input.len() / 2);
                let quality = self.level.clamp(1, 11);
                {
                    let mut enc = brotli::CompressorWriter::new(&mut out, 4096, quality, 22);
                    enc.write_all(input).ok()?;
                }
                Some(out)
            }
            ENC_ZSTD => {
                let zlvl = self.level.clamp(1, 19) as i32;
                zstd::bulk::compress(input, zlvl).ok()
            }
            ENC_GZIP => {
                let mut enc =
                    GzEncoder::new(Vec::with_capacity(input.len() / 2), Compression::new(self.level));
                enc.write_all(input).ok()?;
                enc.finish().ok()
            }
            ENC_DEFLATE => {
                let mut enc = DeflateEncoder::new(
                    Vec::with_capacity(input.len() / 2),
                    Compression::new(self.level),
                );
                enc.write_all(input).ok()?;
                enc.finish().ok()
            }
            _ => None,
        }
    }
}

// ============================================================================
// Native Request ID Middleware
// ============================================================================

pub struct RequestIdMiddleware {
    header_lower: String,
    header_prefix: Vec<u8>,
    counter: AtomicU64,
    seed: u64,
}

impl RequestIdMiddleware {
    pub fn new(header_name: String) -> Self {
        let lower = header_name.to_ascii_lowercase();
        let prefix = format!("{lower}: ").into_bytes();
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e3779b97f4a7c15);
        Self {
            header_lower: lower,
            header_prefix: prefix,
            counter: AtomicU64::new(1),
            seed,
        }
    }

    #[inline]
    pub fn header_name(&self) -> &str {
        &self.header_lower
    }

    #[inline]
    pub fn write_header(&self, incoming: Option<&[u8]>, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.header_prefix);
        if let Some(val) = incoming {
            if !val.is_empty() && val.len() <= 128 && !val.contains(&b'\r') && !val.contains(&b'\n') {
                out.extend_from_slice(val);
                out.extend_from_slice(b"\r\n");
                return;
            }
        }
        let seq = self.counter.fetch_add(1, Ordering::Relaxed);
        let id = seq ^ self.seed.rotate_left((seq & 63) as u32);
        write_hex_u64(id, out);
        out.extend_from_slice(b"\r\n");
    }
}

#[inline]
fn write_hex_u64(mut v: u64, out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 16];
    for i in (0..16).rev() {
        buf[i] = HEX[(v & 0xf) as usize];
        v >>= 4;
    }
    out.extend_from_slice(&buf);
}

// ============================================================================
// Native JWT Auth Middleware
// ============================================================================

#[derive(Deserialize)]
pub struct JwtMiddlewareConfigJson {
    pub secret: Option<String>,
    pub public_key: Option<String>,
    pub alg: Option<String>,
    pub iss: Option<String>,
    pub aud: Option<String>,
    pub clock_tolerance: Option<u64>,
    pub cookie: Option<String>,
    pub exclude: Option<Vec<String>>,
    pub optional: Option<bool>,
}

pub struct JwtAuthMiddleware {
    engine: JwtEngine,
    cookie_name: Option<String>,
    exclude: Vec<String>,
    optional: bool,
}

impl JwtAuthMiddleware {
    pub fn from_json(json: &str) -> Result<Self, String> {
        let cfg: JwtMiddlewareConfigJson =
            serde_json::from_str(json).map_err(|e| format!("Invalid JWT middleware config: {e}"))?;
        let alg = JwtAlg::parse(cfg.alg.as_deref())?;
        let engine = if alg.is_symmetric() {
            let secret = cfg
                .secret
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "JWT secret is required for symmetric algorithms".to_string())?;
            JwtEngine::new(
                secret.as_bytes(),
                alg,
                cfg.iss,
                cfg.aud,
                cfg.clock_tolerance.unwrap_or(0),
            )?
        } else {
            let public_key = cfg
                .public_key
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    "JWT publicKey (PEM or JWK) is required for asymmetric algorithms".to_string()
                })?;
            JwtEngine::new_asymmetric(
                alg,
                None,
                Some(public_key),
                cfg.iss,
                cfg.aud,
                cfg.clock_tolerance.unwrap_or(0),
            )?
        };
        Ok(Self {
            engine,
            cookie_name: cfg.cookie,
            exclude: cfg.exclude.unwrap_or_default(),
            optional: cfg.optional.unwrap_or(false),
        })
    }

    #[inline]
    pub fn is_excluded(&self, path: &str) -> bool {
        for ex in &self.exclude {
            if path == ex {
                return true;
            }
            if ex.ends_with('*') {
                let prefix = &ex[..ex.len() - 1];
                if path.starts_with(prefix) {
                    return true;
                }
            }
        }
        false
    }

    #[inline]
    pub fn cookie_name(&self) -> Option<&str> {
        self.cookie_name.as_deref()
    }

    #[inline]
    pub fn verify_token_bytes(&self, token: &[u8]) -> Result<Vec<u8>, &'static str> {
        self.engine.verify_bytes(token)
    }

    /// Extracts Bearer token from Authorization header OR cookie value, verifies in Rust.
    pub fn authenticate(
        &self,
        auth_header: Option<&[u8]>,
        cookie_header: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        let token = extract_bearer_token(auth_header).or_else(|| {
            let cname = self.cookie_name.as_deref()?;
            extract_cookie_bytes(cookie_header?, cname)
        });

        match token {
            Some(tok) => self.engine.verify_bytes(tok).map(Some),
            None if self.optional => Ok(None),
            None => Err("Missing authentication token"),
        }
    }
}

#[inline]
fn extract_bearer_token(auth: Option<&[u8]>) -> Option<&[u8]> {
    let val = auth?;
    if val.len() > 7 && val[..7].eq_ignore_ascii_case(b"bearer ") {
        let tok = trim_ascii_bytes(&val[7..]);
        if !tok.is_empty() {
            return Some(tok);
        }
    }
    None
}

#[inline]
fn extract_cookie_bytes<'a>(cookie_hdr: &'a [u8], name: &str) -> Option<&'a [u8]> {
    let name_bytes = name.as_bytes();
    for part in cookie_hdr.split(|&b| b == b';') {
        let trimmed = trim_ascii_bytes(part);
        if let Some(eq) = memchr::memchr(b'=', trimmed) {
            if &trimmed[..eq] == name_bytes {
                let val = trim_ascii_bytes(&trimmed[eq + 1..]);
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

#[inline]
fn trim_ascii_bytes(mut b: &[u8]) -> &[u8] {
    while let Some(&first) = b.first() {
        if first == b' ' || first == b'\t' {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if last == b' ' || last == b'\t' {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

// ============================================================================
// Combined Native Middleware Stack
// ============================================================================

#[derive(Default)]
pub struct NativeMiddlewareStack {
    pub cors: Option<CorsMiddleware>,
    pub security_headers: Option<SecurityHeadersMiddleware>,
    pub rate_limiter: Option<RateLimiterMiddleware>,
    pub compression: Option<CompressionMiddleware>,
    pub request_id: Option<RequestIdMiddleware>,
    pub jwt_auth: Option<JwtAuthMiddleware>,
    pub static_files: crate::static_files::StaticFileServer,
}

impl NativeMiddlewareStack {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.cors.is_none()
            && self.security_headers.is_none()
            && self.rate_limiter.is_none()
            && self.compression.is_none()
            && self.request_id.is_none()
            && self.jwt_auth.is_none()
    }
}
