use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Sha256, Sha384, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

const HDR_HS256_B64: &[u8] = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const HDR_HS384_B64: &[u8] = b"eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9";
const HDR_HS512_B64: &[u8] = b"eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwtAlg {
    HS256,
    HS384,
    HS512,
}

impl JwtAlg {
    pub fn parse(s: Option<&str>) -> Result<Self, String> {
        match s.unwrap_or("HS256") {
            "HS256" | "hs256" => Ok(Self::HS256),
            "HS384" | "hs384" => Ok(Self::HS384),
            "HS512" | "hs512" => Ok(Self::HS512),
            other => Err(format!("Unsupported JWT algorithm: {other}")),
        }
    }

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
        }
    }

    #[inline]
    fn default_header_b64(self) -> &'static [u8] {
        match self {
            Self::HS256 => HDR_HS256_B64,
            Self::HS384 => HDR_HS384_B64,
            Self::HS512 => HDR_HS512_B64,
        }
    }

    #[inline]
    fn sig_len(self) -> usize {
        match self {
            Self::HS256 => 32,
            Self::HS384 => 48,
            Self::HS512 => 64,
        }
    }
}

#[derive(Clone)]
enum PrecomputedMac {
    HS256(HmacSha256),
    HS384(HmacSha384),
    HS512(HmacSha512),
}

#[derive(Deserialize)]
struct JwtHeader {
    alg: String,
}

#[derive(Deserialize)]
struct StdClaims {
    exp: Option<f64>,
    nbf: Option<f64>,
    iss: Option<String>,
    aud: Option<serde_json::Value>,
}

#[derive(Clone)]
pub struct JwtEngine {
    alg: JwtAlg,
    mac: PrecomputedMac,
    iss: Option<String>,
    aud: Option<String>,
    clock_tolerance_secs: u64,
}

#[inline]
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl JwtEngine {
    pub fn new(
        secret: &[u8],
        alg: JwtAlg,
        iss: Option<String>,
        aud: Option<String>,
        clock_tolerance_secs: u64,
    ) -> Result<Self, String> {
        let mac = match alg {
            JwtAlg::HS256 => PrecomputedMac::HS256(
                HmacSha256::new_from_slice(secret).map_err(|e| format!("Invalid HMAC key: {e}"))?,
            ),
            JwtAlg::HS384 => PrecomputedMac::HS384(
                HmacSha384::new_from_slice(secret).map_err(|e| format!("Invalid HMAC key: {e}"))?,
            ),
            JwtAlg::HS512 => PrecomputedMac::HS512(
                HmacSha512::new_from_slice(secret).map_err(|e| format!("Invalid HMAC key: {e}"))?,
            ),
        };
        Ok(Self {
            alg,
            mac,
            iss,
            aud,
            clock_tolerance_secs,
        })
    }

    pub fn sign_json(&self, payload_json: &[u8]) -> String {
        let hdr = self.alg.default_header_b64();
        let payload_b64_len = (payload_json.len() * 4 + 2) / 3;
        let sig_b64_len = (self.alg.sig_len() * 4 + 2) / 3;
        let mut out = String::with_capacity(hdr.len() + 1 + payload_b64_len + 1 + sig_b64_len);

        // Header
        out.push_str(unsafe { std::str::from_utf8_unchecked(hdr) });
        out.push('.');
        // Payload
        URL_SAFE_NO_PAD.encode_string(payload_json, &mut out);

        // Compute HMAC over "header.payload"
        let signing_input = out.as_bytes();
        let mut sig_buf = [0u8; 64];
        let sig_slice = match &self.mac {
            PrecomputedMac::HS256(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                let tag = m.finalize().into_bytes();
                sig_buf[..32].copy_from_slice(&tag);
                &sig_buf[..32]
            }
            PrecomputedMac::HS384(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                let tag = m.finalize().into_bytes();
                sig_buf[..48].copy_from_slice(&tag);
                &sig_buf[..48]
            }
            PrecomputedMac::HS512(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                let tag = m.finalize().into_bytes();
                sig_buf[..64].copy_from_slice(&tag);
                &sig_buf[..64]
            }
        };

        out.push('.');
        URL_SAFE_NO_PAD.encode_string(sig_slice, &mut out);
        out
    }

    /// Verifies signature (constant-time) and standard claims (`exp`, `nbf`, `iss`, `aud`).
    /// Returns raw decoded JSON payload bytes on success.
    pub fn verify_bytes(&self, token: &[u8]) -> Result<Vec<u8>, &'static str> {
        let dot1 = memchr::memchr(b'.', token).ok_or("Malformed JWT")?;
        let rest = &token[dot1 + 1..];
        let dot2_rel = memchr::memchr(b'.', rest).ok_or("Malformed JWT")?;
        let dot2 = dot1 + 1 + dot2_rel;

        // Reject tokens with extra dots
        if memchr::memchr(b'.', &token[dot2 + 1..]).is_some() {
            return Err("Malformed JWT");
        }

        let header_b64 = &token[..dot1];
        let payload_b64 = &token[dot1 + 1..dot2];
        let sig_b64 = &token[dot2 + 1..];
        let signing_input = &token[..dot2];

        // 1. Verify header alg (zero-alloc fast path for standard header)
        if header_b64 != self.alg.default_header_b64() {
            let hdr_bytes = URL_SAFE_NO_PAD
                .decode(header_b64)
                .map_err(|_| "Invalid JWT header encoding")?;
            let hdr: JwtHeader =
                serde_json::from_slice(&hdr_bytes).map_err(|_| "Invalid JWT header JSON")?;
            if hdr.alg != self.alg.as_str() {
                return Err("JWT algorithm mismatch");
            }
        }

        // 2. Decode & constant-time verify HMAC signature on stack
        let expected_sig_len = self.alg.sig_len();
        if sig_b64.len() > 88 {
            return Err("Invalid JWT signature length");
        }
        let mut sig_buf = [0u8; 64];
        let decoded_len = URL_SAFE_NO_PAD
            .decode_slice(sig_b64, &mut sig_buf)
            .map_err(|_| "Invalid JWT signature encoding")?;
        if decoded_len != expected_sig_len {
            return Err("Invalid JWT signature");
        }
        let sig_slice = &sig_buf[..expected_sig_len];

        let sig_ok = match &self.mac {
            PrecomputedMac::HS256(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                m.verify_slice(sig_slice).is_ok()
            }
            PrecomputedMac::HS384(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                m.verify_slice(sig_slice).is_ok()
            }
            PrecomputedMac::HS512(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                m.verify_slice(sig_slice).is_ok()
            }
        };
        if !sig_ok {
            return Err("Invalid JWT signature");
        }

        // 3. Decode payload JSON
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "Invalid JWT payload encoding")?;

        // 4. Validate standard claims (exp, nbf, iss, aud)
        let claims: StdClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| "Invalid JWT payload JSON")?;

        let now = unix_timestamp_secs() as f64;
        let tol = self.clock_tolerance_secs as f64;

        if let Some(exp) = claims.exp {
            if now >= exp + tol {
                return Err("JWT expired");
            }
        }
        if let Some(nbf) = claims.nbf {
            if now + tol < nbf {
                return Err("JWT not active yet");
            }
        }
        if let Some(ref expected_iss) = self.iss {
            match claims.iss.as_deref() {
                Some(actual) if actual == expected_iss => {}
                _ => return Err("Invalid JWT issuer"),
            }
        }
        if let Some(ref expected_aud) = self.aud {
            let aud_ok = match &claims.aud {
                Some(serde_json::Value::String(s)) => s == expected_aud,
                Some(serde_json::Value::Array(arr)) => arr
                    .iter()
                    .any(|v| v.as_str() == Some(expected_aud.as_str())),
                _ => false,
            };
            if !aud_ok {
                return Err("Invalid JWT audience");
            }
        }

        Ok(payload_bytes)
    }
}

/// Fast HMAC-SHA256 cookie signing: "<value>.<base64url(hmac)>"
pub fn sign_cookie_value(value: &str, secret: &[u8]) -> Result<String, String> {
    let mut mac =
        HmacSha256::new_from_slice(secret).map_err(|e| format!("Invalid cookie secret: {e}"))?;
    mac.update(value.as_bytes());
    let tag = mac.finalize().into_bytes();
    let mut out = String::with_capacity(value.len() + 1 + 44);
    out.push_str(value);
    out.push('.');
    URL_SAFE_NO_PAD.encode_string(tag, &mut out);
    Ok(out)
}

/// Constant-time HMAC-SHA256 signed cookie verification. Returns original value if valid.
pub fn verify_cookie_value<'a>(signed: &'a str, secret: &[u8]) -> Option<&'a str> {
    let dot = signed.rfind('.')?;
    let val = &signed[..dot];
    let sig_b64 = &signed[dot + 1..];
    let mut sig_buf = [0u8; 32];
    let decoded = URL_SAFE_NO_PAD.decode_slice(sig_b64.as_bytes(), &mut sig_buf).ok()?;
    if decoded != 32 {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(val.as_bytes());
    mac.verify_slice(&sig_buf).ok()?;
    Some(val)
}
