use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use ring::rand::SystemRandom;
use ring::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde::Deserialize;
use sha2::{Sha256, Sha384, Sha512};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

const HDR_HS256_B64: &[u8] = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";
const HDR_HS384_B64: &[u8] = b"eyJhbGciOiJIUzM4NCIsInR5cCI6IkpXVCJ9";
const HDR_HS512_B64: &[u8] = b"eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9";
const HDR_RS256_B64: &[u8] = b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9";
const HDR_RS384_B64: &[u8] = b"eyJhbGciOiJSUzM4NCIsInR5cCI6IkpXVCJ9";
const HDR_RS512_B64: &[u8] = b"eyJhbGciOiJSUzUxMiIsInR5cCI6IkpXVCJ9";
const HDR_ES256_B64: &[u8] = b"eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9";
const HDR_ES384_B64: &[u8] = b"eyJhbGciOiJFUzM4NCIsInR5cCI6IkpXVCJ9";
const HDR_EDDSA_B64: &[u8] = b"eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JwtAlg {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    ES256,
    ES384,
    EdDSA,
}

impl JwtAlg {
    pub fn parse(s: Option<&str>) -> Result<Self, String> {
        match s.unwrap_or("HS256") {
            "HS256" | "hs256" => Ok(Self::HS256),
            "HS384" | "hs384" => Ok(Self::HS384),
            "HS512" | "hs512" => Ok(Self::HS512),
            "RS256" | "rs256" => Ok(Self::RS256),
            "RS384" | "rs384" => Ok(Self::RS384),
            "RS512" | "rs512" => Ok(Self::RS512),
            "ES256" | "es256" => Ok(Self::ES256),
            "ES384" | "es384" => Ok(Self::ES384),
            "EdDSA" | "eddsa" | "EDDSA" => Ok(Self::EdDSA),
            other => Err(format!("Unsupported JWT algorithm: {other}")),
        }
    }

    #[inline]
    pub fn is_symmetric(self) -> bool {
        matches!(self, Self::HS256 | Self::HS384 | Self::HS512)
    }

    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::EdDSA => "EdDSA",
        }
    }

    #[inline]
    fn default_header_b64(self) -> &'static [u8] {
        match self {
            Self::HS256 => HDR_HS256_B64,
            Self::HS384 => HDR_HS384_B64,
            Self::HS512 => HDR_HS512_B64,
            Self::RS256 => HDR_RS256_B64,
            Self::RS384 => HDR_RS384_B64,
            Self::RS512 => HDR_RS512_B64,
            Self::ES256 => HDR_ES256_B64,
            Self::ES384 => HDR_ES384_B64,
            Self::EdDSA => HDR_EDDSA_B64,
        }
    }

    #[inline]
    fn hmac_sig_len(self) -> usize {
        match self {
            Self::HS256 => 32,
            Self::HS384 => 48,
            Self::HS512 => 64,
            _ => 0,
        }
    }
}

#[derive(Clone)]
enum JwtBackend {
    HS256(HmacSha256),
    HS384(HmacSha384),
    HS512(HmacSha512),
    Rsa {
        signer: Option<Arc<RsaKeyPair>>,
        /// (modulus n, exponent e) for `RsaPublicKeyComponents` or raw PKCS#1 DER
        pub_n: Option<Vec<u8>>,
        pub_e: Option<Vec<u8>>,
        pub_pkcs1_der: Option<Vec<u8>>,
    },
    Ecdsa {
        signer: Option<Arc<EcdsaKeyPair>>,
        /// Uncompressed EC point `0x04 || x || y`
        pub_point: Option<Vec<u8>>,
    },
    Ed25519 {
        signer: Option<Arc<Ed25519KeyPair>>,
        /// Raw 32-byte Ed25519 public key
        pub_raw: Option<Vec<u8>>,
    },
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

#[derive(Deserialize)]
struct JwkInput {
    kty: String,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

#[derive(Clone)]
pub struct JwtEngine {
    alg: JwtAlg,
    backend: JwtBackend,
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

fn decode_pem_block(pem: &str) -> Result<(String, Vec<u8>), String> {
    let mut header_label = String::new();
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("-----") {
            header_label = trimmed
                .trim_start_matches("-----BEGIN ")
                .trim_end_matches("-----")
                .to_string();
            inside = true;
            continue;
        }
        if trimmed.starts_with("-----END ") {
            break;
        }
        if inside {
            b64.push_str(trimmed);
        }
    }
    if b64.is_empty() {
        return Err("Invalid PEM key: missing BEGIN/END block".to_string());
    }
    let der = B64_STD
        .decode(b64.as_bytes())
        .map_err(|e| format!("Invalid PEM base64: {e}"))?;
    Ok((header_label, der))
}

/// Minimal ASN.1 DER TLV parser used to extract the BIT STRING payload from SubjectPublicKeyInfo (SPKI).
fn read_der_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if data.len() < 2 {
        return Err("Truncated DER structure".to_string());
    }
    let tag = data[0];
    let len_byte = data[1];
    let (len, hdr_len) = if (len_byte & 0x80) == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return Err("Invalid DER length".to_string());
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    let end = hdr_len
        .checked_add(len)
        .ok_or_else(|| "DER length overflow".to_string())?;
    if end > data.len() {
        return Err("DER value exceeds buffer".to_string());
    }
    Ok((tag, &data[hdr_len..end], &data[end..]))
}

/// Extracts the raw subjectPublicKey bytes from an ASN.1 DER SubjectPublicKeyInfo (SPKI) wrapper.
fn extract_spki_bitstring(spki_der: &[u8]) -> Result<Vec<u8>, String> {
    let (seq_tag, seq_body, _) = read_der_tlv(spki_der)?;
    if seq_tag != 0x30 {
        return Err("Expected SEQUENCE in SPKI".to_string());
    }
    // Skip AlgorithmIdentifier SEQUENCE
    let (alg_tag, _, rest) = read_der_tlv(seq_body)?;
    if alg_tag != 0x30 {
        return Err("Expected AlgorithmIdentifier SEQUENCE in SPKI".to_string());
    }
    // Read BIT STRING (tag 0x03), first byte is unused bit count (must be 0)
    let (bs_tag, bs_body, _) = read_der_tlv(rest)?;
    if bs_tag != 0x03 || bs_body.is_empty() || bs_body[0] != 0 {
        return Err("Expected BIT STRING in SPKI".to_string());
    }
    Ok(bs_body[1..].to_vec())
}

impl JwtEngine {
    pub fn new(
        secret: &[u8],
        alg: JwtAlg,
        iss: Option<String>,
        aud: Option<String>,
        clock_tolerance_secs: u64,
    ) -> Result<Self, String> {
        let backend = match alg {
            JwtAlg::HS256 => JwtBackend::HS256(
                HmacSha256::new_from_slice(secret)
                    .map_err(|e| format!("Invalid HMAC key: {e}"))?,
            ),
            JwtAlg::HS384 => JwtBackend::HS384(
                HmacSha384::new_from_slice(secret)
                    .map_err(|e| format!("Invalid HMAC key: {e}"))?,
            ),
            JwtAlg::HS512 => JwtBackend::HS512(
                HmacSha512::new_from_slice(secret)
                    .map_err(|e| format!("Invalid HMAC key: {e}"))?,
            ),
            _ => {
                return Err(format!(
                    "{} requires asymmetric key constructor (publicKey / privateKey)",
                    alg.as_str()
                ))
            }
        };
        Ok(Self {
            alg,
            backend,
            iss,
            aud,
            clock_tolerance_secs,
        })
    }

    pub fn new_asymmetric(
        alg: JwtAlg,
        private_key_pem: Option<&str>,
        public_key_pem_or_jwk: Option<&str>,
        iss: Option<String>,
        aud: Option<String>,
        clock_tolerance_secs: u64,
    ) -> Result<Self, String> {
        if alg.is_symmetric() {
            let sec = private_key_pem
                .or(public_key_pem_or_jwk)
                .ok_or_else(|| "Symmetric JWT requires secret".to_string())?;
            return Self::new(sec.as_bytes(), alg, iss, aud, clock_tolerance_secs);
        }

        let rng = SystemRandom::new();
        let backend = match alg {
            JwtAlg::RS256 | JwtAlg::RS384 | JwtAlg::RS512 => {
                let signer = if let Some(priv_pem) = private_key_pem {
                    let (label, der) = decode_pem_block(priv_pem)?;
                    let kp = if label == "RSA PRIVATE KEY" {
                        RsaKeyPair::from_der(&der)
                            .map_err(|e| format!("Invalid RSA PKCS#1 private key: {e}"))?
                    } else {
                        RsaKeyPair::from_pkcs8(&der)
                            .map_err(|e| format!("Invalid RSA PKCS#8 private key: {e}"))?
                    };
                    Some(Arc::new(kp))
                } else {
                    None
                };

                let mut pub_n = None;
                let mut pub_e = None;
                let mut pub_pkcs1_der = None;

                if let Some(pub_in) = public_key_pem_or_jwk {
                    let trimmed = pub_in.trim();
                    if trimmed.starts_with('{') {
                        let jwk: JwkInput = serde_json::from_str(trimmed)
                            .map_err(|e| format!("Invalid RSA JWK: {e}"))?;
                        if jwk.kty != "RSA" {
                            return Err(format!("Expected RSA JWK, got kty={}", jwk.kty));
                        }
                        pub_n = Some(
                            URL_SAFE_NO_PAD
                                .decode(jwk.n.ok_or("Missing JWK `n`")?.as_bytes())
                                .map_err(|e| format!("Invalid JWK `n`: {e}"))?,
                        );
                        pub_e = Some(
                            URL_SAFE_NO_PAD
                                .decode(jwk.e.ok_or("Missing JWK `e`")?.as_bytes())
                                .map_err(|e| format!("Invalid JWK `e`: {e}"))?,
                        );
                    } else {
                        let (label, der) = decode_pem_block(trimmed)?;
                        if label == "RSA PUBLIC KEY" {
                            pub_pkcs1_der = Some(der);
                        } else {
                            pub_pkcs1_der = Some(extract_spki_bitstring(&der)?);
                        }
                    }
                } else if let Some(ref kp) = signer {
                    pub_pkcs1_der = Some(kp.public_key().as_ref().to_vec());
                }

                if signer.is_none() && pub_pkcs1_der.is_none() && pub_n.is_none() {
                    return Err("RSA JWT requires privateKey and/or publicKey".to_string());
                }

                JwtBackend::Rsa {
                    signer,
                    pub_n,
                    pub_e,
                    pub_pkcs1_der,
                }
            }

            JwtAlg::ES256 | JwtAlg::ES384 => {
                let sign_alg = match alg {
                    JwtAlg::ES256 => &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    JwtAlg::ES384 => &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    _ => unreachable!(),
                };
                let signer = if let Some(priv_pem) = private_key_pem {
                    let (_, der) = decode_pem_block(priv_pem)?;
                    let kp = EcdsaKeyPair::from_pkcs8(sign_alg, &der, &rng)
                        .map_err(|e| format!("Invalid ECDSA PKCS#8 private key: {e}"))?;
                    Some(Arc::new(kp))
                } else {
                    None
                };

                let pub_point = if let Some(pub_in) = public_key_pem_or_jwk {
                    let trimmed = pub_in.trim();
                    if trimmed.starts_with('{') {
                        let jwk: JwkInput = serde_json::from_str(trimmed)
                            .map_err(|e| format!("Invalid EC JWK: {e}"))?;
                        if jwk.kty != "EC" {
                            return Err(format!("Expected EC JWK, got kty={}", jwk.kty));
                        }
                        let x = URL_SAFE_NO_PAD
                            .decode(jwk.x.ok_or("Missing JWK `x`")?.as_bytes())
                            .map_err(|e| format!("Invalid JWK `x`: {e}"))?;
                        let y = URL_SAFE_NO_PAD
                            .decode(jwk.y.ok_or("Missing JWK `y`")?.as_bytes())
                            .map_err(|e| format!("Invalid JWK `y`: {e}"))?;
                        let mut pt = Vec::with_capacity(1 + x.len() + y.len());
                        pt.push(0x04);
                        pt.extend_from_slice(&x);
                        pt.extend_from_slice(&y);
                        Some(pt)
                    } else {
                        let (_, der) = decode_pem_block(trimmed)?;
                        Some(extract_spki_bitstring(&der)?)
                    }
                } else {
                    signer.as_ref().map(|kp| kp.public_key().as_ref().to_vec())
                };

                if signer.is_none() && pub_point.is_none() {
                    return Err("ECDSA JWT requires privateKey and/or publicKey".to_string());
                }

                JwtBackend::Ecdsa { signer, pub_point }
            }

            JwtAlg::EdDSA => {
                let signer = if let Some(priv_pem) = private_key_pem {
                    let (_, der) = decode_pem_block(priv_pem)?;
                    let kp = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
                        .map_err(|e| format!("Invalid Ed25519 PKCS#8 private key: {e}"))?;
                    Some(Arc::new(kp))
                } else {
                    None
                };

                let pub_raw = if let Some(pub_in) = public_key_pem_or_jwk {
                    let trimmed = pub_in.trim();
                    if trimmed.starts_with('{') {
                        let jwk: JwkInput = serde_json::from_str(trimmed)
                            .map_err(|e| format!("Invalid OKP JWK: {e}"))?;
                        if jwk.kty != "OKP" {
                            return Err(format!("Expected OKP JWK, got kty={}", jwk.kty));
                        }
                        Some(
                            URL_SAFE_NO_PAD
                                .decode(jwk.x.ok_or("Missing JWK `x`")?.as_bytes())
                                .map_err(|e| format!("Invalid JWK `x`: {e}"))?,
                        )
                    } else {
                        let (_, der) = decode_pem_block(trimmed)?;
                        Some(extract_spki_bitstring(&der)?)
                    }
                } else {
                    signer.as_ref().map(|kp| kp.public_key().as_ref().to_vec())
                };

                if signer.is_none() && pub_raw.is_none() {
                    return Err("EdDSA JWT requires privateKey and/or publicKey".to_string());
                }

                JwtBackend::Ed25519 { signer, pub_raw }
            }

            _ => unreachable!(),
        };

        Ok(Self {
            alg,
            backend,
            iss,
            aud,
            clock_tolerance_secs,
        })
    }

    pub fn sign_json(&self, payload_json: &[u8]) -> Result<String, String> {
        let hdr = self.alg.default_header_b64();
        let payload_b64_len = (payload_json.len() * 4 + 2) / 3;
        let mut out = String::with_capacity(hdr.len() + 1 + payload_b64_len + 1 + 128);

        out.push_str(unsafe { std::str::from_utf8_unchecked(hdr) });
        out.push('.');
        URL_SAFE_NO_PAD.encode_string(payload_json, &mut out);

        let signing_input = out.as_bytes();
        match &self.backend {
            JwtBackend::HS256(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                let tag = m.finalize().into_bytes();
                out.push('.');
                URL_SAFE_NO_PAD.encode_string(tag, &mut out);
                Ok(out)
            }
            JwtBackend::HS384(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                let tag = m.finalize().into_bytes();
                out.push('.');
                URL_SAFE_NO_PAD.encode_string(tag, &mut out);
                Ok(out)
            }
            JwtBackend::HS512(base) => {
                let mut m = base.clone();
                m.update(signing_input);
                let tag = m.finalize().into_bytes();
                out.push('.');
                URL_SAFE_NO_PAD.encode_string(tag, &mut out);
                Ok(out)
            }
            JwtBackend::Rsa { signer, .. } => {
                let kp = signer
                    .as_ref()
                    .ok_or_else(|| "Cannot sign without privateKey".to_string())?;
                let pad = match self.alg {
                    JwtAlg::RS256 => &signature::RSA_PKCS1_SHA256,
                    JwtAlg::RS384 => &signature::RSA_PKCS1_SHA384,
                    JwtAlg::RS512 => &signature::RSA_PKCS1_SHA512,
                    _ => unreachable!(),
                };
                let rng = SystemRandom::new();
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(pad, &rng, signing_input, &mut sig)
                    .map_err(|_| "RSA signing failed".to_string())?;
                out.push('.');
                URL_SAFE_NO_PAD.encode_string(&sig, &mut out);
                Ok(out)
            }
            JwtBackend::Ecdsa { signer, .. } => {
                let kp = signer
                    .as_ref()
                    .ok_or_else(|| "Cannot sign without privateKey".to_string())?;
                let rng = SystemRandom::new();
                let sig = kp
                    .sign(&rng, signing_input)
                    .map_err(|_| "ECDSA signing failed".to_string())?;
                out.push('.');
                URL_SAFE_NO_PAD.encode_string(sig.as_ref(), &mut out);
                Ok(out)
            }
            JwtBackend::Ed25519 { signer, .. } => {
                let kp = signer
                    .as_ref()
                    .ok_or_else(|| "Cannot sign without privateKey".to_string())?;
                let sig = kp.sign(signing_input);
                out.push('.');
                URL_SAFE_NO_PAD.encode_string(sig.as_ref(), &mut out);
                Ok(out)
            }
        }
    }

    /// Verifies signature and standard claims (`exp`, `nbf`, `iss`, `aud`).
    /// Returns raw decoded JSON payload bytes on success.
    pub fn verify_bytes(&self, token: &[u8]) -> Result<Vec<u8>, &'static str> {
        let dot1 = memchr::memchr(b'.', token).ok_or("Malformed JWT")?;
        let rest = &token[dot1 + 1..];
        let dot2_rel = memchr::memchr(b'.', rest).ok_or("Malformed JWT")?;
        let dot2 = dot1 + 1 + dot2_rel;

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

        // 2. Verify cryptographic signature
        let sig_ok = match &self.backend {
            JwtBackend::HS256(base) => {
                let expected = self.alg.hmac_sig_len();
                if sig_b64.len() > 88 {
                    return Err("Invalid JWT signature length");
                }
                let mut sig_buf = [0u8; 64];
                let n = URL_SAFE_NO_PAD
                    .decode_slice(sig_b64, &mut sig_buf)
                    .map_err(|_| "Invalid JWT signature encoding")?;
                if n != expected {
                    return Err("Invalid JWT signature");
                }
                let mut m = base.clone();
                m.update(signing_input);
                m.verify_slice(&sig_buf[..expected]).is_ok()
            }
            JwtBackend::HS384(base) => {
                let expected = self.alg.hmac_sig_len();
                if sig_b64.len() > 88 {
                    return Err("Invalid JWT signature length");
                }
                let mut sig_buf = [0u8; 64];
                let n = URL_SAFE_NO_PAD
                    .decode_slice(sig_b64, &mut sig_buf)
                    .map_err(|_| "Invalid JWT signature encoding")?;
                if n != expected {
                    return Err("Invalid JWT signature");
                }
                let mut m = base.clone();
                m.update(signing_input);
                m.verify_slice(&sig_buf[..expected]).is_ok()
            }
            JwtBackend::HS512(base) => {
                let expected = self.alg.hmac_sig_len();
                if sig_b64.len() > 88 {
                    return Err("Invalid JWT signature length");
                }
                let mut sig_buf = [0u8; 64];
                let n = URL_SAFE_NO_PAD
                    .decode_slice(sig_b64, &mut sig_buf)
                    .map_err(|_| "Invalid JWT signature encoding")?;
                if n != expected {
                    return Err("Invalid JWT signature");
                }
                let mut m = base.clone();
                m.update(signing_input);
                m.verify_slice(&sig_buf[..expected]).is_ok()
            }
            JwtBackend::Rsa {
                pub_n,
                pub_e,
                pub_pkcs1_der,
                ..
            } => {
                let sig_bytes = URL_SAFE_NO_PAD
                    .decode(sig_b64)
                    .map_err(|_| "Invalid JWT signature encoding")?;
                let verify_alg = match self.alg {
                    JwtAlg::RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    JwtAlg::RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    JwtAlg::RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    _ => unreachable!(),
                };
                if let (Some(n), Some(e)) = (pub_n.as_deref(), pub_e.as_deref()) {
                    RsaPublicKeyComponents { n, e }
                        .verify(verify_alg, signing_input, &sig_bytes)
                        .is_ok()
                } else if let Some(der) = pub_pkcs1_der.as_deref() {
                    UnparsedPublicKey::new(verify_alg, der)
                        .verify(signing_input, &sig_bytes)
                        .is_ok()
                } else {
                    false
                }
            }
            JwtBackend::Ecdsa { pub_point, .. } => {
                let sig_bytes = URL_SAFE_NO_PAD
                    .decode(sig_b64)
                    .map_err(|_| "Invalid JWT signature encoding")?;
                let verify_alg = match self.alg {
                    JwtAlg::ES256 => &signature::ECDSA_P256_SHA256_FIXED,
                    JwtAlg::ES384 => &signature::ECDSA_P384_SHA384_FIXED,
                    _ => unreachable!(),
                };
                match pub_point.as_deref() {
                    Some(pt) => UnparsedPublicKey::new(verify_alg, pt)
                        .verify(signing_input, &sig_bytes)
                        .is_ok(),
                    None => false,
                }
            }
            JwtBackend::Ed25519 { pub_raw, .. } => {
                let sig_bytes = URL_SAFE_NO_PAD
                    .decode(sig_b64)
                    .map_err(|_| "Invalid JWT signature encoding")?;
                match pub_raw.as_deref() {
                    Some(pk) => UnparsedPublicKey::new(&signature::ED25519, pk)
                        .verify(signing_input, &sig_bytes)
                        .is_ok(),
                    None => false,
                }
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
    let decoded = URL_SAFE_NO_PAD
        .decode_slice(sig_b64.as_bytes(), &mut sig_buf)
        .ok()?;
    if decoded != 32 {
        return None;
    }
    let mut mac = HmacSha256::new_from_slice(secret).ok()?;
    mac.update(val.as_bytes());
    mac.verify_slice(&sig_buf).ok()?;
    Some(val)
}
