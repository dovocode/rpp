use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::io::BufReader;
use std::sync::{Arc, Once};

static CRYPTO_INIT: Once = Once::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub struct TlsBundle {
    pub tcp_config: Arc<rustls::ServerConfig>,
    pub quic_config: Option<quinn::ServerConfig>,
    pub cert_pem: Option<String>,
}

fn load_pem_bytes(input: &str, label: &str) -> Result<Vec<u8>, String> {
    if input.contains("-----BEGIN ") {
        Ok(input.as_bytes().to_vec())
    } else {
        std::fs::read(input).map_err(|e| format!("Failed to read TLS {label} file `{input}`: {e}"))
    }
}

fn parse_certs_and_key(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("Invalid TLS certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("No certificates found in TLS certificate PEM".to_string());
    }

    let mut key_reader = BufReader::new(key_pem);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| format!("Invalid TLS private key PEM: {e}"))?
        .ok_or_else(|| "No private key found in TLS private key PEM".to_string())?;

    Ok((certs, key))
}

pub fn build_tls_bundle(
    cert_input: Option<&str>,
    key_input: Option<&str>,
    self_signed: bool,
    hostnames: &[String],
    enable_h2: bool,
    enable_h3: bool,
) -> Result<TlsBundle, String> {
    ensure_crypto_provider();

    let (certs, key, generated_cert_pem) = if self_signed {
        let mut sans = vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ];
        for h in hostnames {
            if !h.is_empty() && !sans.iter().any(|s| s == h) {
                sans.push(h.clone());
            }
        }
        let certified = rcgen::generate_simple_self_signed(sans)
            .map_err(|e| format!("Failed to generate self-signed TLS certificate: {e}"))?;
        let cert_pem_str = certified.cert.pem();
        let key_pem_str = certified.key_pair.serialize_pem();
        let (c, k) = parse_certs_and_key(cert_pem_str.as_bytes(), key_pem_str.as_bytes())?;
        (c, k, Some(cert_pem_str))
    } else {
        let cert_src = cert_input
            .ok_or_else(|| "TLS requires `cert` (PEM string or file path) or `selfSigned: true`".to_string())?;
        let key_src = key_input
            .ok_or_else(|| "TLS requires `key` (PEM string or file path) or `selfSigned: true`".to_string())?;
        let cert_bytes = load_pem_bytes(cert_src, "cert")?;
        let key_bytes = load_pem_bytes(key_src, "key")?;
        let (c, k) = parse_certs_and_key(&cert_bytes, &key_bytes)?;
        (c, k, None)
    };

    // TCP TLS config (HTTP/2 + HTTP/1.1 ALPN)
    let mut tcp_cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key.clone_key())
        .map_err(|e| format!("Failed to configure TLS server: {e}"))?;

    tcp_cfg.alpn_protocols = if enable_h2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };

    // QUIC / HTTP/3 TLS config (ALPN = ["h3"])
    let quic_config = if enable_h3 {
        let mut h3_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("Failed to configure QUIC TLS server: {e}"))?;
        h3_tls.max_early_data_size = u32::MAX;
        h3_tls.alpn_protocols = vec![b"h3".to_vec()];

        let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(h3_tls)
            .map_err(|e| format!("Failed to initialize QUIC crypto config: {e}"))?;

        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(4096u32.into());
        transport.max_concurrent_uni_streams(512u32.into());
        transport.stream_receive_window((4 * 1024 * 1024u32).into());
        transport.receive_window((32 * 1024 * 1024u32).into());
        transport.send_window(32 * 1024 * 1024);
        transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
        transport.datagram_send_buffer_size(4 * 1024 * 1024);
        transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));

        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
        server_cfg.transport_config(Arc::new(transport));
        Some(server_cfg)
    } else {
        None
    };

    Ok(TlsBundle {
        tcp_config: Arc::new(tcp_cfg),
        quic_config,
        cert_pem: generated_cert_pem,
    })
}
