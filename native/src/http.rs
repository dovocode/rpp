use crate::middleware::{
    CompressionMiddleware, NativeMiddlewareStack, RateLimitDecision, ENC_DEFLATE, ENC_GZIP,
    ENC_NONE,
};
use crate::router::{
    method_to_index, AppRouter, PackedParams, FLAG_NEEDS_BODY, FLAG_NEEDS_HEADERS, FLAG_NEEDS_PATH,
    FLAG_NEEDS_QUERY, METHOD_HEAD, METHOD_OPTIONS, NOT_FOUND_ROUTE_ID,
};
use bytes::{Buf, BytesMut};
use parking_lot::RwLock;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};

pub const CT_TEXT: u8 = 0;
pub const CT_JSON: u8 = 1;
pub const CT_HTML: u8 = 2;
pub const CT_OCTET: u8 = 3;
pub const CT_TOML: u8 = 5;
pub const CT_FORM_URLENC: u8 = 6;

pub const IN_CT_NONE: u8 = 0;
pub const IN_CT_JSON: u8 = 1;
pub const IN_CT_TOML: u8 = 2;
pub const IN_CT_FORM_URLENC: u8 = 3;
pub const IN_CT_MULTIPART: u8 = 4;
pub const IN_CT_BINARY: u8 = 5;
pub const IN_CT_TEXT: u8 = 6;

#[inline]
fn classify_content_type(val: &[u8]) -> u8 {
    let s = match std::str::from_utf8(val) {
        Ok(s) => s.split(';').next().unwrap_or("").trim(),
        Err(_) => return IN_CT_NONE,
    };
    if s.eq_ignore_ascii_case("application/json") || s.to_ascii_lowercase().ends_with("+json") {
        IN_CT_JSON
    } else if s.eq_ignore_ascii_case("application/toml") || s.eq_ignore_ascii_case("text/toml") {
        IN_CT_TOML
    } else if s.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        IN_CT_FORM_URLENC
    } else if s.eq_ignore_ascii_case("multipart/form-data") {
        IN_CT_MULTIPART
    } else if s.eq_ignore_ascii_case("application/octet-stream")
        || s.eq_ignore_ascii_case("application/pdf")
        || s.eq_ignore_ascii_case("application/zip")
        || s.eq_ignore_ascii_case("application/gzip")
        || s.len() >= 6 && s[..6].eq_ignore_ascii_case("image/")
        || s.len() >= 6 && s[..6].eq_ignore_ascii_case("audio/")
        || s.len() >= 6 && s[..6].eq_ignore_ascii_case("video/")
        || s.len() >= 5 && s[..5].eq_ignore_ascii_case("font/")
    {
        IN_CT_BINARY
    } else if s.len() >= 5 && s[..5].eq_ignore_ascii_case("text/") {
        IN_CT_TEXT
    } else {
        IN_CT_NONE
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub content_type: u8,
    pub body: Vec<u8>,
    pub extra_headers: Vec<u8>,
}

impl HttpResponse {
    #[inline]
    pub fn simple(status: u16, content_type: u8, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body,
            extra_headers: Vec::new(),
        }
    }
}

pub struct PendingRequest {
    pub route_id: u32,
    pub method_code: u8,
    pub in_ct: u8,
    pub body_validated: bool,
    pub path: Option<Vec<u8>>,
    pub params: PackedParams,
    pub query: Option<Vec<u8>>,
    pub headers: Option<Vec<u8>>,
    pub body: Option<Vec<u8>>,
    pub jwt_payload: Option<Vec<u8>>,
    pub resp_tx: oneshot::Sender<HttpResponse>,
}

pub trait RequestDispatcher: Send + Sync + 'static {
    fn enqueue(&self, req: PendingRequest);
}

pub struct DateCache {
    header: RwLock<Vec<u8>>,
}

impl DateCache {
    pub fn new() -> Arc<Self> {
        let initial = format!("date: {}\r\n", httpdate::fmt_http_date(SystemTime::now())).into_bytes();
        let cache = Arc::new(Self {
            header: RwLock::new(initial),
        });
        cache
    }

    pub fn spawn_updater(cache: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let next = format!("date: {}\r\n", httpdate::fmt_http_date(SystemTime::now())).into_bytes();
                        *cache.header.write() = next;
                    }
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    #[inline]
    pub fn write_to(&self, out: &mut Vec<u8>) {
        let guard = self.header.read();
        out.extend_from_slice(&guard);
    }
}

pub struct ServerConfig {
    pub max_body_bytes: usize,
    pub keep_alive_timeout_ms: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 10 * 1024 * 1024, // 10 MB
            keep_alive_timeout_ms: 60_000,
        }
    }
}

pub fn bind_listener(
    host: &str,
    port: u16,
    reuse_port: bool,
) -> Result<(std::net::TcpListener, SocketAddr), String> {
    let addr: SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|e| format!("Invalid bind address {host}:{port}: {e}"))?;

    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .map_err(|e| format!("Failed to create socket: {e}"))?;

    socket
        .set_reuse_address(true)
        .map_err(|e| format!("Failed to set SO_REUSEADDR: {e}"))?;
    #[cfg(unix)]
    if reuse_port {
        socket
            .set_reuse_port(true)
            .map_err(|e| format!("Failed to set SO_REUSEPORT: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set nonblocking: {e}"))?;
    socket
        .bind(&addr.into())
        .map_err(|e| format!("Failed to bind {addr}: {e}"))?;
    socket
        .listen(4096)
        .map_err(|e| format!("Failed to listen: {e}"))?;

    let std_listener: std::net::TcpListener = socket.into();
    let local_addr = std_listener
        .local_addr()
        .map_err(|e| format!("Failed to get local_addr: {e}"))?;
    Ok((std_listener, local_addr))
}

pub async fn run_accept_loop<D: RequestDispatcher>(
    listener: TcpListener,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            res = listener.accept() => {
                match res {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nodelay(true);
                        let peer_ip = peer.ip().to_string();
                        let router = Arc::clone(&router);
                        let middlewares = Arc::clone(&middlewares);
                        let dispatcher = Arc::clone(&dispatcher);
                        let date_cache = Arc::clone(&date_cache);
                        let config = Arc::clone(&config);
                        let conn_shutdown = shutdown.clone();
                        tokio::spawn(async move {
                            handle_connection(
                                stream,
                                peer_ip,
                                router,
                                middlewares,
                                dispatcher,
                                date_cache,
                                config,
                                conn_shutdown,
                            ).await;
                        });
                    }
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

#[derive(Default)]
struct MwReqMeta {
    origin: Option<Vec<u8>>,
    ac_req_headers: Option<Vec<u8>>,
    auth_header: Option<Vec<u8>>,
    cookie_header: Option<Vec<u8>>,
    req_id_header: Option<Vec<u8>>,
    rate_key_header: Option<String>,
    accept_enc: u8,
    rate_decision: Option<RateLimitDecision>,
}

async fn handle_connection<D: RequestDispatcher>(
    mut stream: TcpStream,
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut write_buf = Vec::with_capacity(8192);
    let timeout = Duration::from_millis(config.keep_alive_timeout_ms);
    let has_native_mw = !middlewares.is_empty();

    loop {
        // Read bytes if buffer doesn't contain a full request yet
        if read_buf.is_empty() {
            if read_buf.capacity() < 4096 {
                read_buf.reserve(8192);
            }
            let n = tokio::select! {
                res = tokio::time::timeout(timeout, stream.read_buf(&mut read_buf)) => {
                    match res {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                        Ok(Ok(n)) => n,
                    }
                }
                _ = shutdown.changed() => {
                    return;
                }
            };
            if n == 0 {
                return;
            }
        }

        // Parse as many complete pipelined requests as are currently in read_buf
        let mut close_after = false;
        let mut need_more_bytes = false;

        while !read_buf.is_empty() {
            let mut headers_storage = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut headers_storage);

            let buf_base_ptr = read_buf.as_ptr() as usize;
            let (
                header_len,
                method_idx_opt,
                target_off,
                target_len,
                content_length,
                is_chunked,
                conn_close,
                in_ct,
                mut mw_meta,
            ) = {
                match req.parse(&read_buf) {
                    Ok(httparse::Status::Complete(hdr_len)) => {
                        let method = match req.method {
                            Some(m) => m,
                            None => {
                                write_response(
                                    &mut write_buf,
                                    &HttpResponse::simple(400, CT_TEXT, b"Bad Request".to_vec()),
                                    &date_cache,
                                    false,
                                    true,
                                    None,
                                    None,
                                );
                                let _ = stream.write_all(&write_buf).await;
                                return;
                            }
                        };
                        let path = match req.path {
                            Some(p) => p,
                            None => {
                                write_response(
                                    &mut write_buf,
                                    &HttpResponse::simple(400, CT_TEXT, b"Bad Request".to_vec()),
                                    &date_cache,
                                    false,
                                    true,
                                    None,
                                    None,
                                );
                                let _ = stream.write_all(&write_buf).await;
                                return;
                            }
                        };
                        let ver = req.version.unwrap_or(1);
                        let mut cl: Option<usize> = None;
                        let mut chunked = false;
                        let mut close = ver == 0; // HTTP/1.0 closes by default
                        let mut req_ct: u8 = IN_CT_NONE;
                        let mut meta = MwReqMeta::default();

                        let want_cors = middlewares.cors.is_some();
                        let want_jwt = middlewares.jwt_auth.is_some();
                        let want_jwt_cookie = middlewares
                            .jwt_auth
                            .as_ref()
                            .and_then(|j| j.cookie_name())
                            .is_some();
                        let want_comp = middlewares.compression.is_some();
                        let req_id_hdr = middlewares
                            .request_id
                            .as_ref()
                            .map(|r| r.header_name());
                        let rl_key_hdr = middlewares
                            .rate_limiter
                            .as_ref()
                            .and_then(|r| r.key_header_name());

                        for h in req.headers.iter() {
                            if h.name.eq_ignore_ascii_case("content-length") {
                                if let Ok(s) = std::str::from_utf8(h.value) {
                                    match s.trim().parse::<usize>() {
                                        Ok(n) => cl = Some(n),
                                        Err(_) => {
                                            write_response(
                                                &mut write_buf,
                                                &HttpResponse::simple(
                                                    400,
                                                    CT_TEXT,
                                                    b"Invalid Content-Length".to_vec(),
                                                ),
                                                &date_cache,
                                                false,
                                                true,
                                                None,
                                                None,
                                            );
                                            let _ = stream.write_all(&write_buf).await;
                                            return;
                                        }
                                    }
                                }
                            } else if h.name.eq_ignore_ascii_case("content-type") {
                                req_ct = classify_content_type(h.value);
                            } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                                if let Ok(s) = std::str::from_utf8(h.value) {
                                    if s.to_ascii_lowercase().contains("chunked") {
                                        chunked = true;
                                    }
                                }
                            } else if h.name.eq_ignore_ascii_case("connection") {
                                if let Ok(s) = std::str::from_utf8(h.value) {
                                    if s.eq_ignore_ascii_case("close") {
                                        close = true;
                                    } else if s.eq_ignore_ascii_case("keep-alive") {
                                        close = false;
                                    }
                                }
                            } else if has_native_mw {
                                if want_cors && h.name.eq_ignore_ascii_case("origin") {
                                    meta.origin = Some(h.value.to_vec());
                                } else if want_cors
                                    && h.name.eq_ignore_ascii_case("access-control-request-headers")
                                {
                                    meta.ac_req_headers = Some(h.value.to_vec());
                                } else if want_jwt && h.name.eq_ignore_ascii_case("authorization") {
                                    meta.auth_header = Some(h.value.to_vec());
                                } else if want_jwt_cookie && h.name.eq_ignore_ascii_case("cookie") {
                                    meta.cookie_header = Some(h.value.to_vec());
                                } else if want_comp && h.name.eq_ignore_ascii_case("accept-encoding")
                                {
                                    meta.accept_enc = CompressionMiddleware::negotiate(h.value);
                                }
                                if let Some(rid_name) = req_id_hdr {
                                    if h.name.eq_ignore_ascii_case(rid_name) {
                                        meta.req_id_header = Some(h.value.to_vec());
                                    }
                                }
                                if let Some(rl_name) = rl_key_hdr {
                                    if h.name.eq_ignore_ascii_case(rl_name) {
                                        if let Ok(s) = std::str::from_utf8(h.value) {
                                            meta.rate_key_header = Some(s.trim().to_string());
                                        }
                                    }
                                }
                            }
                        }

                        let t_off = path.as_ptr() as usize - buf_base_ptr;
                        let t_len = path.len();
                        (
                            hdr_len,
                            method_to_index(method),
                            t_off,
                            t_len,
                            cl,
                            chunked,
                            close,
                            req_ct,
                            meta,
                        )
                    }
                    Ok(httparse::Status::Partial) => {
                        if read_buf.len() > 64 * 1024 {
                            write_response(
                                &mut write_buf,
                                &HttpResponse::simple(
                                    431,
                                    CT_TEXT,
                                    b"Request Header Fields Too Large".to_vec(),
                                ),
                                &date_cache,
                                false,
                                true,
                                None,
                                None,
                            );
                            let _ = stream.write_all(&write_buf).await;
                            return;
                        }
                        need_more_bytes = true;
                        break;
                    }
                    Err(_) => {
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple(400, CT_TEXT, b"Bad Request".to_vec()),
                            &date_cache,
                            false,
                            true,
                            None,
                            None,
                        );
                        let _ = stream.write_all(&write_buf).await;
                        return;
                    }
                }
            };

            // Check Content-Length limits and ensure full body is read
            let (total_consumed, decoded_body) = if is_chunked {
                match decode_chunked(&read_buf[header_len..], config.max_body_bytes) {
                    ChunkedState::Complete { consumed, body } => (header_len + consumed, Some(body)),
                    ChunkedState::Incomplete => {
                        need_more_bytes = true;
                        break;
                    }
                    ChunkedState::TooLarge => {
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple(413, CT_TEXT, b"Payload Too Large".to_vec()),
                            &date_cache,
                            false,
                            true,
                            None,
                            None,
                        );
                        let _ = stream.write_all(&write_buf).await;
                        return;
                    }
                    ChunkedState::Invalid => {
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple(400, CT_TEXT, b"Invalid chunked encoding".to_vec()),
                            &date_cache,
                            false,
                            true,
                            None,
                            None,
                        );
                        let _ = stream.write_all(&write_buf).await;
                        return;
                    }
                }
            } else if let Some(cl) = content_length {
                if cl > config.max_body_bytes {
                    write_response(
                        &mut write_buf,
                        &HttpResponse::simple(413, CT_TEXT, b"Payload Too Large".to_vec()),
                        &date_cache,
                        false,
                        true,
                        None,
                        None,
                    );
                    let _ = stream.write_all(&write_buf).await;
                    return;
                }
                if read_buf.len() < header_len + cl {
                    need_more_bytes = true;
                    break;
                }
                (header_len + cl, None)
            } else {
                (header_len, None)
            };

            let method_idx = match method_idx_opt {
                Some(idx) => idx,
                None => {
                    read_buf.advance(total_consumed);
                    write_response(
                        &mut write_buf,
                        &HttpResponse::simple(405, CT_TEXT, b"Method Not Allowed".to_vec()),
                        &date_cache,
                        false,
                        conn_close,
                        if has_native_mw { Some(&middlewares) } else { None },
                        if has_native_mw { Some(&mw_meta) } else { None },
                    );
                    if conn_close {
                        close_after = true;
                        break;
                    }
                    continue;
                }
            };
            let is_head = method_idx == METHOD_HEAD;

            // Zero-copy split of path and query directly from read_buf
            let target_slice = &read_buf[target_off..target_off + target_len];
            let (raw_path_slice, raw_query_slice) = match memchr::memchr(b'?', target_slice) {
                Some(pos) => (&target_slice[..pos], Some(&target_slice[pos + 1..])),
                None => (target_slice, None),
            };
            let path_str = std::str::from_utf8(raw_path_slice).unwrap_or("/");

            // ---- Native Rust Core Middlewares (run on Tokio worker threads, before V8!) ----
            let mut jwt_payload: Option<Vec<u8>> = None;
            if has_native_mw {
                // 1. Native CORS Preflight (OPTIONS + Origin) -> 204 directly in Rust!
                if method_idx == METHOD_OPTIONS {
                    if let Some(ref cors) = middlewares.cors {
                        if mw_meta.origin.is_some() {
                            read_buf.advance(total_consumed);
                            let mut extra = Vec::with_capacity(256);
                            cors.write_preflight_headers(
                                mw_meta.origin.as_deref(),
                                mw_meta.ac_req_headers.as_deref(),
                                &mut extra,
                            );
                            if let Some(ref sec) = middlewares.security_headers {
                                sec.write_headers(&mut extra);
                            }
                            if let Some(ref rid) = middlewares.request_id {
                                rid.write_header(mw_meta.req_id_header.as_deref(), &mut extra);
                            }
                            let resp = HttpResponse {
                                status: 204,
                                content_type: 4, // CT_NONE
                                body: Vec::new(),
                                extra_headers: extra,
                            };
                            write_response(
                                &mut write_buf,
                                &resp,
                                &date_cache,
                                false,
                                conn_close,
                                None,
                                None,
                            );
                            if conn_close {
                                close_after = true;
                                break;
                            }
                            continue;
                        }
                    }
                }

                // 2. Native Sharded Rate Limiter -> 429 directly in Rust!
                if let Some(ref rl) = middlewares.rate_limiter {
                    let key = mw_meta.rate_key_header.as_deref().unwrap_or(peer_ip.as_str());
                    let dec = rl.check(key);
                    let allowed = dec.allowed;
                    mw_meta.rate_decision = Some(dec);
                    if !allowed {
                        read_buf.advance(total_consumed);
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple(
                                429,
                                CT_JSON,
                                b"{\"error\":\"Too Many Requests\"}".to_vec(),
                            ),
                            &date_cache,
                            is_head,
                            conn_close,
                            Some(&middlewares),
                            Some(&mw_meta),
                        );
                        if conn_close {
                            close_after = true;
                            break;
                        }
                        continue;
                    }
                }

                // 3. Native JWT Authentication -> 401 directly in Rust!
                if let Some(ref jwt_mw) = middlewares.jwt_auth {
                    if !jwt_mw.is_excluded(path_str) {
                        match jwt_mw.authenticate(
                            mw_meta.auth_header.as_deref(),
                            mw_meta.cookie_header.as_deref(),
                        ) {
                            Ok(payload) => {
                                jwt_payload = payload;
                            }
                            Err(reason) => {
                                read_buf.advance(total_consumed);
                                let err_body = format!("{{\"error\":\"{reason}\"}}").into_bytes();
                                write_response(
                                    &mut write_buf,
                                    &HttpResponse::simple(401, CT_JSON, err_body),
                                    &date_cache,
                                    is_head,
                                    conn_close,
                                    Some(&middlewares),
                                    Some(&mw_meta),
                                );
                                if conn_close {
                                    close_after = true;
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                }
            }

            let matched = router.lookup(method_idx, path_str);

            match matched {
                None if !router.has_custom_not_found && !router.has_global_middleware => {
                    read_buf.advance(total_consumed);
                    write_response(
                        &mut write_buf,
                        &HttpResponse::simple(
                            404,
                            CT_JSON,
                            b"{\"error\":\"Not Found\"}".to_vec(),
                        ),
                        &date_cache,
                        is_head,
                        conn_close,
                        if has_native_mw { Some(&middlewares) } else { None },
                        if has_native_mw { Some(&mw_meta) } else { None },
                    );
                }
                maybe_match => {
                    let (route_id, flags, params, body_validator) = match maybe_match {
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
                        Some(raw_path_slice.to_vec())
                    } else {
                        None
                    };
                    let owned_query = if (flags & FLAG_NEEDS_QUERY) != 0 {
                        raw_query_slice.map(|q| q.to_vec())
                    } else {
                        None
                    };

                    // Extract headers if route/middleware needs them, OR for multipart/form-data (which needs boundary)
                    let needs_headers = (flags & FLAG_NEEDS_HEADERS) != 0
                        || (in_ct == IN_CT_MULTIPART && (flags & FLAG_NEEDS_BODY) != 0);
                    let packed_headers = if needs_headers {
                        let mut hdrs_buf = Vec::with_capacity(256);
                        let mut tmp_hdrs = [httparse::EMPTY_HEADER; 64];
                        let mut tmp_req = httparse::Request::new(&mut tmp_hdrs);
                        if tmp_req.parse(&read_buf[..header_len]).is_ok() {
                            for h in tmp_req.headers.iter() {
                                for &b in h.name.as_bytes() {
                                    hdrs_buf.push(b.to_ascii_lowercase());
                                }
                                hdrs_buf.push(0);
                                hdrs_buf.extend_from_slice(h.value);
                                hdrs_buf.push(0);
                            }
                        }
                        Some(hdrs_buf)
                    } else {
                        None
                    };

                    // Extract body ONLY if the route needs it
                    let mut body_bytes = if (flags & FLAG_NEEDS_BODY) != 0 {
                        if let Some(chunked_body) = decoded_body {
                            Some(chunked_body)
                        } else if let Some(cl) = content_length {
                            Some(read_buf[header_len..header_len + cl].to_vec())
                        } else {
                            Some(Vec::new())
                        }
                    } else {
                        None
                    };

                    // Advance read buffer now that we copied any needed slices
                    read_buf.advance(total_consumed);

                    // Run native Rust JSON body validation on Tokio worker thread only for JSON payloads
                    let mut body_validated = false;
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
                                    write_response(
                                        &mut write_buf,
                                        &HttpResponse::simple(400, CT_JSON, err_json),
                                        &date_cache,
                                        is_head,
                                        conn_close,
                                        if has_native_mw { Some(&middlewares) } else { None },
                                        if has_native_mw { Some(&mw_meta) } else { None },
                                    );
                                    if conn_close {
                                        close_after = true;
                                        break;
                                    }
                                    continue;
                                }
                            }
                        }
                    }

                    let (resp_tx, resp_rx) = oneshot::channel();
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
                        jwt_payload,
                        resp_tx,
                    };

                    dispatcher.enqueue(pending);

                    let response = match resp_rx.await {
                        Ok(r) => r,
                        Err(_) => HttpResponse::simple(
                            500,
                            CT_JSON,
                            b"{\"error\":\"Internal Server Error\"}".to_vec(),
                        ),
                    };

                    write_response(
                        &mut write_buf,
                        &response,
                        &date_cache,
                        is_head,
                        conn_close,
                        if has_native_mw { Some(&middlewares) } else { None },
                        if has_native_mw { Some(&mw_meta) } else { None },
                    );
                }
            }

            if conn_close {
                close_after = true;
                break;
            }
        }

        if !write_buf.is_empty() {
            if stream.write_all(&write_buf).await.is_err() {
                return;
            }
            write_buf.clear();
        }

        if close_after {
            return;
        }

        if need_more_bytes {
            read_buf.reserve(4096);
            let n = tokio::select! {
                res = tokio::time::timeout(timeout, stream.read_buf(&mut read_buf)) => {
                    match res {
                        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                        Ok(Ok(n)) => n,
                    }
                }
                _ = shutdown.changed() => {
                    return;
                }
            };
            if n == 0 {
                return;
            }
        }
    }
}

enum ChunkedState {
    Complete { consumed: usize, body: Vec<u8> },
    Incomplete,
    TooLarge,
    Invalid,
}

fn decode_chunked(buf: &[u8], max_bytes: usize) -> ChunkedState {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let crlf = match find_crlf(&buf[pos..]) {
            Some(p) => pos + p,
            None => return ChunkedState::Incomplete,
        };
        let size_line = match std::str::from_utf8(&buf[pos..crlf]) {
            Ok(s) => s.split(';').next().unwrap_or("").trim(),
            Err(_) => return ChunkedState::Invalid,
        };
        let chunk_size = match usize::from_str_radix(size_line, 16) {
            Ok(n) => n,
            Err(_) => return ChunkedState::Invalid,
        };
        pos = crlf + 2;
        if chunk_size == 0 {
            // Trailing CRLF (or trailers ending in CRLFCRLF)
            if pos + 2 <= buf.len() && &buf[pos..pos + 2] == b"\r\n" {
                return ChunkedState::Complete {
                    consumed: pos + 2,
                    body: out,
                };
            }
            // Check for trailer headers ending in \r\n\r\n
            if let Some(end) = find_double_crlf(&buf[pos..]) {
                return ChunkedState::Complete {
                    consumed: pos + end + 4,
                    body: out,
                };
            }
            return ChunkedState::Incomplete;
        }
        if out.len().saturating_add(chunk_size) > max_bytes {
            return ChunkedState::TooLarge;
        }
        if pos + chunk_size + 2 > buf.len() {
            return ChunkedState::Incomplete;
        }
        out.extend_from_slice(&buf[pos..pos + chunk_size]);
        if &buf[pos + chunk_size..pos + chunk_size + 2] != b"\r\n" {
            return ChunkedState::Invalid;
        }
        pos += chunk_size + 2;
    }
}

#[inline]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i + 1 < buf.len() {
        if let Some(pos) = memchr::memchr(b'\r', &buf[i..buf.len() - 1]) {
            let idx = i + pos;
            if buf[idx + 1] == b'\n' {
                return Some(idx);
            }
            i = idx + 1;
        } else {
            return None;
        }
    }
    None
}

#[inline]
fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[inline]
fn write_response(
    out: &mut Vec<u8>,
    resp: &HttpResponse,
    date_cache: &DateCache,
    is_head: bool,
    conn_close: bool,
    middlewares: Option<&NativeMiddlewareStack>,
    mw_meta: Option<&MwReqMeta>,
) {
    let body_allowed = !is_head && resp.status != 204 && resp.status != 304;

    // Optional native Rust gzip/deflate compression on Tokio worker thread
    let mut compressed_body: Option<Vec<u8>> = None;
    let mut content_enc_hdr: Option<&'static [u8]> = None;

    if body_allowed && resp.content_type != CT_OCTET {
        if let (Some(mws), Some(meta)) = (middlewares, mw_meta) {
            if meta.accept_enc != ENC_NONE {
                if let Some(ref comp) = mws.compression {
                    if let Some(encoded) = comp.compress(meta.accept_enc, &resp.body) {
                        if encoded.len() < resp.body.len() {
                            compressed_body = Some(encoded);
                            content_enc_hdr = match meta.accept_enc {
                                ENC_GZIP => Some(b"content-encoding: gzip\r\nvary: accept-encoding\r\n"),
                                ENC_DEFLATE => Some(b"content-encoding: deflate\r\nvary: accept-encoding\r\n"),
                                _ => None,
                            };
                        }
                    }
                }
            }
        }
    }

    let final_body: &[u8] = compressed_body.as_deref().unwrap_or(&resp.body);

    if let Some(line) = status_line(resp.status) {
        out.extend_from_slice(line);
    } else {
        out.extend_from_slice(b"HTTP/1.1 ");
        let mut itoa_buf = itoa::Buffer::new();
        out.extend_from_slice(itoa_buf.format(resp.status).as_bytes());
        out.extend_from_slice(b" OK\r\n");
    }
    match resp.content_type {
        CT_TEXT => out.extend_from_slice(b"content-type: text/plain; charset=utf-8\r\n"),
        CT_JSON => out.extend_from_slice(b"content-type: application/json; charset=utf-8\r\n"),
        CT_HTML => out.extend_from_slice(b"content-type: text/html; charset=utf-8\r\n"),
        CT_OCTET => out.extend_from_slice(b"content-type: application/octet-stream\r\n"),
        CT_TOML => out.extend_from_slice(b"content-type: application/toml; charset=utf-8\r\n"),
        CT_FORM_URLENC => {
            out.extend_from_slice(b"content-type: application/x-www-form-urlencoded; charset=utf-8\r\n")
        }
        _ => {}
    }

    if let Some(enc_hdr) = content_enc_hdr {
        out.extend_from_slice(enc_hdr);
    }

    if resp.status != 204 && resp.status != 304 {
        out.extend_from_slice(b"content-length: ");
        let mut itoa_buf = itoa::Buffer::new();
        out.extend_from_slice(itoa_buf.format(final_body.len()).as_bytes());
        out.extend_from_slice(b"\r\n");
    }

    date_cache.write_to(out);

    if conn_close {
        out.extend_from_slice(b"connection: close\r\n");
    }

    // Native Rust middleware response headers
    if let (Some(mws), Some(meta)) = (middlewares, mw_meta) {
        if let Some(ref cors) = mws.cors {
            cors.write_response_headers(meta.origin.as_deref(), out);
        }
        if let Some(ref sec) = mws.security_headers {
            sec.write_headers(out);
        }
        if let (Some(ref rl), Some(ref dec)) = (&mws.rate_limiter, &meta.rate_decision) {
            rl.write_headers(dec, out);
        }
        if let Some(ref rid) = mws.request_id {
            rid.write_header(meta.req_id_header.as_deref(), out);
        }
    }

    if !resp.extra_headers.is_empty() {
        out.extend_from_slice(&resp.extra_headers);
    }

    out.extend_from_slice(b"\r\n");
    if body_allowed && !final_body.is_empty() {
        out.extend_from_slice(final_body);
    }
}

#[inline]
fn status_line(status: u16) -> Option<&'static [u8]> {
    Some(match status {
        200 => b"HTTP/1.1 200 OK\r\n",
        201 => b"HTTP/1.1 201 Created\r\n",
        202 => b"HTTP/1.1 202 Accepted\r\n",
        204 => b"HTTP/1.1 204 No Content\r\n",
        301 => b"HTTP/1.1 301 Moved Permanently\r\n",
        302 => b"HTTP/1.1 302 Found\r\n",
        304 => b"HTTP/1.1 304 Not Modified\r\n",
        307 => b"HTTP/1.1 307 Temporary Redirect\r\n",
        308 => b"HTTP/1.1 308 Permanent Redirect\r\n",
        400 => b"HTTP/1.1 400 Bad Request\r\n",
        401 => b"HTTP/1.1 401 Unauthorized\r\n",
        403 => b"HTTP/1.1 403 Forbidden\r\n",
        404 => b"HTTP/1.1 404 Not Found\r\n",
        405 => b"HTTP/1.1 405 Method Not Allowed\r\n",
        409 => b"HTTP/1.1 409 Conflict\r\n",
        413 => b"HTTP/1.1 413 Payload Too Large\r\n",
        415 => b"HTTP/1.1 415 Unsupported Media Type\r\n",
        422 => b"HTTP/1.1 422 Unprocessable Entity\r\n",
        429 => b"HTTP/1.1 429 Too Many Requests\r\n",
        431 => b"HTTP/1.1 431 Request Header Fields Too Large\r\n",
        500 => b"HTTP/1.1 500 Internal Server Error\r\n",
        502 => b"HTTP/1.1 502 Bad Gateway\r\n",
        503 => b"HTTP/1.1 503 Service Unavailable\r\n",
        _ => return None,
    })
}
