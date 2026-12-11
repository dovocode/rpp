use crate::middleware::{
    encoding_header_value, NativeMiddlewareStack, RateLimitDecision, ENC_BR, ENC_DEFLATE,
    ENC_GZIP, ENC_NONE, ENC_ZSTD,
};
use crate::router::{
    method_to_index, AppRouter, PackedParams, FLAG_NEEDS_BODY, FLAG_NEEDS_HEADERS, FLAG_NEEDS_IP,
    FLAG_NEEDS_PATH, FLAG_NEEDS_QUERY, FLAG_STREAM_BODY, METHOD_GET, METHOD_HEAD, METHOD_OPTIONS,
    NOT_FOUND_ROUTE_ID,
};
use crate::ws::{upgrade_and_serve_websocket, WsHub};
use bytes::{Buf, BytesMut};
use std::cell::RefCell;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};

pub const CT_TEXT: u8 = 0;
pub const CT_JSON: u8 = 1;
pub const CT_HTML: u8 = 2;
pub const CT_OCTET: u8 = 3;
pub const CT_NONE: u8 = 4;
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
pub(crate) fn classify_content_type(val: &[u8]) -> u8 {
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

/// Compact inline byte buffer (96 bytes inline, zero heap allocation for typical small responses
/// while keeping `HttpResponse` cache-line friendly).
pub enum SmallBytes {
    Empty,
    Inline { len: u8, buf: [u8; 96] },
    Heap(Vec<u8>),
}

impl SmallBytes {
    #[inline]
    pub fn from_slice(s: &[u8]) -> Self {
        if s.is_empty() {
            Self::Empty
        } else if s.len() <= 96 {
            let mut buf = [0u8; 96];
            buf[..s.len()].copy_from_slice(s);
            Self::Inline {
                len: s.len() as u8,
                buf,
            }
        } else {
            Self::Heap(s.to_vec())
        }
    }

    #[inline]
    pub fn from_vec(v: Vec<u8>) -> Self {
        if v.is_empty() {
            Self::Empty
        } else {
            Self::Heap(v)
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Inline { len, buf } => &buf[..*len as usize],
            Self::Heap(v) => v.as_slice(),
        }
    }
}

pub struct HttpResponse {
    pub status: u16,
    pub content_type: u8,
    pub body: SmallBytes,
    pub extra_headers: Vec<u8>,
    pub stream_rx: Option<mpsc::UnboundedReceiver<Option<Vec<u8>>>>,
}

impl HttpResponse {
    #[inline]
    pub fn simple(status: u16, content_type: u8, body: Vec<u8>) -> Self {
        Self {
            status,
            content_type,
            body: SmallBytes::from_vec(body),
            extra_headers: Vec::new(),
            stream_rx: None,
        }
    }

    #[inline]
    pub fn simple_slice(status: u16, content_type: u8, body: &[u8]) -> Self {
        Self {
            status,
            content_type,
            body: SmallBytes::from_slice(body),
            extra_headers: Vec::new(),
            stream_rx: None,
        }
    }
}

pub type BodyStreamRx = mpsc::Receiver<Result<Vec<u8>, String>>;

/// Per-connection table tracking active HTTP/2 stream generations so individual
/// `RST_STREAM` cancellations can be detected via `ResponseSink::is_closed()` with zero per-request allocs.
pub struct H2SlotLiveSet {
    gens: parking_lot::Mutex<Vec<u32>>,
}

impl H2SlotLiveSet {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            gens: parking_lot::Mutex::new(Vec::with_capacity(64)),
        })
    }

    #[inline]
    pub fn mark_live(&self, slot: u32, gen: u32) {
        let mut g = self.gens.lock();
        let idx = slot as usize;
        if idx >= g.len() {
            g.resize(idx + 1, 0);
        }
        g[idx] = gen;
    }

    #[inline]
    pub fn mark_dead(&self, slot: u32, gen: u32) {
        let mut g = self.gens.lock();
        if let Some(entry) = g.get_mut(slot as usize) {
            if *entry == gen {
                *entry = 0;
            }
        }
    }

    #[inline]
    pub fn is_live(&self, slot: u32, gen: u32) -> bool {
        let g = self.gens.lock();
        g.get(slot as usize).copied().unwrap_or(0) == gen
    }
}

pub enum ResponseSink {
    Oneshot(oneshot::Sender<HttpResponse>),
    Channel {
        slot: u32,
        gen: u32,
        tx: mpsc::UnboundedSender<(u32, HttpResponse)>,
        live: Arc<H2SlotLiveSet>,
    },
}

impl ResponseSink {
    #[inline]
    pub fn send(self, resp: HttpResponse) {
        match self {
            ResponseSink::Oneshot(tx) => {
                let _ = tx.send(resp);
            }
            ResponseSink::Channel { slot, tx, .. } => {
                let _ = tx.send((slot, resp));
            }
        }
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        match self {
            ResponseSink::Oneshot(tx) => tx.is_closed(),
            ResponseSink::Channel { slot, gen, tx, live } => {
                tx.is_closed() || !live.is_live(*slot, *gen)
            }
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
    pub body_stream: Option<BodyStreamRx>,
    pub jwt_payload: Option<Vec<u8>>,
    pub peer_ip: Option<Vec<u8>>,
    pub resp_tx: ResponseSink,
}

pub trait RequestDispatcher: Send + Sync + 'static {
    fn enqueue(&self, req: PendingRequest);
    fn enqueue_many(&self, reqs: &mut Vec<PendingRequest>);
    fn enter_io(&self) {}
    fn exit_io(&self) {}
}

pub struct InFlightIoGuard<'a, D: RequestDispatcher>(&'a D);

impl<'a, D: RequestDispatcher> InFlightIoGuard<'a, D> {
    #[inline]
    pub fn new(d: &'a D) -> Self {
        d.enter_io();
        Self(d)
    }
}

impl<D: RequestDispatcher> Drop for InFlightIoGuard<'_, D> {
    #[inline]
    fn drop(&mut self) {
        self.0.exit_io();
    }
}

thread_local! {
    static TL_DATE_HEADER: RefCell<(u64, [u8; 37])> = const { RefCell::new((0, [0u8; 37])) };
    static TL_DATE_HV: RefCell<(u64, Option<::http::header::HeaderValue>)> = const { RefCell::new((0, None)) };
}

fn format_date_header_into(secs: u64, dst: &mut [u8; 37]) {
    let ts = UNIX_EPOCH + Duration::from_secs(secs);
    let formatted = httpdate::fmt_http_date(ts);
    // "date: " (6) + RFC 7231 IMF-fixdate (29) + "\r\n" (2) = 37 bytes
    dst[..6].copy_from_slice(b"date: ");
    let fb = formatted.as_bytes();
    let copy_len = fb.len().min(29);
    dst[6..6 + copy_len].copy_from_slice(&fb[..copy_len]);
    dst[35] = b'\r';
    dst[36] = b'\n';
}

pub struct DateCache {
    epoch_secs: AtomicU64,
}

impl DateCache {
    pub fn new() -> Arc<Self> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Arc::new(Self {
            epoch_secs: AtomicU64::new(now),
        })
    }

    pub fn spawn_updater(cache: Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let now = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        cache.epoch_secs.store(now, Ordering::Relaxed);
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
        let secs = self.epoch_secs.load(Ordering::Relaxed);
        TL_DATE_HEADER.with(|cell| {
            let mut guard = cell.borrow_mut();
            if guard.0 != secs {
                format_date_header_into(secs, &mut guard.1);
                guard.0 = secs;
            }
            out.extend_from_slice(&guard.1);
        });
    }

    #[inline]
    pub fn current_date_bytes(&self) -> [u8; 29] {
        let secs = self.epoch_secs.load(Ordering::Relaxed);
        TL_DATE_HEADER.with(|cell| {
            let mut guard = cell.borrow_mut();
            if guard.0 != secs {
                format_date_header_into(secs, &mut guard.1);
                guard.0 = secs;
            }
            let mut out = [0u8; 29];
            out.copy_from_slice(&guard.1[6..35]);
            out
        })
    }

    #[inline]
    pub fn current_date_header_value(&self) -> ::http::header::HeaderValue {
        let secs = self.epoch_secs.load(Ordering::Relaxed);
        TL_DATE_HV.with(|cell| {
            let mut guard = cell.borrow_mut();
            if guard.0 != secs || guard.1.is_none() {
                let ts = UNIX_EPOCH + Duration::from_secs(secs);
                let formatted = httpdate::fmt_http_date(ts);
                let hv = ::http::header::HeaderValue::from_str(&formatted)
                    .unwrap_or_else(|_| ::http::header::HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"));
                guard.0 = secs;
                guard.1 = Some(hv);
            }
            guard.1.as_ref().unwrap().clone()
        })
    }
}

pub struct ServerConfig {
    pub max_body_bytes: usize,
    pub keep_alive_timeout_ms: u64,
    pub header_timeout_ms: u64,
    pub body_timeout_ms: u64,
    pub alt_svc_header: Option<Vec<u8>>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            max_body_bytes: 10 * 1024 * 1024, // 10 MB
            keep_alive_timeout_ms: 60_000,
            header_timeout_ms: 15_000,
            body_timeout_ms: 30_000,
            alt_svc_header: None,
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
    // Static file conditional / range headers (only populated when static mounts exist)
    if_none_match: Option<Vec<u8>>,
    if_modified_since: Option<Vec<u8>>,
    range_hdr: Option<Vec<u8>>,
    raw_accept_enc: Option<Vec<u8>>,
    // WebSocket upgrade headers (only populated when WS routes exist)
    is_ws_upgrade: bool,
    ws_key: Option<Vec<u8>>,
    ws_protocol: Option<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
pub async fn handle_http1_connection<S, D>(
    mut stream: S,
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    ws_router: Option<Arc<AppRouter>>,
    ws_hub: Option<Arc<WsHub>>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    D: RequestDispatcher,
{
    let mut read_buf = BytesMut::with_capacity(8192);
    let mut write_buf = Vec::with_capacity(8192);
    let mut pipe_reqs: Vec<PendingRequest> = Vec::new();
    let mut pipe_waiters: Vec<(oneshot::Receiver<HttpResponse>, bool, bool, MwReqMeta)> = Vec::new();
    let timeout = Duration::from_millis(config.keep_alive_timeout_ms);
    let header_timeout = Duration::from_millis(config.header_timeout_ms);
    let body_timeout = Duration::from_millis(config.body_timeout_ms);
    let has_native_mw = !middlewares.is_empty();
    let has_static = !middlewares.static_files.is_empty();
    let has_ws = ws_router.is_some() && ws_hub.is_some();
    let alt_svc = config.alt_svc_header.as_deref();
    let mut req_header_deadline: Option<tokio::time::Instant> = None;
    let mut req_body_deadline: Option<tokio::time::Instant> = None;
    let mut continue_sent = false;

    macro_rules! flush_pipelined {
        () => {
            if !pipe_reqs.is_empty() {
                dispatcher.enqueue_many(&mut pipe_reqs);
                for (rx, p_is_head, p_conn_close, p_meta) in pipe_waiters.drain(..) {
                    let mut response = match rx.await {
                        Ok(r) => r,
                        Err(_) => HttpResponse::simple_slice(
                            500,
                            CT_JSON,
                            b"{\"error\":\"Internal Server Error\"}",
                        ),
                    };
                    if let Some(stream_rx) = response.stream_rx.take() {
                        if !write_buf.is_empty() {
                            if stream.write_all(&write_buf).await.is_err() {
                                return;
                            }
                            write_buf.clear();
                        }
                        if write_stream_response(
                            &mut stream,
                            &response,
                            stream_rx,
                            &date_cache,
                            p_is_head,
                            p_conn_close,
                            if has_native_mw { Some(&middlewares) } else { None },
                            if has_native_mw { Some(&p_meta) } else { None },
                            alt_svc,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    } else {
                        write_response(
                            &mut write_buf,
                            &response,
                            &date_cache,
                            p_is_head,
                            p_conn_close,
                            if has_native_mw { Some(&middlewares) } else { None },
                            if has_native_mw { Some(&p_meta) } else { None },
                            alt_svc,
                        );
                    }
                }
            }
        };
    }

    loop {
        // Read bytes if buffer doesn't contain a full request yet
        if read_buf.is_empty() {
            req_header_deadline = None;
            req_body_deadline = None;
            continue_sent = false;
            if *shutdown.borrow() {
                return;
            }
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
        let _io_guard = InFlightIoGuard::new(dispatcher.as_ref());
        let mut close_after = false;
        let mut need_more_bytes = false;

        while !read_buf.is_empty() {
            let mut headers_storage = [httparse::EMPTY_HEADER; 64];
            let mut req = httparse::Request::new(&mut headers_storage);
            // Stack-captured (name_off, name_len, val_off, val_len) avoids a second httparse pass
            let mut hdr_spans = [(0u32, 0u32, 0u32, 0u32); 64];
            let mut hdr_count = 0usize;

            let buf_base_ptr = read_buf.as_ptr() as usize;
            let (
                header_len,
                method_idx_opt,
                target_off,
                target_len,
                content_length,
                is_chunked,
                conn_close,
                expect_continue,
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
                                    &HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"),
                                    &date_cache,
                                    false,
                                    true,
                                    None,
                                    None,
                                    alt_svc,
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
                                    &HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"),
                                    &date_cache,
                                    false,
                                    true,
                                    None,
                                    None,
                                    alt_svc,
                                );
                                let _ = stream.write_all(&write_buf).await;
                                return;
                            }
                        };
                        let ver = req.version.unwrap_or(1);
                        let mut cl: Option<usize> = None;
                        let mut chunked = false;
                        let mut close = ver == 0; // HTTP/1.0 closes by default
                        let mut expect_100 = false;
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
                            if hdr_count < 64 {
                                let n_off = (h.name.as_ptr() as usize - buf_base_ptr) as u32;
                                let v_off = (h.value.as_ptr() as usize - buf_base_ptr) as u32;
                                hdr_spans[hdr_count] =
                                    (n_off, h.name.len() as u32, v_off, h.value.len() as u32);
                                hdr_count += 1;
                            }
                            if h.name.eq_ignore_ascii_case("content-length") {
                                if let Ok(s) = std::str::from_utf8(h.value) {
                                    match s.trim().parse::<usize>() {
                                        Ok(n) => cl = Some(n),
                                        Err(_) => {
                                            write_response(
                                                &mut write_buf,
                                                &HttpResponse::simple_slice(
                                                    400,
                                                    CT_TEXT,
                                                    b"Invalid Content-Length",
                                                ),
                                                &date_cache,
                                                false,
                                                true,
                                                None,
                                                None,
                                                alt_svc,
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
                            } else if h.name.eq_ignore_ascii_case("expect") {
                                if let Ok(s) = std::str::from_utf8(h.value) {
                                    if s.trim().eq_ignore_ascii_case("100-continue") {
                                        expect_100 = true;
                                    }
                                }
                            } else {
                                if has_native_mw {
                                    if want_cors && h.name.eq_ignore_ascii_case("origin") {
                                        meta.origin = Some(h.value.to_vec());
                                    } else if want_cors
                                        && h.name.eq_ignore_ascii_case("access-control-request-headers")
                                    {
                                        meta.ac_req_headers = Some(h.value.to_vec());
                                    } else if want_jwt && h.name.eq_ignore_ascii_case("authorization") {
                                        meta.auth_header = Some(h.value.to_vec());
                                    } else if want_jwt_cookie && h.name.eq_ignore_ascii_case("cookie") {
                                        if let Some(ref mut existing) = meta.cookie_header {
                                            existing.extend_from_slice(b"; ");
                                            existing.extend_from_slice(h.value);
                                        } else {
                                            meta.cookie_header = Some(h.value.to_vec());
                                        }
                                    } else if want_comp
                                        && h.name.eq_ignore_ascii_case("accept-encoding")
                                    {
                                        if let Some(ref comp) = middlewares.compression {
                                            meta.accept_enc = comp.negotiate(h.value);
                                        }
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
                                if has_static {
                                    if h.name.eq_ignore_ascii_case("if-none-match") {
                                        meta.if_none_match = Some(h.value.to_vec());
                                    } else if h.name.eq_ignore_ascii_case("if-modified-since") {
                                        meta.if_modified_since = Some(h.value.to_vec());
                                    } else if h.name.eq_ignore_ascii_case("range") {
                                        meta.range_hdr = Some(h.value.to_vec());
                                    } else if h.name.eq_ignore_ascii_case("accept-encoding") {
                                        meta.raw_accept_enc = Some(h.value.to_vec());
                                    }
                                }
                                if has_ws {
                                    if h.name.eq_ignore_ascii_case("upgrade") {
                                        if h.value.eq_ignore_ascii_case(b"websocket") {
                                            meta.is_ws_upgrade = true;
                                        }
                                    } else if h.name.eq_ignore_ascii_case("sec-websocket-key") {
                                        meta.ws_key = Some(h.value.to_vec());
                                    } else if h.name.eq_ignore_ascii_case("sec-websocket-protocol") {
                                        meta.ws_protocol = Some(h.value.to_vec());
                                    }
                                }
                            }
                        }

                        let t_off = path.as_ptr() as usize - buf_base_ptr;
                        let t_len = path.len();
                        req_header_deadline = None;
                        (
                            hdr_len,
                            method_idx_opt_from_str(method),
                            t_off,
                            t_len,
                            cl,
                            chunked,
                            close,
                            expect_100,
                            req_ct,
                            meta,
                        )
                    }
                    Ok(httparse::Status::Partial) => {
                        if read_buf.len() > 64 * 1024 {
                            write_response(
                                &mut write_buf,
                                &HttpResponse::simple_slice(
                                    431,
                                    CT_TEXT,
                                    b"Request Header Fields Too Large",
                                ),
                                &date_cache,
                                false,
                                true,
                                None,
                                None,
                                alt_svc,
                            );
                            let _ = stream.write_all(&write_buf).await;
                            return;
                        }
                        if req_header_deadline.is_none() {
                            req_header_deadline = Some(tokio::time::Instant::now() + header_timeout);
                        }
                        need_more_bytes = true;
                        break;
                    }
                    Err(_) => {
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple_slice(400, CT_TEXT, b"Bad Request"),
                            &date_cache,
                            false,
                            true,
                            None,
                            None,
                            alt_svc,
                        );
                        let _ = stream.write_all(&write_buf).await;
                        return;
                    }
                }
            };

            // Streaming request body fast-path (opt-in per route via FLAG_STREAM_BODY).
            // Checked before buffering the body so multi-hundred-MB uploads stream with bounded RAM!
            if router.has_stream_body_routes {
                if let Some(m_idx) = method_idx_opt {
                    let t_slice = &read_buf[target_off..target_off + target_len];
                    let rp_slice = match memchr::memchr(b'?', t_slice) {
                        Some(pos) => &t_slice[..pos],
                        None => t_slice,
                    };
                    let p_str = std::str::from_utf8(rp_slice).unwrap_or("/");
                    if let Some(matched_stream) = router.lookup(m_idx, p_str) {
                        if (matched_stream.entry.flags & FLAG_STREAM_BODY) != 0 {
                            flush_pipelined!();
                            if !write_buf.is_empty() {
                                if stream.write_all(&write_buf).await.is_err() {
                                    return;
                                }
                                write_buf.clear();
                            }
                            let keep_alive_ok = handle_http1_stream_body_request(
                                &mut stream,
                                &mut read_buf,
                                &mut write_buf,
                                header_len,
                                m_idx,
                                target_off,
                                target_len,
                                &hdr_spans[..hdr_count],
                                content_length,
                                is_chunked,
                                conn_close,
                                expect_continue && !continue_sent,
                                in_ct,
                                mw_meta,
                                &peer_ip,
                                matched_stream.entry.id,
                                matched_stream.entry.flags,
                                matched_stream.params,
                                &middlewares,
                                has_native_mw,
                                &dispatcher,
                                &date_cache,
                                alt_svc,
                                body_timeout,
                            )
                            .await;
                            req_body_deadline = None;
                            continue_sent = false;
                            if !keep_alive_ok || conn_close {
                                return;
                            }
                            continue;
                        }
                    }
                }
            }

            // Check Content-Length limits and ensure full body is read
            let (total_consumed, decoded_body) = if is_chunked {
                match decode_chunked(&read_buf[header_len..], config.max_body_bytes) {
                    ChunkedState::Complete { consumed, body } => {
                        req_body_deadline = None;
                        continue_sent = false;
                        (header_len + consumed, Some(body))
                    }
                    ChunkedState::Incomplete => {
                        if expect_continue && !continue_sent {
                            flush_pipelined!();
                            if !write_buf.is_empty() {
                                if stream.write_all(&write_buf).await.is_err() {
                                    return;
                                }
                                write_buf.clear();
                            }
                            if stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
                                return;
                            }
                            continue_sent = true;
                        }
                        if req_body_deadline.is_none() {
                            req_body_deadline = Some(tokio::time::Instant::now() + body_timeout);
                        }
                        need_more_bytes = true;
                        break;
                    }
                    ChunkedState::TooLarge => {
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple_slice(413, CT_TEXT, b"Payload Too Large"),
                            &date_cache,
                            false,
                            true,
                            None,
                            None,
                            alt_svc,
                        );
                        let _ = stream.write_all(&write_buf).await;
                        return;
                    }
                    ChunkedState::Invalid => {
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple_slice(400, CT_TEXT, b"Invalid chunked encoding"),
                            &date_cache,
                            false,
                            true,
                            None,
                            None,
                            alt_svc,
                        );
                        let _ = stream.write_all(&write_buf).await;
                        return;
                    }
                }
            } else if let Some(cl) = content_length {
                if cl > config.max_body_bytes {
                    write_response(
                        &mut write_buf,
                        &HttpResponse::simple_slice(413, CT_TEXT, b"Payload Too Large"),
                        &date_cache,
                        false,
                        true,
                        None,
                        None,
                        alt_svc,
                    );
                    let _ = stream.write_all(&write_buf).await;
                    return;
                }
                if read_buf.len() < header_len + cl {
                    if expect_continue && !continue_sent {
                        flush_pipelined!();
                        if !write_buf.is_empty() {
                            if stream.write_all(&write_buf).await.is_err() {
                                return;
                            }
                            write_buf.clear();
                        }
                        if stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
                            return;
                        }
                        continue_sent = true;
                    }
                    if req_body_deadline.is_none() {
                        req_body_deadline = Some(tokio::time::Instant::now() + body_timeout);
                    }
                    need_more_bytes = true;
                    break;
                }
                req_body_deadline = None;
                continue_sent = false;
                (header_len + cl, None)
            } else {
                req_body_deadline = None;
                continue_sent = false;
                (header_len, None)
            };

            // Flush any previously queued pipelined JS requests before writing an immediate Rust response
            if method_idx_opt.is_none() {
                flush_pipelined!();
            }
            let method_idx = match method_idx_opt {
                Some(idx) => idx,
                None => {
                    read_buf.advance(total_consumed);
                    write_response(
                        &mut write_buf,
                        &HttpResponse::simple_slice(405, CT_TEXT, b"Method Not Allowed"),
                        &date_cache,
                        false,
                        conn_close,
                        if has_native_mw { Some(&middlewares) } else { None },
                        if has_native_mw { Some(&mw_meta) } else { None },
                        alt_svc,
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
                            flush_pipelined!();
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
                                content_type: CT_NONE,
                                body: SmallBytes::Empty,
                                extra_headers: extra,
                                stream_rx: None,
                            };
                            write_response(
                                &mut write_buf,
                                &resp,
                                &date_cache,
                                false,
                                conn_close,
                                None,
                                None,
                                alt_svc,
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
                        flush_pipelined!();
                        read_buf.advance(total_consumed);
                        write_response(
                            &mut write_buf,
                            &HttpResponse::simple_slice(
                                429,
                                CT_JSON,
                                b"{\"error\":\"Too Many Requests\"}",
                            ),
                            &date_cache,
                            is_head,
                            conn_close,
                            Some(&middlewares),
                            Some(&mw_meta),
                            alt_svc,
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
                        let auth_res = jwt_mw
                            .authenticate(
                                mw_meta.auth_header.as_deref(),
                                mw_meta.cookie_header.as_deref(),
                            )
                            .or_else(|err| {
                                // Browser WebSockets cannot send Authorization headers; allow ?token=... on WS upgrades
                                if has_ws && method_idx == METHOD_GET && mw_meta.is_ws_upgrade {
                                    if let Some(tok) = extract_query_token(raw_query_slice) {
                                        return jwt_mw.verify_token_bytes(tok).map(Some);
                                    }
                                }
                                Err(err)
                            });
                        match auth_res {
                            Ok(payload) => {
                                jwt_payload = payload;
                            }
                            Err(reason) => {
                                flush_pipelined!();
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
                                    alt_svc,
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

            // Native Rust WebSocket Upgrade (RFC 6455) before HTTP routing
            if has_ws && method_idx == METHOD_GET && mw_meta.is_ws_upgrade {
                if let (Some(ref ws_key), Some(ref ws_r), Some(ref hub)) =
                    (&mw_meta.ws_key, &ws_router, &ws_hub)
                {
                    if let Some(ws_match) = ws_r.lookup(METHOD_GET, path_str) {
                        let ws_route_id = ws_match.entry.id;
                        let ws_cfg = hub.get_route_config(ws_route_id);

                        // Pre-upgrade JWT check (supports Authorization header, cookie, or ?token=...)
                        if ws_cfg.require_jwt && jwt_payload.is_none() {
                            let verified = if let Some(ref jwt_mw) = middlewares.jwt_auth {
                                match jwt_mw.authenticate(
                                    mw_meta.auth_header.as_deref(),
                                    mw_meta.cookie_header.as_deref(),
                                ) {
                                    Ok(Some(p)) => Ok(p),
                                    _ => match extract_query_token(raw_query_slice) {
                                        Some(tok) => jwt_mw.verify_token_bytes(tok),
                                        None => Err("Missing authentication token"),
                                    },
                                }
                            } else {
                                Err("JWT middleware not configured")
                            };
                            match verified {
                                Ok(payload) => {
                                    jwt_payload = Some(payload);
                                }
                                Err(reason) => {
                                    flush_pipelined!();
                                    read_buf.advance(total_consumed);
                                    let err_body = format!("{{\"error\":\"{reason}\"}}").into_bytes();
                                    write_response(
                                        &mut write_buf,
                                        &HttpResponse::simple(401, CT_JSON, err_body),
                                        &date_cache,
                                        is_head,
                                        true,
                                        if has_native_mw { Some(&middlewares) } else { None },
                                        if has_native_mw { Some(&mw_meta) } else { None },
                                        alt_svc,
                                    );
                                    close_after = true;
                                    break;
                                }
                            }
                        }

                        flush_pipelined!();
                        if !write_buf.is_empty() {
                            if stream.write_all(&write_buf).await.is_err() {
                                return;
                            }
                            write_buf.clear();
                        }
                        let mut hdrs_map = serde_json::Map::new();
                        for &(n_off, n_len, v_off, v_len) in &hdr_spans[..hdr_count] {
                            if let (Ok(k), Ok(v)) = (
                                std::str::from_utf8(&read_buf[n_off as usize..(n_off + n_len) as usize]),
                                std::str::from_utf8(&read_buf[v_off as usize..(v_off + v_len) as usize]),
                            ) {
                                let key = k.to_ascii_lowercase();
                                let sep = if key == "cookie" { "; " } else { ", " };
                                if let Some(serde_json::Value::String(existing)) =
                                    hdrs_map.get_mut(&key)
                                {
                                    existing.push_str(sep);
                                    existing.push_str(v);
                                } else {
                                    hdrs_map.insert(key, serde_json::Value::String(v.to_string()));
                                }
                            }
                        }
                        let params_b64 = base64::Engine::encode(
                            &base64::engine::general_purpose::STANDARD,
                            ws_match.params.as_bytes(),
                        );
                        let negotiated_proto =
                            ws_cfg.select_subprotocol(mw_meta.ws_protocol.as_deref());
                        let jwt_val: serde_json::Value = jwt_payload
                            .as_deref()
                            .and_then(|b| serde_json::from_slice(b).ok())
                            .unwrap_or(serde_json::Value::Null);
                        let meta_json = serde_json::json!({
                            "path": path_str,
                            "query": raw_query_slice.and_then(|q| std::str::from_utf8(q).ok()).unwrap_or(""),
                            "headers": hdrs_map,
                            "ip": peer_ip,
                            "paramCount": ws_match.params.count(),
                            "paramsB64": params_b64,
                            "protocol": negotiated_proto,
                            "jwt": jwt_val,
                        })
                        .to_string();
                        let ws_key_owned = ws_key.clone();
                        read_buf.advance(total_consumed);
                        let leftover = read_buf.split().to_vec();
                        let ws_io = crate::h2_h3::PrefixedStream::new(leftover, stream);
                        upgrade_and_serve_websocket(
                            ws_io,
                            &ws_key_owned,
                            negotiated_proto.as_deref(),
                            ws_route_id,
                            meta_json,
                            ws_cfg,
                            Arc::clone(hub),
                            shutdown,
                        )
                        .await;
                        return;
                    }
                }
            }

            let matched = router.lookup(method_idx, path_str);

            // Native Rust Static File Serving (zero JS/V8 wakeup!)
            if matched.is_none() && has_static {
                if let Some(mut static_resp) = middlewares.static_files.try_serve(
                    method_idx,
                    path_str,
                    mw_meta.if_none_match.as_deref(),
                    mw_meta.if_modified_since.as_deref(),
                    mw_meta.range_hdr.as_deref(),
                    mw_meta.raw_accept_enc.as_deref(),
                ) {
                    flush_pipelined!();
                    read_buf.advance(total_consumed);
                    if let Some(stream_rx) = static_resp.stream_rx.take() {
                        if !write_buf.is_empty() {
                            if stream.write_all(&write_buf).await.is_err() {
                                return;
                            }
                            write_buf.clear();
                        }
                        if write_stream_response(
                            &mut stream,
                            &static_resp,
                            stream_rx,
                            &date_cache,
                            is_head,
                            conn_close,
                            if has_native_mw { Some(&middlewares) } else { None },
                            if has_native_mw { Some(&mw_meta) } else { None },
                            alt_svc,
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                    } else {
                        write_response(
                            &mut write_buf,
                            &static_resp,
                            &date_cache,
                            is_head,
                            conn_close,
                            if has_native_mw { Some(&middlewares) } else { None },
                            if has_native_mw { Some(&mw_meta) } else { None },
                            alt_svc,
                        );
                    }
                    if conn_close {
                        close_after = true;
                        break;
                    }
                    continue;
                }
            }

            match matched {
                None if !router.has_custom_not_found && !router.has_global_middleware => {
                    flush_pipelined!();
                    read_buf.advance(total_consumed);
                    write_response(
                        &mut write_buf,
                        &HttpResponse::simple_slice(
                            404,
                            CT_JSON,
                            b"{\"error\":\"Not Found\"}",
                        ),
                        &date_cache,
                        is_head,
                        conn_close,
                        if has_native_mw { Some(&middlewares) } else { None },
                        if has_native_mw { Some(&mw_meta) } else { None },
                        alt_svc,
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

                    // Pack headers from stack-captured spans (single httparse pass!)
                    let needs_headers = (flags & FLAG_NEEDS_HEADERS) != 0
                        || (in_ct == IN_CT_MULTIPART && (flags & FLAG_NEEDS_BODY) != 0);
                    let packed_headers = if needs_headers && hdr_count > 0 {
                        let mut hdrs_buf = Vec::with_capacity(256);
                        for &(n_off, n_len, v_off, v_len) in &hdr_spans[..hdr_count] {
                            let name_slice = &read_buf[n_off as usize..(n_off + n_len) as usize];
                            let val_slice = &read_buf[v_off as usize..(v_off + v_len) as usize];
                            for &b in name_slice {
                                hdrs_buf.push(b.to_ascii_lowercase());
                            }
                            hdrs_buf.push(0);
                            hdrs_buf.extend_from_slice(val_slice);
                            hdrs_buf.push(0);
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
                                    flush_pipelined!();
                                    write_response(
                                        &mut write_buf,
                                        &HttpResponse::simple(400, CT_JSON, err_json),
                                        &date_cache,
                                        is_head,
                                        conn_close,
                                        if has_native_mw { Some(&middlewares) } else { None },
                                        if has_native_mw { Some(&mw_meta) } else { None },
                                        alt_svc,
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

                    let owned_peer_ip = if (flags & FLAG_NEEDS_IP) != 0 {
                        Some(peer_ip.as_bytes().to_vec())
                    } else {
                        None
                    };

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
                        body_stream: None,
                        jwt_payload,
                        peer_ip: owned_peer_ip,
                        resp_tx: ResponseSink::Oneshot(resp_tx),
                    };

                    if !read_buf.is_empty() && !conn_close && pipe_reqs.len() < 63 {
                        // Pipelined HTTP/1.1 request: batch with subsequent requests in read_buf!
                        pipe_reqs.push(pending);
                        pipe_waiters.push((resp_rx, is_head, conn_close, mw_meta));
                    } else if !pipe_reqs.is_empty() {
                        pipe_reqs.push(pending);
                        pipe_waiters.push((resp_rx, is_head, conn_close, mw_meta));
                        flush_pipelined!();
                    } else {
                        // Non-pipelined fast path: zero Vec overhead; also detects client EOF/disconnect!
                        dispatcher.enqueue(pending);

                        let mut resp_rx = resp_rx;
                        let mut response = match resp_rx.try_recv() {
                            Ok(r) => r,
                            Err(oneshot::error::TryRecvError::Closed) => {
                                HttpResponse::simple_slice(
                                    500,
                                    CT_JSON,
                                    b"{\"error\":\"Internal Server Error\"}",
                                )
                            }
                            Err(oneshot::error::TryRecvError::Empty) => loop {
                                tokio::select! {
                                    biased;
                                    res = &mut resp_rx => {
                                        break match res {
                                            Ok(r) => r,
                                            Err(_) => HttpResponse::simple_slice(
                                                500,
                                                CT_JSON,
                                                b"{\"error\":\"Internal Server Error\"}",
                                            ),
                                        };
                                    }
                                    read_res = stream.read_buf(&mut read_buf) => {
                                        match read_res {
                                            Ok(0) | Err(_) => {
                                                // Client closed connection mid-request: drop resp_rx so c.signal aborts!
                                                return;
                                            }
                                            Ok(_) => {
                                                // Client sent pipelined bytes; keep waiting for current response
                                            }
                                        }
                                    }
                                }
                            },
                        };

                        let effective_close = conn_close || *shutdown.borrow();
                        if effective_close {
                            close_after = true;
                        }
                        if let Some(stream_rx) = response.stream_rx.take() {
                            if !write_buf.is_empty() {
                                if stream.write_all(&write_buf).await.is_err() {
                                    return;
                                }
                                write_buf.clear();
                            }
                            if write_stream_response(
                                &mut stream,
                                &response,
                                stream_rx,
                                &date_cache,
                                is_head,
                                effective_close,
                                if has_native_mw { Some(&middlewares) } else { None },
                                if has_native_mw { Some(&mw_meta) } else { None },
                                alt_svc,
                            )
                            .await
                            .is_err()
                            {
                                return;
                            }
                        } else {
                            write_response(
                                &mut write_buf,
                                &response,
                                &date_cache,
                                is_head,
                                effective_close,
                                if has_native_mw { Some(&middlewares) } else { None },
                                if has_native_mw { Some(&mw_meta) } else { None },
                                alt_svc,
                            );
                        }
                    }
                }
            }

            if conn_close {
                flush_pipelined!();
                close_after = true;
                break;
            }
        }

        flush_pipelined!();

        if !write_buf.is_empty() {
            if stream.write_all(&write_buf).await.is_err() {
                return;
            }
            write_buf.clear();
        }

        if close_after || *shutdown.borrow() {
            let _ = stream.shutdown().await;
            return;
        }
        drop(_io_guard);

        if need_more_bytes {
            let active_deadline = req_header_deadline.or(req_body_deadline);
            let wait_dur = match active_deadline {
                Some(dl) => dl.saturating_duration_since(tokio::time::Instant::now()),
                None => timeout,
            };
            if active_deadline.is_some() && wait_dur.is_zero() {
                write_response(
                    &mut write_buf,
                    &HttpResponse::simple_slice(408, CT_TEXT, b"Request Timeout"),
                    &date_cache,
                    false,
                    true,
                    None,
                    None,
                    alt_svc,
                );
                let _ = stream.write_all(&write_buf).await;
                let _ = stream.shutdown().await;
                return;
            }
            read_buf.reserve(4096);
            let n = tokio::select! {
                res = tokio::time::timeout(wait_dur, stream.read_buf(&mut read_buf)) => {
                    match res {
                        Ok(Ok(0)) | Ok(Err(_)) => return,
                        Err(_) => {
                            if active_deadline.is_some() {
                                write_response(
                                    &mut write_buf,
                                    &HttpResponse::simple_slice(408, CT_TEXT, b"Request Timeout"),
                                    &date_cache,
                                    false,
                                    true,
                                    None,
                                    None,
                                    alt_svc,
                                );
                                let _ = stream.write_all(&write_buf).await;
                                let _ = stream.shutdown().await;
                            }
                            return;
                        }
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

#[inline]
fn method_idx_opt_from_str(m: &str) -> Option<usize> {
    method_to_index(m)
}

#[allow(clippy::too_many_arguments)]
async fn handle_http1_stream_body_request<S, D>(
    stream: &mut S,
    read_buf: &mut BytesMut,
    write_buf: &mut Vec<u8>,
    header_len: usize,
    method_idx: usize,
    target_off: usize,
    target_len: usize,
    hdr_spans: &[(u32, u32, u32, u32)],
    content_length: Option<usize>,
    is_chunked: bool,
    conn_close: bool,
    send_continue: bool,
    in_ct: u8,
    mut mw_meta: MwReqMeta,
    peer_ip: &str,
    route_id: u32,
    flags: u32,
    params: PackedParams,
    middlewares: &Arc<NativeMiddlewareStack>,
    has_native_mw: bool,
    dispatcher: &Arc<D>,
    date_cache: &Arc<DateCache>,
    alt_svc: Option<&[u8]>,
    body_timeout: Duration,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
    D: RequestDispatcher,
{
    let is_head = method_idx == METHOD_HEAD;
    let target_slice = &read_buf[target_off..target_off + target_len];
    let (raw_path_slice, raw_query_slice) = match memchr::memchr(b'?', target_slice) {
        Some(pos) => (&target_slice[..pos], Some(&target_slice[pos + 1..])),
        None => (target_slice, None),
    };
    let path_str = std::str::from_utf8(raw_path_slice).unwrap_or("/");

    let mut jwt_payload: Option<Vec<u8>> = None;
    if has_native_mw {
        if let Some(ref rl) = middlewares.rate_limiter {
            let key = mw_meta.rate_key_header.as_deref().unwrap_or(peer_ip);
            let dec = rl.check(key);
            let allowed = dec.allowed;
            mw_meta.rate_decision = Some(dec);
            if !allowed {
                write_response(
                    write_buf,
                    &HttpResponse::simple_slice(429, CT_JSON, b"{\"error\":\"Too Many Requests\"}"),
                    date_cache,
                    is_head,
                    true,
                    Some(middlewares),
                    Some(&mw_meta),
                    alt_svc,
                );
                let _ = stream.write_all(write_buf).await;
                write_buf.clear();
                return false;
            }
        }
        if let Some(ref jwt_mw) = middlewares.jwt_auth {
            if !jwt_mw.is_excluded(path_str) {
                match jwt_mw.authenticate(
                    mw_meta.auth_header.as_deref(),
                    mw_meta.cookie_header.as_deref(),
                ) {
                    Ok(payload) => jwt_payload = payload,
                    Err(reason) => {
                        let err_body = format!("{{\"error\":\"{reason}\"}}").into_bytes();
                        write_response(
                            write_buf,
                            &HttpResponse::simple(401, CT_JSON, err_body),
                            date_cache,
                            is_head,
                            true,
                            Some(middlewares),
                            Some(&mw_meta),
                            alt_svc,
                        );
                        let _ = stream.write_all(write_buf).await;
                        write_buf.clear();
                        return false;
                    }
                }
            }
        }
    }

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
    let packed_headers = if (flags & FLAG_NEEDS_HEADERS) != 0 && !hdr_spans.is_empty() {
        let mut hdrs_buf = Vec::with_capacity(256);
        for &(n_off, n_len, v_off, v_len) in hdr_spans {
            let name_slice = &read_buf[n_off as usize..(n_off + n_len) as usize];
            let val_slice = &read_buf[v_off as usize..(v_off + v_len) as usize];
            for &b in name_slice {
                hdrs_buf.push(b.to_ascii_lowercase());
            }
            hdrs_buf.push(0);
            hdrs_buf.extend_from_slice(val_slice);
            hdrs_buf.push(0);
        }
        Some(hdrs_buf)
    } else {
        None
    };
    let owned_peer_ip = if (flags & FLAG_NEEDS_IP) != 0 {
        Some(peer_ip.as_bytes().to_vec())
    } else {
        None
    };

    // Consume headers; remaining bytes in read_buf belong to the body stream
    read_buf.advance(header_len);

    if send_continue {
        if stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
            return false;
        }
    }

    let (body_tx, body_rx) = mpsc::channel::<Result<Vec<u8>, String>>(16);
    let (resp_tx, mut resp_rx) = oneshot::channel();
    dispatcher.enqueue(PendingRequest {
        route_id,
        method_code: method_idx as u8,
        in_ct,
        body_validated: false,
        path: owned_path,
        params,
        query: owned_query,
        headers: packed_headers,
        body: None,
        body_stream: Some(body_rx),
        jwt_payload,
        peer_ip: owned_peer_ip,
        resp_tx: ResponseSink::Oneshot(resp_tx),
    });

    let deadline = tokio::time::Instant::now() + body_timeout;
    let mut body_tx_opt = Some(body_tx);
    let mut early_response: Option<HttpResponse> = None;
    let mut body_fully_consumed = false;
    let mut timed_out = false;

    if is_chunked {
        enum ChunkPhase {
            SizeLine,
            Data(usize),
            DataCrlf,
            Trailers,
            Done,
        }
        let mut phase = ChunkPhase::SizeLine;
        'chunk_loop: loop {
            match phase {
                ChunkPhase::SizeLine => {
                    if let Some(crlf) = find_crlf(read_buf) {
                        let size_res = std::str::from_utf8(&read_buf[..crlf])
                            .ok()
                            .and_then(|s| usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok());
                        read_buf.advance(crlf + 2);
                        match size_res {
                            Some(0) => phase = ChunkPhase::Trailers,
                            Some(n) => phase = ChunkPhase::Data(n),
                            None => {
                                if let Some(tx) = body_tx_opt.take() {
                                    let _ = tx.try_send(Err("Invalid chunked encoding".to_string()));
                                }
                                break 'chunk_loop;
                            }
                        }
                        continue;
                    }
                }
                ChunkPhase::Data(mut rem) => {
                    if !read_buf.is_empty() {
                        let take = rem.min(read_buf.len()).min(65536);
                        let chunk = read_buf.split_to(take).to_vec();
                        rem -= take;
                        phase = if rem == 0 { ChunkPhase::DataCrlf } else { ChunkPhase::Data(rem) };
                        if let Some(ref tx) = body_tx_opt {
                            tokio::select! {
                                biased;
                                res = &mut resp_rx => {
                                    early_response = Some(res.unwrap_or_else(|_| HttpResponse::simple_slice(500, CT_JSON, b"{\"error\":\"Internal Server Error\"}")));
                                    body_tx_opt = None;
                                    break 'chunk_loop;
                                }
                                send_res = tx.send(Ok(chunk)) => {
                                    if send_res.is_err() {
                                        body_tx_opt = None;
                                        break 'chunk_loop;
                                    }
                                }
                            }
                        }
                        continue;
                    }
                }
                ChunkPhase::DataCrlf => {
                    if read_buf.len() >= 2 {
                        if &read_buf[..2] != b"\r\n" {
                            if let Some(tx) = body_tx_opt.take() {
                                let _ = tx.try_send(Err("Invalid chunked encoding".to_string()));
                            }
                            break 'chunk_loop;
                        }
                        read_buf.advance(2);
                        phase = ChunkPhase::SizeLine;
                        continue;
                    }
                }
                ChunkPhase::Trailers => {
                    if read_buf.len() >= 2 && &read_buf[..2] == b"\r\n" {
                        read_buf.advance(2);
                        phase = ChunkPhase::Done;
                        continue;
                    }
                    if let Some(end) = find_double_crlf(read_buf) {
                        read_buf.advance(end + 4);
                        phase = ChunkPhase::Done;
                        continue;
                    }
                }
                ChunkPhase::Done => {
                    body_fully_consumed = true;
                    body_tx_opt = None;
                    break 'chunk_loop;
                }
            }

            let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
            if wait.is_zero() {
                timed_out = true;
                if let Some(tx) = body_tx_opt.take() {
                    let _ = tx.try_send(Err("Request body timeout".to_string()));
                }
                break 'chunk_loop;
            }
            read_buf.reserve(8192);
            tokio::select! {
                biased;
                res = &mut resp_rx => {
                    early_response = Some(res.unwrap_or_else(|_| HttpResponse::simple_slice(500, CT_JSON, b"{\"error\":\"Internal Server Error\"}")));
                    body_tx_opt = None;
                    break 'chunk_loop;
                }
                read_res = tokio::time::timeout(wait, stream.read_buf(read_buf)) => {
                    match read_res {
                        Ok(Ok(0)) | Ok(Err(_)) => {
                            if let Some(tx) = body_tx_opt.take() {
                                let _ = tx.try_send(Err("Unexpected EOF while reading body".to_string()));
                            }
                            return false;
                        }
                        Err(_) => {
                            timed_out = true;
                            if let Some(tx) = body_tx_opt.take() {
                                let _ = tx.try_send(Err("Request body timeout".to_string()));
                            }
                            break 'chunk_loop;
                        }
                        Ok(Ok(_)) => {}
                    }
                }
            }
        }
    } else if let Some(mut remaining) = content_length {
        while remaining > 0 {
            if !read_buf.is_empty() {
                let take = remaining.min(read_buf.len()).min(65536);
                let chunk = read_buf.split_to(take).to_vec();
                remaining -= take;
                if let Some(ref tx) = body_tx_opt {
                    tokio::select! {
                        biased;
                        res = &mut resp_rx => {
                            early_response = Some(res.unwrap_or_else(|_| HttpResponse::simple_slice(500, CT_JSON, b"{\"error\":\"Internal Server Error\"}")));
                            let _ = body_tx_opt.take();
                            break;
                        }
                        send_res = tx.send(Ok(chunk)) => {
                            if send_res.is_err() {
                                let _ = body_tx_opt.take();
                                break;
                            }
                        }
                    }
                }
                continue;
            }
            let wait = deadline.saturating_duration_since(tokio::time::Instant::now());
            if wait.is_zero() {
                timed_out = true;
                if let Some(tx) = body_tx_opt.take() {
                    let _ = tx.try_send(Err("Request body timeout".to_string()));
                }
                break;
            }
            read_buf.reserve(16384);
            tokio::select! {
                biased;
                res = &mut resp_rx => {
                    early_response = Some(res.unwrap_or_else(|_| HttpResponse::simple_slice(500, CT_JSON, b"{\"error\":\"Internal Server Error\"}")));
                    let _ = body_tx_opt.take();
                    break;
                }
                read_res = tokio::time::timeout(wait, stream.read_buf(read_buf)) => {
                    match read_res {
                        Ok(Ok(0)) | Ok(Err(_)) => {
                            if let Some(tx) = body_tx_opt.take() {
                                let _ = tx.try_send(Err("Unexpected EOF while reading body".to_string()));
                            }
                            return false;
                        }
                        Err(_) => {
                            timed_out = true;
                            if let Some(tx) = body_tx_opt.take() {
                                let _ = tx.try_send(Err("Request body timeout".to_string()));
                            }
                            break;
                        }
                        Ok(Ok(_)) => {}
                    }
                }
            }
        }
        if remaining == 0 {
            body_fully_consumed = true;
        }
        let _ = body_tx_opt.take();
    } else {
        body_fully_consumed = true;
        let _ = body_tx_opt.take();
    }

    drop(body_tx_opt);

    if timed_out && early_response.is_none() {
        write_response(
            write_buf,
            &HttpResponse::simple_slice(408, CT_TEXT, b"Request Timeout"),
            date_cache,
            false,
            true,
            None,
            None,
            alt_svc,
        );
        let _ = stream.write_all(write_buf).await;
        write_buf.clear();
        return false;
    }

    let mut response = match early_response {
        Some(r) => r,
        None => match resp_rx.await {
            Ok(r) => r,
            Err(_) => HttpResponse::simple_slice(500, CT_JSON, b"{\"error\":\"Internal Server Error\"}"),
        },
    };

    let force_close = conn_close || !body_fully_consumed;
    if let Some(stream_rx) = response.stream_rx.take() {
        if write_stream_response(
            stream,
            &response,
            stream_rx,
            date_cache,
            is_head,
            force_close,
            if has_native_mw { Some(middlewares) } else { None },
            if has_native_mw { Some(&mw_meta) } else { None },
            alt_svc,
        )
        .await
        .is_err()
        {
            return false;
        }
    } else {
        write_response(
            write_buf,
            &response,
            date_cache,
            is_head,
            force_close,
            if has_native_mw { Some(middlewares) } else { None },
            if has_native_mw { Some(&mw_meta) } else { None },
            alt_svc,
        );
        if stream.write_all(write_buf).await.is_err() {
            return false;
        }
        write_buf.clear();
    }

    !force_close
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
    alt_svc_header: Option<&[u8]>,
) {
    let body_allowed = !is_head && resp.status != 204 && resp.status != 304;
    let resp_body = resp.body.as_slice();

    // Optional native Rust br/zstd/gzip/deflate compression on Tokio worker thread
    let mut compressed_body: Option<Vec<u8>> = None;
    let mut content_enc_hdr: Option<&'static [u8]> = None;

    let extra_has_encoding = !resp.extra_headers.is_empty()
        && resp
            .extra_headers
            .windows(17)
            .any(|w| w.eq_ignore_ascii_case(b"content-encoding:"));

    if body_allowed && resp.content_type != CT_OCTET && !extra_has_encoding {
        if let (Some(mws), Some(meta)) = (middlewares, mw_meta) {
            if meta.accept_enc != ENC_NONE {
                if let Some(ref comp) = mws.compression {
                    if let Some(encoded) = comp.compress(meta.accept_enc, resp_body) {
                        if encoded.len() < resp_body.len() {
                            compressed_body = Some(encoded);
                            content_enc_hdr = match meta.accept_enc {
                                ENC_BR => Some(b"content-encoding: br\r\nvary: accept-encoding\r\n"),
                                ENC_ZSTD => {
                                    Some(b"content-encoding: zstd\r\nvary: accept-encoding\r\n")
                                }
                                ENC_GZIP => {
                                    Some(b"content-encoding: gzip\r\nvary: accept-encoding\r\n")
                                }
                                ENC_DEFLATE => {
                                    Some(b"content-encoding: deflate\r\nvary: accept-encoding\r\n")
                                }
                                _ => {
                                    let _ = encoding_header_value(meta.accept_enc);
                                    None
                                }
                            };
                        }
                    }
                }
            }
        }
    }

    let final_body: &[u8] = compressed_body.as_deref().unwrap_or(resp_body);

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

    if let Some(alt_svc) = alt_svc_header {
        out.extend_from_slice(alt_svc);
    }

    let extra_has_cl = !resp.extra_headers.is_empty()
        && resp
            .extra_headers
            .windows(15)
            .any(|w| w.eq_ignore_ascii_case(b"content-length:"));

    if resp.status != 204 && resp.status != 304 && !extra_has_cl {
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

    let extra_hdrs = resp.extra_headers.as_slice();
    if !extra_hdrs.is_empty() {
        out.extend_from_slice(extra_hdrs);
    }

    out.extend_from_slice(b"\r\n");
    if body_allowed && !final_body.is_empty() {
        out.extend_from_slice(final_body);
    }
}

#[allow(clippy::too_many_arguments)]
async fn write_stream_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    resp: &HttpResponse,
    mut rx: mpsc::UnboundedReceiver<Option<Vec<u8>>>,
    date_cache: &DateCache,
    is_head: bool,
    conn_close: bool,
    middlewares: Option<&NativeMiddlewareStack>,
    mw_meta: Option<&MwReqMeta>,
    alt_svc_header: Option<&[u8]>,
) -> std::io::Result<()> {
    let mut head = Vec::with_capacity(512);
    if let Some(line) = status_line(resp.status) {
        head.extend_from_slice(line);
    } else {
        head.extend_from_slice(b"HTTP/1.1 ");
        let mut itoa_buf = itoa::Buffer::new();
        head.extend_from_slice(itoa_buf.format(resp.status).as_bytes());
        head.extend_from_slice(b" OK\r\n");
    }
    match resp.content_type {
        CT_TEXT => head.extend_from_slice(b"content-type: text/plain; charset=utf-8\r\n"),
        CT_JSON => head.extend_from_slice(b"content-type: application/json; charset=utf-8\r\n"),
        CT_HTML => head.extend_from_slice(b"content-type: text/html; charset=utf-8\r\n"),
        CT_OCTET => head.extend_from_slice(b"content-type: application/octet-stream\r\n"),
        CT_TOML => head.extend_from_slice(b"content-type: application/toml; charset=utf-8\r\n"),
        CT_FORM_URLENC => head
            .extend_from_slice(b"content-type: application/x-www-form-urlencoded; charset=utf-8\r\n"),
        _ => {}
    }
    if let Some(alt_svc) = alt_svc_header {
        head.extend_from_slice(alt_svc);
    }
    head.extend_from_slice(b"transfer-encoding: chunked\r\n");
    date_cache.write_to(&mut head);
    if conn_close {
        head.extend_from_slice(b"connection: close\r\n");
    }
    if let (Some(mws), Some(meta)) = (middlewares, mw_meta) {
        if let Some(ref cors) = mws.cors {
            cors.write_response_headers(meta.origin.as_deref(), &mut head);
        }
        if let Some(ref sec) = mws.security_headers {
            sec.write_headers(&mut head);
        }
        if let (Some(ref rl), Some(ref dec)) = (&mws.rate_limiter, &meta.rate_decision) {
            rl.write_headers(dec, &mut head);
        }
        if let Some(ref rid) = mws.request_id {
            rid.write_header(meta.req_id_header.as_deref(), &mut head);
        }
    }
    if !resp.extra_headers.is_empty() {
        head.extend_from_slice(&resp.extra_headers);
    }
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;
    stream.flush().await?;

    if is_head || resp.status == 204 || resp.status == 304 {
        return Ok(());
    }

    let mut chunk_buf = Vec::with_capacity(1024);
    while let Some(maybe_chunk) = rx.recv().await {
        let Some(chunk) = maybe_chunk else {
            break;
        };
        if chunk.is_empty() {
            continue;
        }
        chunk_buf.clear();
        let hex = format!("{:x}\r\n", chunk.len());
        chunk_buf.extend_from_slice(hex.as_bytes());
        chunk_buf.extend_from_slice(&chunk);
        chunk_buf.extend_from_slice(b"\r\n");
        stream.write_all(&chunk_buf).await?;
        stream.flush().await?;
    }
    stream.write_all(b"0\r\n\r\n").await?;
    stream.flush().await?;
    Ok(())
}

#[inline]
fn status_line(status: u16) -> Option<&'static [u8]> {
    Some(match status {
        200 => b"HTTP/1.1 200 OK\r\n",
        201 => b"HTTP/1.1 201 Created\r\n",
        202 => b"HTTP/1.1 202 Accepted\r\n",
        204 => b"HTTP/1.1 204 No Content\r\n",
        206 => b"HTTP/1.1 206 Partial Content\r\n",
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
        408 => b"HTTP/1.1 408 Request Timeout\r\n",
        409 => b"HTTP/1.1 409 Conflict\r\n",
        413 => b"HTTP/1.1 413 Payload Too Large\r\n",
        415 => b"HTTP/1.1 415 Unsupported Media Type\r\n",
        416 => b"HTTP/1.1 416 Range Not Satisfiable\r\n",
        422 => b"HTTP/1.1 422 Unprocessable Entity\r\n",
        429 => b"HTTP/1.1 429 Too Many Requests\r\n",
        431 => b"HTTP/1.1 431 Request Header Fields Too Large\r\n",
        500 => b"HTTP/1.1 500 Internal Server Error\r\n",
        502 => b"HTTP/1.1 502 Bad Gateway\r\n",
        503 => b"HTTP/1.1 503 Service Unavailable\r\n",
        504 => b"HTTP/1.1 504 Gateway Timeout\r\n",
        _ => return None,
    })
}

/// Extracts `token=<val>` from a raw URL query byte slice (used for browser WebSocket JWT auth).
#[inline]
fn extract_query_token(query: Option<&[u8]>) -> Option<&[u8]> {
    let q = query?;
    for part in q.split(|&b| b == b'&') {
        if let Some(val) = part.strip_prefix(b"token=") {
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}
