mod h2_h3;
mod h3_native;
mod http;
mod jwt;
mod middleware;
mod protocol;
mod router;
mod static_files;
mod tls;
mod validator;
mod ws;

use crate::h2_h3::{bind_udp_socket, run_tcp_server};
use crate::h3_native::run_native_h3_server;
use crate::http::{
    bind_listener, BodyStreamRx, DateCache, HttpResponse, PendingRequest, RequestDispatcher,
    ResponseSink, ServerConfig, SmallBytes, CT_JSON,
};
use crate::jwt::{sign_cookie_value, verify_cookie_value, JwtAlg, JwtEngine};
use crate::middleware::{
    CompressionMiddleware, CorsMiddleware, JwtAuthMiddleware, NativeMiddlewareStack,
    RateLimiterMiddleware, RequestIdMiddleware, SecurityHeadersMiddleware,
};
use crate::router::AppRouter;
use crate::tls::{build_tls_bundle, ensure_crypto_provider};
use crate::ws::{call_js_ws_events, ws_tsfn_finalize, WsHub, WsOutMsg, WsRouteConfig};
use bytes::Buf;
use napi::bindgen_prelude::*;
use napi::{sys, Env, JsBuffer, JsFunction, NapiRaw};
use napi_derive::napi;
use parking_lot::Mutex;
use serde::Deserialize;
use std::cell::UnsafeCell;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::{mpsc, watch, Notify};
use tokio_rustls::TlsAcceptor;

const MAX_BATCH: usize = 2048;
const REQ_META_STRIDE: usize = 18;
const RES_META_STRIDE: usize = 6;

const REQ_FLAG_BODY_VALIDATED: u32 = 1 << 0;
const REQ_FLAG_BODY_OVERFLOW: u32 = 1 << 1;
const REQ_FLAG_BODY_STREAM: u32 = 1 << 2;

struct SharedBuffers {
    req_meta_ptr: *mut u32,
    res_meta_ptr: *mut u32,
    req_bytes_ptr: *mut u8,
    req_bytes_len: usize,
    res_bytes_ptr: *mut u8,
    res_bytes_len: usize,
}

// SAFETY: SharedBuffers pointers are ONLY read/written on the single Node.js main thread
// inside the N-API TSFN callback and cleanup.
unsafe impl Send for SharedBuffers {}
unsafe impl Sync for SharedBuffers {}

struct QueueState {
    items: Vec<PendingRequest>,
    scheduled: bool,
    closed: bool,
}

struct BridgeState {
    queue: Mutex<QueueState>,
    tsfn: AtomicPtr<c_void>,
    abort_tsfn: AtomicPtr<c_void>,
    buffers: OnceLock<SharedBuffers>,
    buffer_refs: Mutex<Vec<sys::napi_ref>>,
    /// Reusable JS-main-thread batch scratchpads (accessed ONLY inside `call_js_batch`).
    local_batch: UnsafeCell<Vec<PendingRequest>>,
    local_req_ids: UnsafeCell<Box<[u32; MAX_BATCH]>>,
    async_pending: Mutex<HashMap<u32, ResponseSink>>,
    active_streams: Mutex<HashMap<u32, mpsc::UnboundedSender<Option<Vec<u8>>>>>,
    overflow_bodies: Mutex<HashMap<u32, Vec<u8>>>,
    body_streams: Mutex<HashMap<u32, Arc<tokio::sync::Mutex<BodyStreamRx>>>>,
    abort_watchers: Mutex<Vec<u32>>,
    has_abort_watchers: AtomicBool,
    abort_notify: Notify,
    rewake: Notify,
    next_req_id: AtomicU32,
    active_io: AtomicU32,
    closed: AtomicBool,
}

// SAFETY: `local_batch` and `buffer_refs` are exclusively accessed on the single JS main thread.
unsafe impl Send for BridgeState {}
unsafe impl Sync for BridgeState {}

impl RequestDispatcher for BridgeState {
    fn enqueue(&self, req: PendingRequest) {
        if self.closed.load(Ordering::Relaxed) {
            req.resp_tx.send(HttpResponse::simple_slice(
                503,
                CT_JSON,
                b"{\"error\":\"Server shutting down\"}",
            ));
            return;
        }
        let should_wake = {
            let mut q = self.queue.lock();
            if q.closed {
                req.resp_tx.send(HttpResponse::simple_slice(
                    503,
                    CT_JSON,
                    b"{\"error\":\"Server shutting down\"}",
                ));
                return;
            }
            q.items.push(req);
            if !q.scheduled {
                q.scheduled = true;
                true
            } else {
                false
            }
        };

        if should_wake {
            let raw_tsfn = self.tsfn.load(Ordering::Acquire) as sys::napi_threadsafe_function;
            if !raw_tsfn.is_null() {
                unsafe {
                    sys::napi_call_threadsafe_function(
                        raw_tsfn,
                        ptr::null_mut(),
                        sys::ThreadsafeFunctionCallMode::nonblocking,
                    );
                }
            }
        }
    }

    fn enqueue_many(&self, reqs: &mut Vec<PendingRequest>) {
        if reqs.is_empty() {
            return;
        }
        if self.closed.load(Ordering::Relaxed) {
            for req in reqs.drain(..) {
                req.resp_tx.send(HttpResponse::simple_slice(
                    503,
                    CT_JSON,
                    b"{\"error\":\"Server shutting down\"}",
                ));
            }
            return;
        }
        let should_wake = {
            let mut q = self.queue.lock();
            if q.closed {
                for req in reqs.drain(..) {
                    req.resp_tx.send(HttpResponse::simple_slice(
                        503,
                        CT_JSON,
                        b"{\"error\":\"Server shutting down\"}",
                    ));
                }
                return;
            }
            q.items.append(reqs);
            if !q.scheduled {
                q.scheduled = true;
                true
            } else {
                false
            }
        };

        if should_wake {
            let raw_tsfn = self.tsfn.load(Ordering::Acquire) as sys::napi_threadsafe_function;
            if !raw_tsfn.is_null() {
                unsafe {
                    sys::napi_call_threadsafe_function(
                        raw_tsfn,
                        ptr::null_mut(),
                        sys::ThreadsafeFunctionCallMode::nonblocking,
                    );
                }
            }
        }
    }

    #[inline]
    fn enter_io(&self) {
        self.active_io.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    fn exit_io(&self) {
        self.active_io.fetch_sub(1, Ordering::Release);
    }
}

/// Runs on the Node.js main thread when woken by Tokio I/O threads.
unsafe extern "C" fn call_js_batch(
    raw_env: sys::napi_env,
    js_cb: sys::napi_value,
    context: *mut c_void,
    _data: *mut c_void,
) {
    if raw_env.is_null() || js_cb.is_null() || context.is_null() {
        return;
    }

    let state = &*(context as *const BridgeState);
    if state.closed.load(Ordering::Acquire) {
        return;
    }

    // Zero-mutex read of pinned SharedBuffers pointers (exclusively accessed on JS main thread)
    let Some(b) = state.buffers.get() else {
        return;
    };
    let req_meta_ptr = b.req_meta_ptr;
    let res_meta_ptr = b.res_meta_ptr;
    let req_bytes_ptr = b.req_bytes_ptr;
    let req_bytes_len = b.req_bytes_len;
    let res_bytes_ptr = b.res_bytes_ptr;
    let res_bytes_len = b.res_bytes_len;

    let local_batch = &mut *state.local_batch.get();
    let req_ids = &mut *state.local_req_ids.get();
    let mut should_reschedule = false;

    for _round in 0..4 {
        if local_batch.is_empty() {
            let mut q = state.queue.lock();
            if q.items.is_empty() || q.closed {
                q.scheduled = false;
                break;
            }
            // Always O(1) pointer swap under lock — never memmove while holding queue mutex!
            std::mem::swap(&mut q.items, local_batch);
        }

        let batch_len = local_batch.len().min(MAX_BATCH);
        let req_meta = std::slice::from_raw_parts_mut(req_meta_ptr, MAX_BATCH * REQ_META_STRIDE);
        let res_meta = std::slice::from_raw_parts_mut(res_meta_ptr, MAX_BATCH * RES_META_STRIDE);
        let req_bytes = std::slice::from_raw_parts_mut(req_bytes_ptr, req_bytes_len);
        let res_bytes = std::slice::from_raw_parts(res_bytes_ptr, res_bytes_len);

        let mut byte_cursor = 0usize;

        for (i, req) in local_batch[..batch_len].iter_mut().enumerate() {
            let req_id = state.next_req_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let req_id = if req_id == 0 {
                state.next_req_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
            } else {
                req_id
            };
            req_ids[i] = req_id;

            let mut rflags = ((req.method_code as u32) << 4) | ((req.in_ct as u32) << 8);
            if req.body_validated {
                rflags |= REQ_FLAG_BODY_VALIDATED;
            }

            // Pack path
            let (path_off, path_len) = if let Some(ref p) = req.path {
                if !p.is_empty() && byte_cursor + p.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + p.len()].copy_from_slice(p);
                    byte_cursor += p.len();
                    (off as u32, p.len() as u32)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };

            // Pack params (already pre-packed in wire format with zero per-param heap allocations!)
            let param_count = req.params.count();
            let param_bytes = req.params.as_bytes();
            let (params_off, params_len) = if !param_bytes.is_empty()
                && byte_cursor + param_bytes.len() <= req_bytes_len
            {
                let off = byte_cursor;
                req_bytes[off..off + param_bytes.len()].copy_from_slice(param_bytes);
                byte_cursor += param_bytes.len();
                (off as u32, param_bytes.len() as u32)
            } else {
                (0, 0)
            };

            // Pack query
            let (query_off, query_len) = if let Some(ref q) = req.query {
                if !q.is_empty() && byte_cursor + q.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + q.len()].copy_from_slice(q);
                    byte_cursor += q.len();
                    (off as u32, q.len() as u32)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };

            // Pack headers
            let (hdr_off, hdr_len) = if let Some(ref h) = req.headers {
                if !h.is_empty() && byte_cursor + h.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + h.len()].copy_from_slice(h);
                    byte_cursor += h.len();
                    (off as u32, h.len() as u32)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };

            // Pack body (or register streaming request body channel)
            let (body_off, body_len) = if let Some(body_rx) = req.body_stream.take() {
                rflags |= REQ_FLAG_BODY_STREAM;
                state
                    .body_streams
                    .lock()
                    .insert(req_id, Arc::new(tokio::sync::Mutex::new(body_rx)));
                (0, 0)
            } else if let Some(b) = req.body.take() {
                if b.is_empty() {
                    (0, 0)
                } else if byte_cursor + b.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + b.len()].copy_from_slice(&b);
                    byte_cursor += b.len();
                    (off as u32, b.len() as u32)
                } else {
                    let len = b.len() as u32;
                    rflags |= REQ_FLAG_BODY_OVERFLOW;
                    state.overflow_bodies.lock().insert(req_id, b);
                    (0, len)
                }
            } else {
                (0, 0)
            };

            // Pack verified JWT claims JSON
            let (jwt_off, jwt_len) = if let Some(ref j) = req.jwt_payload {
                if !j.is_empty() && byte_cursor + j.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + j.len()].copy_from_slice(j);
                    byte_cursor += j.len();
                    (off as u32, j.len() as u32)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };

            // Pack direct peer IP (only when FLAG_NEEDS_IP is set)
            let (ip_off, ip_len) = if let Some(ref ip) = req.peer_ip {
                if !ip.is_empty() && byte_cursor + ip.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + ip.len()].copy_from_slice(ip);
                    byte_cursor += ip.len();
                    (off as u32, ip.len() as u32)
                } else {
                    (0, 0)
                }
            } else {
                (0, 0)
            };

            let base = i * REQ_META_STRIDE;
            req_meta[base] = req.route_id;
            req_meta[base + 1] = req_id;
            req_meta[base + 2] = rflags;
            req_meta[base + 3] = path_off;
            req_meta[base + 4] = path_len;
            req_meta[base + 5] = params_off;
            req_meta[base + 6] = params_len;
            req_meta[base + 7] = query_off;
            req_meta[base + 8] = query_len;
            req_meta[base + 9] = hdr_off;
            req_meta[base + 10] = hdr_len;
            req_meta[base + 11] = body_off;
            req_meta[base + 12] = body_len;
            req_meta[base + 13] = param_count;
            req_meta[base + 14] = jwt_off;
            req_meta[base + 15] = jwt_len;
            req_meta[base + 16] = ip_off;
            req_meta[base + 17] = ip_len;

            // Pre-clear response status slot
            res_meta[i * RES_META_STRIDE] = 0;
        }

        // Scoped single N-API call into JS for the entire batch (prevents handle leaks across runtimes)
        let mut scope: sys::napi_handle_scope = ptr::null_mut();
        sys::napi_open_handle_scope(raw_env, &mut scope);

        let mut js_undefined = ptr::null_mut();
        sys::napi_get_undefined(raw_env, &mut js_undefined);

        let mut js_count = ptr::null_mut();
        sys::napi_create_uint32(raw_env, batch_len as u32, &mut js_count);

        let args = [js_count];
        let mut js_result = ptr::null_mut();
        let call_status = sys::napi_call_function(
            raw_env,
            js_undefined,
            js_cb,
            1,
            args.as_ptr(),
            &mut js_result,
        );

        if call_status != sys::Status::napi_ok {
            let mut is_exc = false;
            sys::napi_is_exception_pending(raw_env, &mut is_exc);
            if is_exc {
                let mut exc = ptr::null_mut();
                sys::napi_get_and_clear_last_exception(raw_env, &mut exc);
            }
            if !scope.is_null() {
                sys::napi_close_handle_scope(raw_env, scope);
            }
            for req in local_batch.drain(..batch_len) {
                req.resp_tx.send(HttpResponse::simple_slice(
                    500,
                    CT_JSON,
                    b"{\"error\":\"Internal Server Error\"}",
                ));
            }
            continue;
        }

        if !scope.is_null() {
            sys::napi_close_handle_scope(raw_env, scope);
        }

        // Deliver all synchronous responses immediately (inline zero-alloc for <= 96B!)
        let mut async_map_guard = None;
        for (i, req) in local_batch.drain(..batch_len).enumerate() {
            let rbase = i * RES_META_STRIDE;
            let status = res_meta[rbase];
            if status == 0 {
                let map = async_map_guard.get_or_insert_with(|| state.async_pending.lock());
                map.insert(req_ids[i], req.resp_tx);
            } else {
                let ct = res_meta[rbase + 1] as u8;
                let body_off = res_meta[rbase + 2] as usize;
                let body_len = res_meta[rbase + 3] as usize;
                let hdr_off = res_meta[rbase + 4] as usize;
                let hdr_len = res_meta[rbase + 5] as usize;

                let body = if body_len > 0 && body_off + body_len <= res_bytes_len {
                    SmallBytes::from_slice(&res_bytes[body_off..body_off + body_len])
                } else {
                    SmallBytes::Empty
                };

                let extra_headers = if hdr_len > 0 && hdr_off + hdr_len <= res_bytes_len {
                    res_bytes[hdr_off..hdr_off + hdr_len].to_vec()
                } else {
                    Vec::new()
                };

                req.resp_tx.send(HttpResponse {
                    status: status as u16,
                    content_type: ct,
                    body,
                    extra_headers,
                    stream_rx: None,
                });
            }
        }
    }

    let has_local_leftover = !local_batch.is_empty();
    {
        let mut q = state.queue.lock();
        if q.closed || (!has_local_leftover && q.items.is_empty()) {
            q.scheduled = false;
        } else {
            q.scheduled = true;
            should_reschedule = true;
        }
    }
    if should_reschedule {
        state.rewake.notify_one();
    }
}

unsafe extern "C" fn tsfn_finalize(
    _raw_env: sys::napi_env,
    finalize_data: *mut c_void,
    _finalize_hint: *mut c_void,
) {
    if !finalize_data.is_null() {
        // Reclaim the Arc clone held by the TSFN
        let _ = Arc::from_raw(finalize_data as *const BridgeState);
    }
}

unsafe extern "C" fn call_js_abort(
    raw_env: sys::napi_env,
    js_cb: sys::napi_value,
    _context: *mut c_void,
    data: *mut c_void,
) {
    if raw_env.is_null() || js_cb.is_null() {
        return;
    }
    let req_id = data as usize as u32;
    let mut scope: sys::napi_handle_scope = ptr::null_mut();
    sys::napi_open_handle_scope(raw_env, &mut scope);

    let mut js_undef = ptr::null_mut();
    sys::napi_get_undefined(raw_env, &mut js_undef);
    let mut js_req_id = ptr::null_mut();
    sys::napi_create_uint32(raw_env, req_id, &mut js_req_id);
    let args = [js_req_id];
    let mut js_res = ptr::null_mut();
    let status = sys::napi_call_function(
        raw_env,
        js_undef,
        js_cb,
        1,
        args.as_ptr(),
        &mut js_res,
    );
    if status != sys::Status::napi_ok {
        let mut is_exc = false;
        sys::napi_is_exception_pending(raw_env, &mut is_exc);
        if is_exc {
            let mut exc = ptr::null_mut();
            sys::napi_get_and_clear_last_exception(raw_env, &mut exc);
        }
    }
    if !scope.is_null() {
        sys::napi_close_handle_scope(raw_env, scope);
    }
}

#[napi(object)]
pub struct ListenInfo {
    pub host: String,
    pub port: u32,
    pub tls: bool,
    pub http2: bool,
    pub http3: bool,
    pub cert_pem: Option<String>,
}

#[derive(Default, Deserialize)]
struct ProtocolConfig {
    #[serde(default)]
    tls: bool,
    cert: Option<String>,
    key: Option<String>,
    #[serde(default)]
    self_signed: bool,
    #[serde(default)]
    hostnames: Vec<String>,
    http2: Option<bool>,
    #[serde(default)]
    http3: bool,
    alt_svc_max_age: Option<u32>,
}

#[napi]
pub struct NativeJwt {
    engine: JwtEngine,
}

#[napi]
impl NativeJwt {
    #[napi(constructor)]
    pub fn new(
        secret: String,
        alg: Option<String>,
        iss: Option<String>,
        aud: Option<String>,
        clock_tolerance: Option<u32>,
    ) -> Result<Self> {
        let parsed_alg = JwtAlg::parse(alg.as_deref()).map_err(Error::from_reason)?;
        let engine = JwtEngine::new(
            secret.as_bytes(),
            parsed_alg,
            iss,
            aud,
            clock_tolerance.unwrap_or(0) as u64,
        )
        .map_err(Error::from_reason)?;
        Ok(Self { engine })
    }

    #[napi(factory)]
    pub fn asymmetric(
        alg: String,
        private_key: Option<String>,
        public_key: Option<String>,
        iss: Option<String>,
        aud: Option<String>,
        clock_tolerance: Option<u32>,
    ) -> Result<Self> {
        let parsed_alg = JwtAlg::parse(Some(alg.as_str())).map_err(Error::from_reason)?;
        let engine = JwtEngine::new_asymmetric(
            parsed_alg,
            private_key.as_deref(),
            public_key.as_deref(),
            iss,
            aud,
            clock_tolerance.unwrap_or(0) as u64,
        )
        .map_err(Error::from_reason)?;
        Ok(Self { engine })
    }

    #[napi]
    pub fn sign_json(&self, payload_json: String) -> Result<String> {
        self.engine
            .sign_json(payload_json.as_bytes())
            .map_err(Error::from_reason)
    }

    #[napi]
    pub fn verify_json(&self, token: String) -> Result<String> {
        let bytes = self
            .engine
            .verify_bytes(token.as_bytes())
            .map_err(Error::from_reason)?;
        String::from_utf8(bytes).map_err(|_| Error::from_reason("Invalid UTF-8 in JWT payload"))
    }

    #[napi]
    pub fn verify_safe(&self, token: String) -> Option<String> {
        let bytes = self.engine.verify_bytes(token.as_bytes()).ok()?;
        String::from_utf8(bytes).ok()
    }
}

#[napi]
pub fn jwt_sign_hs(payload_json: String, secret: String, alg: Option<String>) -> Result<String> {
    let parsed_alg = JwtAlg::parse(alg.as_deref()).map_err(Error::from_reason)?;
    let engine = JwtEngine::new(secret.as_bytes(), parsed_alg, None, None, 0)
        .map_err(Error::from_reason)?;
    engine
        .sign_json(payload_json.as_bytes())
        .map_err(Error::from_reason)
}

#[napi]
pub fn jwt_verify_hs(
    token: String,
    secret: String,
    alg: Option<String>,
    iss: Option<String>,
    aud: Option<String>,
    clock_tolerance: Option<u32>,
) -> Result<String> {
    let parsed_alg = JwtAlg::parse(alg.as_deref()).map_err(Error::from_reason)?;
    let engine = JwtEngine::new(
        secret.as_bytes(),
        parsed_alg,
        iss,
        aud,
        clock_tolerance.unwrap_or(0) as u64,
    )
    .map_err(Error::from_reason)?;
    let bytes = engine
        .verify_bytes(token.as_bytes())
        .map_err(Error::from_reason)?;
    String::from_utf8(bytes).map_err(|_| Error::from_reason("Invalid UTF-8 in JWT payload"))
}

#[napi]
pub fn jwt_sign_asymmetric(
    payload_json: String,
    private_key: String,
    alg: String,
) -> Result<String> {
    let parsed_alg = JwtAlg::parse(Some(alg.as_str())).map_err(Error::from_reason)?;
    let engine = JwtEngine::new_asymmetric(parsed_alg, Some(&private_key), None, None, None, 0)
        .map_err(Error::from_reason)?;
    engine
        .sign_json(payload_json.as_bytes())
        .map_err(Error::from_reason)
}

#[napi]
pub fn jwt_verify_asymmetric(
    token: String,
    public_key: String,
    alg: String,
    iss: Option<String>,
    aud: Option<String>,
    clock_tolerance: Option<u32>,
) -> Result<String> {
    let parsed_alg = JwtAlg::parse(Some(alg.as_str())).map_err(Error::from_reason)?;
    let engine = JwtEngine::new_asymmetric(
        parsed_alg,
        None,
        Some(&public_key),
        iss,
        aud,
        clock_tolerance.unwrap_or(0) as u64,
    )
    .map_err(Error::from_reason)?;
    let bytes = engine
        .verify_bytes(token.as_bytes())
        .map_err(Error::from_reason)?;
    String::from_utf8(bytes).map_err(|_| Error::from_reason("Invalid UTF-8 in JWT payload"))
}

#[napi]
pub fn sign_cookie(value: String, secret: String) -> Result<String> {
    sign_cookie_value(&value, secret.as_bytes()).map_err(Error::from_reason)
}

#[napi]
pub fn verify_cookie(signed: String, secret: String) -> Option<String> {
    verify_cookie_value(&signed, secret.as_bytes()).map(|s| s.to_string())
}

#[napi]
pub struct NativeServer {
    router: Option<AppRouter>,
    ws_router: Option<AppRouter>,
    ws_has_routes: bool,
    ws_route_configs: Vec<(u32, WsRouteConfig)>,
    ws_hub: Option<Arc<WsHub>>,
    middlewares: Option<NativeMiddlewareStack>,
    bridge: Option<Arc<BridgeState>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    runtime: Option<tokio::runtime::Runtime>,
    max_body_bytes: usize,
    keep_alive_timeout_ms: u64,
    header_timeout_ms: u64,
    body_timeout_ms: u64,
}

#[napi]
impl NativeServer {
    #[napi(constructor)]
    pub fn new(
        max_body_bytes: Option<u32>,
        keep_alive_timeout_ms: Option<u32>,
        header_timeout_ms: Option<u32>,
        body_timeout_ms: Option<u32>,
    ) -> Self {
        let cfg = ServerConfig::default();
        Self {
            router: Some(AppRouter::new()),
            ws_router: Some(AppRouter::new()),
            ws_has_routes: false,
            ws_route_configs: Vec::new(),
            ws_hub: None,
            middlewares: Some(NativeMiddlewareStack::default()),
            bridge: None,
            shutdown_tx: None,
            runtime: None,
            max_body_bytes: max_body_bytes.map(|v| v as usize).unwrap_or(cfg.max_body_bytes),
            keep_alive_timeout_ms: keep_alive_timeout_ms
                .map(|v| v as u64)
                .unwrap_or(cfg.keep_alive_timeout_ms),
            header_timeout_ms: header_timeout_ms
                .map(|v| v as u64)
                .unwrap_or(cfg.header_timeout_ms),
            body_timeout_ms: body_timeout_ms
                .map(|v| v as u64)
                .unwrap_or(cfg.body_timeout_ms),
        }
    }

    #[napi]
    pub fn enable_cors(&mut self, config_json: String) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.cors = Some(CorsMiddleware::from_json(&config_json).map_err(Error::from_reason)?);
        Ok(())
    }

    #[napi]
    pub fn enable_security_headers(&mut self, headers_json: String) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.security_headers = Some(
            SecurityHeadersMiddleware::from_headers_json(&headers_json)
                .map_err(Error::from_reason)?,
        );
        Ok(())
    }

    #[napi]
    pub fn enable_rate_limit(
        &mut self,
        max: u32,
        window_ms: u32,
        key_header: Option<String>,
        include_headers: Option<bool>,
    ) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.rate_limiter = Some(RateLimiterMiddleware::new(
            max,
            window_ms as u64,
            key_header,
            include_headers.unwrap_or(true),
        ));
        Ok(())
    }

    #[napi]
    pub fn enable_compression(
        &mut self,
        threshold: Option<u32>,
        level: Option<u32>,
        encodings: Option<Vec<String>>,
    ) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.compression = Some(CompressionMiddleware::new(
            threshold.unwrap_or(1024) as usize,
            level.unwrap_or(4),
            encodings.as_deref(),
        ));
        Ok(())
    }

    #[napi]
    pub fn add_static_mount(&mut self, config_json: String) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.static_files
            .add_mount_json(&config_json)
            .map_err(Error::from_reason)?;
        Ok(())
    }

    #[napi]
    pub fn add_ws_route(
        &mut self,
        pattern: String,
        route_id: u32,
        config_json: Option<String>,
    ) -> Result<()> {
        let ws_router = self
            .ws_router
            .as_mut()
            .ok_or_else(|| Error::from_reason("Cannot add WebSocket routes after server has started"))?;
        ws_router
            .add_route("GET", &pattern, route_id, 0, None)
            .map_err(Error::from_reason)?;
        let cfg = match config_json.as_deref() {
            Some(raw) if !raw.is_empty() => {
                WsRouteConfig::from_json(raw).map_err(Error::from_reason)?
            }
            _ => WsRouteConfig::default(),
        };
        if let Some(ref hub) = self.ws_hub {
            hub.set_route_config(route_id, cfg.clone());
        }
        self.ws_route_configs.push((route_id, cfg));
        self.ws_has_routes = true;
        Ok(())
    }

    #[napi]
    pub fn set_ws_callback(&mut self, env: Env, ws_callback: JsFunction) -> Result<()> {
        let hub = WsHub::new();
        for (route_id, cfg) in &self.ws_route_configs {
            hub.set_route_config(*route_id, cfg.clone());
        }
        let raw_env = env.raw();
        let context_ptr = Arc::into_raw(Arc::clone(&hub)) as *mut c_void;
        let mut resource_name = ptr::null_mut();
        let name_bytes = b"rpp_ws_dispatch";
        unsafe {
            sys::napi_create_string_utf8(
                raw_env,
                name_bytes.as_ptr() as *const std::ffi::c_char,
                name_bytes.len(),
                &mut resource_name,
            );
        }
        let mut raw_tsfn: sys::napi_threadsafe_function = ptr::null_mut();
        let status = unsafe {
            sys::napi_create_threadsafe_function(
                raw_env,
                ws_callback.raw(),
                ptr::null_mut(),
                resource_name,
                0,
                1,
                context_ptr,
                Some(ws_tsfn_finalize),
                context_ptr,
                Some(call_js_ws_events),
                &mut raw_tsfn,
            )
        };
        if status != sys::Status::napi_ok {
            unsafe {
                let _ = Arc::from_raw(context_ptr as *const WsHub);
            }
            return Err(Error::from_reason("Failed to create WebSocket TSFN"));
        }
        hub.set_tsfn(raw_tsfn);
        self.ws_hub = Some(hub);
        Ok(())
    }

    #[napi]
    pub fn enable_request_id(&mut self, header_name: Option<String>) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.request_id = Some(RequestIdMiddleware::new(
            header_name.unwrap_or_else(|| "x-request-id".to_string()),
        ));
        Ok(())
    }

    #[napi]
    pub fn enable_jwt_auth(&mut self, config_json: String) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.jwt_auth =
            Some(JwtAuthMiddleware::from_json(&config_json).map_err(Error::from_reason)?);
        Ok(())
    }

    #[napi]
    pub fn add_route(
        &mut self,
        method: String,
        pattern: String,
        route_id: u32,
        flags: u32,
        body_schema_json: Option<String>,
    ) -> Result<()> {
        let router = self
            .router
            .as_mut()
            .ok_or_else(|| Error::from_reason("Cannot add routes after server has started"))?;
        router
            .add_route(
                &method,
                &pattern,
                route_id,
                flags,
                body_schema_json.as_deref(),
            )
            .map_err(Error::from_reason)
    }

    #[napi]
    pub fn set_has_custom_not_found(&mut self, val: bool) -> Result<()> {
        let router = self
            .router
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        router.has_custom_not_found = val;
        Ok(())
    }

    #[napi]
    pub fn set_has_global_middleware(&mut self, val: bool) -> Result<()> {
        let router = self
            .router
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        router.has_global_middleware = val;
        Ok(())
    }

    #[napi]
    pub fn start(
        &mut self,
        env: Env,
        host: String,
        port: u32,
        worker_threads: Option<u32>,
        req_meta: JsBuffer,
        res_meta: JsBuffer,
        req_bytes: JsBuffer,
        res_bytes: JsBuffer,
        batch_callback: JsFunction,
        reuse_port: Option<bool>,
        protocol_config_json: Option<String>,
    ) -> Result<ListenInfo> {
        let proto_cfg: ProtocolConfig = match protocol_config_json.as_deref() {
            Some(raw) if !raw.is_empty() => {
                serde_json::from_str(raw).map_err(|e| Error::from_reason(format!("Invalid protocol config: {e}")))?
            }
            _ => ProtocolConfig::default(),
        };

        let enable_tls = proto_cfg.tls || proto_cfg.self_signed || proto_cfg.cert.is_some();
        let enable_http3 = proto_cfg.http3;
        if enable_http3 && !enable_tls {
            return Err(Error::from_reason(
                "HTTP/3 (QUIC) requires TLS. Configure `tls: { cert, key }` or `tls: { selfSigned: true }`.",
            ));
        }
        // When TLS is enabled, default http2 to true unless explicitly disabled;
        // without TLS, http2 (h2c) defaults to false unless explicitly enabled.
        let enable_http2 = proto_cfg.http2.unwrap_or(enable_tls);

        let tls_bundle = if enable_tls {
            Some(
                build_tls_bundle(
                    proto_cfg.cert.as_deref(),
                    proto_cfg.key.as_deref(),
                    proto_cfg.self_signed,
                    &proto_cfg.hostnames,
                    enable_http2,
                    enable_http3,
                )
                .map_err(Error::from_reason)?,
            )
        } else {
            None
        };

        let router = self
            .router
            .take()
            .ok_or_else(|| Error::from_reason("Server has already started"))?;
        let middlewares = self
            .middlewares
            .take()
            .unwrap_or_default();

        let raw_env = env.raw();

        // Pin all four JS shared buffers and extract raw pointers
        let mut refs = Vec::with_capacity(4);
        let mut pin_buf = |js_buf: JsBuffer| -> Result<(*mut u8, usize)> {
            let raw_val = unsafe { js_buf.raw() };
            let mut r = ptr::null_mut();
            let st = unsafe { sys::napi_create_reference(raw_env, raw_val, 1, &mut r) };
            if st != sys::Status::napi_ok {
                return Err(Error::from_reason("Failed to pin shared buffer"));
            }
            refs.push(r);
            let mut data: *mut c_void = ptr::null_mut();
            let mut len: usize = 0;
            let st2 = unsafe { sys::napi_get_buffer_info(raw_env, raw_val, &mut data, &mut len) };
            if st2 != sys::Status::napi_ok {
                return Err(Error::from_reason("Failed to get buffer info"));
            }
            Ok((data as *mut u8, len))
        };

        let (rm_ptr, rm_len) = pin_buf(req_meta)?;
        let (resm_ptr, resm_len) = pin_buf(res_meta)?;
        let (rb_ptr, rb_len) = pin_buf(req_bytes)?;
        let (resb_ptr, resb_len) = pin_buf(res_bytes)?;

        if rm_len < MAX_BATCH * REQ_META_STRIDE * 4 || resm_len < MAX_BATCH * RES_META_STRIDE * 4 {
            return Err(Error::from_reason("Shared meta buffers are too small"));
        }

        let shared_bufs = SharedBuffers {
            req_meta_ptr: rm_ptr as *mut u32,
            res_meta_ptr: resm_ptr as *mut u32,
            req_bytes_ptr: rb_ptr,
            req_bytes_len: rb_len,
            res_bytes_ptr: resb_ptr,
            res_bytes_len: resb_len,
        };

        let buffers_cell = OnceLock::new();
        let _ = buffers_cell.set(shared_bufs);

        let bridge = Arc::new(BridgeState {
            queue: Mutex::new(QueueState {
                items: Vec::with_capacity(256),
                scheduled: false,
                closed: false,
            }),
            tsfn: AtomicPtr::new(ptr::null_mut()),
            abort_tsfn: AtomicPtr::new(ptr::null_mut()),
            buffers: buffers_cell,
            buffer_refs: Mutex::new(refs),
            local_batch: UnsafeCell::new(Vec::with_capacity(128)),
            local_req_ids: UnsafeCell::new(Box::new([0u32; MAX_BATCH])),
            async_pending: Mutex::new(HashMap::new()),
            active_streams: Mutex::new(HashMap::new()),
            overflow_bodies: Mutex::new(HashMap::new()),
            body_streams: Mutex::new(HashMap::new()),
            abort_watchers: Mutex::new(Vec::new()),
            has_abort_watchers: AtomicBool::new(false),
            abort_notify: Notify::new(),
            rewake: Notify::new(),
            next_req_id: AtomicU32::new(1),
            active_io: AtomicU32::new(0),
            closed: AtomicBool::new(false),
        });

        // Create raw N-API threadsafe function pointing to `call_js_batch`
        let context_ptr = Arc::into_raw(Arc::clone(&bridge)) as *mut c_void;
        let mut resource_name = ptr::null_mut();
        let name_bytes = b"rpp_batch_dispatch";
        unsafe {
            sys::napi_create_string_utf8(
                raw_env,
                name_bytes.as_ptr() as *const std::ffi::c_char,
                name_bytes.len(),
                &mut resource_name,
            );
        }

        let mut raw_tsfn: sys::napi_threadsafe_function = ptr::null_mut();
        let tsfn_status = unsafe {
            sys::napi_create_threadsafe_function(
                raw_env,
                batch_callback.raw(),
                ptr::null_mut(),
                resource_name,
                0, // unlimited queue
                1, // initial thread count
                context_ptr,
                Some(tsfn_finalize),
                context_ptr,
                Some(call_js_batch),
                &mut raw_tsfn,
            )
        };
        if tsfn_status != sys::Status::napi_ok {
            unsafe {
                let _ = Arc::from_raw(context_ptr as *const BridgeState);
            }
            return Err(Error::from_reason("Failed to create threadsafe function"));
        }

        bridge.tsfn.store(raw_tsfn as *mut c_void, Ordering::Release);

        // Bind TCP listener (+ UDP socket(s) on the exact same port when HTTP/3 is enabled).
        // When port == 0 and HTTP/3 is enabled, bind the first UDP socket on port 0 FIRST so the OS
        // (especially Windows with Hyper-V UDP excluded port ranges) selects a port allowed for UDP,
        // then pair TCP on that exact port (retrying on rare ephemeral port races).
        let use_reuse_port = reuse_port.unwrap_or(false);
        let workers = worker_threads
            .map(|w| w as usize)
            .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get().min(8)).unwrap_or(4));

        #[cfg(target_os = "linux")]
        let h3_count = if enable_http3 {
            if use_reuse_port { 1 } else { workers.min(8).max(1) }
        } else {
            0
        };
        #[cfg(not(target_os = "linux"))]
        let h3_count = if enable_http3 { 1usize } else { 0usize };
        let udp_reuse = use_reuse_port || h3_count > 1;

        let (std_listener, local_addr, udp_sockets) = if enable_http3 && port == 0 {
            let base_addr: std::net::SocketAddr = format!("{host}:0")
                .parse()
                .map_err(|e| Error::from_reason(format!("Invalid bind address {host}:0: {e}")))?;
            let mut bound = None;
            let mut last_err = String::new();
            for _ in 0..32 {
                let first_udp = match bind_udp_socket(base_addr, udp_reuse) {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                };
                let assigned_addr = match first_udp.local_addr() {
                    Ok(a) => a,
                    Err(e) => {
                        last_err = format!("Failed to get UDP local_addr: {e}");
                        continue;
                    }
                };
                let tcp_res = bind_listener(&host, assigned_addr.port(), use_reuse_port);
                let (tcp_listener, tcp_addr) = match tcp_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        last_err = e;
                        continue;
                    }
                };
                let mut socks = Vec::with_capacity(h3_count);
                socks.push(first_udp);
                let mut extra_ok = true;
                for _ in 1..h3_count {
                    match bind_udp_socket(tcp_addr, udp_reuse) {
                        Ok(s) => socks.push(s),
                        Err(e) => {
                            last_err = e;
                            extra_ok = false;
                            break;
                        }
                    }
                }
                if extra_ok {
                    bound = Some((tcp_listener, tcp_addr, socks));
                    break;
                }
            }
            bound.ok_or_else(|| Error::from_reason(last_err))?
        } else {
            let (tcp_listener, tcp_addr) =
                bind_listener(&host, port as u16, use_reuse_port).map_err(Error::from_reason)?;
            let mut socks = Vec::with_capacity(h3_count);
            for _ in 0..h3_count {
                socks.push(bind_udp_socket(tcp_addr, udp_reuse).map_err(Error::from_reason)?);
            }
            (tcp_listener, tcp_addr, socks)
        };

        let alt_svc_str = if enable_http3 {
            let max_age = proto_cfg.alt_svc_max_age.unwrap_or(86400);
            Some(format!("h3=\":{}\"; ma={max_age}", local_addr.port()))
        } else {
            None
        };
        let alt_svc_hv = alt_svc_str
            .as_deref()
            .and_then(|s| ::http::header::HeaderValue::from_str(s).ok());
        let alt_svc_h1_line = alt_svc_str
            .as_deref()
            .map(|v| format!("alt-svc: {v}\r\n").into_bytes());

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers.max(1))
            .thread_name("rpp-io")
            .enable_all()
            .build()
            .map_err(|e| Error::from_reason(format!("Failed to build Tokio runtime: {e}")))?;

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let router_arc = Arc::new(router);
        let middlewares_arc = Arc::new(middlewares);
        let bridge_arc = Arc::clone(&bridge);
        let date_cache = DateCache::new();
        let config = Arc::new(ServerConfig {
            max_body_bytes: self.max_body_bytes,
            keep_alive_timeout_ms: self.keep_alive_timeout_ms,
            header_timeout_ms: self.header_timeout_ms,
            body_timeout_ms: self.body_timeout_ms,
            alt_svc_header: alt_svc_h1_line,
        });

        let rewake_bridge = Arc::clone(&bridge);
        runtime.spawn(async move {
            loop {
                rewake_bridge.rewake.notified().await;
                if rewake_bridge.closed.load(Ordering::Acquire) {
                    break;
                }
                let raw_tsfn = rewake_bridge.tsfn.load(Ordering::Acquire)
                    as sys::napi_threadsafe_function;
                if !raw_tsfn.is_null() {
                    unsafe {
                        sys::napi_call_threadsafe_function(
                            raw_tsfn,
                            ptr::null_mut(),
                            sys::ThreadsafeFunctionCallMode::nonblocking,
                        );
                    }
                }
            }
        });

        // Lazy single-task client-disconnect abort watcher (sleeps with zero overhead when unused)
        let abort_bridge = Arc::clone(&bridge);
        runtime.spawn(async move {
            loop {
                if !abort_bridge.has_abort_watchers.load(Ordering::Acquire) {
                    abort_bridge.abort_notify.notified().await;
                }
                if abort_bridge.closed.load(Ordering::Acquire) {
                    break;
                }
                let mut aborted = Vec::new();
                {
                    let mut watchers = abort_bridge.abort_watchers.lock();
                    if watchers.is_empty() {
                        abort_bridge.has_abort_watchers.store(false, Ordering::Release);
                        continue;
                    }
                    let mut pending = abort_bridge.async_pending.lock();
                    let mut streams = abort_bridge.active_streams.lock();
                    watchers.retain(|&req_id| {
                        if let Some(sink) = pending.get(&req_id) {
                            if sink.is_closed() {
                                pending.remove(&req_id);
                                aborted.push(req_id);
                                return false;
                            }
                            return true;
                        }
                        if let Some(stx) = streams.get(&req_id) {
                            if stx.is_closed() {
                                streams.remove(&req_id);
                                aborted.push(req_id);
                                return false;
                            }
                            return true;
                        }
                        // Already finished normally
                        false
                    });
                    if watchers.is_empty() {
                        abort_bridge.has_abort_watchers.store(false, Ordering::Release);
                    }
                }
                if !aborted.is_empty() {
                    let raw_abort = abort_bridge.abort_tsfn.load(Ordering::Acquire)
                        as sys::napi_threadsafe_function;
                    if !raw_abort.is_null() {
                        for req_id in aborted {
                            unsafe {
                                sys::napi_call_threadsafe_function(
                                    raw_abort,
                                    req_id as usize as *mut c_void,
                                    sys::ThreadsafeFunctionCallMode::nonblocking,
                                );
                            }
                        }
                    }
                }
                if abort_bridge.has_abort_watchers.load(Ordering::Acquire) {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
        });

        let (tls_acceptor, quic_config, cert_pem) = match tls_bundle {
            Some(bundle) => (
                Some(TlsAcceptor::from(bundle.tcp_config)),
                bundle.quic_config,
                bundle.cert_pem,
            ),
            None => (None, None, None),
        };

        let enable_h2c = !enable_tls && enable_http2;
        let ws_router_arc = if self.ws_has_routes {
            self.ws_router.take().map(Arc::new)
        } else {
            self.ws_router.take();
            None
        };
        let ws_hub_arc = self.ws_hub.clone();
        let tcp_date_cache = Arc::clone(&date_cache);
        let tcp_router = Arc::clone(&router_arc);
        let tcp_middlewares = Arc::clone(&middlewares_arc);
        let tcp_bridge = Arc::clone(&bridge_arc);
        let tcp_config = Arc::clone(&config);
        let tcp_shutdown = shutdown_rx.clone();
        runtime.spawn(async move {
            let tokio_listener = match tokio::net::TcpListener::from_std(std_listener) {
                Ok(l) => l,
                Err(_) => return,
            };
            DateCache::spawn_updater(Arc::clone(&tcp_date_cache), tcp_shutdown.clone());
            run_tcp_server(
                tokio_listener,
                tcp_router,
                tcp_middlewares,
                tcp_bridge,
                tcp_date_cache,
                tcp_config,
                tls_acceptor,
                enable_h2c,
                alt_svc_hv,
                ws_router_arc,
                ws_hub_arc,
                tcp_shutdown,
            )
            .await;
        });

        if let Some(qcfg) = quic_config {
            for udp_sock in udp_sockets {
                let qcfg = qcfg.clone();
                let router_c = Arc::clone(&router_arc);
                let middlewares_c = Arc::clone(&middlewares_arc);
                let bridge_c = Arc::clone(&bridge_arc);
                let date_c = Arc::clone(&date_cache);
                let config_c = Arc::clone(&config);
                let shutdown_c = shutdown_rx.clone();
                runtime.spawn(async move {
                    run_native_h3_server(
                        udp_sock,
                        qcfg,
                        router_c,
                        middlewares_c,
                        bridge_c,
                        date_c,
                        config_c,
                        shutdown_c,
                    )
                    .await;
                });
            }
        }

        self.bridge = Some(bridge);
        self.shutdown_tx = Some(shutdown_tx);
        self.runtime = Some(runtime);

        Ok(ListenInfo {
            host: local_addr.ip().to_string(),
            port: local_addr.port() as u32,
            tls: enable_tls,
            http2: enable_http2,
            http3: enable_http3,
            cert_pem,
        })
    }

    #[napi]
    pub fn respond_async(
        &self,
        req_id: u32,
        status: u32,
        content_type: u32,
        body: Either<String, Buffer>,
        extra_headers: Option<String>,
    ) {
        let Some(ref bridge) = self.bridge else {
            return;
        };
        if bridge.has_abort_watchers.load(Ordering::Relaxed) {
            let mut watchers = bridge.abort_watchers.lock();
            watchers.retain(|&id| id != req_id);
            if watchers.is_empty() {
                bridge.has_abort_watchers.store(false, Ordering::Release);
            }
        }
        bridge.body_streams.lock().remove(&req_id);
        let tx = bridge.async_pending.lock().remove(&req_id);
        let Some(tx) = tx else {
            return;
        };
        let body_bytes = match body {
            Either::A(s) => SmallBytes::from_vec(s.into_bytes()),
            Either::B(b) => SmallBytes::from_slice(b.as_ref()),
        };
        let hdr_bytes = extra_headers.map(|s| s.into_bytes()).unwrap_or_default();
        tx.send(HttpResponse {
            status: status as u16,
            content_type: content_type as u8,
            body: body_bytes,
            extra_headers: hdr_bytes,
            stream_rx: None,
        });
    }

    #[napi]
    pub fn start_stream(
        &self,
        req_id: u32,
        status: u32,
        content_type: u32,
        extra_headers: Option<String>,
    ) -> bool {
        let Some(ref bridge) = self.bridge else {
            return false;
        };
        let Some(tx) = bridge.async_pending.lock().remove(&req_id) else {
            return false;
        };
        let (stream_tx, stream_rx) = mpsc::unbounded_channel();
        bridge.active_streams.lock().insert(req_id, stream_tx);
        let hdr_bytes = extra_headers.map(|s| s.into_bytes()).unwrap_or_default();
        tx.send(HttpResponse {
            status: status as u16,
            content_type: content_type as u8,
            body: SmallBytes::Empty,
            extra_headers: hdr_bytes,
            stream_rx: Some(stream_rx),
        });
        true
    }

    #[napi]
    pub fn stream_write(&self, req_id: u32, chunk: Either<String, Buffer>) -> bool {
        let Some(ref bridge) = self.bridge else {
            return false;
        };
        let bytes = match chunk {
            Either::A(s) => s.into_bytes(),
            Either::B(b) => b.as_ref().to_vec(),
        };
        let streams = bridge.active_streams.lock();
        if let Some(stx) = streams.get(&req_id) {
            stx.send(Some(bytes)).is_ok()
        } else {
            false
        }
    }

    #[napi]
    pub fn stream_end(&self, req_id: u32) {
        let Some(ref bridge) = self.bridge else {
            return;
        };
        if bridge.has_abort_watchers.load(Ordering::Relaxed) {
            let mut watchers = bridge.abort_watchers.lock();
            watchers.retain(|&id| id != req_id);
            if watchers.is_empty() {
                bridge.has_abort_watchers.store(false, Ordering::Release);
            }
        }
        if let Some(stx) = bridge.active_streams.lock().remove(&req_id) {
            let _ = stx.send(None);
        }
    }

    #[napi]
    pub fn set_abort_callback(&mut self, env: Env, abort_callback: JsFunction) -> Result<()> {
        let bridge = self
            .bridge
            .as_ref()
            .ok_or_else(|| Error::from_reason("Server not started"))?;
        let raw_env = env.raw();
        let mut resource_name = ptr::null_mut();
        let name_bytes = b"rpp_abort_dispatch";
        unsafe {
            sys::napi_create_string_utf8(
                raw_env,
                name_bytes.as_ptr() as *const std::ffi::c_char,
                name_bytes.len(),
                &mut resource_name,
            );
        }
        let mut raw_tsfn: sys::napi_threadsafe_function = ptr::null_mut();
        let status = unsafe {
            sys::napi_create_threadsafe_function(
                raw_env,
                abort_callback.raw(),
                ptr::null_mut(),
                resource_name,
                0,
                1,
                ptr::null_mut(),
                None,
                ptr::null_mut(),
                Some(call_js_abort),
                &mut raw_tsfn,
            )
        };
        if status != sys::Status::napi_ok {
            return Err(Error::from_reason("Failed to create abort callback TSFN"));
        }
        let prev = bridge
            .abort_tsfn
            .swap(raw_tsfn as *mut c_void, Ordering::AcqRel)
            as sys::napi_threadsafe_function;
        if !prev.is_null() {
            unsafe {
                sys::napi_release_threadsafe_function(
                    prev,
                    sys::ThreadsafeFunctionReleaseMode::abort,
                );
            }
        }
        Ok(())
    }

    #[napi]
    pub fn watch_abort(&self, req_id: u32) -> bool {
        let Some(ref bridge) = self.bridge else {
            return false;
        };
        let mut already_closed = false;
        let is_active = {
            let pending = bridge.async_pending.lock();
            if let Some(sink) = pending.get(&req_id) {
                already_closed = sink.is_closed();
                true
            } else {
                let streams = bridge.active_streams.lock();
                if let Some(stx) = streams.get(&req_id) {
                    already_closed = stx.is_closed();
                    true
                } else {
                    false
                }
            }
        };
        if !is_active {
            return false;
        }
        if already_closed {
            let raw_abort = bridge.abort_tsfn.load(Ordering::Acquire)
                as sys::napi_threadsafe_function;
            if !raw_abort.is_null() {
                unsafe {
                    sys::napi_call_threadsafe_function(
                        raw_abort,
                        req_id as usize as *mut c_void,
                        sys::ThreadsafeFunctionCallMode::nonblocking,
                    );
                }
            }
            return true;
        }
        {
            let mut watchers = bridge.abort_watchers.lock();
            if !watchers.contains(&req_id) {
                watchers.push(req_id);
            }
            bridge.has_abort_watchers.store(true, Ordering::Release);
        }
        bridge.abort_notify.notify_one();
        true
    }

    /// Begins graceful draining: stops accepting new TCP/UDP connections, sends H2/H3 GOAWAY,
    /// and notifies WebSockets with Close(1001), while keeping in-flight HTTP requests alive.
    #[napi]
    pub fn begin_shutdown(&mut self) {
        if let Some(ref tx) = self.shutdown_tx {
            let _ = tx.send(true);
        }
    }

    /// Number of currently in-flight JS requests, active HTTP streams, and Tokio I/O response flushes.
    #[napi]
    pub fn in_flight_count(&self) -> u32 {
        let Some(ref bridge) = self.bridge else {
            return 0;
        };
        let queued = bridge.queue.lock().items.len();
        let pending = bridge.async_pending.lock().len();
        let streams = bridge.active_streams.lock().len();
        let io = bridge.active_io.load(Ordering::Acquire) as usize;
        (queued + pending + streams + io) as u32
    }

    #[napi]
    pub fn ws_send(
        &self,
        ws_id: u32,
        payload: Either<String, Buffer>,
        is_binary: bool,
    ) -> bool {
        let Some(ref hub) = self.ws_hub else {
            return false;
        };
        let msg = if is_binary {
            match payload {
                Either::A(s) => WsOutMsg::Binary(s.into_bytes()),
                Either::B(b) => WsOutMsg::Binary(b.as_ref().to_vec()),
            }
        } else {
            match payload {
                Either::A(s) => WsOutMsg::Text(s),
                Either::B(b) => WsOutMsg::Text(String::from_utf8_lossy(b.as_ref()).into_owned()),
            }
        };
        hub.send(ws_id, msg)
    }

    #[napi]
    pub fn ws_close(&self, ws_id: u32, code: Option<u32>, reason: Option<String>) {
        if let Some(ref hub) = self.ws_hub {
            hub.send(
                ws_id,
                WsOutMsg::Close(code.unwrap_or(1000) as u16, reason.unwrap_or_default()),
            );
        }
    }

    #[napi]
    pub fn ws_subscribe(&self, ws_id: u32, topic: String) {
        if let Some(ref hub) = self.ws_hub {
            hub.subscribe(ws_id, topic);
        }
    }

    #[napi]
    pub fn ws_unsubscribe(&self, ws_id: u32, topic: String) {
        if let Some(ref hub) = self.ws_hub {
            hub.unsubscribe(ws_id, &topic);
        }
    }

    #[napi]
    pub fn ws_publish(
        &self,
        topic: String,
        payload: Either<String, Buffer>,
        is_binary: bool,
        exclude_ws_id: Option<u32>,
    ) -> u32 {
        let Some(ref hub) = self.ws_hub else {
            return 0;
        };
        if is_binary {
            match payload {
                Either::A(s) => hub.publish_binary(&topic, s.as_bytes(), exclude_ws_id),
                Either::B(b) => hub.publish_binary(&topic, b.as_ref(), exclude_ws_id),
            }
        } else {
            match payload {
                Either::A(s) => hub.publish_text(&topic, &s, exclude_ws_id),
                Either::B(b) => {
                    let s = String::from_utf8_lossy(b.as_ref());
                    hub.publish_text(&topic, &s, exclude_ws_id)
                }
            }
        }
    }

    #[napi]
    pub fn take_overflow_body(&self, req_id: u32) -> Option<Buffer> {
        let bridge = self.bridge.as_ref()?;
        let data = bridge.overflow_bodies.lock().remove(&req_id)?;
        Some(Buffer::from(data))
    }

    #[napi]
    pub fn read_body_chunk(&self, env: Env, req_id: u32) -> Result<napi::JsObject> {
        let Some(ref bridge) = self.bridge else {
            return env.execute_tokio_future(async { Ok(None) }, |_, v: Option<Vec<u8>>| {
                Ok(v.map(Buffer::from))
            });
        };
        let rx_opt = bridge.body_streams.lock().get(&req_id).cloned();
        let bridge_clone = Arc::clone(bridge);
        env.execute_tokio_future(
            async move {
                let Some(rx_mutex) = rx_opt else {
                    return Ok(None);
                };
                let next = rx_mutex.lock().await.recv().await;
                match next {
                    Some(Ok(bytes)) => Ok(Some(bytes)),
                    Some(Err(msg)) => {
                        bridge_clone.body_streams.lock().remove(&req_id);
                        Err(Error::from_reason(msg))
                    }
                    None => {
                        bridge_clone.body_streams.lock().remove(&req_id);
                        Ok(None)
                    }
                }
            },
            |_, maybe_bytes: Option<Vec<u8>>| Ok(maybe_bytes.map(Buffer::from)),
        )
    }

    #[napi]
    pub fn cancel_body_stream(&self, req_id: u32) {
        if let Some(ref bridge) = self.bridge {
            bridge.body_streams.lock().remove(&req_id);
        }
    }

    #[napi]
    pub fn close(&mut self, env: Env) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(hub) = self.ws_hub.take() {
            hub.shutdown();
        }
        if let Some(bridge) = self.bridge.take() {
            bridge.closed.store(true, Ordering::Release);
            bridge.body_streams.lock().clear();
            bridge.rewake.notify_one();
            bridge.abort_notify.notify_one();
            {
                let mut q = bridge.queue.lock();
                q.closed = true;
                q.items.clear();
            }
            bridge.async_pending.lock().clear();
            bridge.active_streams.lock().clear();
            bridge.overflow_bodies.lock().clear();
            bridge.abort_watchers.lock().clear();
            bridge.has_abort_watchers.store(false, Ordering::Release);

            let raw_tsfn = bridge.tsfn.swap(ptr::null_mut(), Ordering::AcqRel)
                as sys::napi_threadsafe_function;
            if !raw_tsfn.is_null() {
                unsafe {
                    sys::napi_release_threadsafe_function(
                        raw_tsfn,
                        sys::ThreadsafeFunctionReleaseMode::abort,
                    );
                }
            }

            let raw_abort = bridge.abort_tsfn.swap(ptr::null_mut(), Ordering::AcqRel)
                as sys::napi_threadsafe_function;
            if !raw_abort.is_null() {
                unsafe {
                    sys::napi_release_threadsafe_function(
                        raw_abort,
                        sys::ThreadsafeFunctionReleaseMode::abort,
                    );
                }
            }

            let refs: Vec<sys::napi_ref> = std::mem::take(&mut *bridge.buffer_refs.lock());
            if !refs.is_empty() {
                let raw_env = env.raw();
                for r in refs {
                    unsafe {
                        sys::napi_delete_reference(raw_env, r);
                    }
                }
            }
        }
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_timeout(std::time::Duration::from_millis(500));
        }
    }
}

#[napi(object)]
pub struct H3ResponseObj {
    pub status: u32,
    pub headers: Vec<Vec<String>>,
    pub body: Buffer,
}

/// Performs a real HTTP/3 (QUIC over UDP) request using `quinn` + `h3`.
/// Pass `ca_pem` to trust a custom/self-signed root CA certificate (e.g. `server.certPem`).
#[napi]
pub async fn h3_request(
    url: String,
    method: Option<String>,
    headers_json: Option<String>,
    body: Option<Buffer>,
    ca_pem: Option<String>,
    timeout_ms: Option<u32>,
) -> Result<H3ResponseObj> {
    ensure_crypto_provider();

    let uri: ::http::Uri = url
        .parse()
        .map_err(|e| Error::from_reason(format!("Invalid HTTP/3 URL `{url}`: {e}")))?;
    let host = uri
        .host()
        .ok_or_else(|| Error::from_reason("HTTP/3 URL missing host"))?
        .to_string();
    let port = uri.port_u16().unwrap_or(443);

    let mut roots = rustls::RootCertStore::empty();
    if let Some(pem) = ca_pem {
        let mut reader = std::io::BufReader::new(pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::from_reason(format!("Invalid CA PEM: {e}")))?;
        for c in certs {
            roots
                .add(c)
                .map_err(|e| Error::from_reason(format!("Failed to add CA cert: {e}")))?;
        }
    }

    let mut tls_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_client_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| Error::from_reason(format!("Failed to build QUIC client config: {e}")))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_cfg));

    let addr_str = format!("{host}:{port}");
    let remote_addr: std::net::SocketAddr = tokio::net::lookup_host(&addr_str)
        .await
        .map_err(|e| Error::from_reason(format!("Failed to resolve {addr_str}: {e}")))?
        .next()
        .ok_or_else(|| Error::from_reason(format!("No addresses resolved for {addr_str}")))?;

    let bind_addr: std::net::SocketAddr = if remote_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };

    let mut endpoint = quinn::Endpoint::client(bind_addr)
        .map_err(|e| Error::from_reason(format!("Failed to create QUIC client endpoint: {e}")))?;
    endpoint.set_default_client_config(client_cfg);

    let conn = endpoint
        .connect(remote_addr, &host)
        .map_err(|e| Error::from_reason(format!("QUIC connect error: {e}")))?
        .await
        .map_err(|e| Error::from_reason(format!("QUIC handshake failed: {e}")))?;

    let (mut driver, mut send_req) = h3::client::new(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| Error::from_reason(format!("HTTP/3 client init failed: {e}")))?;

    let driver_handle = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let method_parsed: ::http::Method = method
        .as_deref()
        .unwrap_or("GET")
        .parse()
        .map_err(|e| Error::from_reason(format!("Invalid HTTP method: {e}")))?;

    let mut req_builder = ::http::Request::builder().method(method_parsed).uri(uri);
    if let Some(raw_hdrs) = headers_json {
        let pairs: Vec<(String, String)> = serde_json::from_str(&raw_hdrs)
            .map_err(|e| Error::from_reason(format!("Invalid headers JSON: {e}")))?;
        for (k, v) in pairs {
            req_builder = req_builder.header(k.as_str(), v.as_str());
        }
    }
    let req = req_builder
        .body(())
        .map_err(|e| Error::from_reason(format!("Failed to build HTTP/3 request: {e}")))?;

    let mut stream = send_req
        .send_request(req)
        .await
        .map_err(|e| Error::from_reason(format!("HTTP/3 send_request failed: {e}")))?;

    if let Some(b) = body {
        let slice = b.as_ref();
        if !slice.is_empty() {
            stream
                .send_data(bytes::Bytes::copy_from_slice(slice))
                .await
                .map_err(|e| Error::from_reason(format!("HTTP/3 send_data failed: {e}")))?;
        }
    }
    stream
        .finish()
        .await
        .map_err(|e| Error::from_reason(format!("HTTP/3 finish failed: {e}")))?;

    let recv_future = async {
        let resp = stream
            .recv_response()
            .await
            .map_err(|e| Error::from_reason(format!("HTTP/3 recv_response failed: {e}")))?;

        let status = resp.status().as_u16() as u32;
        let headers: Vec<Vec<String>> = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                vec![
                    k.as_str().to_string(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                ]
            })
            .collect();

        let mut resp_body = Vec::new();
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|e| Error::from_reason(format!("HTTP/3 recv_data failed: {e}")))?
        {
            while chunk.has_remaining() {
                let s = chunk.chunk();
                resp_body.extend_from_slice(s);
                let n = s.len();
                chunk.advance(n);
            }
        }
        Ok::<H3ResponseObj, Error>(H3ResponseObj {
            status,
            headers,
            body: Buffer::from(resp_body),
        })
    };

    let result = if let Some(ms) = timeout_ms {
        match tokio::time::timeout(std::time::Duration::from_millis(ms as u64), recv_future).await {
            Ok(res) => res,
            Err(_) => {
                stream.stop_sending(0x10cu64.into()); // H3_REQUEST_CANCELLED
                drop(stream);
                drop(send_req);
                endpoint.close(0u32.into(), b"timeout");
                let _ = driver_handle.await;
                return Err(Error::from_reason(format!("HTTP/3 request timed out after {ms}ms")));
            }
        }
    } else {
        recv_future.await
    };

    drop(send_req);
    endpoint.close(0u32.into(), b"done");
    let _ = driver_handle.await;

    result
}
