mod http;
mod jwt;
mod middleware;
mod router;
mod validator;

use crate::http::{
    bind_listener, run_accept_loop, DateCache, HttpResponse, PendingRequest, RequestDispatcher,
    ServerConfig, CT_JSON,
};
use crate::jwt::{sign_cookie_value, verify_cookie_value, JwtAlg, JwtEngine};
use crate::middleware::{
    CompressionMiddleware, CorsMiddleware, JwtAuthMiddleware, NativeMiddlewareStack,
    RateLimiterMiddleware, RequestIdMiddleware, SecurityHeadersMiddleware,
};
use crate::router::AppRouter;
use napi::bindgen_prelude::*;
use napi::{sys, Env, JsBuffer, JsFunction, NapiRaw};
use napi_derive::napi;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use tokio::sync::{oneshot, watch, Notify};

const MAX_BATCH: usize = 512;
const REQ_META_STRIDE: usize = 16;
const RES_META_STRIDE: usize = 6;

const REQ_FLAG_BODY_VALIDATED: u32 = 1 << 0;
const REQ_FLAG_BODY_OVERFLOW: u32 = 1 << 1;

struct SharedBuffers {
    req_meta_ptr: *mut u32,
    res_meta_ptr: *mut u32,
    req_bytes_ptr: *mut u8,
    req_bytes_len: usize,
    res_bytes_ptr: *mut u8,
    res_bytes_len: usize,
    // Keep JS buffers pinned so V8 GC never frees them while server is running
    refs: Vec<sys::napi_ref>,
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
    tsfn: Mutex<Option<TsfnHandle>>,
    buffers: Mutex<Option<SharedBuffers>>,
    async_pending: Mutex<HashMap<u32, oneshot::Sender<HttpResponse>>>,
    overflow_bodies: Mutex<HashMap<u32, Vec<u8>>>,
    rewake: Notify,
    next_req_id: AtomicU32,
    closed: AtomicBool,
}

struct TsfnHandle(sys::napi_threadsafe_function);
unsafe impl Send for TsfnHandle {}
unsafe impl Sync for TsfnHandle {}

impl RequestDispatcher for BridgeState {
    fn enqueue(&self, req: PendingRequest) {
        if self.closed.load(Ordering::Relaxed) {
            let _ = req.resp_tx.send(HttpResponse::simple(
                503,
                CT_JSON,
                b"{\"error\":\"Server shutting down\"}".to_vec(),
            ));
            return;
        }
        let should_wake = {
            let mut q = self.queue.lock();
            if q.closed {
                let _ = req.resp_tx.send(HttpResponse::simple(
                    503,
                    CT_JSON,
                    b"{\"error\":\"Server shutting down\"}".to_vec(),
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
            let tsfn_guard = self.tsfn.lock();
            if let Some(ref handle) = *tsfn_guard {
                unsafe {
                    sys::napi_call_threadsafe_function(
                        handle.0,
                        ptr::null_mut(),
                        sys::ThreadsafeFunctionCallMode::nonblocking,
                    );
                }
            }
        }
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

    // Grab raw pointers from SharedBuffers (safe: exclusively accessed on Node.js main thread)
    let (req_meta_ptr, res_meta_ptr, req_bytes_ptr, req_bytes_len, res_bytes_ptr, res_bytes_len) = {
        let guard = state.buffers.lock();
        match guard.as_ref() {
            Some(b) => (
                b.req_meta_ptr,
                b.res_meta_ptr,
                b.req_bytes_ptr,
                b.req_bytes_len,
                b.res_bytes_ptr,
                b.res_bytes_len,
            ),
            None => return,
        }
    };

    let mut local_batch: Vec<PendingRequest> = Vec::with_capacity(64);
    let mut should_reschedule = false;

    for _round in 0..4 {
        local_batch.clear();
        {
            let mut q = state.queue.lock();
            if q.items.is_empty() || q.closed {
                q.scheduled = false;
                break;
            }
            let take_n = q.items.len().min(MAX_BATCH);
            local_batch.extend(q.items.drain(..take_n));
        }

        let batch_len = local_batch.len();
        let req_meta = std::slice::from_raw_parts_mut(req_meta_ptr, MAX_BATCH * REQ_META_STRIDE);
        let res_meta = std::slice::from_raw_parts_mut(res_meta_ptr, MAX_BATCH * RES_META_STRIDE);
        let req_bytes = std::slice::from_raw_parts_mut(req_bytes_ptr, req_bytes_len);
        let res_bytes = std::slice::from_raw_parts(res_bytes_ptr, res_bytes_len);

        let mut req_ids = [0u32; MAX_BATCH];
        let mut byte_cursor = 0usize;

        for (i, req) in local_batch.iter_mut().enumerate() {
            let req_id = state.next_req_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            // Avoid 0 as req_id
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
                if byte_cursor + p.len() <= req_bytes_len {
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

            // Pack params
            let param_count = req.params.len() as u32;
            let (params_off, params_len) = if param_count == 1 {
                let p = req.params[0].as_bytes();
                if byte_cursor + p.len() <= req_bytes_len {
                    let off = byte_cursor;
                    req_bytes[off..off + p.len()].copy_from_slice(p);
                    byte_cursor += p.len();
                    (off as u32, p.len() as u32)
                } else {
                    (0, 0)
                }
            } else if param_count > 1 {
                let start = byte_cursor;
                let mut ok = true;
                for p in &req.params {
                    let b = p.as_bytes();
                    if byte_cursor + 4 + b.len() > req_bytes_len {
                        ok = false;
                        break;
                    }
                    let len_bytes = (b.len() as u32).to_le_bytes();
                    req_bytes[byte_cursor..byte_cursor + 4].copy_from_slice(&len_bytes);
                    byte_cursor += 4;
                    req_bytes[byte_cursor..byte_cursor + b.len()].copy_from_slice(b);
                    byte_cursor += b.len();
                }
                if ok {
                    (start as u32, (byte_cursor - start) as u32)
                } else {
                    byte_cursor = start;
                    (0, 0)
                }
            } else {
                (0, 0)
            };

            // Pack query
            let (query_off, query_len) = if let Some(ref q) = req.query {
                if byte_cursor + q.len() <= req_bytes_len {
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
                if byte_cursor + h.len() <= req_bytes_len {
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

            // Pack body (with overflow map fallback for huge payloads > remaining scratch space)
            let (body_off, body_len) = if let Some(b) = req.body.take() {
                if byte_cursor + b.len() <= req_bytes_len {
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

            // Pack verified JWT claims JSON (when native JWT auth middleware authenticated the request)
            let (jwt_off, jwt_len) = if let Some(ref j) = req.jwt_payload {
                if byte_cursor + j.len() <= req_bytes_len {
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
            for req in local_batch.drain(..) {
                let _ = req.resp_tx.send(HttpResponse::simple(
                    500,
                    CT_JSON,
                    b"{\"error\":\"Internal Server Error\"}".to_vec(),
                ));
            }
            continue;
        }

        if !scope.is_null() {
            sys::napi_close_handle_scope(raw_env, scope);
        }

        // Deliver all synchronous responses immediately; park async ones in async_pending
        let mut async_map_guard = None;
        for (i, req) in local_batch.drain(..).enumerate() {
            let rbase = i * RES_META_STRIDE;
            let status = res_meta[rbase];
            if status == 0 {
                // Async response or overflow response: will be completed via respond_async(reqId, ...)
                let map = async_map_guard.get_or_insert_with(|| state.async_pending.lock());
                map.insert(req_ids[i], req.resp_tx);
            } else {
                let ct = res_meta[rbase + 1] as u8;
                let body_off = res_meta[rbase + 2] as usize;
                let body_len = res_meta[rbase + 3] as usize;
                let hdr_off = res_meta[rbase + 4] as usize;
                let hdr_len = res_meta[rbase + 5] as usize;

                let body = if body_len > 0 && body_off + body_len <= res_bytes_len {
                    res_bytes[body_off..body_off + body_len].to_vec()
                } else {
                    Vec::new()
                };

                let extra_headers = if hdr_len > 0 && hdr_off + hdr_len <= res_bytes_len {
                    res_bytes[hdr_off..hdr_off + hdr_len].to_vec()
                } else {
                    Vec::new()
                };

                let _ = req.resp_tx.send(HttpResponse {
                    status: status as u16,
                    content_type: ct,
                    body,
                    extra_headers,
                });
            }
        }
    }

    // If more requests remain after 4 rounds, yield back to runtime event loop and
    // trigger TSFN from a background Tokio thread (avoids re-entrant TSFN calls on Deno).
    {
        let mut q = state.queue.lock();
        if q.items.is_empty() || q.closed {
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

#[napi(object)]
pub struct ListenInfo {
    pub host: String,
    pub port: u32,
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

    #[napi]
    pub fn sign_json(&self, payload_json: String) -> String {
        self.engine.sign_json(payload_json.as_bytes())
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
    Ok(engine.sign_json(payload_json.as_bytes()))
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
    middlewares: Option<NativeMiddlewareStack>,
    bridge: Option<Arc<BridgeState>>,
    shutdown_tx: Option<watch::Sender<bool>>,
    runtime: Option<tokio::runtime::Runtime>,
    max_body_bytes: usize,
    keep_alive_timeout_ms: u64,
}

#[napi]
impl NativeServer {
    #[napi(constructor)]
    pub fn new(max_body_bytes: Option<u32>, keep_alive_timeout_ms: Option<u32>) -> Self {
        let cfg = ServerConfig::default();
        Self {
            router: Some(AppRouter::new()),
            middlewares: Some(NativeMiddlewareStack::default()),
            bridge: None,
            shutdown_tx: None,
            runtime: None,
            max_body_bytes: max_body_bytes.map(|v| v as usize).unwrap_or(cfg.max_body_bytes),
            keep_alive_timeout_ms: keep_alive_timeout_ms
                .map(|v| v as u64)
                .unwrap_or(cfg.keep_alive_timeout_ms),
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
    pub fn enable_compression(&mut self, threshold: Option<u32>, level: Option<u32>) -> Result<()> {
        let mws = self
            .middlewares
            .as_mut()
            .ok_or_else(|| Error::from_reason("Server already started"))?;
        mws.compression = Some(CompressionMiddleware::new(
            threshold.unwrap_or(1024) as usize,
            level.unwrap_or(4),
        ));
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
    ) -> Result<ListenInfo> {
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
            refs,
        };

        let bridge = Arc::new(BridgeState {
            queue: Mutex::new(QueueState {
                items: Vec::with_capacity(256),
                scheduled: false,
                closed: false,
            }),
            tsfn: Mutex::new(None),
            buffers: Mutex::new(Some(shared_bufs)),
            async_pending: Mutex::new(HashMap::new()),
            overflow_bodies: Mutex::new(HashMap::new()),
            rewake: Notify::new(),
            next_req_id: AtomicU32::new(1),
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

        *bridge.tsfn.lock() = Some(TsfnHandle(raw_tsfn));

        // Bind TCP listener synchronously so port errors surface immediately and port 0 returns actual port
        let (std_listener, local_addr) =
            bind_listener(&host, port as u16).map_err(Error::from_reason)?;

        let workers = worker_threads
            .map(|w| w as usize)
            .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get().min(4)).unwrap_or(2));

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
        let config = Arc::new(ServerConfig {
            max_body_bytes: self.max_body_bytes,
            keep_alive_timeout_ms: self.keep_alive_timeout_ms,
        });

        let rewake_bridge = Arc::clone(&bridge);
        let mut rewake_shutdown = shutdown_rx.clone();
        runtime.spawn(async move {
            loop {
                tokio::select! {
                    _ = rewake_bridge.rewake.notified() => {
                        if rewake_bridge.closed.load(Ordering::Acquire) {
                            break;
                        }
                        let tsfn_guard = rewake_bridge.tsfn.lock();
                        if let Some(ref handle) = *tsfn_guard {
                            unsafe {
                                sys::napi_call_threadsafe_function(
                                    handle.0,
                                    ptr::null_mut(),
                                    sys::ThreadsafeFunctionCallMode::nonblocking,
                                );
                            }
                        }
                    }
                    _ = rewake_shutdown.changed() => {
                        if *rewake_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        runtime.spawn(async move {
            let tokio_listener = match tokio::net::TcpListener::from_std(std_listener) {
                Ok(l) => l,
                Err(_) => return,
            };
            let date_cache = DateCache::new();
            DateCache::spawn_updater(Arc::clone(&date_cache), shutdown_rx.clone());
            run_accept_loop(
                tokio_listener,
                router_arc,
                middlewares_arc,
                bridge_arc,
                date_cache,
                config,
                shutdown_rx,
            )
            .await;
        });

        self.bridge = Some(bridge);
        self.shutdown_tx = Some(shutdown_tx);
        self.runtime = Some(runtime);

        Ok(ListenInfo {
            host: local_addr.ip().to_string(),
            port: local_addr.port() as u32,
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
        let tx = bridge.async_pending.lock().remove(&req_id);
        let Some(tx) = tx else {
            return;
        };
        let body_bytes = match body {
            Either::A(s) => s.into_bytes(),
            Either::B(b) => b.to_vec(),
        };
        let hdr_bytes = extra_headers.map(|s| s.into_bytes()).unwrap_or_default();
        let _ = tx.send(HttpResponse {
            status: status as u16,
            content_type: content_type as u8,
            body: body_bytes,
            extra_headers: hdr_bytes,
        });
    }

    #[napi]
    pub fn take_overflow_body(&self, req_id: u32) -> Option<Buffer> {
        let bridge = self.bridge.as_ref()?;
        let data = bridge.overflow_bodies.lock().remove(&req_id)?;
        Some(Buffer::from(data))
    }

    #[napi]
    pub fn close(&mut self, env: Env) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(bridge) = self.bridge.take() {
            bridge.closed.store(true, Ordering::Release);
            {
                let mut q = bridge.queue.lock();
                q.closed = true;
                q.items.clear();
            }
            bridge.async_pending.lock().clear();
            bridge.overflow_bodies.lock().clear();

            if let Some(handle) = bridge.tsfn.lock().take() {
                unsafe {
                    sys::napi_release_threadsafe_function(
                        handle.0,
                        sys::ThreadsafeFunctionReleaseMode::abort,
                    );
                }
            }

            if let Some(bufs) = bridge.buffers.lock().take() {
                let raw_env = env.raw();
                for r in bufs.refs {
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
