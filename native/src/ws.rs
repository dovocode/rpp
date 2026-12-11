//! Native Rust RFC 6455 WebSocket engine (`tokio-tungstenite`) with built-in Rust pub/sub topics.

use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use napi::sys;
use parking_lot::Mutex;
use serde::Deserialize;
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::{
    frame::coding::CloseCode, CloseFrame, Message, Role, WebSocketConfig,
};
use tokio_tungstenite::WebSocketStream;

const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const WS_EVENT_OPEN: u32 = 0;
pub const WS_EVENT_TEXT: u32 = 1;
pub const WS_EVENT_BINARY: u32 = 2;
pub const WS_EVENT_CLOSE: u32 = 3;

const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_MAX_BACKPRESSURE_MSGS: usize = 256;

#[derive(Clone, Debug)]
pub struct WsRouteConfig {
    pub max_payload_bytes: usize,
    pub max_backpressure_msgs: usize,
    pub protocols: Vec<String>,
    pub require_jwt: bool,
}

impl Default for WsRouteConfig {
    fn default() -> Self {
        Self {
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_backpressure_msgs: DEFAULT_MAX_BACKPRESSURE_MSGS,
            protocols: Vec::new(),
            require_jwt: false,
        }
    }
}

#[derive(Deserialize)]
struct WsRouteConfigJson {
    pub max_payload_bytes: Option<usize>,
    pub max_backpressure_msgs: Option<usize>,
    pub protocols: Option<Vec<String>>,
    pub require_jwt: Option<bool>,
}

impl WsRouteConfig {
    pub fn from_json(raw: &str) -> Result<Self, String> {
        let parsed: WsRouteConfigJson =
            serde_json::from_str(raw).map_err(|e| format!("Invalid WebSocket route config: {e}"))?;
        Ok(Self {
            max_payload_bytes: parsed
                .max_payload_bytes
                .unwrap_or(DEFAULT_MAX_PAYLOAD_BYTES)
                .max(1024),
            max_backpressure_msgs: parsed
                .max_backpressure_msgs
                .unwrap_or(DEFAULT_MAX_BACKPRESSURE_MSGS)
                .max(1),
            protocols: parsed.protocols.unwrap_or_default(),
            require_jwt: parsed.require_jwt.unwrap_or(false),
        })
    }

    pub fn select_subprotocol<'a>(&self, client_header: Option<&'a [u8]>) -> Option<String> {
        let raw = client_header.and_then(|b| std::str::from_utf8(b).ok())?;
        let offered: Vec<&str> = raw
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
            .collect();
        if offered.is_empty() {
            return None;
        }
        if self.protocols.is_empty() {
            return Some(offered[0].to_string());
        }
        for p in offered {
            if self.protocols.iter().any(|allowed| allowed == p) {
                return Some(p.to_string());
            }
        }
        None
    }
}

pub enum WsOutMsg {
    Text(String),
    Binary(Vec<u8>),
    Close(u16, String),
}

pub enum WsInboundEvent {
    Open {
        ws_id: u32,
        route_id: u32,
        meta_json: String,
    },
    Text {
        ws_id: u32,
        route_id: u32,
        text: String,
    },
    Binary {
        ws_id: u32,
        route_id: u32,
        data: Vec<u8>,
    },
    Close {
        ws_id: u32,
        route_id: u32,
        code: u16,
        reason: String,
    },
}

struct WsQueue {
    events: Vec<WsInboundEvent>,
    scheduled: bool,
    closed: bool,
}

pub struct WsHub {
    conns: Mutex<HashMap<u32, mpsc::Sender<WsOutMsg>>>,
    configs: Mutex<HashMap<u32, WsRouteConfig>>,
    topics: Mutex<HashMap<String, HashSet<u32>>>,
    conn_topics: Mutex<HashMap<u32, Vec<String>>>,
    queue: Mutex<WsQueue>,
    tsfn: AtomicPtr<c_void>,
    next_id: AtomicU32,
    closed: AtomicBool,
}

unsafe impl Send for WsHub {}
unsafe impl Sync for WsHub {}

impl WsHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            conns: Mutex::new(HashMap::new()),
            configs: Mutex::new(HashMap::new()),
            topics: Mutex::new(HashMap::new()),
            conn_topics: Mutex::new(HashMap::new()),
            queue: Mutex::new(WsQueue {
                events: Vec::with_capacity(64),
                scheduled: false,
                closed: false,
            }),
            tsfn: AtomicPtr::new(ptr::null_mut()),
            next_id: AtomicU32::new(1),
            closed: AtomicBool::new(false),
        })
    }

    pub fn set_route_config(&self, route_id: u32, cfg: WsRouteConfig) {
        self.configs.lock().insert(route_id, cfg);
    }

    pub fn get_route_config(&self, route_id: u32) -> WsRouteConfig {
        self.configs
            .lock()
            .get(&route_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn set_tsfn(&self, raw: sys::napi_threadsafe_function) {
        self.tsfn.store(raw as *mut c_void, Ordering::Release);
    }

    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        {
            let mut q = self.queue.lock();
            q.closed = true;
            q.events.clear();
        }
        self.conns.lock().clear();
        self.topics.lock().clear();
        self.conn_topics.lock().clear();

        let raw_tsfn = self.tsfn.swap(ptr::null_mut(), Ordering::AcqRel)
            as sys::napi_threadsafe_function;
        if !raw_tsfn.is_null() {
            unsafe {
                sys::napi_release_threadsafe_function(
                    raw_tsfn,
                    sys::ThreadsafeFunctionReleaseMode::abort,
                );
            }
        }
    }

    pub fn register_conn(&self, max_backpressure_msgs: usize) -> (u32, mpsc::Receiver<WsOutMsg>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(max_backpressure_msgs.max(1));
        self.conns.lock().insert(id, tx);
        (id, rx)
    }

    pub fn unregister_conn(&self, ws_id: u32) {
        self.conns.lock().remove(&ws_id);
        if let Some(sub_list) = self.conn_topics.lock().remove(&ws_id) {
            let mut topics = self.topics.lock();
            for topic in sub_list {
                if let Some(set) = topics.get_mut(&topic) {
                    set.remove(&ws_id);
                    if set.is_empty() {
                        topics.remove(&topic);
                    }
                }
            }
        }
    }

    pub fn send(&self, ws_id: u32, msg: WsOutMsg) -> bool {
        let guard = self.conns.lock();
        if let Some(tx) = guard.get(&ws_id) {
            tx.try_send(msg).is_ok()
        } else {
            false
        }
    }

    pub fn subscribe(&self, ws_id: u32, topic: String) {
        let mut topics = self.topics.lock();
        let entry = topics.entry(topic.clone()).or_default();
        if entry.insert(ws_id) {
            self.conn_topics.lock().entry(ws_id).or_default().push(topic);
        }
    }

    pub fn unsubscribe(&self, ws_id: u32, topic: &str) {
        let mut topics = self.topics.lock();
        if let Some(set) = topics.get_mut(topic) {
            if set.remove(&ws_id) {
                if set.is_empty() {
                    topics.remove(topic);
                }
                if let Some(list) = self.conn_topics.lock().get_mut(&ws_id) {
                    list.retain(|t| t != topic);
                }
            }
        }
    }

    pub fn publish_text(&self, topic: &str, text: &str, exclude_ws_id: Option<u32>) -> u32 {
        let targets: Vec<u32> = {
            let topics = self.topics.lock();
            match topics.get(topic) {
                Some(set) => set
                    .iter()
                    .copied()
                    .filter(|&id| Some(id) != exclude_ws_id)
                    .collect(),
                None => return 0,
            }
        };
        if targets.is_empty() {
            return 0;
        }
        let conns = self.conns.lock();
        let mut sent = 0u32;
        for id in targets {
            if let Some(tx) = conns.get(&id) {
                if tx.try_send(WsOutMsg::Text(text.to_string())).is_ok() {
                    sent += 1;
                }
            }
        }
        sent
    }

    pub fn publish_binary(&self, topic: &str, data: &[u8], exclude_ws_id: Option<u32>) -> u32 {
        let targets: Vec<u32> = {
            let topics = self.topics.lock();
            match topics.get(topic) {
                Some(set) => set
                    .iter()
                    .copied()
                    .filter(|&id| Some(id) != exclude_ws_id)
                    .collect(),
                None => return 0,
            }
        };
        if targets.is_empty() {
            return 0;
        }
        let conns = self.conns.lock();
        let mut sent = 0u32;
        for id in targets {
            if let Some(tx) = conns.get(&id) {
                if tx.try_send(WsOutMsg::Binary(data.to_vec())).is_ok() {
                    sent += 1;
                }
            }
        }
        sent
    }

    pub fn emit(&self, ev: WsInboundEvent) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let should_wake = {
            let mut q = self.queue.lock();
            if q.closed {
                return;
            }
            q.events.push(ev);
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
}

/// Runs on the JS main thread to deliver batched WebSocket events cleanly.
pub unsafe extern "C" fn call_js_ws_events(
    raw_env: sys::napi_env,
    js_cb: sys::napi_value,
    context: *mut c_void,
    _data: *mut c_void,
) {
    if raw_env.is_null() || js_cb.is_null() || context.is_null() {
        return;
    }
    let hub = &*(context as *const WsHub);
    if hub.closed.load(Ordering::Acquire) {
        return;
    }

    let mut batch = Vec::new();
    loop {
        batch.clear();
        {
            let mut q = hub.queue.lock();
            if q.events.is_empty() || q.closed {
                q.scheduled = false;
                break;
            }
            std::mem::swap(&mut q.events, &mut batch);
        }

        for ev in batch.drain(..) {
            let mut scope: sys::napi_handle_scope = ptr::null_mut();
            sys::napi_open_handle_scope(raw_env, &mut scope);

            let mut js_undef = ptr::null_mut();
            sys::napi_get_undefined(raw_env, &mut js_undef);

            let mut js_ev_type = ptr::null_mut();
            let mut js_ws_id = ptr::null_mut();
            let mut js_route_id = ptr::null_mut();
            let mut js_payload = js_undef;
            let mut js_meta = js_undef;

            match ev {
                WsInboundEvent::Open {
                    ws_id,
                    route_id,
                    meta_json,
                } => {
                    sys::napi_create_uint32(raw_env, WS_EVENT_OPEN, &mut js_ev_type);
                    sys::napi_create_uint32(raw_env, ws_id, &mut js_ws_id);
                    sys::napi_create_uint32(raw_env, route_id, &mut js_route_id);
                    sys::napi_create_string_utf8(
                        raw_env,
                        meta_json.as_ptr() as *const std::ffi::c_char,
                        meta_json.len(),
                        &mut js_meta,
                    );
                }
                WsInboundEvent::Text {
                    ws_id,
                    route_id,
                    text,
                } => {
                    sys::napi_create_uint32(raw_env, WS_EVENT_TEXT, &mut js_ev_type);
                    sys::napi_create_uint32(raw_env, ws_id, &mut js_ws_id);
                    sys::napi_create_uint32(raw_env, route_id, &mut js_route_id);
                    sys::napi_create_string_utf8(
                        raw_env,
                        text.as_ptr() as *const std::ffi::c_char,
                        text.len(),
                        &mut js_payload,
                    );
                }
                WsInboundEvent::Binary {
                    ws_id,
                    route_id,
                    data,
                } => {
                    sys::napi_create_uint32(raw_env, WS_EVENT_BINARY, &mut js_ev_type);
                    sys::napi_create_uint32(raw_env, ws_id, &mut js_ws_id);
                    sys::napi_create_uint32(raw_env, route_id, &mut js_route_id);
                    let mut buf_data: *mut c_void = ptr::null_mut();
                    sys::napi_create_buffer_copy(
                        raw_env,
                        data.len(),
                        data.as_ptr() as *const c_void,
                        &mut buf_data,
                        &mut js_payload,
                    );
                }
                WsInboundEvent::Close {
                    ws_id,
                    route_id,
                    code,
                    reason,
                } => {
                    sys::napi_create_uint32(raw_env, WS_EVENT_CLOSE, &mut js_ev_type);
                    sys::napi_create_uint32(raw_env, ws_id, &mut js_ws_id);
                    sys::napi_create_uint32(raw_env, route_id, &mut js_route_id);
                    sys::napi_create_uint32(raw_env, code as u32, &mut js_payload);
                    sys::napi_create_string_utf8(
                        raw_env,
                        reason.as_ptr() as *const std::ffi::c_char,
                        reason.len(),
                        &mut js_meta,
                    );
                }
            }

            let args = [js_ev_type, js_ws_id, js_route_id, js_payload, js_meta];
            let mut js_res = ptr::null_mut();
            let status = sys::napi_call_function(
                raw_env,
                js_undef,
                js_cb,
                args.len(),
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
    }
}

pub unsafe extern "C" fn ws_tsfn_finalize(
    _raw_env: sys::napi_env,
    finalize_data: *mut c_void,
    _finalize_hint: *mut c_void,
) {
    if !finalize_data.is_null() {
        let _ = Arc::from_raw(finalize_data as *const WsHub);
    }
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` response header value.
pub fn compute_ws_accept(sec_key: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_key);
    hasher.update(WS_GUID);
    let digest = hasher.finalize();
    B64_STD.encode(digest)
}

/// Completes HTTP/1.1 101 WebSocket handshake and drives full-duplex RFC 6455 framing.
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_and_serve_websocket<S>(
    mut stream: S,
    sec_key: &[u8],
    subprotocol: Option<&str>,
    route_id: u32,
    meta_json: String,
    route_cfg: WsRouteConfig,
    hub: Arc<WsHub>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let accept = compute_ws_accept(sec_key);
    let mut handshake = Vec::with_capacity(256);
    handshake.extend_from_slice(
        b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-accept: ",
    );
    handshake.extend_from_slice(accept.as_bytes());
    handshake.extend_from_slice(b"\r\n");
    if let Some(proto) = subprotocol {
        if !proto.is_empty() && !proto.contains('\r') && !proto.contains('\n') {
            handshake.extend_from_slice(b"sec-websocket-protocol: ");
            handshake.extend_from_slice(proto.as_bytes());
            handshake.extend_from_slice(b"\r\n");
        }
    }
    handshake.extend_from_slice(b"\r\n");

    if stream.write_all(&handshake).await.is_err() || stream.flush().await.is_err() {
        return;
    }

    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(route_cfg.max_payload_bytes);
    ws_config.max_frame_size = Some(route_cfg.max_payload_bytes);
    let ws_stream = WebSocketStream::from_raw_socket(stream, Role::Server, Some(ws_config)).await;
    let (mut ws_write, mut ws_read) = ws_stream.split();

    let (ws_id, mut out_rx) = hub.register_conn(route_cfg.max_backpressure_msgs);
    hub.emit(WsInboundEvent::Open {
        ws_id,
        route_id,
        meta_json,
    });

    let mut close_code: u16 = 1000;
    let mut close_reason = String::new();

    loop {
        tokio::select! {
            inbound = ws_read.next() => {
                match inbound {
                    Some(Ok(Message::Text(txt))) => {
                        hub.emit(WsInboundEvent::Text {
                            ws_id,
                            route_id,
                            text: txt.to_string(),
                        });
                    }
                    Some(Ok(Message::Binary(bin))) => {
                        hub.emit(WsInboundEvent::Binary {
                            ws_id,
                            route_id,
                            data: bin.to_vec(),
                        });
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        if ws_write.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(frame))) => {
                        if let Some(cf) = frame {
                            close_code = cf.code.into();
                            close_reason = cf.reason.to_string();
                        }
                        let _ = ws_write.send(Message::Close(None)).await;
                        break;
                    }
                    Some(Ok(Message::Frame(_))) => {}
                    Some(Err(_)) | None => {
                        close_code = 1006;
                        break;
                    }
                }
            }

            outbound = out_rx.recv() => {
                match outbound {
                    Some(WsOutMsg::Text(txt)) => {
                        if ws_write.send(Message::Text(txt.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(WsOutMsg::Binary(bin)) => {
                        if ws_write.send(Message::Binary(bin.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(WsOutMsg::Close(code, reason)) => {
                        close_code = code;
                        close_reason = reason.clone();
                        let cf = CloseFrame {
                            code: CloseCode::from(code),
                            reason: reason.into(),
                        };
                        let _ = ws_write.send(Message::Close(Some(cf))).await;
                        break;
                    }
                    None => break,
                }
            }

            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    let cf = CloseFrame {
                        code: CloseCode::Away,
                        reason: "Server shutting down".into(),
                    };
                    let _ = ws_write.send(Message::Close(Some(cf))).await;
                    close_code = 1001;
                    close_reason = "Server shutting down".to_string();
                    break;
                }
            }
        }
    }

    hub.unregister_conn(ws_id);
    hub.emit(WsInboundEvent::Close {
        ws_id,
        route_id,
        code: close_code,
        reason: close_reason,
    });
}
