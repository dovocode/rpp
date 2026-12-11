use crate::http::{
    handle_http1_connection, DateCache, H2SlotLiveSet, HttpResponse, InFlightIoGuard,
    PendingRequest, RequestDispatcher, ResponseSink, ServerConfig, CT_JSON,
};
use crate::middleware::NativeMiddlewareStack;
use crate::protocol::{
    finalize_http_response, prepare_http_request_with_sink,
    prepare_http_request_with_sink_and_stream, PreparedDispatch, ResponseBuildCtx,
};
use crate::router::{method_to_index, AppRouter, FLAG_STREAM_BODY};
use crate::ws::WsHub;
use bytes::Bytes;
use http::header::HeaderValue;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Shared per-connection context — 1 `Arc::clone` instead of 7 `Arc`s + `String::clone` per stream!
struct ConnCtx<D: RequestDispatcher> {
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    alt_svc_hv: Option<HeaderValue>,
}

/// Stream wrapper that replays bytes already read while peeking for the HTTP/2 (`h2c`) preface.
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    offset: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = &self.prefix[self.offset..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.offset += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct PendingH2Slot {
    gen: u32,
    respond: h2::server::SendResponse<Bytes>,
    ctx: ResponseBuildCtx,
}

#[inline]
fn send_h2_response(
    mut respond: h2::server::SendResponse<Bytes>,
    http_resp: http::Response<()>,
    resp_body: Bytes,
) {
    if resp_body.is_empty() {
        let _ = respond.send_response(http_resp, true);
    } else if let Ok(mut send) = respond.send_response(http_resp, false) {
        let _ = send.send_data(resp_body, true);
    }
}

fn send_h2_stream_response(
    mut respond: h2::server::SendResponse<Bytes>,
    http_resp: http::Response<()>,
    mut rx: mpsc::UnboundedReceiver<Option<Vec<u8>>>,
) {
    let Ok(mut send) = respond.send_response(http_resp, false) else {
        return;
    };
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                maybe_item = rx.recv() => {
                    let Some(maybe_chunk) = maybe_item else {
                        break;
                    };
                    let Some(chunk) = maybe_chunk else {
                        break;
                    };
                    if chunk.is_empty() {
                        continue;
                    }
                    if send.send_data(Bytes::from(chunk), false).is_err() {
                        return;
                    }
                }
                _ = std::future::poll_fn(|cx| send.poll_reset(cx)) => {
                    // Client sent RST_STREAM: drop `rx` so active_streams triggers c.signal abort!
                    return;
                }
            }
        }
        let _ = send.send_data(Bytes::new(), true);
    });
}

#[inline]
fn send_h2_413(mut respond: h2::server::SendResponse<Bytes>) {
    let mut resp = http::Response::new(());
    *resp.status_mut() = http::StatusCode::PAYLOAD_TOO_LARGE;
    if let Ok(mut send) = respond.send_response(resp, false) {
        let _ = send.send_data(Bytes::from_static(b"Payload Too Large"), true);
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn enqueue_inline_h2_request<D: RequestDispatcher>(
    parts: http::request::Parts,
    body: Vec<u8>,
    respond: h2::server::SendResponse<Bytes>,
    ctx: &ConnCtx<D>,
    resp_tx: &mpsc::UnboundedSender<(u32, HttpResponse)>,
    live_slots: &Arc<H2SlotLiveSet>,
    next_gen: &mut u32,
    slots: &mut Vec<Option<PendingH2Slot>>,
    free_slots: &mut Vec<u32>,
    in_flight: &mut usize,
    local_pending: &mut Vec<PendingRequest>,
) {
    let mut allocated_slot: Option<(u32, u32)> = None;
    match prepare_http_request_with_sink(
        parts.method.as_str(),
        &parts.uri,
        &parts.headers,
        body,
        &ctx.peer_ip,
        &ctx.router,
        &ctx.middlewares,
        &ctx.date_cache,
        ctx.alt_svc_hv.as_ref(),
        || {
            let slot_idx = if let Some(s) = free_slots.pop() {
                s
            } else {
                let s = slots.len() as u32;
                slots.push(None);
                s
            };
            *next_gen = next_gen.wrapping_add(1);
            if *next_gen == 0 {
                *next_gen = 1;
            }
            let gen = *next_gen;
            live_slots.mark_live(slot_idx, gen);
            allocated_slot = Some((slot_idx, gen));
            ResponseSink::Channel {
                slot: slot_idx,
                gen,
                tx: resp_tx.clone(),
                live: Arc::clone(live_slots),
            }
        },
    ) {
        PreparedDispatch::Immediate((http_resp, resp_body)) => {
            send_h2_response(respond, http_resp, resp_body);
        }
        PreparedDispatch::ImmediateStream((http_resp, stream_rx)) => {
            send_h2_stream_response(respond, http_resp, stream_rx);
        }
        PreparedDispatch::Pending { pending, ctx: rctx } => {
            let (slot_idx, gen) = allocated_slot.expect("slot allocated for pending request");
            slots[slot_idx as usize] = Some(PendingH2Slot {
                gen,
                respond,
                ctx: rctx,
            });
            *in_flight += 1;
            local_pending.push(pending);
        }
    }
}

fn spawn_h2_body_stream_task<D: RequestDispatcher>(
    task_ctx: Arc<ConnCtx<D>>,
    parts: http::request::Parts,
    mut recv_stream: h2::RecvStream,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    tokio::spawn(async move {
        let (body_tx, body_rx) = mpsc::channel::<Result<Vec<u8>, String>>(16);
        let mut rx_slot: Option<tokio::sync::oneshot::Receiver<HttpResponse>> = None;
        match prepare_http_request_with_sink_and_stream(
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            Vec::new(),
            Some(body_rx),
            &task_ctx.peer_ip,
            &task_ctx.router,
            &task_ctx.middlewares,
            &task_ctx.date_cache,
            task_ctx.alt_svc_hv.as_ref(),
            || {
                let (tx, rx) = tokio::sync::oneshot::channel();
                rx_slot = Some(rx);
                ResponseSink::Oneshot(tx)
            },
        ) {
            PreparedDispatch::Immediate((http_resp, resp_body)) => {
                send_h2_response(respond, http_resp, resp_body);
                return;
            }
            PreparedDispatch::ImmediateStream((http_resp, stream_rx)) => {
                send_h2_stream_response(respond, http_resp, stream_rx);
                return;
            }
            PreparedDispatch::Pending { pending, ctx: rctx } => {
                let _io_guard = InFlightIoGuard::new(task_ctx.dispatcher.as_ref());
                task_ctx.dispatcher.enqueue(pending);
                let mut resp_rx = rx_slot.unwrap();
                let body_pump = tokio::spawn(async move {
                    if !recv_stream.is_end_stream() {
                        while let Some(chunk_res) = recv_stream.data().await {
                            match chunk_res {
                                Ok(chunk) => {
                                    let clen = chunk.len();
                                    let _ = recv_stream.flow_control().release_capacity(clen);
                                    if clen > 0 && body_tx.send(Ok(chunk.to_vec())).await.is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let _ = body_tx.send(Err(format!("H2 body error: {e}"))).await;
                                    break;
                                }
                            }
                        }
                    }
                });

                let response = tokio::select! {
                    biased;
                    res = &mut resp_rx => {
                        match res {
                            Ok(r) => r,
                            Err(_) => HttpResponse::simple_slice(
                                500,
                                CT_JSON,
                                b"{\"error\":\"Internal Server Error\"}",
                            ),
                        }
                    }
                    _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => {
                        body_pump.abort();
                        return;
                    }
                };
                body_pump.abort();

                let (http_resp, resp_body, stream_rx) = finalize_http_response(
                    response,
                    &rctx,
                    &task_ctx.middlewares,
                    &task_ctx.date_cache,
                    task_ctx.alt_svc_hv.as_ref(),
                );
                if let Some(rx) = stream_rx {
                    send_h2_stream_response(respond, http_resp, rx);
                } else {
                    send_h2_response(respond, http_resp, resp_body);
                }
            }
        }
    });
}

fn spawn_h2_body_task<D: RequestDispatcher>(
    task_ctx: Arc<ConnCtx<D>>,
    parts: http::request::Parts,
    mut recv_stream: h2::RecvStream,
    first_chunk: Option<Bytes>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    tokio::spawn(async move {
        let mut body_buf = Vec::new();
        let mut too_large = false;
        if let Some(chunk) = first_chunk {
            let clen = chunk.len();
            if clen > task_ctx.config.max_body_bytes {
                too_large = true;
            } else {
                body_buf.extend_from_slice(&chunk);
                let _ = recv_stream.flow_control().release_capacity(clen);
            }
        }
        if !too_large && !recv_stream.is_end_stream() {
            while let Some(chunk_res) = recv_stream.data().await {
                match chunk_res {
                    Ok(chunk) => {
                        let clen = chunk.len();
                        if body_buf.len().saturating_add(clen) > task_ctx.config.max_body_bytes {
                            too_large = true;
                            break;
                        }
                        body_buf.extend_from_slice(&chunk);
                        let _ = recv_stream.flow_control().release_capacity(clen);
                    }
                    Err(_) => return,
                }
            }
        }
        if too_large {
            send_h2_413(respond);
            return;
        }

        let mut rx_slot: Option<tokio::sync::oneshot::Receiver<HttpResponse>> = None;
        match prepare_http_request_with_sink(
            parts.method.as_str(),
            &parts.uri,
            &parts.headers,
            body_buf,
            &task_ctx.peer_ip,
            &task_ctx.router,
            &task_ctx.middlewares,
            &task_ctx.date_cache,
            task_ctx.alt_svc_hv.as_ref(),
            || {
                let (tx, rx) = tokio::sync::oneshot::channel();
                rx_slot = Some(rx);
                ResponseSink::Oneshot(tx)
            },
        ) {
            PreparedDispatch::Immediate((http_resp, resp_body)) => {
                send_h2_response(respond, http_resp, resp_body);
            }
            PreparedDispatch::ImmediateStream((http_resp, stream_rx)) => {
                send_h2_stream_response(respond, http_resp, stream_rx);
            }
            PreparedDispatch::Pending { pending, ctx: rctx } => {
                let _io_guard = InFlightIoGuard::new(task_ctx.dispatcher.as_ref());
                task_ctx.dispatcher.enqueue(pending);
                let mut resp_rx = rx_slot.unwrap();
                let response = tokio::select! {
                    biased;
                    res = &mut resp_rx => {
                        match res {
                            Ok(r) => r,
                            Err(_) => HttpResponse::simple_slice(
                                500,
                                CT_JSON,
                                b"{\"error\":\"Internal Server Error\"}",
                            ),
                        }
                    }
                    _ = std::future::poll_fn(|cx| respond.poll_reset(cx)) => {
                        return;
                    }
                };
                let (http_resp, resp_body, stream_rx) = finalize_http_response(
                    response,
                    &rctx,
                    &task_ctx.middlewares,
                    &task_ctx.date_cache,
                    task_ctx.alt_svc_hv.as_ref(),
                );
                if let Some(rx) = stream_rx {
                    send_h2_stream_response(respond, http_resp, rx);
                } else {
                    send_h2_response(respond, http_resp, resp_body);
                }
            }
        }
    });
}

/// High-throughput zero-spawn batched HTTP/2 server connection loop
/// (works over both TLS ALPN `h2` and cleartext `h2c`).
#[allow(clippy::too_many_arguments)]
pub async fn serve_h2_connection<S, D>(
    io: S,
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    alt_svc_hv: Option<HeaderValue>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    D: RequestDispatcher,
{
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(2048)
        .max_frame_size(65536)
        .max_send_buffer_size(2 * 1024 * 1024)
        .initial_window_size(2 * 1024 * 1024)
        .initial_connection_window_size(8 * 1024 * 1024);

    let mut conn = match builder.handshake(io).await {
        Ok(c) => c,
        Err(_) => return,
    };

    let ctx = Arc::new(ConnCtx {
        peer_ip,
        router,
        middlewares,
        dispatcher,
        date_cache,
        config,
        alt_svc_hv,
    });

    let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<(u32, HttpResponse)>();
    let live_slots = H2SlotLiveSet::new();
    let mut next_gen: u32 = 1;
    let mut slots: Vec<Option<PendingH2Slot>> = Vec::with_capacity(64);
    let mut free_slots: Vec<u32> = Vec::with_capacity(64);
    let mut in_flight: usize = 0;
    let mut done_buf: Vec<(u32, HttpResponse)> = Vec::with_capacity(128);
    let mut local_pending: Vec<PendingRequest> = Vec::with_capacity(128);
    let mut accept_done = false;
    let mut shutting_down = false;
    let mut shutdown_fut = Box::pin(shutdown.changed());

    std::future::poll_fn(|cx| {
        for _iter in 0..8 {
            if !shutting_down {
                if let Poll::Ready(_) = shutdown_fut.as_mut().poll(cx) {
                    shutting_down = true;
                    conn.graceful_shutdown();
                }
            }

            let mut made_progress = false;

            // 1. Drain completed JS responses and queue them into h2 BEFORE polling `conn`
            //    so `conn.poll_accept` / `poll_closed` flushes the whole batch in one TLS/TCP write!
            done_buf.clear();
            if let Poll::Ready(n) = resp_rx.poll_recv_many(cx, &mut done_buf, 128) {
                if n > 0 {
                    made_progress = true;
                    for (slot_idx, http_resp) in done_buf.drain(..) {
                        if let Some(slot) =
                            slots.get_mut(slot_idx as usize).and_then(|s| s.take())
                        {
                            live_slots.mark_dead(slot_idx, slot.gen);
                            free_slots.push(slot_idx);
                            in_flight -= 1;
                            let (resp_head, resp_body, stream_rx) = finalize_http_response(
                                http_resp,
                                &slot.ctx,
                                &ctx.middlewares,
                                &ctx.date_cache,
                                ctx.alt_svc_hv.as_ref(),
                            );
                            if let Some(rx) = stream_rx {
                                send_h2_stream_response(slot.respond, resp_head, rx);
                            } else {
                                send_h2_response(slot.respond, resp_head, resp_body);
                            }
                        }
                    }
                }
            }

            // 2. Drive h2 connection (flushes queued responses + accepts up to 128 new requests!)
            if !accept_done {
                let mut accepted = 0usize;
                while accepted < 128 {
                    match conn.poll_accept(cx) {
                        Poll::Ready(Some(Ok((req, respond)))) => {
                            made_progress = true;
                            accepted += 1;
                            let (parts, mut recv_stream) = req.into_parts();

                            if ctx.router.has_stream_body_routes {
                                if let Some(m_idx) = method_to_index(parts.method.as_str()) {
                                    if let Some(m) = ctx.router.lookup(m_idx, parts.uri.path()) {
                                        if (m.entry.flags & FLAG_STREAM_BODY) != 0 {
                                            spawn_h2_body_stream_task(
                                                Arc::clone(&ctx),
                                                parts,
                                                recv_stream,
                                                respond,
                                            );
                                            continue;
                                        }
                                    }
                                }
                            }

                            if recv_stream.is_end_stream() {
                                enqueue_inline_h2_request(
                                    parts,
                                    Vec::new(),
                                    respond,
                                    &ctx,
                                    &resp_tx,
                                    &live_slots,
                                    &mut next_gen,
                                    &mut slots,
                                    &mut free_slots,
                                    &mut in_flight,
                                    &mut local_pending,
                                );
                            } else {
                                // Fast path for single-packet POST/PUT bodies (JSON/form/etc.)
                                match recv_stream.poll_data(cx) {
                                    Poll::Ready(Some(Ok(chunk))) if recv_stream.is_end_stream() => {
                                        let clen = chunk.len();
                                        let _ = recv_stream.flow_control().release_capacity(clen);
                                        if clen > ctx.config.max_body_bytes {
                                            send_h2_413(respond);
                                        } else {
                                            enqueue_inline_h2_request(
                                                parts,
                                                chunk.to_vec(),
                                                respond,
                                                &ctx,
                                                &resp_tx,
                                                &live_slots,
                                                &mut next_gen,
                                                &mut slots,
                                                &mut free_slots,
                                                &mut in_flight,
                                                &mut local_pending,
                                            );
                                        }
                                    }
                                    Poll::Ready(None) => {
                                        enqueue_inline_h2_request(
                                            parts,
                                            Vec::new(),
                                            respond,
                                            &ctx,
                                            &resp_tx,
                                            &live_slots,
                                            &mut next_gen,
                                            &mut slots,
                                            &mut free_slots,
                                            &mut in_flight,
                                            &mut local_pending,
                                        );
                                    }
                                    Poll::Ready(Some(Ok(chunk))) => {
                                        spawn_h2_body_task(
                                            Arc::clone(&ctx),
                                            parts,
                                            recv_stream,
                                            Some(chunk),
                                            respond,
                                        );
                                    }
                                    Poll::Pending => {
                                        spawn_h2_body_task(
                                            Arc::clone(&ctx),
                                            parts,
                                            recv_stream,
                                            None,
                                            respond,
                                        );
                                    }
                                    Poll::Ready(Some(Err(_))) => {}
                                }
                            }
                        }
                        Poll::Ready(Some(Err(_))) => return Poll::Ready(()),
                        Poll::Ready(None) => {
                            accept_done = true;
                            made_progress = true;
                            break;
                        }
                        Poll::Pending => break,
                    }
                }
                if !local_pending.is_empty() {
                    ctx.dispatcher.enqueue_many(&mut local_pending);
                }
            } else {
                match conn.poll_closed(cx) {
                    Poll::Ready(_) => return Poll::Ready(()),
                    Poll::Pending => {}
                }
            }

            if !made_progress {
                // Poll per-stream RST_STREAM resets on active in-flight H2 streams so `c.signal` aborts immediately!
                if in_flight > 0 {
                    for (idx, slot_opt) in slots.iter_mut().enumerate() {
                        if let Some(slot) = slot_opt.as_mut() {
                            if let Poll::Ready(_) = slot.respond.poll_reset(cx) {
                                let gen = slot.gen;
                                *slot_opt = None;
                                live_slots.mark_dead(idx as u32, gen);
                                free_slots.push(idx as u32);
                                in_flight -= 1;
                            }
                        }
                    }
                }
                return Poll::Pending;
            }
        }

        // Cooperative yield after 8 consecutive active iterations so other tasks stay responsive
        cx.waker().wake_by_ref();
        Poll::Pending
    })
    .await;
}

/// Handles a plain TCP connection when cleartext HTTP/2 (`h2c` prior knowledge) is enabled.
#[allow(clippy::too_many_arguments)]
async fn handle_cleartext_h2c_or_h1<D: RequestDispatcher>(
    mut stream: TcpStream,
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    ws_router: Option<Arc<AppRouter>>,
    ws_hub: Option<Arc<WsHub>>,
    shutdown: watch::Receiver<bool>,
) {
    let mut prefix = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    let timeout = std::time::Duration::from_millis(config.keep_alive_timeout_ms);

    while prefix.len() < H2_PREFACE.len() {
        let n = match tokio::time::timeout(timeout, stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => n,
        };
        prefix.extend_from_slice(&tmp[..n]);
        let cmp_len = prefix.len().min(H2_PREFACE.len());
        if &prefix[..cmp_len] != &H2_PREFACE[..cmp_len] {
            let prefixed = PrefixedStream::new(prefix, stream);
            handle_http1_connection(
                prefixed,
                peer_ip,
                router,
                middlewares,
                dispatcher,
                date_cache,
                config,
                ws_router,
                ws_hub,
                shutdown,
            )
            .await;
            return;
        }
    }

    let prefixed = PrefixedStream::new(prefix, stream);
    serve_h2_connection(
        prefixed,
        peer_ip,
        router,
        middlewares,
        dispatcher,
        date_cache,
        config,
        None,
        shutdown,
    )
    .await;
}

/// Unified TCP accept loop supporting plain HTTP/1.1, cleartext HTTP/2 (`h2c`),
/// TLS with ALPN negotiation (`h2` + `http/1.1`), and WebSocket upgrades.
#[allow(clippy::too_many_arguments)]
pub async fn run_tcp_server<D: RequestDispatcher>(
    listener: TcpListener,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    tls_acceptor: Option<TlsAcceptor>,
    enable_h2c: bool,
    alt_svc_hv: Option<HeaderValue>,
    ws_router: Option<Arc<AppRouter>>,
    ws_hub: Option<Arc<WsHub>>,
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
                        let alt_svc_hv = alt_svc_hv.clone();
                        let ws_router = ws_router.clone();
                        let ws_hub = ws_hub.clone();

                        if let Some(ref acceptor) = tls_acceptor {
                            let acceptor = acceptor.clone();
                            tokio::spawn(async move {
                                let tls_stream = match acceptor.accept(stream).await {
                                    Ok(s) => s,
                                    Err(_) => return,
                                };
                                let is_h2 = tls_stream
                                    .get_ref()
                                    .1
                                    .alpn_protocol()
                                    .map(|p| p == b"h2")
                                    .unwrap_or(false);
                                if is_h2 {
                                    serve_h2_connection(
                                        tls_stream,
                                        peer_ip,
                                        router,
                                        middlewares,
                                        dispatcher,
                                        date_cache,
                                        config,
                                        alt_svc_hv,
                                        conn_shutdown,
                                    )
                                    .await;
                                } else {
                                    handle_http1_connection(
                                        tls_stream,
                                        peer_ip,
                                        router,
                                        middlewares,
                                        dispatcher,
                                        date_cache,
                                        config,
                                        ws_router,
                                        ws_hub,
                                        conn_shutdown,
                                    )
                                    .await;
                                }
                            });
                        } else if enable_h2c {
                            tokio::spawn(async move {
                                handle_cleartext_h2c_or_h1(
                                    stream,
                                    peer_ip,
                                    router,
                                    middlewares,
                                    dispatcher,
                                    date_cache,
                                    config,
                                    ws_router,
                                    ws_hub,
                                    conn_shutdown,
                                )
                                .await;
                            });
                        } else {
                            tokio::spawn(async move {
                                handle_http1_connection(
                                    stream,
                                    peer_ip,
                                    router,
                                    middlewares,
                                    dispatcher,
                                    date_cache,
                                    config,
                                    ws_router,
                                    ws_hub,
                                    conn_shutdown,
                                )
                                .await;
                            });
                        }
                    }
                    Err(_) => {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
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

/// Binds a UDP socket for HTTP/3 (QUIC) on the exact same `SocketAddr` as TCP,
/// with enlarged socket buffers and optional `SO_REUSEPORT` for parallel QUIC endpoint scaling.
pub fn bind_udp_socket(addr: SocketAddr, reuse_port: bool) -> Result<std::net::UdpSocket, String> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| format!("Failed to create UDP socket for HTTP/3: {e}"))?;
    #[cfg(unix)]
    {
        socket
            .set_reuse_address(true)
            .map_err(|e| format!("Failed to set SO_REUSEADDR on UDP socket: {e}"))?;
        if reuse_port {
            socket
                .set_reuse_port(true)
                .map_err(|e| format!("Failed to set SO_REUSEPORT on UDP socket: {e}"))?;
        }
    }
    #[cfg(not(unix))]
    {
        if reuse_port {
            let _ = socket.set_reuse_address(true);
        }
    }
    // Best-effort enlarged UDP buffers to prevent burst drops under high QUIC concurrency
    let _ = socket.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = socket.set_send_buffer_size(4 * 1024 * 1024);
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set nonblocking on UDP socket: {e}"))?;
    socket
        .bind(&addr.into())
        .map_err(|e| format!("Failed to bind UDP socket {addr} for HTTP/3: {e}"))?;
    Ok(socket.into())
}
