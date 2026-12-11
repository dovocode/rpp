use crate::http::{
    handle_http1_connection, DateCache, RequestDispatcher, ServerConfig,
};
use crate::middleware::NativeMiddlewareStack;
use crate::protocol::dispatch_http_request;
use crate::router::AppRouter;
use bytes::{Buf, Bytes};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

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

/// Serves an HTTP/2 connection (works over both TLS ALPN `h2` and cleartext `h2c`).
pub async fn serve_h2_connection<S, D>(
    io: S,
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    alt_svc_value: Option<Arc<str>>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin,
    D: RequestDispatcher,
{
    let mut builder = h2::server::Builder::new();
    builder
        .max_concurrent_streams(1024)
        .initial_window_size(1024 * 1024)
        .initial_connection_window_size(2 * 1024 * 1024);

    let mut conn = match builder.handshake(io).await {
        Ok(c) => c,
        Err(_) => return,
    };

    loop {
        let next = tokio::select! {
            res = conn.accept() => res,
            _ = shutdown.changed() => {
                conn.graceful_shutdown();
                break;
            }
        };

        let Some(Ok((req, mut respond))) = next else {
            break;
        };

        let peer_ip = peer_ip.clone();
        let router = Arc::clone(&router);
        let middlewares = Arc::clone(&middlewares);
        let dispatcher = Arc::clone(&dispatcher);
        let date_cache = Arc::clone(&date_cache);
        let config = Arc::clone(&config);
        let alt_svc_value = alt_svc_value.clone();

        tokio::spawn(async move {
            let (parts, mut recv_stream) = req.into_parts();
            let mut body_buf = Vec::new();
            let mut too_large = false;

            while let Some(chunk_res) = recv_stream.data().await {
                match chunk_res {
                    Ok(chunk) => {
                        let clen = chunk.len();
                        if body_buf.len().saturating_add(clen) > config.max_body_bytes {
                            too_large = true;
                            break;
                        }
                        body_buf.extend_from_slice(&chunk);
                        let _ = recv_stream.flow_control().release_capacity(clen);
                    }
                    Err(_) => return,
                }
            }

            if too_large {
                let mut resp = http::Response::new(());
                *resp.status_mut() = http::StatusCode::PAYLOAD_TOO_LARGE;
                if let Ok(mut send) = respond.send_response(resp, false) {
                    let _ = send.send_data(Bytes::from_static(b"Payload Too Large"), true);
                }
                return;
            }

            let (http_resp, resp_body) = dispatch_http_request(
                parts.method.as_str(),
                &parts.uri,
                &parts.headers,
                body_buf,
                &peer_ip,
                &router,
                &middlewares,
                &dispatcher,
                &date_cache,
                alt_svc_value.as_deref(),
            )
            .await;

            if resp_body.is_empty() {
                let _ = respond.send_response(http_resp, true);
            } else if let Ok(mut send) = respond.send_response(http_resp, false) {
                let _ = send.send_data(resp_body, true);
            }
        });
    }
}

/// Handles a plain TCP connection when cleartext HTTP/2 (`h2c` prior knowledge) is enabled.
/// Peeks the first bytes to seamlessly route `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` to HTTP/2
/// and all other connections to the zero-copy HTTP/1.1 parser.
#[allow(clippy::too_many_arguments)]
async fn handle_cleartext_h2c_or_h1<D: RequestDispatcher>(
    mut stream: TcpStream,
    peer_ip: String,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    shutdown: watch::Receiver<bool>,
) {
    let mut prefix = Vec::with_capacity(64);
    let mut tmp = [0u8; 64];
    let timeout = std::time::Duration::from_millis(config.keep_alive_timeout_ms);

    // Read until we have either confirmed/rejected the 24-byte HTTP/2 preface
    while prefix.len() < H2_PREFACE.len() {
        let n = match tokio::time::timeout(timeout, stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => n,
        };
        prefix.extend_from_slice(&tmp[..n]);
        let cmp_len = prefix.len().min(H2_PREFACE.len());
        if &prefix[..cmp_len] != &H2_PREFACE[..cmp_len] {
            // Definitely HTTP/1.1 — dispatch immediately without waiting for more bytes!
            let prefixed = PrefixedStream::new(prefix, stream);
            handle_http1_connection(
                prefixed,
                peer_ip,
                router,
                middlewares,
                dispatcher,
                date_cache,
                config,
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
/// and TLS with ALPN negotiation (`h2` + `http/1.1`).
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
    alt_svc_value: Option<Arc<str>>,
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
                        let alt_svc_value = alt_svc_value.clone();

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
                                        alt_svc_value,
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

/// Binds a UDP socket for HTTP/3 (QUIC) on the exact same `SocketAddr` as TCP.
pub fn bind_udp_socket(addr: SocketAddr, reuse_port: bool) -> Result<std::net::UdpSocket, String> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))
        .map_err(|e| format!("Failed to create UDP socket for HTTP/3: {e}"))?;
    socket
        .set_reuse_address(true)
        .map_err(|e| format!("Failed to set SO_REUSEADDR on UDP socket: {e}"))?;
    #[cfg(unix)]
    if reuse_port {
        socket
            .set_reuse_port(true)
            .map_err(|e| format!("Failed to set SO_REUSEPORT on UDP socket: {e}"))?;
    }
    #[cfg(not(unix))]
    let _ = reuse_port;
    socket
        .set_nonblocking(true)
        .map_err(|e| format!("Failed to set nonblocking on UDP socket: {e}"))?;
    socket
        .bind(&addr.into())
        .map_err(|e| format!("Failed to bind UDP socket {addr} for HTTP/3: {e}"))?;
    Ok(socket.into())
}

/// Runs the native Rust HTTP/3 (QUIC) server over UDP using `quinn` + `h3`.
#[allow(clippy::too_many_arguments)]
pub async fn run_h3_server<D: RequestDispatcher>(
    udp_socket: std::net::UdpSocket,
    quic_config: quinn::ServerConfig,
    router: Arc<AppRouter>,
    middlewares: Arc<NativeMiddlewareStack>,
    dispatcher: Arc<D>,
    date_cache: Arc<DateCache>,
    config: Arc<ServerConfig>,
    mut shutdown: watch::Receiver<bool>,
) {
    let endpoint = match quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(quic_config),
        udp_socket,
        Arc::new(quinn::TokioRuntime),
    ) {
        Ok(ep) => ep,
        Err(_) => return,
    };

    loop {
        let incoming = tokio::select! {
            inc = endpoint.accept() => inc,
            _ = shutdown.changed() => {
                endpoint.close(0u32.into(), b"shutdown");
                break;
            }
        };

        let Some(connecting) = incoming else {
            break;
        };

        let router = Arc::clone(&router);
        let middlewares = Arc::clone(&middlewares);
        let dispatcher = Arc::clone(&dispatcher);
        let date_cache = Arc::clone(&date_cache);
        let config = Arc::clone(&config);
        let mut conn_shutdown = shutdown.clone();

        tokio::spawn(async move {
            let conn = match connecting.await {
                Ok(c) => c,
                Err(_) => return,
            };
            let peer_ip = conn.remote_address().ip().to_string();
            let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                    Ok(c) => c,
                    Err(_) => return,
                };

            loop {
                let resolver_res = tokio::select! {
                    r = h3_conn.accept() => r,
                    _ = conn_shutdown.changed() => {
                        let _ = h3_conn.shutdown(0).await;
                        break;
                    }
                };

                let Ok(Some(resolver)) = resolver_res else {
                    break;
                };

                let peer_ip = peer_ip.clone();
                let router = Arc::clone(&router);
                let middlewares = Arc::clone(&middlewares);
                let dispatcher = Arc::clone(&dispatcher);
                let date_cache = Arc::clone(&date_cache);
                let config = Arc::clone(&config);

                tokio::spawn(async move {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        return;
                    };

                    let (parts, _) = req.into_parts();
                    let mut body_buf = Vec::new();
                    let mut too_large = false;

                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        let rem = chunk.remaining();
                        if body_buf.len().saturating_add(rem) > config.max_body_bytes {
                            too_large = true;
                            break;
                        }
                        while chunk.has_remaining() {
                            let s = chunk.chunk();
                            body_buf.extend_from_slice(s);
                            let n = s.len();
                            chunk.advance(n);
                        }
                    }

                    if too_large {
                        let mut resp = http::Response::new(());
                        *resp.status_mut() = http::StatusCode::PAYLOAD_TOO_LARGE;
                        if stream.send_response(resp).await.is_ok() {
                            let _ = stream.send_data(Bytes::from_static(b"Payload Too Large")).await;
                            let _ = stream.finish().await;
                        }
                        return;
                    }

                    let (http_resp, resp_body) = dispatch_http_request(
                        parts.method.as_str(),
                        &parts.uri,
                        &parts.headers,
                        body_buf,
                        &peer_ip,
                        &router,
                        &middlewares,
                        &dispatcher,
                        &date_cache,
                        None,
                    )
                    .await;

                    if stream.send_response(http_resp).await.is_ok() {
                        if !resp_body.is_empty() {
                            let _ = stream.send_data(resp_body).await;
                        }
                        let _ = stream.finish().await;
                    }
                });
            }
        });
    }
}
