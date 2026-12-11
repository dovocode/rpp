use bytes::{Buf, Bytes};
use rustls::pki_types::ServerName;
use std::io::BufReader;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Protocol {
    H1,
    H2c,
    H2,
    H3,
}

struct Args {
    host: String,
    port: u16,
    method: String,
    path: String,
    body: Option<String>,
    content_type: Option<String>,
    headers: Vec<String>,
    connections: usize,
    pipeline: usize,
    streams: usize,
    protocol: Protocol,
    ca_file: Option<String>,
    duration_ms: u64,
    warmup_ms: u64,
    expect_status: u16,
}

fn parse_args() -> Args {
    let mut args = std::env::args().skip(1);
    let mut host = "127.0.0.1".to_string();
    let mut port = 3000u16;
    let mut method = "GET".to_string();
    let mut path = "/".to_string();
    let mut body = None;
    let mut content_type = None;
    let mut headers = Vec::new();
    let mut connections = 64usize;
    let mut pipeline = 1usize;
    let mut streams = 32usize;
    let mut protocol = Protocol::H1;
    let mut ca_file = None;
    let mut duration_ms = 4000u64;
    let mut warmup_ms = 1000u64;
    let mut expect_status = 200u16;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--host" => host = args.next().unwrap(),
            "--port" => port = args.next().unwrap().parse().unwrap(),
            "--method" => method = args.next().unwrap(),
            "--path" => path = args.next().unwrap(),
            "--body" => body = Some(args.next().unwrap()),
            "--content-type" => content_type = Some(args.next().unwrap()),
            "--header" => headers.push(args.next().unwrap()),
            "--connections" => connections = args.next().unwrap().parse().unwrap(),
            "--pipeline" => pipeline = args.next().unwrap().parse::<usize>().unwrap().max(1),
            "--streams" => streams = args.next().unwrap().parse::<usize>().unwrap().max(1),
            "--ca-file" => ca_file = Some(args.next().unwrap()),
            "--protocol" => {
                protocol = match args.next().unwrap().as_str() {
                    "h1" | "http1" | "http/1.1" => Protocol::H1,
                    "h2c" => Protocol::H2c,
                    "h2" | "http2" => Protocol::H2,
                    "h3" | "http3" => Protocol::H3,
                    other => panic!("Unsupported protocol: {other}"),
                };
            }
            "--duration-ms" => duration_ms = args.next().unwrap().parse().unwrap(),
            "--warmup-ms" => warmup_ms = args.next().unwrap().parse().unwrap(),
            "--expect-status" => expect_status = args.next().unwrap().parse().unwrap(),
            _ => {}
        }
    }

    Args {
        host,
        port,
        method,
        path,
        body,
        content_type,
        headers,
        connections,
        pipeline,
        streams,
        protocol,
        ca_file,
        duration_ms,
        warmup_ms,
        expect_status,
    }
}

fn build_request_bytes(args: &Args) -> Vec<u8> {
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: keep-alive\r\n",
        args.method, args.path, args.host, args.port
    );
    if let Some(ref ct) = args.content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    for h in &args.headers {
        req.push_str(h);
        req.push_str("\r\n");
    }
    if let Some(ref body) = args.body {
        req.push_str(&format!("Content-Length: {}\r\n\r\n{}", body.len(), body));
    } else {
        req.push_str("\r\n");
    }
    let single = req.into_bytes();
    if args.pipeline <= 1 {
        return single;
    }
    let mut piped = Vec::with_capacity(single.len() * args.pipeline);
    for _ in 0..args.pipeline {
        piped.extend_from_slice(&single);
    }
    piped
}

fn load_tls_client_config(ca_file: Option<&str>, alpn: Vec<Vec<u8>>) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = ca_file {
        let pem = std::fs::read(path).expect("Failed to read --ca-file");
        let mut reader = BufReader::new(pem.as_slice());
        for cert in rustls_pemfile::certs(&mut reader) {
            roots.add(cert.expect("Invalid CA cert")).expect("Failed to add CA cert");
        }
    }
    let mut cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

fn build_http_request(args: &Args, scheme: &str) -> http::Request<()> {
    let uri = format!("{scheme}://{}:{}{}", args.host, args.port, args.path);
    let mut builder = http::Request::builder()
        .method(args.method.as_str())
        .uri(uri);
    if let Some(ref ct) = args.content_type {
        builder = builder.header("content-type", ct.as_str());
    }
    for h in &args.headers {
        if let Some((k, v)) = h.split_once(':') {
            builder = builder.header(k.trim(), v.trim());
        }
    }
    builder.body(()).expect("Invalid HTTP request")
}

async fn read_http_response(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<u16> {
    let mut tmp = [0u8; 8192];
    let mut header_end = None;
    let mut status = 0u16;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        if header_end.is_none() && !buf.is_empty() {
            let mut hdrs = [httparse::EMPTY_HEADER; 32];
            let mut resp = httparse::Response::new(&mut hdrs);
            match resp.parse(buf) {
                Ok(httparse::Status::Complete(hlen)) => {
                    status = resp.code.unwrap_or(0);
                    for h in resp.headers.iter() {
                        if h.name.eq_ignore_ascii_case("content-length") {
                            if let Ok(s) = std::str::from_utf8(h.value) {
                                content_length = s.trim().parse().ok();
                            }
                        } else if h.name.eq_ignore_ascii_case("transfer-encoding") {
                            if let Ok(s) = std::str::from_utf8(h.value) {
                                if s.to_ascii_lowercase().contains("chunked") {
                                    is_chunked = true;
                                }
                            }
                        }
                    }
                    header_end = Some(hlen);
                }
                Ok(httparse::Status::Partial) => {}
                Err(_) => return None,
            }
        }

        if let Some(hlen) = header_end {
            if let Some(cl) = content_length {
                if buf.len() >= hlen + cl {
                    buf.drain(..hlen + cl);
                    return Some(status);
                }
            } else if is_chunked {
                if let Some(end_pos) = buf[hlen..].windows(5).position(|w| w == b"0\r\n\r\n") {
                    buf.drain(..hlen + end_pos + 5);
                    return Some(status);
                }
            } else {
                buf.drain(..hlen);
                return Some(status);
            }
        }

        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn run_h1(
    args: &Args,
    measuring: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    ok_count: Arc<AtomicU64>,
    err_count: Arc<AtomicU64>,
) -> Vec<tokio::task::JoinHandle<Vec<u32>>> {
    let req_bytes = Arc::new(build_request_bytes(args));
    let addr = format!("{}:{}", args.host, args.port);
    let expect_status = args.expect_status;
    let pipeline = args.pipeline;

    let mut handles = Vec::with_capacity(args.connections);
    for _ in 0..args.connections {
        let addr = addr.clone();
        let req_bytes = Arc::clone(&req_bytes);
        let measuring = Arc::clone(&measuring);
        let stopped = Arc::clone(&stopped);
        let ok_count = Arc::clone(&ok_count);
        let err_count = Arc::clone(&err_count);

        handles.push(tokio::spawn(async move {
            let mut latencies_us: Vec<u32> = Vec::with_capacity(8192);
            let mut buf: Vec<u8> = Vec::with_capacity(16384);
            let mut stream: Option<TcpStream> = None;
            let mut sample_ctr: u32 = 0;

            while !stopped.load(Ordering::Relaxed) {
                if stream.is_none() {
                    match TcpStream::connect(&addr).await {
                        Ok(s) => {
                            let _ = s.set_nodelay(true);
                            stream = Some(s);
                            buf.clear();
                        }
                        Err(_) => {
                            if measuring.load(Ordering::Relaxed) {
                                err_count.fetch_add(1, Ordering::Relaxed);
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                    }
                }

                let is_meas = measuring.load(Ordering::Relaxed);
                sample_ctr = sample_ctr.wrapping_add(1);
                let record_lat = is_meas && (sample_ctr & 7 == 0);
                let t0 = if record_lat { Some(Instant::now()) } else { None };

                let s = stream.as_mut().unwrap();
                if s.write_all(&req_bytes).await.is_err() {
                    stream = None;
                    if is_meas {
                        err_count.fetch_add(pipeline as u64, Ordering::Relaxed);
                    }
                    continue;
                }

                let mut failed = false;
                let mut ok_in_batch = 0u64;
                let mut err_in_batch = 0u64;
                for _ in 0..pipeline {
                    match read_http_response(s, &mut buf).await {
                        Some(code) => {
                            if code == expect_status {
                                ok_in_batch += 1;
                            } else {
                                err_in_batch += 1;
                            }
                        }
                        None => {
                            failed = true;
                            err_in_batch += 1;
                            break;
                        }
                    }
                }
                if failed {
                    stream = None;
                }
                if is_meas {
                    if ok_in_batch > 0 {
                        ok_count.fetch_add(ok_in_batch, Ordering::Relaxed);
                    }
                    if err_in_batch > 0 {
                        err_count.fetch_add(err_in_batch, Ordering::Relaxed);
                    }
                    if let Some(start) = t0 {
                        latencies_us.push(start.elapsed().as_micros() as u32);
                    }
                }
            }
            latencies_us
        }));
    }
    handles
}

async fn run_h2(
    args: &Args,
    use_tls: bool,
    measuring: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    ok_count: Arc<AtomicU64>,
    err_count: Arc<AtomicU64>,
) -> Vec<tokio::task::JoinHandle<Vec<u32>>> {
    let addr = format!("{}:{}", args.host, args.port);
    let scheme = if use_tls { "https" } else { "http" };
    let req_template = Arc::new(build_http_request(args, scheme));
    let body_bytes = Arc::new(args.body.as_ref().map(|b| Bytes::from(b.clone())));
    let expect_status = args.expect_status;
    let streams_per_conn = args.streams;
    let host_name = args.host.clone();
    let tls_cfg = if use_tls {
        Some(load_tls_client_config(args.ca_file.as_deref(), vec![b"h2".to_vec()]))
    } else {
        None
    };

    let mut handles = Vec::with_capacity(args.connections * streams_per_conn);
    for _ in 0..args.connections {
        let tcp = TcpStream::connect(&addr).await.expect("H2 TCP connect failed");
        let _ = tcp.set_nodelay(true);

        let send_req = if let Some(ref cfg) = tls_cfg {
            let connector = TlsConnector::from(Arc::clone(cfg));
            let sni = ServerName::try_from(host_name.clone()).expect("Invalid SNI host");
            let tls_stream = connector.connect(sni, tcp).await.expect("H2 TLS handshake failed");
            let (sr, conn) = h2::client::Builder::new()
                .max_frame_size(65536)
                .max_send_buffer_size(2 * 1024 * 1024)
                .initial_window_size(2 * 1024 * 1024)
                .initial_connection_window_size(8 * 1024 * 1024)
                .handshake::<_, Bytes>(tls_stream)
                .await
                .expect("H2 TLS handshake failed");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sr
        } else {
            let (sr, conn) = h2::client::Builder::new()
                .max_frame_size(65536)
                .max_send_buffer_size(2 * 1024 * 1024)
                .initial_window_size(2 * 1024 * 1024)
                .initial_connection_window_size(8 * 1024 * 1024)
                .handshake::<_, Bytes>(tcp)
                .await
                .expect("H2c handshake failed");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            sr
        };

        for _ in 0..streams_per_conn {
            let mut sr = send_req.clone();
            let req_template = Arc::clone(&req_template);
            let body_bytes = Arc::clone(&body_bytes);
            let measuring = Arc::clone(&measuring);
            let stopped = Arc::clone(&stopped);
            let ok_count = Arc::clone(&ok_count);
            let err_count = Arc::clone(&err_count);

            handles.push(tokio::spawn(async move {
                let mut latencies_us = Vec::with_capacity(4096);
                let mut sample_ctr = 0u32;

                while !stopped.load(Ordering::Relaxed) {
                    sr = match sr.ready().await {
                        Ok(r) => r,
                        Err(_) => break,
                    };
                    let is_meas = measuring.load(Ordering::Relaxed);
                    sample_ctr = sample_ctr.wrapping_add(1);
                    let t0 = if is_meas && (sample_ctr & 7 == 0) {
                        Some(Instant::now())
                    } else {
                        None
                    };

                    let has_body = body_bytes.as_ref().as_ref().map(|b| !b.is_empty()).unwrap_or(false);
                    let (resp_fut, mut send_stream) =
                        match sr.send_request(req_template.as_ref().clone(), !has_body) {
                            Ok(pair) => pair,
                            Err(_) => {
                                if is_meas {
                                    err_count.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }
                        };
                    if let Some(ref b) = *body_bytes {
                        if !b.is_empty() {
                            let _ = send_stream.send_data(b.clone(), true);
                        }
                    }

                    match resp_fut.await {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            let mut body = resp.into_body();
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                            }
                            if is_meas {
                                if status == expect_status {
                                    ok_count.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    err_count.fetch_add(1, Ordering::Relaxed);
                                }
                                if let Some(s) = t0 {
                                    latencies_us.push(s.elapsed().as_micros() as u32);
                                }
                            }
                        }
                        Err(_) => {
                            if is_meas {
                                err_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                latencies_us
            }));
        }
    }
    handles
}

async fn run_h3(
    args: &Args,
    measuring: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    ok_count: Arc<AtomicU64>,
    err_count: Arc<AtomicU64>,
) -> Vec<tokio::task::JoinHandle<Vec<u32>>> {
    let tls_cfg = load_tls_client_config(args.ca_file.as_deref(), vec![b"h3".to_vec()]);
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls_cfg).clone())
        .expect("QUIC client crypto config failed");
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(4096u32.into());
    transport.stream_receive_window((4 * 1024 * 1024u32).into());
    transport.receive_window((32 * 1024 * 1024u32).into());
    transport.send_window(32 * 1024 * 1024);
    transport.datagram_receive_buffer_size(Some(4 * 1024 * 1024));
    transport.datagram_send_buffer_size(4 * 1024 * 1024);
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));

    let remote_addr: std::net::SocketAddr = format!("{}:{}", args.host, args.port)
        .parse()
        .expect("Invalid H3 socket addr");
    let bind_addr: std::net::SocketAddr = if remote_addr.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };

    let req_template = Arc::new(build_http_request(args, "https"));
    let body_bytes = Arc::new(args.body.as_ref().map(|b| Bytes::from(b.clone())));
    let expect_status = args.expect_status;
    let streams_per_conn = args.streams;

    let mut handles = Vec::with_capacity(args.connections * streams_per_conn);
    for _ in 0..args.connections {
        let mut endpoint = quinn::Endpoint::client(bind_addr).expect("QUIC client bind failed");
        endpoint.set_default_client_config(client_cfg.clone());
        let conn = endpoint
            .connect(remote_addr, &args.host)
            .expect("QUIC connect failed")
            .await
            .expect("QUIC handshake failed");
        let (mut driver, send_req) = h3::client::new(h3_quinn::Connection::new(conn))
            .await
            .expect("H3 client init failed");
        tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });

        for _ in 0..streams_per_conn {
            let mut sr = send_req.clone();
            let req_template = Arc::clone(&req_template);
            let body_bytes = Arc::clone(&body_bytes);
            let measuring = Arc::clone(&measuring);
            let stopped = Arc::clone(&stopped);
            let ok_count = Arc::clone(&ok_count);
            let err_count = Arc::clone(&err_count);
            let _ep = endpoint.clone();

            handles.push(tokio::spawn(async move {
                let mut latencies_us = Vec::with_capacity(4096);
                let mut sample_ctr = 0u32;

                while !stopped.load(Ordering::Relaxed) {
                    let is_meas = measuring.load(Ordering::Relaxed);
                    sample_ctr = sample_ctr.wrapping_add(1);
                    let t0 = if is_meas && (sample_ctr & 7 == 0) {
                        Some(Instant::now())
                    } else {
                        None
                    };

                    let mut stream = match sr.send_request(req_template.as_ref().clone()).await {
                        Ok(s) => s,
                        Err(_) => {
                            if is_meas {
                                err_count.fetch_add(1, Ordering::Relaxed);
                            }
                            continue;
                        }
                    };
                    if let Some(ref b) = *body_bytes {
                        if !b.is_empty() {
                            let _ = stream.send_data(b.clone()).await;
                        }
                    }
                    let _ = stream.finish().await;

                    match stream.recv_response().await {
                        Ok(resp) => {
                            let status = resp.status().as_u16();
                            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                                let rem = chunk.remaining();
                                chunk.advance(rem);
                            }
                            if is_meas {
                                if status == expect_status {
                                    ok_count.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    err_count.fetch_add(1, Ordering::Relaxed);
                                }
                                if let Some(s) = t0 {
                                    latencies_us.push(s.elapsed().as_micros() as u32);
                                }
                            }
                        }
                        Err(_) => {
                            if is_meas {
                                err_count.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                latencies_us
            }));
        }
    }
    handles
}

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() {
    let args = parse_args();
    let measuring = Arc::new(AtomicBool::new(false));
    let stopped = Arc::new(AtomicBool::new(false));
    let ok_count = Arc::new(AtomicU64::new(0));
    let err_count = Arc::new(AtomicU64::new(0));

    let handles = match args.protocol {
        Protocol::H1 => {
            run_h1(
                &args,
                Arc::clone(&measuring),
                Arc::clone(&stopped),
                Arc::clone(&ok_count),
                Arc::clone(&err_count),
            )
            .await
        }
        Protocol::H2c => {
            run_h2(
                &args,
                false,
                Arc::clone(&measuring),
                Arc::clone(&stopped),
                Arc::clone(&ok_count),
                Arc::clone(&err_count),
            )
            .await
        }
        Protocol::H2 => {
            run_h2(
                &args,
                true,
                Arc::clone(&measuring),
                Arc::clone(&stopped),
                Arc::clone(&ok_count),
                Arc::clone(&err_count),
            )
            .await
        }
        Protocol::H3 => {
            run_h3(
                &args,
                Arc::clone(&measuring),
                Arc::clone(&stopped),
                Arc::clone(&ok_count),
                Arc::clone(&err_count),
            )
            .await
        }
    };

    tokio::time::sleep(Duration::from_millis(args.warmup_ms)).await;
    let start = Instant::now();
    measuring.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(args.duration_ms)).await;
    stopped.store(true, Ordering::Release);
    let elapsed_s = start.elapsed().as_secs_f64();

    let mut all_lats = Vec::new();
    for h in handles {
        if let Ok(lats) = h.await {
            all_lats.extend_from_slice(&lats);
        }
    }
    all_lats.sort_unstable();

    let ok = ok_count.load(Ordering::Relaxed);
    let err = err_count.load(Ordering::Relaxed);
    let rps = ok as f64 / elapsed_s;
    let pct = |p: f64| -> u32 {
        if all_lats.is_empty() {
            0
        } else {
            let idx = ((all_lats.len() as f64 * p) as usize).min(all_lats.len() - 1);
            all_lats[idx]
        }
    };

    println!(
        "{{\"rps\":{:.1},\"ok\":{},\"errors\":{},\"elapsed_s\":{:.3},\"p50_us\":{},\"p95_us\":{},\"p99_us\":{}}}",
        rps,
        ok,
        err,
        elapsed_s,
        pct(0.50),
        pct(0.95),
        pct(0.99),
    );
}
